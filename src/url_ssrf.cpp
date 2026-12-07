#include "https_fetch/url_ssrf.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

namespace https_fetch {

namespace {

bool is_ascii_ctl_or_space(unsigned char c) noexcept {
    return c <= 0x20u || c >= 0x7Fu;
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (std::size_t i = 0; i < sv.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(sv[i]);
        out[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
    }
    return out;
}

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

// Reject numeric shorthand IPv4 addresses (e.g. decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1)
// that inet_pton rejects as literals but some OS resolvers interpret as IPv4.
bool looks_like_obfuscated_ipv4(std::string_view host) noexcept {
    if (host.empty()) return false;
    // All labels numeric (decimal, 0x hex, or leading-zero octal)
    std::size_t pos = 0;
    int labels = 0;
    bool all_numeric = true;
    while (pos < host.size()) {
        std::size_t dot = host.find('.', pos);
        std::string_view label = (dot == std::string_view::npos) ? host.substr(pos) : host.substr(pos, dot - pos);
        if (label.empty()) return true;  // leading/trailing/double dot handled elsewhere too
        ++labels;
        bool is_num = false;
        if (label.size() > 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X')) {
            is_num = true;
            for (std::size_t i = 2; i < label.size(); ++i) {
                if (!std::isxdigit(static_cast<unsigned char>(label[i]))) {
                    is_num = false;
                    break;
                }
            }
        } else {
            is_num = true;
            for (char c : label) {
                if (!std::isdigit(static_cast<unsigned char>(c))) {
                    is_num = false;
                    break;
                }
            }
        }
        if (!is_num) {
            all_numeric = false;
            break;
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return all_numeric && labels >= 1 && labels <= 4;
}

bool is_valid_hostname(std::string_view host) noexcept {
    if (host.empty() || host.size() > 253u) return false;
    if (host.front() == '.' || host.back() == '.') return false;
    std::size_t pos = 0;
    while (pos < host.size()) {
        std::size_t dot = host.find('.', pos);
        std::string_view label = (dot == std::string_view::npos) ? host.substr(pos) : host.substr(pos, dot - pos);
        if (label.empty() || label.size() > 63u) return false;
        if (label.front() == '-' || label.back() == '-') return false;
        for (char c : label) {
            const unsigned char uc = static_cast<unsigned char>(c);
            const bool ok = (uc >= 'a' && uc <= 'z') || (uc >= '0' && uc <= '9') || uc == '-';
            if (!ok) return false;
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return true;
}

bool parse_port(std::string_view sv, std::uint16_t& port_out) noexcept {
    if (sv.empty() || sv.size() > 5u) return false;
    std::uint32_t val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        val = val * 10u + static_cast<std::uint32_t>(c - '0');
        if (val > 65535u) return false;
    }
    if (val == 0u) return false;
    port_out = static_cast<std::uint16_t>(val);
    return true;
}

std::uint32_t ipv4_host_u32(in_addr addr) noexcept {
    return ntohl(addr.s_addr);
}

bool extract_embedded_ipv4(const in6_addr& addr, in_addr& out) noexcept {
    const auto* b = addr.s6_addr;
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    bool is_mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            is_mapped = false;
            break;
        }
    }
    if (is_mapped && b[10] == 0xFFu && b[11] == 0xFFu) {
        std::memcpy(&out.s_addr, b + 12, 4);
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
    if (b[0] == 0x00u && b[1] == 0x64u && b[2] == 0xFFu && b[3] == 0x9Bu) {
        bool zero_mid = true;
        for (int i = 4; i < 12; ++i) {
            if (b[i] != 0) {
                zero_mid = false;
                break;
            }
        }
        if (zero_mid) {
            std::memcpy(&out.s_addr, b + 12, 4);
            return true;
        }
    }
    // ::/96 deprecated IPv4-compatible (excluding :: and ::1 which are handled explicitly)
    bool zero_96 = true;
    for (int i = 0; i < 12; ++i) {
        if (b[i] != 0) {
            zero_96 = false;
            break;
        }
    }
    if (zero_96 && !(b[12] == 0 && b[13] == 0 && b[14] == 0 && (b[15] == 0 || b[15] == 1))) {
        std::memcpy(&out.s_addr, b + 12, 4);
        return true;
    }
    return false;
}

}  // namespace

bool is_loopback_ipv4(in_addr addr) noexcept {
    return (ipv4_host_u32(addr) >> 24u) == 127u;
}

bool is_loopback_ipv6(const in6_addr& addr) noexcept {
    const auto* b = addr.s6_addr;
    bool is_v6_loopback = true;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0) {
            is_v6_loopback = false;
            break;
        }
    }
    if (is_v6_loopback && b[15] == 1u) return true;

    in_addr v4{};
    if (extract_embedded_ipv4(addr, v4)) {
        return is_loopback_ipv4(v4);
    }
    return false;
}

bool is_ssrf_blocked_ipv4(in_addr addr, bool allow_loopback) noexcept {
    const std::uint32_t ip = ipv4_host_u32(addr);
    const std::uint8_t a = static_cast<std::uint8_t>(ip >> 24u);
    const std::uint8_t b = static_cast<std::uint8_t>((ip >> 16u) & 0xFFu);

    if (a == 127u) return !allow_loopback;                             // 127.0.0.0/8 loopback
    if (a == 0u) return true;                                          // 0.0.0.0/8 unspecified
    if (a == 10u) return true;                                         // 10.0.0.0/8 RFC1918
    if (a == 100u && (b & 0xC0u) == 64u) return true;                  // 100.64.0.0/10 CGNAT
    if (a == 169u && b == 254u) return true;                           // 169.254.0.0/16 link-local / cloud metadata
    if (a == 172u && (b & 0xF0u) == 16u) return true;                  // 172.16.0.0/12 RFC1918
    if (a == 192u && b == 0u && ((ip >> 8u) & 0xFFu) == 0u) return true;   // 192.0.0.0/24 IETF
    if (a == 192u && b == 0u && ((ip >> 8u) & 0xFFu) == 2u) return true;   // 192.0.2.0/24 TEST-NET-1
    if (a == 192u && b == 168u) return true;                           // 192.168.0.0/16 RFC1918
    if (a == 198u && (b == 18u || b == 19u)) return true;              // 198.18.0.0/15 benchmarking
    if (a == 198u && b == 51u && ((ip >> 8u) & 0xFFu) == 100u) return true;  // 198.51.100.0/24 TEST-NET-2
    if (a == 203u && b == 0u && ((ip >> 8u) & 0xFFu) == 113u) return true;   // 203.0.113.0/24 TEST-NET-3
    if (a >= 224u) return true;                                        // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    return false;
}

bool is_ssrf_blocked_ipv6(const in6_addr& addr, bool allow_loopback) noexcept {
    const auto* b = addr.s6_addr;

    // Unspecified ::
    bool all_zero = true;
    for (int i = 0; i < 16; ++i) {
        if (b[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return true;

    // Loopback ::1
    bool first_15_zero = true;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0) {
            first_15_zero = false;
            break;
        }
    }
    if (first_15_zero && b[15] == 1u) return !allow_loopback;

    // Embedded IPv4 (::ffff:0:0/96, 64:ff9b::/96, ::/96)
    in_addr v4{};
    if (extract_embedded_ipv4(addr, v4)) {
        return is_ssrf_blocked_ipv4(v4, allow_loopback);
    }

    // Multicast ff00::/8
    if (b[0] == 0xFFu) return true;
    // Link-local fe80::/10
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) return true;
    // Deprecated site-local fec0::/10
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0xC0u) return true;
    // Unique local fc00::/7
    if ((b[0] & 0xFEu) == 0xFCu) return true;
    // Documentation 2001:db8::/32
    if (b[0] == 0x20u && b[1] == 0x01u && b[2] == 0x0Du && b[3] == 0xB8u) return true;

    return false;
}

bool is_ssrf_blocked_sockaddr(const sockaddr* sa, bool allow_loopback) noexcept {
    if (sa == nullptr) return true;
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        return is_ssrf_blocked_ipv4(sin->sin_addr, allow_loopback);
    }
    if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        return is_ssrf_blocked_ipv6(sin6->sin6_addr, allow_loopback);
    }
    return true;
}

std::string format_sockaddr_ip(const sockaddr* sa) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (sa == nullptr) return "<null>";
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) return buf;
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) return buf;
    }
    return "<unknown>";
}

UrlValidationResult parse_and_validate_url(std::string_view raw_url,
                                           bool allow_insecure_loopback_for_tests) {
    UrlValidationResult res;
    if (raw_url.empty() || raw_url.size() > kMaxLocatorBytes) {
        res.error = "URL must be 1..4096 bytes";
        return res;
    }
    for (char c : raw_url) {
        if (is_ascii_ctl_or_space(static_cast<unsigned char>(c))) {
            res.error = "URL contains whitespace or control characters";
            return res;
        }
    }
    if (raw_url.find('#') != std::string_view::npos) {
        res.error = "URL fragments are not permitted";
        return res;
    }

    const std::size_t scheme_sep = raw_url.find("://");
    if (scheme_sep == std::string_view::npos || scheme_sep == 0u) {
        res.error = "URL missing scheme";
        return res;
    }
    const std::string scheme = to_lower_ascii(raw_url.substr(0, scheme_sep));
    const bool is_https = (scheme == "https");
    const bool is_http = (scheme == "http");
    if (!is_https && !(is_http && allow_insecure_loopback_for_tests)) {
        res.error = "only https:// URLs are permitted";
        return res;
    }

    const std::string_view after_scheme = raw_url.substr(scheme_sep + 3u);
    const std::size_t path_pos = after_scheme.find_first_of("/?");
    const std::string_view authority =
        (path_pos == std::string_view::npos) ? after_scheme : after_scheme.substr(0, path_pos);
    std::string path_and_query;
    if (path_pos == std::string_view::npos) {
        path_and_query = "/";
    } else if (after_scheme[path_pos] == '?') {
        path_and_query = "/" + std::string(after_scheme.substr(path_pos));
    } else {
        path_and_query = std::string(after_scheme.substr(path_pos));
    }

    if (authority.empty()) {
        res.error = "URL authority is empty";
        return res;
    }
    if (authority.find('@') != std::string_view::npos) {
        res.error = "URL userinfo is not permitted";
        return res;
    }

    std::string host;
    std::uint16_t port = is_https ? 443u : 80u;
    bool bracketed_v6 = false;

    if (authority.front() == '[') {
        const std::size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos || close_br == 1u) {
            res.error = "malformed IPv6 host literal";
            return res;
        }
        host = to_lower_ascii(authority.substr(1u, close_br - 1u));
        bracketed_v6 = true;
        const std::string_view rest = authority.substr(close_br + 1u);
        if (!rest.empty()) {
            if (rest.front() != ':' || !parse_port(rest.substr(1u), port)) {
                res.error = "invalid port in URL";
                return res;
            }
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            if (authority.find(':') != colon) {
                res.error = "unbracketed IPv6 literal in URL";
                return res;
            }
            if (!parse_port(authority.substr(colon + 1u), port)) {
                res.error = "invalid port in URL";
                return res;
            }
            host = to_lower_ascii(authority.substr(0, colon));
        } else {
            host = to_lower_ascii(authority);
        }
    }

    if (host.empty()) {
        res.error = "URL host is empty";
        return res;
    }

    ParsedUrl parsed;
    parsed.scheme = scheme;
    parsed.is_https = is_https;
    parsed.host = host;
    parsed.port = port;
    parsed.path_and_query = std::move(path_and_query);

    // Strip any zone id (%) in IPv6 literals — zone-scoped addresses are always rejected.
    if (host.find('%') != std::string::npos) {
        res.is_ssrf_block = true;
        res.error = "zone-scoped IPv6 literals are not permitted";
        return res;
    }

    in_addr v4{};
    in6_addr v6{};
    if (bracketed_v6) {
        if (::inet_pton(AF_INET6, host.c_str(), &v6) != 1) {
            res.error = "invalid IPv6 host literal";
            return res;
        }
        parsed.host_is_ipv6 = true;
        parsed.ipv6 = v6;
        if (is_ssrf_blocked_ipv6(v6, allow_insecure_loopback_for_tests)) {
            res.is_ssrf_block = true;
            res.error = "SSRF blocked: forbidden IPv6 address";
            return res;
        }
        if (is_http && !is_loopback_ipv6(v6)) {
            res.is_ssrf_block = true;
            res.error = "insecure http:// is only permitted for loopback in test mode";
            return res;
        }
    } else if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        parsed.host_is_ipv4 = true;
        parsed.ipv4 = v4;
        if (is_ssrf_blocked_ipv4(v4, allow_insecure_loopback_for_tests)) {
            res.is_ssrf_block = true;
            res.error = "SSRF blocked: forbidden IPv4 address";
            return res;
        }
        if (is_http && !is_loopback_ipv4(v4)) {
            res.is_ssrf_block = true;
            res.error = "insecure http:// is only permitted for loopback in test mode";
            return res;
        }
    } else {
        if (looks_like_obfuscated_ipv4(host)) {
            res.is_ssrf_block = true;
            res.error = "SSRF blocked: non-canonical numeric host";
            return res;
        }
        if (!is_valid_hostname(host)) {
            res.error = "invalid hostname in URL";
            return res;
        }
        const bool is_localhost_name = (host == "localhost" || ends_with(host, ".localhost"));
        if (is_localhost_name && !allow_insecure_loopback_for_tests) {
            res.is_ssrf_block = true;
            res.error = "SSRF blocked: localhost is forbidden";
            return res;
        }
        if (is_http && !is_localhost_name) {
            res.is_ssrf_block = true;
            res.error = "insecure http:// is only permitted for loopback in test mode";
            return res;
        }
    }

    const std::uint16_t default_port = is_https ? 443u : 80u;
    if (parsed.host_is_ipv6) {
        parsed.host_header = "[" + parsed.host + "]";
    } else {
        parsed.host_header = parsed.host;
    }
    if (parsed.port != default_port) {
        parsed.host_header += ":" + std::to_string(parsed.port);
    }

    res.ok = true;
    res.url = std::move(parsed);
    return res;
}

UrlValidationResult resolve_and_validate_redirect(const ParsedUrl& base,
                                                  std::string_view location,
                                                  bool allow_insecure_loopback_for_tests) {
    // Trim leading/trailing HTTP OWS (SP / HTAB)
    while (!location.empty() && (location.front() == ' ' || location.front() == '\t')) location.remove_prefix(1);
    while (!location.empty() && (location.back() == ' ' || location.back() == '\t' || location.back() == '\r')) {
        location.remove_suffix(1);
    }
    if (location.empty()) {
        UrlValidationResult bad;
        bad.error = "empty redirect Location header";
        return bad;
    }

    std::string target;
    if (location.find("://") != std::string_view::npos) {
        target = std::string(location);
    } else if (location.size() >= 2 && location[0] == '/' && location[1] == '/') {
        target = base.scheme + ":" + std::string(location);
    } else {
        std::string origin = base.scheme + "://" + base.host_header;
        if (location.front() == '/') {
            target = origin + std::string(location);
        } else {
            // Resolve relative to base path directory
            std::string_view base_path = base.path_and_query;
            const std::size_t q = base_path.find('?');
            if (q != std::string_view::npos) base_path = base_path.substr(0, q);
            const std::size_t slash = base_path.rfind('/');
            if (slash == std::string_view::npos) {
                target = origin + "/" + std::string(location);
            } else {
                target = origin + std::string(base_path.substr(0, slash + 1u)) + std::string(location);
            }
        }
    }

    UrlValidationResult res = parse_and_validate_url(target, allow_insecure_loopback_for_tests);
    if (res.ok && base.is_https && !res.url.is_https) {
        UrlValidationResult downgraded;
        downgraded.is_ssrf_block = true;
        downgraded.error = "redirect scheme downgrade from https:// to http:// refused";
        return downgraded;
    }
    return res;
}

}  // namespace https_fetch
