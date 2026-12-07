#pragma once

#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace https_fetch {

inline constexpr std::size_t kMaxLocatorBytes = 4096u;
inline constexpr std::uint32_t kMaxReadLength = 1048576u;  // 1 MiB (STORAGE-FETCH §3)

struct ParsedUrl {
    std::string scheme;          // lowercase: "https" or (test-only) "http"
    bool is_https = true;
    std::string host;            // lowercase hostname or bare IP literal (brackets stripped for IPv6)
    std::string host_header;     // formatted Host header (brackets preserved for IPv6, port included if non-default)
    std::uint16_t port = 443;
    std::string path_and_query;  // starts with '/'
    bool host_is_ipv4 = false;
    bool host_is_ipv6 = false;
    in_addr ipv4{};
    in6_addr ipv6{};
};

struct UrlValidationResult {
    bool ok = false;
    bool is_ssrf_block = false;
    ParsedUrl url;
    std::string error;
};

// Returns true if `addr` (network byte order) is in a blocked SSRF range.
// When `allow_loopback` is true, 127.0.0.0/8 is permitted while all other private/link-local/
// unspecified/multicast/reserved ranges remain blocked.
bool is_ssrf_blocked_ipv4(in_addr addr, bool allow_loopback) noexcept;

// Returns true if `addr` is in a blocked SSRF range (including IPv4-mapped/compatible/NAT64).
// When `allow_loopback` is true, ::1 and ::ffff:127.0.0.0/104 are permitted while all other
// private/link-local/ULA/unspecified/multicast ranges remain blocked.
bool is_ssrf_blocked_ipv6(const in6_addr& addr, bool allow_loopback) noexcept;

// Returns true if `sa` (AF_INET or AF_INET6) is blocked; unknown families are always blocked.
bool is_ssrf_blocked_sockaddr(const sockaddr* sa, bool allow_loopback) noexcept;

// Returns true iff `addr` is a loopback IPv4 address (127.0.0.0/8).
bool is_loopback_ipv4(in_addr addr) noexcept;

// Returns true iff `addr` is a loopback IPv6 address (::1 or ::ffff:127.0.0.0/104).
bool is_loopback_ipv6(const in6_addr& addr) noexcept;

// Parses and validates a locator URL string according to BC-C8:
// - Strictly `https://` unless `allow_insecure_loopback_for_tests` is true AND the host is a
//   loopback IP literal (`127.0.0.1` / `127.x.x.x` / `::1`) or `localhost`.
// - Rejects empty/oversized (>4096), control chars, whitespace, fragments, userinfo (`user@host`).
// - Rejects literal SSRF-blocked IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`,
//   `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fe80::/10`, `fc00::/7`, etc.)
//   and `localhost` / `*.localhost` unless loopback is explicitly allowed.
UrlValidationResult parse_and_validate_url(std::string_view raw_url,
                                           bool allow_insecure_loopback_for_tests);

// Resolves a `Location` redirect target against `base`, then validates it with
// `parse_and_validate_url`. Refuses any scheme downgrade (`https://` -> `http://`).
UrlValidationResult resolve_and_validate_redirect(const ParsedUrl& base,
                                                  std::string_view location,
                                                  bool allow_insecure_loopback_for_tests);

// Formats a sockaddr IP literal for diagnostics.
std::string format_sockaddr_ip(const sockaddr* sa);

}  // namespace https_fetch
