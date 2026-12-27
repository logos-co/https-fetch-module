#include "https_fetch/http_client.hpp"

#include "openssl_use.hpp"
#include "tls_trust.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace https_fetch {

namespace {

constexpr std::size_t kMaxHeaderBytes = 65536u;
constexpr std::size_t kIoBufBytes = 65536u;
constexpr int kPollSliceMs = 200;

using Clock = std::chrono::steady_clock;

std::int64_t remaining_ms(Clock::time_point deadline) noexcept {
    const auto now = Clock::now();
    if (now >= deadline) return 0;
    return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
}

struct ScopedSocket {
    net::Socket s = net::kNoSocket;
    ~ScopedSocket() {
        if (s != net::kNoSocket) net::close(s);
    }
    ScopedSocket() = default;
    ScopedSocket(const ScopedSocket&) = delete;
    ScopedSocket& operator=(const ScopedSocket&) = delete;
};

struct ScopedAddrInfo {
    addrinfo* list = nullptr;
    ~ScopedAddrInfo() {
        if (list != nullptr) ::freeaddrinfo(list);
    }
};

struct ScopedSslCtx {
    SSL_CTX* ctx = nullptr;
    ~ScopedSslCtx() {
        if (ctx != nullptr) SSL_CTX_free(ctx);
    }
};

struct ScopedSsl {
    SSL* ssl = nullptr;
    ~ScopedSsl() {
        if (ssl != nullptr) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
    }
};

bool wait_socket(net::Socket fd, short events, Clock::time_point deadline,
                 const std::function<bool()>& is_cancelled, bool& timed_out) {
    timed_out = false;
    for (;;) {
        if (is_cancelled && is_cancelled()) return false;
        const std::int64_t rem = remaining_ms(deadline);
        if (rem <= 0) {
            timed_out = true;
            return false;
        }
        const int slice = static_cast<int>(std::min<std::int64_t>(rem, kPollSliceMs));
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = net::poll(pfd, slice);
        if (rc > 0) return true;
        if (rc < 0 && !net::interrupted()) return false;
    }
}

bool connect_with_timeout(net::Socket fd, const sockaddr* sa, socklen_t salen, Clock::time_point deadline,
                          const std::function<bool()>& is_cancelled, bool& timed_out) {
    timed_out = false;
    if (!net::set_nonblocking(fd)) return false;
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int rc = ::connect(fd, sa, salen);
    if (rc == 0) return true;
    if (!net::still_connecting()) return false;
    if (!wait_socket(fd, POLLOUT, deadline, is_cancelled, timed_out)) return false;
    return net::socket_error(fd) == 0;
}

class Transport {
public:
    Transport(net::Socket fd, SSL* ssl, Clock::time_point deadline, const std::function<bool()>& is_cancelled)
        : fd_(fd), ssl_(ssl), deadline_(deadline), is_cancelled_(is_cancelled) {}

    bool write_all(const std::uint8_t* data, std::size_t len, bool& timed_out) {
        timed_out = false;
        std::size_t off = 0;
        while (off < len) {
            if (is_cancelled_ && is_cancelled_()) return false;
            if (ssl_ != nullptr) {
                const int n = SSL_write(ssl_, data + off, static_cast<int>(std::min<std::size_t>(len - off, 65536u)));
                if (n > 0) {
                    off += static_cast<std::size_t>(n);
                    continue;
                }
                const int err = SSL_get_error(ssl_, n);
                if (err == SSL_ERROR_WANT_READ) {
                    if (!wait_socket(fd_, POLLIN, deadline_, is_cancelled_, timed_out)) return false;
                    continue;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    if (!wait_socket(fd_, POLLOUT, deadline_, is_cancelled_, timed_out)) return false;
                    continue;
                }
                return false;
            } else {
                const std::ptrdiff_t n = net::send(fd_, data + off, len - off);
                if (n > 0) {
                    off += static_cast<std::size_t>(n);
                    continue;
                }
                if (n < 0 && net::interrupted()) continue;
                if (n < 0 && net::would_block()) {
                    if (!wait_socket(fd_, POLLOUT, deadline_, is_cancelled_, timed_out)) return false;
                    continue;
                }
                return false;
            }
        }
        return true;
    }

    // Returns >0 bytes read, 0 on clean EOF, -1 on error (check timed_out).
    std::ptrdiff_t read_some(std::uint8_t* buf, std::size_t cap, bool& timed_out) {
        timed_out = false;
        for (;;) {
            if (is_cancelled_ && is_cancelled_()) return -1;
            if (ssl_ != nullptr) {
                const int n = SSL_read(ssl_, buf, static_cast<int>(std::min<std::size_t>(cap, 65536u)));
                if (n > 0) return n;
                const int err = SSL_get_error(ssl_, n);
                if (err == SSL_ERROR_ZERO_RETURN) return 0;
                if (err == SSL_ERROR_WANT_READ) {
                    if (!wait_socket(fd_, POLLIN, deadline_, is_cancelled_, timed_out)) return -1;
                    continue;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    if (!wait_socket(fd_, POLLOUT, deadline_, is_cancelled_, timed_out)) return -1;
                    continue;
                }
                if (err == SSL_ERROR_SYSCALL && n == 0) return 0;
                return -1;
            } else {
                const std::ptrdiff_t n = net::recv(fd_, buf, cap);
                if (n >= 0) return n;
                if (net::interrupted()) continue;
                if (net::would_block()) {
                    if (!wait_socket(fd_, POLLIN, deadline_, is_cancelled_, timed_out)) return -1;
                    continue;
                }
                return -1;
            }
        }
    }

private:
    net::Socket fd_;
    SSL* ssl_;
    Clock::time_point deadline_;
    const std::function<bool()>& is_cancelled_;
};

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (std::size_t i = 0; i < sv.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(sv[i]);
        out[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
    }
    return out;
}

std::string_view trim_ows(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) sv.remove_suffix(1);
    return sv;
}

bool parse_u64_decimal(std::string_view sv, std::uint64_t& out) noexcept {
    sv = trim_ows(sv);
    if (sv.empty()) return false;
    std::uint64_t val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        const std::uint64_t d = static_cast<std::uint64_t>(c - '0');
        if (val > (std::numeric_limits<std::uint64_t>::max() - d) / 10u) return false;
        val = val * 10u + d;
    }
    out = val;
    return true;
}

bool parse_hex_size(std::string_view sv, std::uint64_t& out) noexcept {
    // Strip optional chunk extensions `;...`
    const std::size_t semi = sv.find(';');
    if (semi != std::string_view::npos) sv = sv.substr(0, semi);
    sv = trim_ows(sv);
    if (sv.empty()) return false;
    std::uint64_t val = 0;
    for (char c : sv) {
        std::uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<std::uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<std::uint64_t>(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') d = static_cast<std::uint64_t>(10 + c - 'A');
        else return false;
        if (val > (std::numeric_limits<std::uint64_t>::max() - d) / 16u) return false;
        val = val * 16u + d;
    }
    out = val;
    return true;
}

struct ParsedHeaders {
    int status_code = 0;
    std::optional<std::uint64_t> content_length;
    bool chunked = false;
    std::string location;
    bool valid = false;
};

ParsedHeaders parse_http_headers(std::string_view raw) {
    ParsedHeaders h;
    const std::size_t first_crlf = raw.find("\r\n");
    if (first_crlf == std::string_view::npos) return h;
    const std::string_view status_line = raw.substr(0, first_crlf);
    if (status_line.size() < 12u || status_line.substr(0, 5) != "HTTP/") return h;
    const std::size_t sp1 = status_line.find(' ');
    if (sp1 == std::string_view::npos || sp1 + 4u > status_line.size()) return h;
    int code = 0;
    for (std::size_t i = 0; i < 3u; ++i) {
        char c = status_line[sp1 + 1u + i];
        if (c < '0' || c > '9') return h;
        code = code * 10 + (c - '0');
    }
    h.status_code = code;

    std::size_t pos = first_crlf + 2u;
    while (pos < raw.size()) {
        std::size_t eol = raw.find("\r\n", pos);
        if (eol == std::string_view::npos) eol = raw.size();
        const std::string_view line = raw.substr(pos, eol - pos);
        pos = (eol == raw.size()) ? raw.size() : eol + 2u;
        if (line.empty()) break;
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        const std::string name = to_lower_ascii(trim_ows(line.substr(0, colon)));
        const std::string_view val = trim_ows(line.substr(colon + 1u));
        if (name == "content-length") {
            std::uint64_t cl = 0;
            if (!parse_u64_decimal(val, cl)) return ParsedHeaders{};
            if (h.content_length.has_value() && *h.content_length != cl) return ParsedHeaders{};
            h.content_length = cl;
        } else if (name == "transfer-encoding") {
            const std::string lower_val = to_lower_ascii(val);
            if (lower_val.find("chunked") != std::string::npos) h.chunked = true;
        } else if (name == "location") {
            h.location = std::string(val);
        }
    }
    h.valid = true;
    return h;
}

bool is_redirect_status(int code) noexcept {
    return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
}

bool read_chunked_body(Transport& tr, std::vector<std::uint8_t>& buf, std::uint64_t max_bytes,
                       const std::function<bool(std::span<const std::uint8_t>)>& write_chunk,
                       std::uint64_t& written_out, FetchResult& err_out) {
    std::array<std::uint8_t, kIoBufBytes> io{};
    auto ensure_bytes = [&](std::size_t need) -> bool {
        while (buf.size() < need) {
            bool timed_out = false;
            const std::ptrdiff_t n = tr.read_some(io.data(), io.size(), timed_out);
            if (n <= 0) {
                err_out.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                err_out.detail = timed_out ? "timed out reading chunked response" : "unexpected EOF in chunked response";
                return false;
            }
            buf.insert(buf.end(), io.data(), io.data() + n);
        }
        return true;
    };

    auto read_crlf_line = [&](std::string& line_out) -> bool {
        for (;;) {
            for (std::size_t i = 0; i + 1u < buf.size(); ++i) {
                if (buf[i] == '\r' && buf[i + 1u] == '\n') {
                    line_out.assign(reinterpret_cast<const char*>(buf.data()), i);
                    buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(i + 2u));
                    return true;
                }
            }
            if (buf.size() > 8192u) {
                err_out.error_kind = FetchErrorKind::NetworkError;
                err_out.detail = "oversized chunk header line";
                return false;
            }
            bool timed_out = false;
            const std::ptrdiff_t n = tr.read_some(io.data(), io.size(), timed_out);
            if (n <= 0) {
                err_out.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                err_out.detail = timed_out ? "timed out reading chunk header" : "unexpected EOF reading chunk header";
                return false;
            }
            buf.insert(buf.end(), io.data(), io.data() + n);
        }
    };

    for (;;) {
        std::string size_line;
        if (!read_crlf_line(size_line)) return false;
        std::uint64_t chunk_len = 0;
        if (!parse_hex_size(size_line, chunk_len)) {
            err_out.error_kind = FetchErrorKind::NetworkError;
            err_out.detail = "malformed chunk size";
            return false;
        }
        if (chunk_len == 0u) {
            return true;
        }
        if (chunk_len > max_bytes || written_out > max_bytes - chunk_len) {
            err_out.error_kind = FetchErrorKind::TooLarge;
            err_out.detail = "object exceeds max_object_bytes";
            return false;
        }

        std::uint64_t rem = chunk_len;
        while (rem > 0u) {
            if (buf.empty()) {
                bool timed_out = false;
                const std::ptrdiff_t n = tr.read_some(io.data(), io.size(), timed_out);
                if (n <= 0) {
                    err_out.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                    err_out.detail = timed_out ? "timed out reading chunk payload" : "unexpected EOF reading chunk payload";
                    return false;
                }
                buf.insert(buf.end(), io.data(), io.data() + n);
            }
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(rem, buf.size()));
            if (!write_chunk(std::span<const std::uint8_t>(buf.data(), take))) {
                err_out.error_kind = FetchErrorKind::WriteError;
                err_out.detail = "spool write failed";
                return false;
            }
            written_out += take;
            rem -= take;
            buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(take));
        }

        if (!ensure_bytes(2u)) return false;
        if (buf[0] != '\r' || buf[1] != '\n') {
            err_out.error_kind = FetchErrorKind::NetworkError;
            err_out.detail = "missing CRLF after chunk payload";
            return false;
        }
        buf.erase(buf.begin(), buf.begin() + 2);
    }
}

// After SSL_connect() failed with `err`: the socket failed or was closed, and not the handshake.
bool connection_ended(int err) {
    if (err == SSL_ERROR_ZERO_RETURN) return true;
    const unsigned long first = ERR_peek_error();
    return (err == SSL_ERROR_SYSCALL && first == 0) ||
           (ERR_GET_LIB(first) == ERR_LIB_SSL && ERR_GET_REASON(first) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
}

}  // namespace

FetchResult fetch_url_streaming(
    std::string_view raw_url,
    const HttpClientConfig& cfg,
    const std::function<bool(std::span<const std::uint8_t>)>& write_chunk,
    const std::function<bool()>& is_cancelled) {
    FetchResult res;
    const OpenSslUse openssl;
    if (!net::start()) {
        res.error_kind = FetchErrorKind::NetworkError;
        res.detail = "the system's sockets are not available";
        return res;
    }

    UrlValidationResult current =
        parse_and_validate_url(raw_url, cfg.allow_insecure_loopback_for_tests);
    if (!current.ok) {
        res.error_kind = current.is_ssrf_block ? FetchErrorKind::SsrfBlocked : FetchErrorKind::InvalidLocator;
        res.detail = current.error;
        return res;
    }

    const auto deadline = Clock::now() + std::chrono::milliseconds(cfg.request_timeout_ms);

    for (std::uint32_t redirect_hop = 0; ; ++redirect_hop) {
        const ParsedUrl& url = current.url;

        // Resolve target addresses and validate EVERY resolved address against the SSRF blocklist
        // BEFORE connecting (eliminates DNS rebinding TOCTOU).
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = url.host_is_ipv4 ? AF_INET : (url.host_is_ipv6 ? AF_INET6 : AF_UNSPEC);
        if (url.host_is_ipv4 || url.host_is_ipv6) hints.ai_flags |= AI_NUMERICHOST;

        ScopedAddrInfo resolved;
        const std::string port_str = std::to_string(url.port);
        const int gai_rc = ::getaddrinfo(url.host.c_str(), port_str.c_str(), &hints, &resolved.list);
        if (gai_rc != 0 || resolved.list == nullptr) {
            res.error_kind = FetchErrorKind::NetworkError;
            res.detail = std::string("DNS resolution failed: ") + net::resolve_error(gai_rc);
            return res;
        }

        // Strict SSRF policy: if ANY resolved address is in a blocked range, refuse the request.
        for (const addrinfo* ai = resolved.list; ai != nullptr; ai = ai->ai_next) {
            if (is_ssrf_blocked_sockaddr(ai->ai_addr, cfg.allow_insecure_loopback_for_tests)) {
                res.error_kind = FetchErrorKind::SsrfBlocked;
                res.detail = "SSRF blocked: resolved to forbidden address " + format_sockaddr_ip(ai->ai_addr);
                return res;
            }
            if (!url.is_https) {
                // Double-check insecure http:// only ever connects to loopback.
                bool is_lb = false;
                if (ai->ai_addr->sa_family == AF_INET) {
                    is_lb = is_loopback_ipv4(reinterpret_cast<const sockaddr_in*>(ai->ai_addr)->sin_addr);
                } else if (ai->ai_addr->sa_family == AF_INET6) {
                    is_lb = is_loopback_ipv6(reinterpret_cast<const sockaddr_in6*>(ai->ai_addr)->sin6_addr);
                }
                if (!is_lb) {
                    res.error_kind = FetchErrorKind::SsrfBlocked;
                    res.detail = "SSRF blocked: insecure http:// resolved to non-loopback address";
                    return res;
                }
            }
        }

        // Connect to the first reachable validated address.
        ScopedSocket sock;
        bool timed_out = false;
        for (const addrinfo* ai = resolved.list; ai != nullptr; ai = ai->ai_next) {
            const net::Socket fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd == net::kNoSocket) continue;
            if (connect_with_timeout(fd, ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen), deadline, is_cancelled,
                                     timed_out)) {
                sock.s = fd;
                break;
            }
            net::close(fd);
            if (timed_out) break;
        }
        if (sock.s == net::kNoSocket) {
            res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
            res.detail = timed_out ? "connect timed out" : "failed to connect to remote host";
            return res;
        }

        // TLS handshake if https://
        ServerTrust trust;
        ScopedSslCtx ssl_ctx;
        ScopedSsl ssl;
        if (url.is_https) {
            ssl_ctx.ctx = SSL_CTX_new(TLS_client_method());
            if (ssl_ctx.ctx == nullptr) {
                res.error_kind = FetchErrorKind::TlsError;
                res.detail = "SSL_CTX_new failed";
                return res;
            }
            SSL_CTX_set_min_proto_version(ssl_ctx.ctx, TLS1_2_VERSION);
            SSL_CTX_set_verify(ssl_ctx.ctx, SSL_VERIFY_PEER, nullptr);
            if (!trust.configure(ssl_ctx.ctx, cfg, url.host, deadline, res.detail)) {
                res.error_kind = FetchErrorKind::TlsError;
                return res;
            }

            ssl.ssl = SSL_new(ssl_ctx.ctx);
            if (ssl.ssl == nullptr) {
                res.error_kind = FetchErrorKind::TlsError;
                res.detail = "SSL_new failed";
                return res;
            }
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl.ssl);
            X509_VERIFY_PARAM_set_hostflags(param, kHostFlags);
            if (url.host_is_ipv4 || url.host_is_ipv6) {
                if (X509_VERIFY_PARAM_set1_ip_asc(param, url.host.c_str()) != 1) {
                    res.error_kind = FetchErrorKind::TlsError;
                    res.detail = "failed to configure TLS IP verification";
                    return res;
                }
            } else {
                if (SSL_set_tlsext_host_name(ssl.ssl, url.host.c_str()) != 1 ||
                    X509_VERIFY_PARAM_set1_host(param, url.host.c_str(), url.host.size()) != 1) {
                    res.error_kind = FetchErrorKind::TlsError;
                    res.detail = "failed to configure TLS SNI/hostname verification";
                    return res;
                }
            }
            SSL_set_fd(ssl.ssl, static_cast<int>(sock.s));  // OpenSSL takes a socket of Windows so

            for (;;) {
                if (is_cancelled && is_cancelled()) {
                    res.error_kind = FetchErrorKind::NetworkError;
                    res.detail = "cancelled during TLS handshake";
                    return res;
                }
                ERR_clear_error();  // what is in this thread's list would count as this call's
                const int rc = SSL_connect(ssl.ssl);
                const int system_error = net::last_error();
                if (rc == 1) break;
                const int err = SSL_get_error(ssl.ssl, rc);
                if (err == SSL_ERROR_WANT_READ) {
                    if (!wait_socket(sock.s, POLLIN, deadline, is_cancelled, timed_out)) {
                        res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::TlsError;
                        res.detail = timed_out ? "TLS handshake timed out" : "TLS handshake aborted";
                        return res;
                    }
                    continue;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    if (!wait_socket(sock.s, POLLOUT, deadline, is_cancelled, timed_out)) {
                        res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::TlsError;
                        res.detail = timed_out ? "TLS handshake timed out" : "TLS handshake aborted";
                        return res;
                    }
                    continue;
                }
                if (trust.refusal().empty() && SSL_get_verify_result(ssl.ssl) == X509_V_OK && connection_ended(err)) {
                    // Nothing was refused: by this program at least.
                    res.error_kind = FetchErrorKind::NetworkError;
                    res.detail = "the connection ended during the TLS handshake";
                    if (err == SSL_ERROR_SYSCALL && system_error != 0) res.detail += ": " + net::error_text(system_error);
                    return res;
                }
                res.error_kind = FetchErrorKind::TlsError;
                res.detail = "TLS handshake/certificate verification failed: ";
                if (!trust.refusal().empty()) {
                    res.detail += trust.refusal();
                } else if (const long why = SSL_get_verify_result(ssl.ssl); why != X509_V_OK) {
                    res.detail += X509_verify_cert_error_string(why);
                } else {
                    res.detail += last_openssl_error();
                }
                return res;
            }
        }

        Transport tr(sock.s, ssl.ssl, deadline, is_cancelled);

        std::string req;
        req.reserve(256u + url.path_and_query.size() + url.host_header.size());
        req += "GET ";
        req += url.path_and_query;
        req += " HTTP/1.1\r\nHost: ";
        req += url.host_header;
        req += "\r\nUser-Agent: logos-https-fetch-module/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";

        if (!tr.write_all(reinterpret_cast<const std::uint8_t*>(req.data()), req.size(), timed_out)) {
            res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
            res.detail = timed_out ? "timed out sending HTTP request" : "failed sending HTTP request";
            return res;
        }

        // Read response headers
        std::vector<std::uint8_t> raw_buf;
        raw_buf.reserve(4096u);
        std::array<std::uint8_t, kIoBufBytes> io{};
        std::size_t header_end = std::string::npos;

        while (header_end == std::string::npos) {
            const std::ptrdiff_t n = tr.read_some(io.data(), io.size(), timed_out);
            if (n <= 0) {
                res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                res.detail = timed_out ? "timed out reading HTTP headers" : "connection closed before headers complete";
                return res;
            }
            raw_buf.insert(raw_buf.end(), io.data(), io.data() + n);
            for (std::size_t i = 0; i + 3u < raw_buf.size(); ++i) {
                if (raw_buf[i] == '\r' && raw_buf[i + 1u] == '\n' && raw_buf[i + 2u] == '\r' && raw_buf[i + 3u] == '\n') {
                    header_end = i + 4u;
                    break;
                }
            }
            if (header_end == std::string::npos && raw_buf.size() > kMaxHeaderBytes) {
                res.error_kind = FetchErrorKind::NetworkError;
                res.detail = "HTTP response headers exceed 64 KiB";
                return res;
            }
        }

        const std::string_view hdr_view(reinterpret_cast<const char*>(raw_buf.data()), header_end);
        const ParsedHeaders headers = parse_http_headers(hdr_view);
        if (!headers.valid) {
            res.error_kind = FetchErrorKind::NetworkError;
            res.detail = "malformed HTTP response headers";
            return res;
        }
        res.http_status = headers.status_code;

        if (is_redirect_status(headers.status_code)) {
            if (redirect_hop >= cfg.max_redirects) {
                res.error_kind = FetchErrorKind::TooManyRedirects;
                res.detail = "exceeded maximum HTTP redirect limit";
                return res;
            }
            UrlValidationResult next = resolve_and_validate_redirect(
                url, headers.location, cfg.allow_insecure_loopback_for_tests);
            if (!next.ok) {
                res.error_kind = next.is_ssrf_block ? FetchErrorKind::SsrfBlocked : FetchErrorKind::InvalidLocator;
                res.detail = "redirect rejected: " + next.error;
                return res;
            }
            current = std::move(next);
            continue;
        }

        if (headers.status_code != 200) {
            res.error_kind = FetchErrorKind::HttpStatus;
            res.detail = "HTTP status " + std::to_string(headers.status_code);
            return res;
        }

        if (headers.content_length.has_value() && *headers.content_length > cfg.max_object_bytes) {
            res.error_kind = FetchErrorKind::TooLarge;
            res.detail = "Content-Length exceeds max_object_bytes";
            return res;
        }

        // Remaining bytes in raw_buf after headers belong to the body
        std::vector<std::uint8_t> body_rem(raw_buf.begin() + static_cast<std::ptrdiff_t>(header_end), raw_buf.end());
        std::uint64_t written = 0;

        if (headers.chunked) {
            if (!read_chunked_body(tr, body_rem, cfg.max_object_bytes, write_chunk, written, res)) {
                return res;
            }
        } else if (headers.content_length.has_value()) {
            const std::uint64_t expected = *headers.content_length;
            if (!body_rem.empty()) {
                const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(expected, body_rem.size()));
                if (take > 0u) {
                    if (!write_chunk(std::span<const std::uint8_t>(body_rem.data(), take))) {
                        res.error_kind = FetchErrorKind::WriteError;
                        res.detail = "spool write failed";
                        return res;
                    }
                    written += take;
                }
            }
            while (written < expected) {
                const std::size_t want =
                    static_cast<std::size_t>(std::min<std::uint64_t>(expected - written, io.size()));
                const std::ptrdiff_t n = tr.read_some(io.data(), want, timed_out);
                if (n <= 0) {
                    res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                    res.detail = timed_out ? "timed out reading response body" : "truncated HTTP response body";
                    return res;
                }
                if (!write_chunk(std::span<const std::uint8_t>(io.data(), static_cast<std::size_t>(n)))) {
                    res.error_kind = FetchErrorKind::WriteError;
                    res.detail = "spool write failed";
                    return res;
                }
                written += static_cast<std::uint64_t>(n);
            }
        } else {
            // Read until clean EOF
            if (!body_rem.empty()) {
                if (body_rem.size() > cfg.max_object_bytes) {
                    res.error_kind = FetchErrorKind::TooLarge;
                    res.detail = "object exceeds max_object_bytes";
                    return res;
                }
                if (!write_chunk(std::span<const std::uint8_t>(body_rem.data(), body_rem.size()))) {
                    res.error_kind = FetchErrorKind::WriteError;
                    res.detail = "spool write failed";
                    return res;
                }
                written += body_rem.size();
            }
            for (;;) {
                const std::ptrdiff_t n = tr.read_some(io.data(), io.size(), timed_out);
                if (n == 0) break;
                if (n < 0) {
                    res.error_kind = timed_out ? FetchErrorKind::Timeout : FetchErrorKind::NetworkError;
                    res.detail = timed_out ? "timed out reading response body" : "network error reading response body";
                    return res;
                }
                if (static_cast<std::uint64_t>(n) > cfg.max_object_bytes ||
                    written > cfg.max_object_bytes - static_cast<std::uint64_t>(n)) {
                    res.error_kind = FetchErrorKind::TooLarge;
                    res.detail = "object exceeds max_object_bytes";
                    return res;
                }
                if (!write_chunk(std::span<const std::uint8_t>(io.data(), static_cast<std::size_t>(n)))) {
                    res.error_kind = FetchErrorKind::WriteError;
                    res.detail = "spool write failed";
                    return res;
                }
                written += static_cast<std::uint64_t>(n);
            }
        }

        res.ok = true;
        res.bytes_written = written;
        return res;
    }
}

}  // namespace https_fetch
