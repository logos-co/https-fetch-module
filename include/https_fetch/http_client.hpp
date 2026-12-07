#pragma once

#include "https_fetch/url_ssrf.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace https_fetch {

struct HttpClientConfig {
    std::uint64_t max_object_bytes = 1073741824ull;  // 1 GiB
    std::uint32_t max_redirects = 5u;
    std::uint32_t request_timeout_ms = 30000u;
    std::optional<std::string> ca_bundle_path;
    bool allow_insecure_loopback_for_tests = false;
};

enum class FetchErrorKind : std::uint8_t {
    None = 0,
    InvalidLocator,
    SsrfBlocked,
    TooLarge,
    HttpStatus,
    TooManyRedirects,
    TlsError,
    NetworkError,
    Timeout,
    WriteError,
};

struct FetchResult {
    bool ok = false;
    FetchErrorKind error_kind = FetchErrorKind::None;
    std::uint64_t bytes_written = 0;
    int http_status = 0;
    std::string detail;
};

// Streaming HTTP/1.1 + TLS 1.2/1.3 client with DNS-level and redirect-level SSRF defense.
// `write_chunk` receives each body chunk and returns false to abort (e.g. spool I/O failure).
// `is_cancelled` (optional) is polled during I/O waits and returns true to abort promptly.
FetchResult fetch_url_streaming(
    std::string_view raw_url,
    const HttpClientConfig& cfg,
    const std::function<bool(std::span<const std::uint8_t>)>& write_chunk,
    const std::function<bool()>& is_cancelled = {});

}  // namespace https_fetch
