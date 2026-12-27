// Comprehensive unit, security (SSRF), loopback HTTP server, and C ABI contract test suite
// for `https_fetch_module`.

#include "https_fetch/http_client.hpp"
#include "https_fetch/spool.hpp"
#include "https_fetch/url_ssrf.hpp"

#include "https_fetch_module.hpp"

#include <logos/sdk/cbor.hpp>
#include <logos/sdk/abi.hpp>

#include <dlfcn.h>
#ifdef _WIN32
#include <aclapi.h>
#include <process.h>
#include <sddl.h>
#define SHUT_RDWR SD_BOTH
#define SHUT_WR SD_SEND
#endif

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace net = https_fetch::net;

int g_passed = 0;

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond << "\n";   \
            std::abort();                                                                  \
        }                                                                                  \
        ++g_passed;                                                                        \
    } while (0)

std::vector<std::uint8_t> to_bytes(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

#ifdef _WIN32
// The access list of a folder, in Windows' own notation: set, and read.
bool set_rights(const std::filesystem::path& dir, const wchar_t* rights) {
    PSECURITY_DESCRIPTOR made = nullptr;
    BOOL present = FALSE, by_default = FALSE;
    PACL list = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, SDDL_REVISION_1, &made, nullptr)) return false;
    std::wstring name = dir.wstring();
    const bool done = ::GetSecurityDescriptorDacl(made, &present, &list, &by_default) && present &&
                      ::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                              nullptr, list, nullptr) == ERROR_SUCCESS;
    ::LocalFree(made);
    return done;
}
// While it lives, this process has no special privileges. An administrator's session over SSH or on a build machine has them
// switched on, and "restore files" gets past every list.
class NoPrivileges {
public:
    NoPrivileges() {
        CHECK(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token_));
        DWORD len = sizeof before_;
        CHECK(::AdjustTokenPrivileges(token_, TRUE, nullptr, len, reinterpret_cast<TOKEN_PRIVILEGES*>(before_), &len));
    }
    ~NoPrivileges() {
        ::AdjustTokenPrivileges(token_, FALSE, reinterpret_cast<TOKEN_PRIVILEGES*>(before_), 0, nullptr, nullptr);
        ::CloseHandle(token_);
    }
    NoPrivileges(const NoPrivileges&) = delete;
    NoPrivileges& operator=(const NoPrivileges&) = delete;

private:
    HANDLE token_ = nullptr;
    alignas(TOKEN_PRIVILEGES) unsigned char before_[4096] = {};
};
// The folder of another account, "Local Service". Only an administrator can make one. The privilege that it needs is off again
// afterwards, where it was off.
bool give_away(const std::filesystem::path& dir) {
    HANDLE token = nullptr;
    TOKEN_PRIVILEGES restore{1, {{{}, SE_PRIVILEGE_ENABLED}}}, before{};
    DWORD len = sizeof before;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token)) return false;
    const bool can = ::LookupPrivilegeValueW(nullptr, L"SeRestorePrivilege", &restore.Privileges[0].Luid) &&
                     ::AdjustTokenPrivileges(token, FALSE, &restore, sizeof before, &before, &len) && ::GetLastError() == ERROR_SUCCESS;
    PSID other = nullptr;
    DWORD error = ERROR_PRIVILEGE_NOT_HELD;
    if (can && ::ConvertStringSidToSidW(L"S-1-5-19", &other)) {
        std::wstring name = dir.wstring();
        error = ::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, other, nullptr, nullptr, nullptr);
        ::LocalFree(other);
    }
    if (can) ::AdjustTokenPrivileges(token, FALSE, &before, 0, nullptr, nullptr);   // it has what was changed, so nothing if it was on
    ::CloseHandle(token);
    return error == ERROR_SUCCESS;
}
std::wstring rights_of(const std::filesystem::path& path) {
    PSECURITY_DESCRIPTOR read = nullptr;
    LPWSTR text = nullptr;
    if (::GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr,
                                &read) != ERROR_SUCCESS) return {};
    std::wstring out;
    if (::ConvertSecurityDescriptorToStringSecurityDescriptorW(read, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, nullptr)) {
        out = text;
        ::LocalFree(text);
    }
    ::LocalFree(read);
    return out;
}
#endif

// Minimal single-process HTTP/1.1 loopback test server supporting static bodies, mutable
// responses (to verify immutable spool isolation), chunked encoding, and redirects.
class LoopbackHttpServer {
public:
    struct Response {
        int status = 200;
        std::string status_text = "OK";
        std::vector<std::pair<std::string, std::string>> headers;
        std::vector<std::uint8_t> body;
        bool chunked = false;
    };
    using Handler = std::function<Response(const std::string& path)>;

    explicit LoopbackHttpServer(Handler handler) : handler_(std::move(handler)) {}
    ~LoopbackHttpServer() { stop(); }

    bool start() {
        if (!net::start()) return false;
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ == net::kNoSocket) return false;
#ifndef _WIN32  // there it would let another program take the port
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) return false;
        socklen_t slen = sizeof(sin);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) return false;
        port_ = ntohs(sin.sin_port);
        if (::listen(listen_fd_, 16) != 0) return false;
        running_.store(true);
        thread_ = std::thread([this] { serve(); });
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (listen_fd_ != net::kNoSocket) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            net::close(listen_fd_);
        }
        if (thread_.joinable()) thread_.join();
        listen_fd_ = net::kNoSocket;
    }

    std::uint16_t port() const noexcept { return port_; }
    std::string url(std::string_view path) const {
        return "http://127.0.0.1:" + std::to_string(port_) + std::string(path);
    }

private:
    static void send_all(net::Socket fd, const void* data, std::size_t len) {
        const auto* p = static_cast<const std::uint8_t*>(data);
        std::size_t off = 0;
        while (off < len) {
            const std::ptrdiff_t n = net::send(fd, p + off, len - off);
            if (n <= 0) break;
            off += static_cast<std::size_t>(n);
        }
    }

    void serve() {
        while (running_.load()) {
            sockaddr_in cli{};
            socklen_t clen = sizeof(cli);
            const net::Socket cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&cli), &clen);
            if (cfd == net::kNoSocket) continue;
#ifdef SO_NOSIGPIPE
            {
                int no_sigpipe = 1;
                (void)::setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
            }
#endif

            std::string req;
            char buf[2048];
            while (req.find("\r\n\r\n") == std::string::npos && req.size() < 16384u) {
                const std::ptrdiff_t n = net::recv(cfd, buf, sizeof(buf));
                if (n <= 0) break;
                req.append(buf, static_cast<std::size_t>(n));
            }

            std::string path = "/";
            const std::size_t sp1 = req.find(' ');
            if (sp1 != std::string::npos) {
                const std::size_t sp2 = req.find(' ', sp1 + 1u);
                if (sp2 != std::string::npos) {
                    path = req.substr(sp1 + 1u, sp2 - sp1 - 1u);
                }
            }

            const Response resp = handler_(path);
            std::ostringstream hdr;
            hdr << "HTTP/1.1 " << resp.status << " " << resp.status_text << "\r\n";
            for (const auto& [k, v] : resp.headers) {
                hdr << k << ": " << v << "\r\n";
            }
            if (resp.chunked) {
                hdr << "Transfer-Encoding: chunked\r\n";
            } else {
                hdr << "Content-Length: " << resp.body.size() << "\r\n";
            }
            hdr << "Connection: close\r\n\r\n";
            const std::string hdr_str = hdr.str();
            send_all(cfd, hdr_str.data(), hdr_str.size());

            if (resp.chunked) {
                constexpr std::size_t kChunk = 8192u;
                std::size_t off = 0;
                while (off < resp.body.size()) {
                    const std::size_t n = std::min(kChunk, resp.body.size() - off);
                    char cbuf[32];
                    const int cl = std::snprintf(cbuf, sizeof(cbuf), "%zx\r\n", n);
                    send_all(cfd, cbuf, static_cast<std::size_t>(cl));
                    send_all(cfd, resp.body.data() + off, n);
                    send_all(cfd, "\r\n", 2u);
                    off += n;
                }
                send_all(cfd, "0\r\n\r\n", 5u);
            } else if (!resp.body.empty()) {
                send_all(cfd, resp.body.data(), resp.body.size());
            }

            ::shutdown(cfd, SHUT_WR);
            net::close(cfd);
        }
    }

    Handler handler_;
    net::Socket listen_fd_ = net::kNoSocket;
    std::uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

void test_ssrf_and_url_validation() {
    std::cout << "[1/4] Testing URL validation & SSRF blocklist...\n";

    // Scheme & syntax refusals in production mode (allow_insecure_loopback_for_tests = false)
    const char* bad_urls[] = {
        "",
        "http://example.com/pkg.lgx",
        "file:///etc/passwd",
        "ftp://example.com/pkg.lgx",
        "gopher://example.com/1",
        "https://",
        "https://user:pass@example.com/pkg.lgx",
        "https://example.com/pkg.lgx#frag",
        "https://example.com/pkg with space",
        "https://example.com:0/pkg.lgx",
        "https://example.com:99999/pkg.lgx",
        // SSRF IPv4 & IPv6 literals
        "https://127.0.0.1/pkg.lgx",
        "https://127.0.0.2:443/pkg.lgx",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://172.16.0.1/internal",
        "https://172.31.255.254/internal",
        "https://192.168.1.1/router",
        "https://0.0.0.0/unspec",
        "https://100.64.0.1/cgnat",
        "https://224.0.0.1/mcast",
        "https://255.255.255.255/bcast",
        "https://[::1]/loopback6",
        "https://[fe80::1]/linklocal6",
        "https://[fc00::1]/ula6",
        "https://[fd12:3456::1]/ula6",
        "https://[::ffff:127.0.0.1]/mapped-loopback",
        "https://[::ffff:169.254.169.254]/mapped-metadata",
        "https://[::ffff:10.0.0.1]/mapped-rfc1918",
        "https://[::]/unspec6",
        "https://[ff02::1]/mcast6",
        "https://localhost/pkg.lgx",
        "https://sub.localhost/pkg.lgx",
        "https://2130706433/obfuscated-loopback",
        "https://0x7f000001/hex-loopback",
    };

    for (const char* u : bad_urls) {
        const auto r = https_fetch::parse_and_validate_url(u, /*allow_insecure_loopback_for_tests=*/false);
        CHECK(!r.ok);
    }

    // Oversized URL (>4096 bytes)
    const std::string huge = "https://example.com/" + std::string(4100u, 'a');
    CHECK(!https_fetch::parse_and_validate_url(huge, false).ok);

    // Valid public HTTPS URLs pass syntax/SSRF validation
    {
        const auto r = https_fetch::parse_and_validate_url("https://releases.logos.co/v1/pkg.lgx?rev=1", false);
        CHECK(r.ok);
        CHECK(r.url.is_https);
        CHECK(r.url.host == "releases.logos.co");
        CHECK(r.url.port == 443u);
        CHECK(r.url.path_and_query == "/v1/pkg.lgx?rev=1");
    }

    // Redirect downgrade https:// -> http:// MUST be refused even with test flag on!
    {
        const auto base = https_fetch::parse_and_validate_url("https://127.0.0.1:8443/start", true);
        CHECK(base.ok);
        const auto redir = https_fetch::resolve_and_validate_redirect(base.url, "http://127.0.0.1:8080/downgraded", true);
        CHECK(!redir.ok);
        CHECK(redir.is_ssrf_block);
    }

    // Even when allow_insecure_loopback_for_tests=true, non-loopback SSRF targets remain blocked!
    CHECK(!https_fetch::parse_and_validate_url("https://169.254.169.254/latest", true).ok);
    CHECK(!https_fetch::parse_and_validate_url("https://10.0.0.1/secret", true).ok);
    CHECK(!https_fetch::parse_and_validate_url("http://example.com/insecure", true).ok);
    CHECK(!https_fetch::parse_and_validate_url("http://10.0.0.1/insecure", true).ok);
    CHECK(https_fetch::parse_and_validate_url("http://127.0.0.1:18080/ok", true).ok);
    CHECK(https_fetch::parse_and_validate_url("http://[::1]:18080/ok", true).ok);
}

void test_loopback_spool_and_streaming(const std::filesystem::path& tmp_dir) {
    std::cout << "[2/4] Testing loopback HTTP server, streaming, size limits, redirects & immutable spool...\n";

    // Build a deterministic 2.5 MiB payload for multi-chunk streaming
    constexpr std::size_t kBigSize = 2u * 1024u * 1024u + 512u * 1024u;
    std::vector<std::uint8_t> big_payload(kBigSize);
    for (std::size_t i = 0; i < kBigSize; ++i) {
        big_payload[i] = static_cast<std::uint8_t>((i * 31u + 17u) & 0xFFu);
    }

    std::atomic<int> mutable_version{1};
    std::atomic<int> mutable_hits{0};

    LoopbackHttpServer server([&](const std::string& path) -> LoopbackHttpServer::Response {
        LoopbackHttpServer::Response r;
        if (path == "/big.lgx") {
            r.body = big_payload;
            return r;
        }
        if (path == "/chunked.bin") {
            r.chunked = true;
            r.body.assign(big_payload.begin(), big_payload.begin() + 100000);
            return r;
        }
        if (path == "/mutable") {
            mutable_hits.fetch_add(1);
            const int v = mutable_version.load();
            const std::string s = (v == 1) ? std::string(16384u, 'A') : std::string(32768u, 'Z');
            r.body.assign(s.begin(), s.end());
            return r;
        }
        if (path == "/redirect-ok") {
            r.status = 302;
            r.status_text = "Found";
            r.headers.emplace_back("Location", "/chunked.bin");
            return r;
        }
        if (path == "/redirect-ssrf") {
            r.status = 302;
            r.status_text = "Found";
            r.headers.emplace_back("Location", "https://169.254.169.254/latest/meta-data/");
            return r;
        }
        if (path == "/too-big") {
            r.body.assign(4u * 1024u * 1024u, 0x42u);
            return r;
        }
        if (path == "/too-big-chunked") {
            r.chunked = true;
            r.body.assign(4u * 1024u * 1024u, 0x43u);
            return r;
        }
        r.status = 404;
        r.status_text = "Not Found";
        return r;
    });
    CHECK(server.start());

    // A name outside ASCII: on Windows the paths have to go through the wide calls, whatever the code page.
    const std::filesystem::path spool_dir = tmp_dir / u8"spool-unit-Jos\u00e9-\u0414";
    https_fetch::SpoolConfig cfg;
    const std::u8string spool_name = spool_dir.u8string();
    cfg.spool_dir = std::string(spool_name.begin(), spool_name.end());
    cfg.max_object_bytes = 3ull * 1024ull * 1024ull;  // 3 MiB cap for testing size limits
    cfg.max_spool_bytes = 6ull * 1024ull * 1024ull;
    cfg.max_spool_entries = 8u;
    cfg.http.allow_insecure_loopback_for_tests = true;
    cfg.http.request_timeout_ms = 10000u;

    // What a start that ended badly left there goes at the next one; anything else stays.
    std::filesystem::create_directories(spool_dir);
    for (const char* name : {".tmp-1", "x.spool", "other"}) std::ofstream(spool_dir / name) << "old";

#ifdef _WIN32
    {
        // A folder whose list this user may not change: the module does not start with it, and says why. OW is the owner,
        // who could always change the list without this entry.
        const std::filesystem::path held = tmp_dir / "spool-held";
        std::filesystem::create_directories(held);
        CHECK(set_rights(held, L"D:P(A;OICI;FR;;;WD)(A;OICI;FR;;;OW)"));
        https_fetch::SpoolConfig of_held = cfg;
        of_held.spool_dir = held.string();
        https_fetch::SpoolManager refused(of_held);
        std::string why;
        {
            const NoPrivileges plain;
            CHECK(!refused.init(why));
        }
        CHECK(why.find("cannot be made private") != std::string::npos);
        CHECK(std::filesystem::remove(held));

        // One that another account made and left open for everybody. Its owner could open it again, so it is not taken, and
        // it stays as it is.
        const std::filesystem::path others = tmp_dir / "spool-of-another";
        std::filesystem::create_directories(others);
        CHECK(set_rights(others, L"D:P(A;OICI;FA;;;WD)"));
        if (give_away(others)) {
            https_fetch::SpoolConfig of_others = cfg;
            of_others.spool_dir = others.string();
            https_fetch::SpoolManager not_taken(of_others);
            why.clear();
            CHECK(!not_taken.init(why));
            CHECK(rights_of(others).find(L";;;WD)") != std::wstring::npos);
            std::cout << "ok: a folder that another account made\n";
        } else {
            std::cout << "NOT TESTED: a folder that another account made (only an administrator can make one)\n";
        }
        std::filesystem::remove(others);
    }
    CHECK(set_rights(spool_dir, L"D:P(A;OICI;FA;;;WD)"));  // for everyone, before the module has it
#endif

    https_fetch::SpoolManager mgr(cfg);
    std::string err;
    CHECK(mgr.init(err));
#ifdef _WIN32
    std::ofstream(spool_dir / "later") << "new";
    for (const std::filesystem::path& mine : {spool_dir, spool_dir / "later"}) {
        const std::wstring rights = rights_of(mine);
        CHECK(!rights.empty() && rights.find(L";;;WD)") == std::wstring::npos);
        CHECK(std::count(rights.begin(), rights.end(), L'(') == 2 && rights.find(L";;;SY)") != std::wstring::npos);
    }
    CHECK(std::filesystem::remove(spool_dir / "later"));
#endif
    CHECK(!std::filesystem::exists(spool_dir / ".tmp-1"));
    CHECK(!std::filesystem::exists(spool_dir / "x.spool"));
    CHECK(std::filesystem::remove(spool_dir / "other"));

    // 1. STORAGE-FETCH §3 check ordering: invalid-length MUST precede invalid-locator!
    {
        const auto bad_loc = to_bytes("http://not-valid-or-anything");
        auto r0 = mgr.read_object(bad_loc, 0, 0);
        CHECK(!r0.ok && r0.error == https_fetch::SpoolErrorCode::InvalidLength);
        auto r1 = mgr.read_object(bad_loc, 0, https_fetch::kMaxReadLength + 1u);
        CHECK(!r1.ok && r1.error == https_fetch::SpoolErrorCode::InvalidLength);
    }

    // 2. Multi-chunk 2.5 MiB streaming via stat_object + 1 MiB read_object steps
    {
        const auto loc = to_bytes(server.url("/big.lgx"));
        const auto st = mgr.stat_object(loc);
        CHECK(st.ok);
        CHECK(st.size == kBigSize);

        std::vector<std::uint8_t> assembled;
        std::uint64_t off = 0;
        while (off < st.size) {
            const auto rd = mgr.read_object(loc, off, https_fetch::kMaxReadLength);
            CHECK(rd.ok);
            const std::uint64_t expected_len = std::min<std::uint64_t>(https_fetch::kMaxReadLength, st.size - off);
            CHECK(rd.data.size() == expected_len);
            assembled.insert(assembled.end(), rd.data.begin(), rd.data.end());
            off += rd.data.size();
        }
        CHECK(assembled == big_payload);

        // EOF read at offset == size returns empty data
        const auto eof = mgr.read_object(loc, st.size, 64u);
        CHECK(eof.ok && eof.data.empty());

        // Past EOF returns out-of-range
        const auto oor = mgr.read_object(loc, st.size + 1u, 64u);
        CHECK(!oor.ok && oor.error == https_fetch::SpoolErrorCode::OutOfRange);
    }

    // 3. Chunked encoding & valid 302 redirect
    {
        const auto loc = to_bytes(server.url("/redirect-ok"));
        const auto st = mgr.stat_object(loc);
        CHECK(st.ok && st.size == 100000u);
        const auto rd = mgr.read_object(loc, 0, 100000u);
        CHECK(rd.ok && rd.data.size() == 100000u);
        CHECK(std::memcmp(rd.data.data(), big_payload.data(), 100000u) == 0);
    }

    // 4. Redirect to SSRF cloud metadata target MUST be blocked!
    {
        const auto loc = to_bytes(server.url("/redirect-ssrf"));
        const auto st = mgr.stat_object(loc);
        CHECK(!st.ok && st.error == https_fetch::SpoolErrorCode::Unavailable);
    }

    // 5. Size limit enforcement (Content-Length and chunked)
    {
        const auto loc1 = to_bytes(server.url("/too-big"));
        const auto st1 = mgr.stat_object(loc1);
        CHECK(!st1.ok && st1.error == https_fetch::SpoolErrorCode::Unavailable);

        const auto loc2 = to_bytes(server.url("/too-big-chunked"));
        const auto st2 = mgr.stat_object(loc2);
        CHECK(!st2.ok && st2.error == https_fetch::SpoolErrorCode::Unavailable);
    }

    // 6. Immutable spool isolation: remote mutation after stat_object NEVER causes torn reads!
    {
        const auto loc = to_bytes(server.url("/mutable"));
        const auto st = mgr.stat_object(loc);
        CHECK(st.ok && st.size == 16384u);
        CHECK(mutable_hits.load() == 1);

        // Mutate the server response completely
        mutable_version.store(2);

        // Subsequent chunked reads must come exclusively from the immutable spool file
        const auto c1 = mgr.read_object(loc, 0, 8192u);
        const auto c2 = mgr.read_object(loc, 8192u, 8192u);
        CHECK(c1.ok && c1.data.size() == 8192u);
        CHECK(c2.ok && c2.data.size() == 8192u);
        CHECK(mutable_hits.load() == 1);  // Server was NOT re-queried!
        for (std::uint8_t b : c1.data) CHECK(b == 'A');
        for (std::uint8_t b : c2.data) CHECK(b == 'A');

        // A second fetch of the same address has a file of its own: the first one's may still be read when it is evicted,
        // and is removed after that.
        const auto files = [&] {
            std::vector<std::string> names;
            for (const auto& entry : std::filesystem::directory_iterator(spool_dir)) {
                names.push_back(entry.path().filename().string());
            }
            return names;
        };
        const auto before = files();
        CHECK(mgr.evict_object(loc));
        CHECK(files().size() + 1u == before.size());
        CHECK(mgr.stat_object(loc).size == 32768u);
        const auto after = files();
        CHECK(after.size() == before.size());
        std::size_t new_names = 0;
        for (const auto& name : after) new_names += std::count(before.begin(), before.end(), name) == 0 ? 1u : 0u;
        CHECK(new_names == 1u);

        // Explicit eviction cleans up the spool file
        CHECK(mgr.evict_object(loc));
        CHECK(!mgr.evict_object(loc));
    }

    // Shutdown cleans up all spool files in spool_dir
    mgr.shutdown();
    std::size_t remaining = 0;
    for (const auto& entry : std::filesystem::directory_iterator(spool_dir)) {
        (void)entry;
        ++remaining;
    }
    CHECK(remaining == 0u);
    server.stop();
}

// Minimal stub Runtime Control & Invocation Context for direct C ABI module verification
struct StubRc {
    static logos_result_t stub_call(const logos_runtime_control_binding_t*, const char*,
                                    const std::uint8_t*, std::size_t,
                                    std::uint8_t**, std::size_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static void stub_release_resp(const logos_runtime_control_binding_t*, std::uint8_t*, std::size_t) {}
    static logos_result_t stub_sub(const logos_runtime_control_binding_t*, const char*,
                                   logos_event_handler_t, void*, logos_subscription_id_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_unsub(const logos_runtime_control_binding_t*, logos_subscription_id_t) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static logos_result_t stub_mat(const logos_runtime_control_binding_t*, const char*,
                                   const std::uint8_t[32], const std::uint8_t*, std::size_t,
                                   logos_route_handle_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_conn(const logos_runtime_control_binding_t*, const std::uint8_t*, std::size_t,
                                    const std::uint8_t[32], logos_runtime_control_binding_t*, std::uint64_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static void stub_rel(logos_runtime_control_binding_t*) {}
    static logos_result_t stub_prep(const logos_runtime_control_binding_t*, const char*,
                                    const std::uint8_t*, std::size_t,
                                    const logos_async_options_t*, const logos_async_callbacks_t*,
                                    logos_async_call_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_obs(const logos_runtime_control_binding_t*,
                                   logos_subscription_end_handler_t, void*) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }

    static logos_result_t stub_caller(const logos_invocation_context_t*, logos_caller_view_t* out) {
        static const char kRt[] = "test-rt";
        static const char kMod[] = "test-pm";
        out->kind = LOGOS_CALLER_MODULE;
        out->value.module.runtime_instance_id =
            logos_utf8_view_t{reinterpret_cast<const std::uint8_t*>(kRt), sizeof(kRt) - 1u};
        out->value.module.module_instance_id =
            logos_utf8_view_t{reinterpret_cast<const std::uint8_t*>(kMod), sizeof(kMod) - 1u};
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static bool stub_is_cancelled(const logos_invocation_context_t*) { return false; }
    static logos_result_t stub_inv_pub(const logos_invocation_context_t*, const char*,
                                       const std::uint8_t*, std::size_t) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static const logos_invocation_context_t* stub_current(void* state) {
        return static_cast<const logos_invocation_context_t*>(state);
    }
    static logos_error_code_t stub_publish(void*, const char*, const std::uint8_t*, std::size_t) {
        return LOGOS_OK;
    }
};

void test_c_abi_module_contract(const std::string& lib_path, const std::filesystem::path& tmp_dir) {
    std::cout << "[3/4] Testing compiled shared module C ABI (" << lib_path << ")...\n";

    LoopbackHttpServer server([](const std::string& path) -> LoopbackHttpServer::Response {
        LoopbackHttpServer::Response r;
        if (path == "/hello.bin") {
            const std::string s = "logos-https-fetch-contract-payload-0123456789";
            r.body.assign(s.begin(), s.end());
            return r;
        }
        r.status = 404;
        r.status_text = "Not Found";
        return r;
    });
    CHECK(server.start());

    void* dl = ::dlopen(lib_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    CHECK(dl != nullptr);

    using InitFn = logos_result_t (*)(const logos_module_init_input_t*, void**);
    using DispatchFn = logos_result_t (*)(void*, const char*, const std::uint8_t*, std::size_t,
                                          std::uint8_t**, std::size_t*);
    using FreeFn = void (*)(void*, std::uint8_t*);
    using DestroyFn = void (*)(void*);

    auto fn_init = reinterpret_cast<InitFn>(::dlsym(dl, "logos_https_fetch_module_MODULE_init"));
    auto fn_dispatch = reinterpret_cast<DispatchFn>(::dlsym(dl, "logos_https_fetch_module_MODULE_dispatch"));
    auto fn_free = reinterpret_cast<FreeFn>(::dlsym(dl, "logos_https_fetch_module_MODULE_free"));
    auto fn_destroy = reinterpret_cast<DestroyFn>(::dlsym(dl, "logos_https_fetch_module_MODULE_destroy"));
    CHECK(fn_init && fn_dispatch && fn_free && fn_destroy);

    logos_runtime_control_vtable_t rc_vt{};
    rc_vt.abi_version = logos::sdk::kRuntimeControlVtableAbiVersion;
    rc_vt.struct_size = sizeof(rc_vt);
    std::memcpy(rc_vt.schema_root,
                ::logos::sdk::gen::desc_https_fetch_module::expected_rc_schema_root.data(),
                sizeof(rc_vt.schema_root));
    rc_vt.call = &StubRc::stub_call;
    rc_vt.release_response = &StubRc::stub_release_resp;
    rc_vt.subscribe = &StubRc::stub_sub;
    rc_vt.unsubscribe = &StubRc::stub_unsub;
    rc_vt.materialize_route = &StubRc::stub_mat;
    rc_vt.connect_remote = &StubRc::stub_conn;
    rc_vt.release = &StubRc::stub_rel;
    rc_vt.prepare_call = &StubRc::stub_prep;
    rc_vt.observe_subscription_end = &StubRc::stub_obs;

    logos_runtime_control_binding_t rc_binding{&rc_vt, &rc_vt};

    logos_invocation_context_vtable_t inv_vt{};
    inv_vt.abi_version = logos::sdk::kInvocationContextAbiVersion;
    inv_vt.struct_size = sizeof(inv_vt);
    inv_vt.caller = &StubRc::stub_caller;
    inv_vt.is_cancelled = &StubRc::stub_is_cancelled;
    inv_vt.publish = &StubRc::stub_inv_pub;
    logos_invocation_context_t inv_ctx{&inv_vt, &inv_vt};

    // Build configuration_input envelope with allow_insecure_loopback_for_tests = true
    ::https_fetch::config::Configuration cfg_val;
    cfg_val.allow_insecure_loopback_for_tests = true;
    cfg_val.max_object_bytes = 1048576ull;
    auto cfg_val_bytes = logos::sdk::encode(cfg_val);
    CHECK(cfg_val_bytes.has_value());

    const auto& roots = ::logos::sdk::gen::desc_https_fetch_module::configuration_roots;
    std::vector<std::uint8_t> cfg_input;
    {
        logos::sdk::cbor::Writer w(cfg_input);
        w.map(3);
        w.text("value");
        w.bytes(*cfg_val_bytes);
        w.text("value_revision");
        w.uint(1u);
        w.text("schema_commitment");
        w.map(5);
        w.text("hash_suite");
        w.text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL);
        w.text("schema_root");
        w.bytes(roots.schema_root);
        w.text("hash_profile");
        w.text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL);
        w.text("commitment_model");
        w.text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL);
        w.text("schema_subtree_root");
        w.bytes(roots.subtree_root);
    }

    const std::string state_dir = (tmp_dir / "cabi-state").string();
    std::filesystem::create_directories(state_dir);

    logos_module_init_input_t init_in{};
    init_in.abi_version = logos::sdk::kModuleInitAbiVersion;
    init_in.struct_size = sizeof(init_in);
    init_in.runtime_control = &rc_binding;
    init_in.publish = &StubRc::stub_publish;
    init_in.publish_user_data = nullptr;
    init_in.state_dir = state_dir.c_str();
    init_in.configuration_cbor = cfg_input.data();
    init_in.configuration_cbor_len = cfg_input.size();
    init_in.invocation_access = logos_invocation_access_t{&inv_ctx, &StubRc::stub_current};

    void* instance = nullptr;
    const logos_result_t ir = fn_init(&init_in, &instance);
    CHECK(ir.code == LOGOS_OK && instance != nullptr);

    auto call_method = [&](const char* method, const std::vector<std::uint8_t>& req_cbor) {
        std::uint8_t* resp_ptr = nullptr;
        std::size_t resp_len = 0;
        const logos_result_t r = fn_dispatch(instance, method, req_cbor.data(), req_cbor.size(), &resp_ptr, &resp_len);
        CHECK(r.code == LOGOS_OK);
        std::vector<std::uint8_t> out(resp_ptr, resp_ptr + resp_len);
        fn_free(instance, resp_ptr);
        return out;
    };

    // 1. lcn.storage_fetch.fetch_readiness
    {
        auto req = logos::sdk::encode(::lcn::storage_fetch::Fetch_readiness_request{});
        CHECK(req.has_value());
        auto raw = call_method("fetch_readiness", *req);
        auto dec = logos::sdk::decode<::lcn::storage_fetch::Fetch_readiness_response>(raw);
        CHECK(dec.has_value());
        CHECK(dec->readiness == ::lcn::storage_fetch::Readiness::Ready);
    }

    // 2. SSRF rejection over C ABI (`https://169.254.169.254/...`)
    {
        ::lcn::storage_fetch::Stat_object_request sreq;
        sreq.object = to_bytes("https://169.254.169.254/latest/meta-data/");
        auto req = logos::sdk::encode(sreq);
        CHECK(req.has_value());
        auto raw = call_method("stat_object", *req);
        auto dec = logos::sdk::decode<::lcn::storage_fetch::Stat_object_response>(raw);
        CHECK(dec.has_value());
        auto* fail = std::get_if<::lcn::storage_fetch::Stat_object_response_AR_Map_failure>(&dec->arm);
        CHECK(fail != nullptr);
        CHECK(fail->failure.code == ::lcn::storage_fetch::Failure_Code::Invalid_locator);
    }

    // 3. stat_object + read_object over C ABI against real loopback HTTP server
    {
        const auto url_bytes = to_bytes(server.url("/hello.bin"));
        ::lcn::storage_fetch::Stat_object_request sreq;
        sreq.object = url_bytes;
        auto sraw = call_method("stat_object", *logos::sdk::encode(sreq));
        auto sdec = logos::sdk::decode<::lcn::storage_fetch::Stat_object_response>(sraw);
        CHECK(sdec.has_value());
        auto* ok_sz = std::get_if<::lcn::storage_fetch::Stat_object_response_AR_Map_size>(&sdec->arm);
        CHECK(ok_sz != nullptr);
        CHECK(ok_sz->size == 45u);

        ::lcn::storage_fetch::Read_object_request rreq;
        rreq.object = url_bytes;
        rreq.offset = 6u;
        rreq.length = 11u;
        auto rraw = call_method("read_object", *logos::sdk::encode(rreq));
        auto rdec = logos::sdk::decode<::lcn::storage_fetch::Read_object_response>(rraw);
        CHECK(rdec.has_value());
        auto* ok_data = std::get_if<::lcn::storage_fetch::Read_object_response_AR_Map_data>(&rdec->arm);
        CHECK(ok_data != nullptr);
        const std::string slice(ok_data->data.begin(), ok_data->data.end());
        CHECK(slice == "https-fetch");
    }

    // 4. https_fetch.status + https_fetch.clear_spool
    {
        auto sraw = call_method("status", *logos::sdk::encode(::https_fetch::Status_request{}));
        auto sdec = logos::sdk::decode<::https_fetch::Status_response>(sraw);
        CHECK(sdec.has_value());
        CHECK(sdec->spooled_objects == 1u);
        CHECK(sdec->spool_bytes == 45u);
        CHECK(sdec->allow_insecure_loopback_for_tests == true);

        auto craw = call_method("clear_spool", *logos::sdk::encode(::https_fetch::Clear_spool_request{}));
        auto cdec = logos::sdk::decode<::https_fetch::Clear_spool_response>(craw);
        CHECK(cdec.has_value());
        CHECK(cdec->evicted_objects == 1u);
        CHECK(cdec->freed_bytes == 45u);
    }

    fn_destroy(instance);
    ::dlclose(dl);
    server.stop();
}

}  // namespace

int main(int argc, char** argv) {
    const std::filesystem::path tmp_dir =
        std::filesystem::temp_directory_path() / ("https_fetch_test_" + std::to_string(::getpid()));
    std::filesystem::remove_all(tmp_dir);
    std::filesystem::create_directories(tmp_dir);

    test_ssrf_and_url_validation();
    test_loopback_spool_and_streaming(tmp_dir);

    if (argc >= 2 && argv[1][0] != '\0') {
        test_c_abi_module_contract(argv[1], tmp_dir);
    } else {
        std::cout << "[3/4] Skipping C ABI dlopen test (no module path argument).\n";
    }

    std::cout << "[4/4] Cleaning up temporary directory...\n";
    std::filesystem::remove_all(tmp_dir);
    std::cout << "HTTPS_FETCH_TESTS_OK (" << g_passed << " assertions passed)\n";
    return 0;
}
