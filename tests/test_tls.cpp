// Which certificates the module accepts, and what OpenSSL may read from the machine. The certificates are made here, so
// that each row differs from a good one in one thing. No certificate store of the machine changes.
//
//   test_tls                      all rows
//   test_tls --fetch <url>...     downloads each, as the module would; needs a network
//   test_tls --places             where this OpenSSL would look for its files, and where the module finds the system's CAs
// The other modes are for a second process of this test, and for run-tests.ps1.

#include "https_fetch/http_client.hpp"

#include "../src/openssl_use.hpp"
#include "../src/tls_trust.hpp"
#ifdef _WIN32
#include "../src/tls_windows.hpp"
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace net = https_fetch::net;

int g_passed = 0;
int g_failed = 0;

void row(bool ok, const std::string& what, const std::string& said = {}) {
    ++(ok ? g_passed : g_failed);
    std::cout << (ok ? "ok    " : "FAIL  ") << what << (said.empty() ? "" : ": ") << said << "\n";
}

[[noreturn]] void stop(const std::string& what) {
    std::cout << "FAIL  " << what << "\n";
    ERR_print_errors_fp(stdout);
    std::exit(1);
}

// ---- certificates ----

struct Cert {
    std::shared_ptr<X509> x509;
    std::shared_ptr<EVP_PKEY> key;
};

enum class Key { Rsa2048, Rsa1024, P256, P256WrittenOut };

struct Spec {
    std::string cn = "server";
    std::string names = {};  // subjectAltName
    Key key = Key::Rsa2048;
    const EVP_MD* digest = EVP_sha256();
    bool ca = false;
    std::string usage = "serverAuth";
    std::string limits = {};  // nameConstraints of a CA
    long from_days = -1;
    long to_days = 30;
};

std::shared_ptr<EVP_PKEY> make_key(Key kind) {
    EVP_PKEY* key = nullptr;
    if (kind == Key::Rsa2048 || kind == Key::Rsa1024) {
        key = EVP_RSA_gen(kind == Key::Rsa2048 ? 2048u : 1024u);
    } else {
        const std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX*)> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr),
                                                                       EVP_PKEY_CTX_free);
        char group[] = "P-256";
        char encoding[] = "explicit";
        OSSL_PARAM params[3] = {OSSL_PARAM_construct_utf8_string("group", group, 0), OSSL_PARAM_construct_end(),
                                OSSL_PARAM_construct_end()};
        if (kind == Key::P256WrittenOut) params[1] = OSSL_PARAM_construct_utf8_string("encoding", encoding, 0);
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_CTX_set_params(ctx.get(), params) != 1 ||
            EVP_PKEY_generate(ctx.get(), &key) != 1) {
            stop("no elliptic key");
        }
    }
    if (key == nullptr) stop("no key");
    return {key, EVP_PKEY_free};
}

void extend(X509* cert, X509* issuer, int nid, const std::string& value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
    if (ext == nullptr || X509_add_ext(cert, ext, -1) != 1) stop("extension " + value);
    X509_EXTENSION_free(ext);
}

// Below `issuer`, or signed by itself.
Cert make(const Spec& spec, const Cert* issuer = nullptr) {
    static long serial = 1000;
    Cert made{{X509_new(), X509_free}, make_key(spec.key)};
    X509* x = made.x509.get();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), ++serial);
    X509_gmtime_adj(X509_getm_notBefore(x), spec.from_days * 86400);
    X509_gmtime_adj(X509_getm_notAfter(x), spec.to_days * 86400);
    X509_set_pubkey(x, made.key.get());
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(spec.cn.c_str()), -1, -1, 0);
    X509* signer = issuer != nullptr ? issuer->x509.get() : x;
    X509_set_issuer_name(x, X509_get_subject_name(signer));
    extend(x, signer, NID_subject_key_identifier, "hash");
    if (issuer != nullptr) extend(x, signer, NID_authority_key_identifier, "keyid");
    extend(x, signer, NID_basic_constraints, spec.ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    extend(x, signer, NID_key_usage, spec.ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature,keyEncipherment");
    if (!spec.ca) extend(x, signer, NID_ext_key_usage, spec.usage);
    if (!spec.names.empty()) extend(x, signer, NID_subject_alt_name, spec.names);
    if (!spec.limits.empty()) extend(x, signer, NID_name_constraints, "critical," + spec.limits);
    if (X509_sign(x, issuer != nullptr ? issuer->key.get() : made.key.get(), spec.digest) <= 0) stop("signature");
    return made;
}

Cert make_ca(const std::string& cn, const Cert* issuer = nullptr, Spec spec = {}) {
    spec.cn = cn;
    spec.ca = true;
    return make(spec, issuer);
}

std::string pem_file(const std::filesystem::path& path, const Cert& cert) {
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, cert.x509.get());
    char* text = nullptr;
    const long len = BIO_get_mem_data(bio, &text);
    std::ofstream(path, std::ios::binary).write(text, len);
    BIO_free(bio);
    const std::u8string name = path.u8string();
    return {name.begin(), name.end()};
}

// ---- a server ----

constexpr char kBody[] = "from a server with TLS";

// What a server does with a connection when it does not answer: it ends it, in order or with a reset.
enum class Ends { No, InOrder, WithReset };

// Answers every connection on 127.0.0.1 with kBody, if the handshake comes that far.
class TlsServer {
public:
    explicit TlsServer(const Cert& leaf, const std::vector<Cert>& others = {}, int highest = 0, Ends ends = Ends::No)
        : ends_(ends) {
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_security_level(ctx_, 0);  // to show the weak certificates too
        if (highest != 0) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_VERSION);
            SSL_CTX_set_max_proto_version(ctx_, highest);
        }
        if (SSL_CTX_use_certificate(ctx_, leaf.x509.get()) != 1 || SSL_CTX_use_PrivateKey(ctx_, leaf.key.get()) != 1) {
            stop("the server does not take its certificate");
        }
        for (const Cert& c : others) SSL_CTX_add1_chain_cert(ctx_, c.x509.get());
        if (!net::start()) stop("no sockets");
        listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof at;
        if (listener_ == net::kNoSocket || ::bind(listener_, reinterpret_cast<sockaddr*>(&at), sizeof at) != 0 ||
            ::getsockname(listener_, reinterpret_cast<sockaddr*>(&at), &len) != 0 || ::listen(listener_, 8) != 0) {
            stop("no server on the loopback address");
        }
        port_ = ntohs(at.sin_port);
        thread_ = std::thread([this] { serve(); });
    }
    ~TlsServer() {
        ending_ = true;
        // A connection of our own ends the wait on every system.
        const net::Socket s = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        at.sin_port = htons(port_);
        (void)::connect(s, reinterpret_cast<sockaddr*>(&at), sizeof at);
        thread_.join();
        net::close(s);
        net::close(listener_);
        SSL_CTX_free(ctx_);
    }
    TlsServer(const TlsServer&) = delete;
    TlsServer& operator=(const TlsServer&) = delete;

    std::string url(const std::string& host) const { return "https://" + host + ":" + std::to_string(port_) + "/x"; }

private:
    void serve() {
        while (true) {
            const net::Socket s = ::accept(listener_, nullptr, nullptr);
            if (ending_) {
                if (s != net::kNoSocket) net::close(s);
                return;
            }
            if (s == net::kNoSocket) continue;
#ifdef SO_NOSIGPIPE
            int on = 1;
            (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
            if (ends_ != Ends::No) {
                char hello[8192];
                (void)net::recv(s, hello, sizeof hello);
                const linger at_once{1, 0};
                if (ends_ == Ends::WithReset) {
                    (void)::setsockopt(s, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&at_once), sizeof at_once);
                }
                net::close(s);
                continue;
            }
            SSL* ssl = SSL_new(ctx_);
            SSL_set_fd(ssl, static_cast<int>(s));
            if (SSL_accept(ssl) == 1) {
                char request[4096];
                (void)SSL_read(ssl, request, sizeof request);
                const std::string answer = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(sizeof kBody - 1) +
                                           "\r\nConnection: close\r\n\r\n" + kBody;
                (void)SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
                (void)SSL_shutdown(ssl);
            }
            SSL_free(ssl);
            ERR_clear_error();
            net::close(s);
        }
    }

    const Ends ends_;
    SSL_CTX* ctx_ = nullptr;
    net::Socket listener_ = net::kNoSocket;
    std::uint16_t port_ = 0;
    std::atomic<bool> ending_{false};
    std::thread thread_;
};

struct Got {
    https_fetch::FetchResult result;
    std::string body;
    bool ok() const { return result.ok && body == kBody; }
    // Refused for its certificate or its TLS, and not for another reason.
    bool refused() const { return !result.ok && result.error_kind == https_fetch::FetchErrorKind::TlsError; }
};

Got fetch(const std::string& url, const std::string& ca_file) {
    https_fetch::HttpClientConfig cfg;
    cfg.allow_insecure_loopback_for_tests = true;
    cfg.request_timeout_ms = 20000;
    if (!ca_file.empty()) cfg.ca_bundle_path = ca_file;
    Got got;
    got.result = https_fetch::fetch_url_streaming(url, cfg, [&](std::span<const std::uint8_t> chunk) {
        got.body.append(chunk.begin(), chunk.end());
        return true;
    });
    return got;
}

// ---- rows ----

struct Row {
    std::string what;
    std::string host;
    bool good;
    Cert leaf;
    std::vector<Cert> others;
};

std::vector<Row> rows_below(const Cert& root, const Cert& unknown) {
    const std::string here = "127.0.0.1";
    const auto leaf = [&](Spec spec, const Cert* issuer = nullptr) { return make(spec, issuer != nullptr ? issuer : &root); };
    std::vector<Row> rows;
    const auto add = [&](std::string what, std::string host, bool good, Cert cert, std::vector<Cert> others = {}) {
        rows.push_back({std::move(what), std::move(host), good, std::move(cert), std::move(others)});
    };
    add("the address in an address entry", here, true, leaf({.names = "IP:127.0.0.1"}));
    add("an address entry of another address", here, false, leaf({.names = "IP:127.0.0.2"}));
    add("the address in the CN only", here, false, leaf({.cn = here}));
    add("the address in the CN, and an entry of another one", here, false, leaf({.cn = here, .names = "IP:127.0.0.2"}));
    add("the address as a DNS entry", here, false, leaf({.names = "DNS:127.0.0.1"}));
    add("the name in a DNS entry", "localhost", true, leaf({.names = "DNS:localhost"}));
    add("the name in the CN only", "localhost", false, leaf({.cn = "localhost"}));
    add("another name", "localhost", false, leaf({.names = "DNS:other.invalid"}));
    add("another name, and the right one in the CN", "localhost", false, leaf({.cn = "localhost", .names = "DNS:other.invalid"}));
    add("a wildcard for a part of the name", "localhost", false, leaf({.names = "DNS:local*"}));
    add("an elliptic key", here, true, leaf({.names = "IP:127.0.0.1", .key = Key::P256}));
    add("an elliptic key with a written-out curve", here, false, leaf({.names = "IP:127.0.0.1", .key = Key::P256WrittenOut}));
    add("SHA-384", here, true, leaf({.names = "IP:127.0.0.1", .digest = EVP_sha384()}));
    add("signed with SHA-1", here, false, leaf({.names = "IP:127.0.0.1", .digest = EVP_sha1()}));
    add("an RSA key of 1024 bits", here, false, leaf({.names = "IP:127.0.0.1", .key = Key::Rsa1024}));
    add("for clients", here, false, leaf({.names = "IP:127.0.0.1", .usage = "clientAuth"}));
    add("expired", here, false, leaf({.names = "IP:127.0.0.1", .from_days = -9, .to_days = -2}));
    add("not valid yet", here, false, leaf({.names = "IP:127.0.0.1", .from_days = 2}));
    add("below an unknown CA", here, false, leaf({.names = "IP:127.0.0.1"}, &unknown));
    add("signed by itself", here, false, make({.names = "IP:127.0.0.1"}));

    const auto below = [&](const std::string& what, bool good, Spec ca, Spec spec) {
        const Cert between = make_ca("between, " + what, &root, ca);
        spec.names = "IP:127.0.0.1";
        add(what, here, good, make(spec, &between), {between});
    };
    below("below a CA in between", true, {}, {});
    below("below a CA in between with SHA-1", false, {.digest = EVP_sha1()}, {});
    below("below a CA in between with 1024 bits", false, {.key = Key::Rsa1024}, {});
    below("below a CA for this network", true, {.limits = "permitted;IP:127.0.0.0/255.0.0.0"}, {});
    below("below a CA for another network", false, {.limits = "permitted;IP:10.0.0.0/255.0.0.0"}, {});
    below("below a CA not for this address", false, {.limits = "excluded;IP:127.0.0.1/255.255.255.255"}, {});
    {
        const Cert between = make_ca("between, not sent", &root);
        add("below a CA in between that the server does not send", here, false, make({.names = "IP:127.0.0.1"}, &between));
    }
    return rows;
}

void with_a_file(const std::vector<Row>& rows, const std::string& ca_file, const Cert& root) {
    std::cout << "== a configured CA file, over the loopback address\n";
    for (const Row& r : rows) {
        const TlsServer server(r.leaf, r.others);
        const Got got = fetch(server.url(r.host), ca_file);
        row(r.good ? got.ok() : got.refused(), (r.good ? "taken:   " : "refused: ") + r.what, got.result.detail);
    }
    const Cert good = make({.names = "IP:127.0.0.1"}, &root);
    const TlsServer old(good, {}, TLS1_1_VERSION);
    row(fetch(old.url("127.0.0.1"), ca_file).refused(), "refused: a server with TLS 1.1 only");
    const TlsServer server(good);
    row(fetch(server.url("127.0.0.1"), ca_file + ".none").refused(), "refused: the configured file is not there");

    std::cout << "== a connection that ends during the handshake is not told as a refusal\n";
    for (const auto& [ends, what] : {std::pair{Ends::InOrder, "closed by the server"}, std::pair{Ends::WithReset, "reset by the server"}}) {
        const TlsServer leaves(good, {}, 0, ends);
        const Got got = fetch(leaves.url("127.0.0.1"), ca_file);
        row(!got.result.ok && got.result.error_kind == https_fetch::FetchErrorKind::NetworkError &&
                got.result.detail.starts_with("the connection ended during the TLS handshake"), what, got.result.detail);
    }
}

// The system's own CAs do not know the test's.
void with_the_system(const Cert& root) {
    std::cout << "== no CA file: the system decides\n";
    const TlsServer server(make({.names = "IP:127.0.0.1"}, &root));
    const Got got = fetch(server.url("127.0.0.1"), "");
    row(got.refused(), "refused: a CA that the system does not know", got.result.detail);
#ifdef _WIN32
    row(got.result.detail.find("its root is not trusted (0x800B0109)") != std::string::npos, "Windows refused it, and says why");
#endif
}

// Each system keeps its CAs in another place, and OpenSSL's own is one that need not exist here.
void places_of_the_cas(const std::filesystem::path& dir) {
    std::cout << "== the places where a system may have its CAs\n";
    const Cert here = make_ca("in the file that is there");
    const Cert later = make_ca("in a later file");
    const std::string missing = (dir / "missing.pem").string();
    const std::string empty = (dir / "empty.pem").string();
    std::ofstream(empty, std::ios::binary).close();
    const std::string first = pem_file(dir / "first.pem", here);
    const std::string second = pem_file(dir / "second.pem", later);

    const auto taken = [](SSL_CTX* ctx, const Cert& ca) {
        const Cert leaf = make({.names = "IP:127.0.0.1"}, &ca);
        X509_STORE_CTX* check = X509_STORE_CTX_new();
        X509_STORE_CTX_init(check, SSL_CTX_get_cert_store(ctx), leaf.x509.get(), nullptr);
        const bool ok = X509_verify_cert(check) == 1;
        X509_STORE_CTX_free(check);
        return ok;
    };
    {
        const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        const char* const files[] = {missing.c_str(), empty.c_str(), first.c_str(), second.c_str()};
        std::string error;
        row(https_fetch::load_first_ca_file(ctx.get(), files, error) && error.empty(),
            "a place without CAs is passed over", error);
        row(taken(ctx.get(), here), "the CAs of the first place that has some count");
        row(!taken(ctx.get(), later), "and those of no later one");
    }
    {
        const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        const char* const files[] = {missing.c_str(), empty.c_str()};
        std::string error;
        row(!https_fetch::load_first_ca_file(ctx.get(), files, error) && error.find(missing) != std::string::npos &&
                error.find(empty) != std::string::npos,
            "no CAs anywhere: it fails, and names the places", error);
        row(ERR_peek_error() == 0, "and leaves no error for the next one to find");
    }
#ifndef _WIN32
    {
        const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        std::vector<std::string> names;
        for (const char* file : https_fetch::kSystemCaFiles) names.push_back((dir / "none").string() + file);
        std::vector<const char*> files;
        for (const std::string& name : names) files.push_back(name.c_str());
        std::string error;
        (void)https_fetch::load_first_ca_file(ctx.get(), files, error);
        const std::size_t length = error.size() - files.size() * (dir / "none").string().size();
        row(length <= 256, "the sentence with the real places fits into a failure's detail", std::to_string(length));
    }
#endif
}

#ifdef _WIN32

// Straight at the function that asks both, with a chain engine that trusts the test's root alone. Who looks at the name
// can be chosen here: with both, a row with a wrong name says nothing about either.
struct Verdict {
    bool good = false;
    bool by_windows = false;  // the refusal
    std::string said;
};
// As a connection brings it: read from its bytes. A certificate that was made here does not say of its key that the curve was
// written out.
std::shared_ptr<X509> from_bytes(const Cert& cert) {
    unsigned char* der = nullptr;
    const int len = i2d_X509(cert.x509.get(), &der);
    const unsigned char* at = der;
    std::shared_ptr<X509> read(len > 0 ? d2i_X509(nullptr, &at, len) : nullptr, X509_free);
    OPENSSL_free(der);
    if (!read) stop("a certificate that cannot be read again");
    return read;
}

Verdict judge(HCERTCHAINENGINE engine, const Row& r, bool windows_name, bool openssl_name) {
    https_fetch::SystemTrust trust;
    trust.engine = engine;
    trust.flags |= CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    trust.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    if (windows_name) trust.host.assign(r.host.begin(), r.host.end());

    X509_STORE* none = X509_STORE_new();
    STACK_OF(X509)* sent = sk_X509_new_null();
    std::vector<std::shared_ptr<X509>> certs{from_bytes(r.leaf)};
    for (const Cert& c : r.others) certs.push_back(from_bytes(c));
    for (const auto& c : certs) sk_X509_push(sent, c.get());
    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, none, certs[0].get(), sent);
    // As ssl_verify_internal and http_client.cpp have it.
    X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_auth_level(param, 2);
    X509_STORE_CTX_set_default(ctx, "ssl_server");
    X509_VERIFY_PARAM_set_hostflags(param, https_fetch::kHostFlags);
    if (openssl_name) {
        if (r.host[0] >= '0' && r.host[0] <= '9') X509_VERIFY_PARAM_set1_ip_asc(param, r.host.c_str());
        else X509_VERIFY_PARAM_set1_host(param, r.host.c_str(), r.host.size());
    }
    Verdict v;
    v.good = https_fetch::verify_with_windows(ctx, &trust) == 1;
    v.by_windows = !trust.refusal.empty();
    v.said = v.by_windows ? trust.refusal
             : v.good     ? ""
                          : std::string("OpenSSL: ") + X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx));
    X509_STORE_CTX_free(ctx);
    sk_X509_free(sent);
    X509_STORE_free(none);
    ERR_clear_error();
    return v;
}

void with_windows(const std::vector<Row>& rows, const Cert& root, const std::vector<Cert>& weak_roots) {
    const HCERTSTORE trusted = ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    std::vector<Cert> roots = weak_roots;
    roots.push_back(root);
    for (const Cert& c : roots) {
        unsigned char* der = nullptr;
        const int len = i2d_X509(c.x509.get(), &der);
        if (!::CertAddEncodedCertificateToStore(trusted, X509_ASN_ENCODING, der, static_cast<DWORD>(len),
                                                CERT_STORE_ADD_ALWAYS, nullptr)) {
            stop("no store with the test's root");
        }
        OPENSSL_free(der);
    }
    CERT_CHAIN_ENGINE_CONFIG config{};
    config.cbSize = sizeof config;
    config.hExclusiveRoot = trusted;
    HCERTCHAINENGINE engine = nullptr;
    if (!::CertCreateCertificateChainEngine(&config, &engine)) stop("no chain engine of the test's own");

    std::cout << "== Windows and OpenSSL, with a root that only this test trusts\n";
    for (const Row& r : rows) {
        const Verdict v = judge(engine, r, true, true);
        row(v.good == r.good, (r.good ? "taken:   " : "refused: ") + r.what, v.said);
    }

    std::cout << "== the name, looked at by one of the two\n";
    const auto named = [&](const char* what) -> const Row& {
        for (const Row& r : rows) if (r.what == what) return r;
        stop(std::string("no row ") + what);
    };
    for (const char* what : {"an address entry of another address", "another name", "a wildcard for a part of the name"}) {
        const Verdict windows = judge(engine, named(what), true, false);
        row(!windows.good && windows.by_windows, std::string("Windows alone refuses: ") + what, windows.said);
        const Verdict openssl = judge(engine, named(what), false, true);
        row(!openssl.good && !openssl.by_windows, std::string("OpenSSL alone refuses: ") + what, openssl.said);
        row(judge(engine, named(what), false, false).good, std::string("taken when nobody looks: ") + what);
    }
    // Windows takes these; it is OpenSSL that refuses them.
    for (const char* what : {"the address in the CN only", "the address in the CN, and an entry of another one",
                             "the address as a DNS entry", "the name in the CN only", "an elliptic key with a written-out curve"}) {
        const Verdict v = judge(engine, named(what), true, true);
        row(!v.good && !v.by_windows, std::string("only OpenSSL refuses: ") + what, v.said);
    }
    // OpenSSL would take these too; that Windows refuses them itself is by the strong rules, or since they are not to be known.
    for (const char* what : {"signed with SHA-1", "an RSA key of 1024 bits", "below a CA in between with SHA-1",
                             "below a CA in between with 1024 bits", "below an unknown CA", "expired", "for clients",
                             "below a CA for another network", "below a CA not for this address"}) {
        const Verdict v = judge(engine, named(what), true, true);
        row(!v.good && v.by_windows, std::string("Windows refuses: ") + what, v.said);
    }
    {
        const Row r{"a root of 1024 bits", "127.0.0.1", false, make({.names = "IP:127.0.0.1"}, &weak_roots[0]), {}};
        const Verdict v = judge(engine, r, true, true);
        row(!v.good && v.by_windows, "Windows refuses: " + r.what, v.said);
    }
    {
        // A call of Windows that fails is a refusal. It cannot read this signature.
        const Row r{"SHA-224", "127.0.0.1", false, make({.names = "IP:127.0.0.1", .digest = EVP_sha224()}, &root), {}};
        const Verdict v = judge(engine, r, true, true);
        row(!v.good && v.by_windows && v.said.find("could not check") != std::string::npos,
            "refused when Windows' call fails: " + r.what, v.said);
    }
    ::CertFreeCertificateChainEngine(engine);
    ::CertCloseStore(trusted, 0);
}

#endif

// ---- files that OpenSSL would read ----

std::string own_program;

int run_self(const std::string& args) {
    std::cout.flush();  // before what the other process says
#ifdef _WIN32
    const int rc = std::system(("\"\"" + own_program + "\" " + args + "\"").c_str());
#else
    const int rc = std::system(("'" + own_program + "' " + args).c_str());
#endif
    return rc;
}

void set_env(const char* name, const std::string& value) {
#ifdef _WIN32
    ::_putenv_s(name, value.c_str());
#else
    if (value.empty()) ::unsetenv(name);
    else ::setenv(name, value.c_str(), 1);
#endif
}

// `--one <CA file or -> <config>`: one good server below a new CA that is written to <CA file>. Ends with 0 if the module
// took it. With "config" OpenSSL is told first to read its configuration file.
int one(const std::string& ca_file, bool read_config) {
    if (read_config) ::OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, nullptr);
    const https_fetch::OpenSslUse openssl;
    const Cert root = make_ca("one");
    pem_file(ca_file + ".pem", root);
    const TlsServer server(make({.names = "IP:127.0.0.1"}, &root));
    const Got got = fetch(server.url("127.0.0.1"), ca_file + ".pem");
    std::cout << "      (" << (got.ok() ? "taken" : got.result.detail) << ")\n";
    return got.ok() ? 0 : 7;
}

// `--known <PEM with certificate and key of a CA>`: a server below it, and no CA configured.
// With `by_default` OpenSSL's own default paths are asked, instead of the module: whether a planted CA is found.
int known(const std::string& ca_file, bool by_default) {
    const https_fetch::OpenSslUse openssl;
    BIO* bio = BIO_new_file(ca_file.c_str(), "rb");
    Cert root{{PEM_read_bio_X509(bio, nullptr, nullptr, nullptr), X509_free},
              {PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr), EVP_PKEY_free}};
    BIO_free(bio);
    if (!root.x509 || !root.key) stop("no CA in " + ca_file);
    const Cert leaf = make({.names = "IP:127.0.0.1"}, &root);
    if (by_default) {
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_default_verify_paths(ctx);
        X509_STORE_CTX* check = X509_STORE_CTX_new();
        X509_STORE_CTX_init(check, SSL_CTX_get_cert_store(ctx), leaf.x509.get(), nullptr);
        const bool taken = X509_verify_cert(check) == 1;
        X509_STORE_CTX_free(check);
        SSL_CTX_free(ctx);
        return taken ? 0 : 7;
    }
    const TlsServer server(leaf);
    const Got got = fetch(server.url("127.0.0.1"), "");
    std::cout << "      (" << (got.ok() ? "taken" : got.result.detail) << ")\n";
    return got.ok() ? 0 : 7;
}

constexpr char kNoTls[] =
    "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nMinProtocol = TLSv1\nMaxProtocol = TLSv1.1\n";

void write_ca_with_key(const std::filesystem::path& path, const Cert& ca) {
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, ca.x509.get());
    PEM_write_bio_PrivateKey(bio, ca.key.get(), nullptr, nullptr, 0, nullptr, nullptr);
    char* text = nullptr;
    const long len = BIO_get_mem_data(bio, &text);
    std::ofstream(path, std::ios::binary).write(text, len);
    BIO_free(bio);
}

#ifndef _WIN32

// Whoever names the CAs wants those. OpenSSL goes on without a word when the named place is not there.
void named_cas(const std::filesystem::path& dir, const Cert& root, const std::string& ca_file) {
    std::cout << "== CAs that a variable names\n";
    const TlsServer server(make({.names = "IP:127.0.0.1"}, &root));
    const auto fetched_with = [&](const char* variable, const std::string& value) {
        set_env(variable, value);
        const Got got = fetch(server.url("127.0.0.1"), "");
        set_env(variable, "");
        return got;
    };
    const auto refused_naming = [&](const char* variable, const std::string& value, const std::string& what) {
        const Got got = fetched_with(variable, value);
        row(got.refused() && got.result.detail.find(variable) != std::string::npos && got.result.detail.ends_with(value) &&
                got.result.detail.size() <= 256,
            std::string(variable) + ": " + what + " is refused, and named", got.result.detail);
    };
    const std::filesystem::path folder = dir / "folder";
    std::filesystem::create_directories(folder);
    char name[16];
    std::snprintf(name, sizeof name, "%08lx.0", X509_subject_name_hash(root.x509.get()));
    std::filesystem::copy_file(ca_file, folder / name);

    row(fetched_with("SSL_CERT_FILE", ca_file).result.ok, "SSL_CERT_FILE: its CAs count");
    row(fetched_with("SSL_CERT_DIR", folder.string()).result.ok, "SSL_CERT_DIR: its CAs count");
    // Short, so that a sentence ends with the whole place.
    const std::filesystem::path before = std::filesystem::current_path();
    std::filesystem::current_path(dir);
    std::ofstream("no-ca.pem", std::ios::binary) << "nothing\n";
    std::filesystem::create_directories("bundle");
    std::filesystem::copy_file(ca_file, "bundle/ca-bundle.crt");
    std::filesystem::copy_file(ca_file, "bundle/12345678.pem");
    refused_naming("SSL_CERT_FILE", "missing.pem", "a file that is not there");
    refused_naming("SSL_CERT_FILE", "no-ca.pem", "a file without a certificate");
    refused_naming("SSL_CERT_DIR", "missing", "a folder that is not there");
    refused_naming("SSL_CERT_DIR", "bundle", "a folder without a CA under its hash");
    refused_naming("SSL_CERT_DIR", ":", "a list without a folder");
    row(fetched_with("SSL_CERT_DIR", folder.string() + ":missing").refused(), "SSL_CERT_DIR: a missing one beside a good one is refused");
    row(fetched_with("SSL_CERT_DIR", "bundle:" + folder.string()).result.ok, "SSL_CERT_DIR: one folder with a CA is enough");
    {
        const std::string other = pem_file(dir / "other.pem", make_ca("another"));
        set_env("SSL_CERT_DIR", folder.string());
        row(fetched_with("SSL_CERT_FILE", other).result.ok, "both variables: the folder's CAs count beside the file's");
        row(fetched_with("SSL_CERT_FILE", "missing.pem").refused(), "both variables: a missing file is refused all the same");
        set_env("SSL_CERT_DIR", "bundle");
        row(fetched_with("SSL_CERT_FILE", ca_file).result.ok, "both variables: with a good file the folder may be without a CA");
        set_env("SSL_CERT_DIR", "");
    }
    {
        std::string name;
        for (int i = 0; i < 150; ++i) name += "\u00e9";
        const Got got = fetched_with("SSL_CERT_FILE", name + "/list.pem");
        const std::string& said = got.result.detail;
        const std::size_t cut = said.find("...");
        row(got.refused() && said.size() <= 256 && said.ends_with("/list.pem") && cut != std::string::npos &&
                said.compare(cut + 3, 2, "\u00e9") == 0,
            "a long place is told by its end, from a whole letter on", said);
    }
    std::filesystem::current_path(before);
    row(fetched_with("NIX_SSL_CERT_FILE", ca_file).refused(), "NIX_SSL_CERT_FILE, nixpkgs' own, has no effect");
}

#endif

void planted_files(const std::filesystem::path& dir) {
    std::cout << "== files and variables that OpenSSL would read\n";
    const std::string config = (dir / "openssl.cnf").string();
    std::ofstream(config, std::ios::binary) << kNoTls;
    const std::string ca = (dir / "one").string();
    set_env("OPENSSL_CONF", config);
    row(run_self("--one \"" + ca + "\" config") != 0, "control: a configuration that forbids TLS 1.2 has its effect when it is read");
    row(run_self("--one \"" + ca + "\" -") == 0, "OPENSSL_CONF has no effect on the module");
    set_env("OPENSSL_CONF", "");

    const std::string known_ca = (dir / "known.pem").string();
    write_ca_with_key(known_ca, make_ca("known"));
    row(run_self("--known \"" + known_ca + "\"") != 0, "refused: a CA that nobody names");
#ifdef _WIN32
    for (const char* name : {"SSL_CERT_FILE", "NIX_SSL_CERT_FILE"}) {
        set_env(name, known_ca);
        row(run_self("--known \"" + known_ca + "\"") != 0, std::string(name) + " has no effect on Windows");
        set_env(name, "");
    }
#else
    // It shows that the row on Windows could fail.
    set_env("SSL_CERT_FILE", known_ca);
    row(run_self("--known \"" + known_ca + "\"") == 0, "SSL_CERT_FILE names the CAs here");
    set_env("SSL_CERT_FILE", "");
#endif
}

int downloads(int argc, char** argv) {
    int bad = 0;
    for (int i = 2; i < argc; ++i) {
        std::uint64_t bytes = 0;
        const auto start = std::chrono::steady_clock::now();
        const auto r = https_fetch::fetch_url_streaming(argv[i], {}, [&](std::span<const std::uint8_t> chunk) {
            bytes += chunk.size();
            return true;
        });
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        std::cout << (r.ok ? "got     " : "refused ") << argv[i] << ": " << bytes << " bytes, " << ms << " ms"
                  << (r.ok ? "" : ", ") << r.detail << "\n";
        bad += r.ok ? 0 : 1;
    }
    return bad;
}

}  // namespace

int main(int argc, char** argv) {
    own_program = argv[0];
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "--one" && argc == 4) return one(argv[2], std::string(argv[3]) == "config");
    if (mode == "--known" && argc == 3) return known(argv[2], false);
    if (mode == "--known-by-default" && argc == 3) return known(argv[2], true);
    if (mode == "--make-known" && argc == 3) {
        const https_fetch::OpenSslUse openssl;
        write_ca_with_key(argv[2], make_ca("known"));
        return 0;
    }
    if (mode == "--fetch") return downloads(argc, argv);
    if (mode == "--places") {
        std::cout << OpenSSL_version(OPENSSL_VERSION_STRING) << "\n" << X509_get_default_cert_area() << "\n"
                  << X509_get_default_cert_file() << "\n" << X509_get_default_cert_dir() << "\n";
#ifndef _WIN32
        const https_fetch::OpenSslUse openssl;
        for (const char* file : https_fetch::kSystemCaFiles) {
            SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
            std::string error;
            const char* const one[] = {file};
            std::cout << file << ": " << (https_fetch::load_first_ca_file(ctx, one, error) ? "has CAs" : "none") << "\n";
            SSL_CTX_free(ctx);
        }
#endif
        return 0;
    }

    const https_fetch::OpenSslUse openssl;
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("https_fetch_tls_" + std::to_string(std::random_device{}()));
    std::filesystem::create_directories(dir);
    for (const char* name : {"SSL_CERT_FILE", "SSL_CERT_DIR", "NIX_SSL_CERT_FILE"}) set_env(name, "");  // Nix sets two
    {
        const Cert root = make_ca("the test's root");
        const Cert unknown = make_ca("unknown");
        const std::string ca_file = pem_file(dir / u8"root-Jos\u00e9.pem", root);
        const std::vector<Row> rows = rows_below(root, unknown);
        with_a_file(rows, ca_file, root);
        with_the_system(root);
        places_of_the_cas(dir);
#ifndef _WIN32
        named_cas(dir, root, ca_file);
#else
        with_windows(rows, root, {make_ca("a root of 1024 bits", nullptr, {.key = Key::Rsa1024})});
#endif
        planted_files(dir);
    }
    std::filesystem::remove_all(dir);
    if (g_failed != 0) {
        std::cout << "TLS_TESTS_FAILED (" << g_failed << " of " << g_failed + g_passed << " rows)\n";
        return 1;
    }
    std::cout << "TLS_TESTS_OK (" << g_passed << " rows)\n";
    return 0;
}
