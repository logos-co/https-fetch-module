#pragma once

#include "https_fetch/http_client.hpp"

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <memory>
#include <span>
#include <string>

namespace https_fetch {

struct SystemTrust;  // tls_windows.hpp

// How a certificate names its host: in an entry for names or addresses, never in the CN alone, and with a wildcard only for
// a whole part of the name.
inline constexpr unsigned kHostFlags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;

// Which certificates a server may show: those below a CA of the configured file, or else of the system. One object for one
// connection, which has to live longer than its SSL_CTX. The CAs are read for each one: a system renews its list while the
// module runs.
class ServerTrust {
public:
    ServerTrust();
    ~ServerTrust();
    ServerTrust(const ServerTrust&) = delete;
    ServerTrust& operator=(const ServerTrust&) = delete;

    // False when the CAs cannot be had; `error` says why.
    bool configure(SSL_CTX* ctx, const HttpClientConfig& cfg, const std::string& host,
                   std::chrono::steady_clock::time_point deadline, std::string& error);

    // What the system said against the server's certificate, or empty.
    std::string refusal() const;

private:
    std::unique_ptr<SystemTrust> system_;
};

// Loads the first of `files` that has a CA certificate. False when none has one; `error` names them then.
bool load_first_ca_file(SSL_CTX* ctx, std::span<const char* const> files, std::string& error);

#ifndef _WIN32
// Loads what SSL_CERT_FILE and SSL_CERT_DIR name; an empty one names nothing. Whoever names a place wants that one: this
// is false, and `error` names it, when it cannot be read, when the file has no CA, and when only folders are named and none
// has a CA in the form that OpenSSL finds. OpenSSL would go on in silence.
bool load_named_cas(SSL_CTX* ctx, const std::string& file, const std::string& folders, std::string& error);

// Where the systems keep their CAs, in one file. OpenSSL knows one place only, which the one who built it chose: nixpkgs'
// is right on Debian, and on macOS it lies in an installation of Nix. Only root can write any of these.
inline constexpr const char* kSystemCaFiles[] = {
#ifdef __APPLE__
    "/etc/ssl/cert.pem",
#else
    "/etc/ssl/certs/ca-certificates.crt",  // Debian, Ubuntu, Arch, NixOS, Fedora
    "/etc/pki/tls/certs/ca-bundle.crt",    // RHEL and those made from it
    "/etc/ssl/ca-bundle.pem",              // openSUSE
    "/etc/ssl/cert.pem",                   // Alpine
#endif
};
#endif

std::string last_openssl_error();

}  // namespace https_fetch
