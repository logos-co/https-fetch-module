#pragma once

// Windows only: the system judges a server's certificate, and OpenSSL after it.

#include "https_fetch/net.hpp"

#ifndef CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#endif
#include <wincrypt.h>

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <chrono>
#include <memory>
#include <string>

namespace https_fetch {

struct FreeCertificates {
    void operator()(STACK_OF(X509) * certs) const noexcept { sk_X509_pop_free(certs, X509_free); }
};
using Certificates = std::unique_ptr<STACK_OF(X509), FreeCertificates>;

struct SystemTrust {
    std::wstring host;  // the name or address that was asked for. Empty: Windows does not look at names (a test only)
    std::chrono::steady_clock::time_point deadline;
    HCERTCHAINENGINE engine = nullptr;  // the current user's certificates. A test has an engine with its own
    // Windows fetches no certificate from an address that the server's names: that would go past our own check of
    // addresses. It may still fetch a root of its own list, from Microsoft.
    DWORD flags = CERT_CHAIN_DISABLE_AIA;

    std::string refusal;  // why Windows did not accept
    Certificates root;    // what it accepted; OpenSSL has them while it verifies
    Certificates others;
};

// For SSL_CTX_set_cert_verify_callback, with a SystemTrust. Windows builds the chain and judges it, by its rules for
// strong signatures. If it accepts, the root of its chain is the only one that OpenSSL trusts, and X509_verify_cert
// verifies as on the other systems, with the name, the purpose and the level that are set in `ctx`. Both have to accept:
// Windows knows which roots count, and OpenSSL refuses some certificates that Windows takes, such as one that has the
// address only in its common name.
int verify_with_windows(X509_STORE_CTX* ctx, void* trust);

}  // namespace https_fetch
