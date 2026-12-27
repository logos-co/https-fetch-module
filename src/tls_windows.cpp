#ifdef _WIN32

#include "tls_windows.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>

namespace https_fetch {

namespace {

struct CloseStore {
    void operator()(void* store) const noexcept { ::CertCloseStore(store, 0); }
};
struct FreeCertificate {
    void operator()(const CERT_CONTEXT* c) const noexcept { ::CertFreeCertificateContext(c); }
};
struct FreeChain {
    void operator()(const CERT_CHAIN_CONTEXT* c) const noexcept { ::CertFreeCertificateChain(c); }
};
using Certificate = std::unique_ptr<const CERT_CONTEXT, FreeCertificate>;

std::string why(const char* what, DWORD code) {
    const char* known = "";
    switch (static_cast<HRESULT>(code)) {
        case CERT_E_UNTRUSTEDROOT: known = ", its root is not trusted"; break;
        case CERT_E_CHAINING: known = ", there is no chain to a root"; break;
        case CERT_E_CN_NO_MATCH: known = ", it is for another host"; break;
        case CERT_E_EXPIRED: known = ", it is not valid at this time"; break;
        case CERT_E_WRONG_USAGE: known = ", it is not for a server"; break;
        case CERT_E_REVOKED:
        case CRYPT_E_REVOKED: known = ", it is revoked"; break;
        case TRUST_E_CERT_SIGNATURE: known = ", a signature is wrong or too weak"; break;
        case TRUST_E_EXPLICIT_DISTRUST: known = ", it is distrusted here"; break;
        default: break;
    }
    char hex[16];
    std::snprintf(hex, sizeof hex, "0x%08lX", static_cast<unsigned long>(code));
    return std::string(what) + known + " (" + hex + ")";
}

// Null when OpenSSL cannot write it or Windows cannot read it.
Certificate add(HCERTSTORE store, X509* cert) {
    unsigned char* der = nullptr;
    const int len = i2d_X509(cert, &der);
    if (len <= 0) return nullptr;
    const CERT_CONTEXT* added = nullptr;
    const BOOL ok = ::CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, static_cast<DWORD>(len),
                                                       CERT_STORE_ADD_ALWAYS, &added);
    OPENSSL_free(der);
    return Certificate(ok ? added : nullptr);
}

bool push(STACK_OF(X509) * certs, X509* owned) {
    if (owned != nullptr && sk_X509_push(certs, owned) > 0) return true;
    X509_free(owned);
    return false;
}

// Windows' answer; `trust` gets the chain that it accepted, or the refusal.
bool windows_accepts(X509* leaf, STACK_OF(X509) * sent, SystemTrust& trust) {
    const std::unique_ptr<void, CloseStore> store(::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) {
        trust.refusal = why("Windows could not check the certificate", ::GetLastError());
        return false;
    }
    const Certificate cert = add(store.get(), leaf);
    if (!cert) {
        trust.refusal = why("Windows cannot read the certificate", ::GetLastError());
        return false;
    }
    for (int i = 0; i < sk_X509_num(sent); ++i) (void)add(store.get(), sk_X509_value(sent, i));

    char server[] = szOID_PKIX_KP_SERVER_AUTH;
    LPSTR usages[] = {server};
    // Without these rules Windows takes SHA-1 signatures and RSA keys of 1024 bits.
    char strong_rules[] = szOID_CERT_STRONG_SIGN_OS_1;
    CERT_STRONG_SIGN_PARA strong{};
    strong.cbSize = sizeof strong;
    strong.dwInfoChoice = CERT_STRONG_SIGN_OID_INFO_CHOICE;
    strong.pszOID = strong_rules;
    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof para;
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = usages;
    para.pStrongSignPara = &strong;
    // For a root that Windows has to fetch. 0 would be its own default.
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        trust.deadline - std::chrono::steady_clock::now()).count();
    para.dwUrlRetrievalTimeout = static_cast<DWORD>(std::clamp<std::int64_t>(left, 1, 15000));

    const CERT_CHAIN_CONTEXT* built = nullptr;
    if (!::CertGetCertificateChain(trust.engine, cert.get(), nullptr, store.get(), &para, trust.flags, nullptr, &built)) {
        trust.refusal = why("Windows could not check the certificate", ::GetLastError());
        return false;
    }
    const std::unique_ptr<const CERT_CHAIN_CONTEXT, FreeChain> chain(built);

    SSL_EXTRA_CERT_CHAIN_POLICY_PARA for_host{};
    for_host.cbSize = sizeof for_host;
    for_host.dwAuthType = AUTHTYPE_SERVER;
    for_host.pwszServerName = trust.host.empty() ? nullptr : trust.host.data();
    CERT_CHAIN_POLICY_PARA policy{};
    policy.cbSize = sizeof policy;
    policy.pvExtraPolicyPara = &for_host;
    CERT_CHAIN_POLICY_STATUS status{};
    status.cbSize = sizeof status;
    if (!::CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain.get(), &policy, &status)) {
        trust.refusal = why("Windows could not check the certificate", ::GetLastError());
        return false;
    }
    if (status.dwError != 0) {
        trust.refusal = why("Windows does not accept the certificate", status.dwError);
        return false;
    }
    if (chain->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR || chain->cChain == 0 ||
        chain->rgpChain[0]->cElement == 0) {
        trust.refusal = why("Windows does not accept the certificate's chain", chain->TrustStatus.dwErrorStatus);
        return false;
    }

    const CERT_SIMPLE_CHAIN& path = *chain->rgpChain[0];
    trust.root.reset(sk_X509_new_null());
    trust.others.reset(sk_X509_new_null());
    bool ok = trust.root && trust.others;
    for (int i = 0; ok && i < sk_X509_num(sent); ++i) {
        X509* one = sk_X509_value(sent, i);
        ok = X509_up_ref(one) == 1 && push(trust.others.get(), one);
    }
    for (DWORD i = 0; ok && i < path.cElement; ++i) {
        const CERT_CONTEXT& one = *path.rgpElement[i]->pCertContext;
        const unsigned char* der = one.pbCertEncoded;
        const bool last = i + 1 == path.cElement;
        ok = push((last ? trust.root : trust.others).get(), d2i_X509(nullptr, &der, static_cast<long>(one.cbCertEncoded)));
    }
    if (!ok) trust.refusal = "the certificates that Windows accepted could not be read";
    return ok;
}

}  // namespace

int verify_with_windows(X509_STORE_CTX* ctx, void* arg) {
    SystemTrust& trust = *static_cast<SystemTrust*>(arg);
    trust.refusal.clear();
    X509* leaf = X509_STORE_CTX_get0_cert(ctx);
    bool accepted = false;
    try {
        accepted = leaf != nullptr && windows_accepts(leaf, X509_STORE_CTX_get0_untrusted(ctx), trust);
    } catch (...) {  // OpenSSL called this; it is C
        accepted = false;
    }
    if (!accepted) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    X509_STORE_CTX_set0_trusted_stack(ctx, trust.root.get());
    X509_STORE_CTX_set0_untrusted(ctx, trust.others.get());
    return X509_verify_cert(ctx) == 1 ? 1 : 0;
}

}  // namespace https_fetch

#endif  // _WIN32
