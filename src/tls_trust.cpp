#include "tls_trust.hpp"

#ifdef _WIN32
#include "tls_windows.hpp"
#endif

#include <openssl/err.h>

#include <cstdlib>
#include <filesystem>
#include <sstream>

namespace https_fetch {

std::string last_openssl_error() {
    const unsigned long e = ERR_get_error();
    if (e == 0) return "TLS error";
    char buf[256] = {};
    ERR_error_string_n(e, buf, sizeof(buf));
    return std::string(buf);
}

bool load_first_ca_file(SSL_CTX* ctx, std::span<const char* const> files, std::string& error) {
    error = "this system has no list of trusted certificates (CAs), neither in";
    for (const char* file : files) {
        if (SSL_CTX_load_verify_file(ctx, file) == 1) {
            error.clear();
            return true;
        }
        ERR_clear_error();  // else the next failure of the connection would be told with this one's words
        error += std::string(file == files.front() ? " " : " nor in ") + file;
    }
    error += "; SSL_CERT_FILE can name another file";
    return false;
}

#ifndef _WIN32
struct SystemTrust {};

namespace {

std::string variable(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr ? value : "";
}

}  // namespace

bool load_named_cas(SSL_CTX* ctx, const std::string& file, const std::string& folders, std::string& error) {
    if (!file.empty() && SSL_CTX_load_verify_file(ctx, file.c_str()) != 1) {
        ERR_clear_error();
        error = "no CA certificate can be read from the file that SSL_CERT_FILE names: " + file;
        return false;
    }
    // OpenSSL opens a folder when a certificate needs it, and says nothing of one that it cannot open.
    std::istringstream each(folders);
    for (std::string folder; std::getline(each, folder, ':');) {
        std::error_code failed;
        if (!folder.empty() && (std::filesystem::directory_iterator(folder, failed), failed)) {
            error = "SSL_CERT_DIR names a folder that cannot be read: " + folder;
            return false;
        }
    }
    if (!folders.empty() && SSL_CTX_load_verify_dir(ctx, folders.c_str()) != 1) {
        error = "SSL_CERT_DIR: " + last_openssl_error();
        return false;
    }
    return true;
}
#endif

ServerTrust::ServerTrust() = default;
ServerTrust::~ServerTrust() = default;

bool ServerTrust::configure(SSL_CTX* ctx, const HttpClientConfig& cfg, const std::string& host,
                            [[maybe_unused]] std::chrono::steady_clock::time_point deadline, std::string& error) {
    if (host.empty()) {  // Windows would not look at the name then
        error = "no host to verify the certificate for";
        return false;
    }
    if (cfg.ca_bundle_path.has_value() && !cfg.ca_bundle_path->empty()) {
        if (SSL_CTX_load_verify_locations(ctx, cfg.ca_bundle_path->c_str(), nullptr) == 1) return true;
        ERR_clear_error();
        error = "no CA certificate can be read from the configured ca_bundle_path: " + *cfg.ca_bundle_path;
        return false;
    }
#ifdef _WIN32
    // Not OpenSSL's default paths: they name a folder that does not belong to the system or to this program.
    system_ = std::make_unique<SystemTrust>();
    system_->host.assign(host.begin(), host.end());  // ASCII, by parse_and_validate_url
    system_->deadline = deadline;
    SSL_CTX_set_cert_verify_callback(ctx, &verify_with_windows, system_.get());
    return true;
#else
    const std::string file = variable("SSL_CERT_FILE");
    const std::string folders = variable("SSL_CERT_DIR");
    if (!file.empty() || !folders.empty()) return load_named_cas(ctx, file, folders, error);
    return load_first_ca_file(ctx, kSystemCaFiles, error);
#endif
}

std::string ServerTrust::refusal() const {
#ifdef _WIN32
    if (system_) return system_->refusal;
#endif
    return {};
}

}  // namespace https_fetch
