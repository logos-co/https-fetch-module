#include "tls_trust.hpp"

#ifdef _WIN32
#include "tls_windows.hpp"
#endif

#include <openssl/err.h>

#include <cstdlib>
#include <filesystem>
#include <sstream>

namespace https_fetch {

namespace {

// For a sentence that is cut at 256 bytes: a long path loses its beginning, since its end tells more.
std::string end_of(const std::string& path) {
    constexpr std::size_t kMost = 160;
    if (path.size() <= kMost) return path;
    std::size_t from = path.size() - kMost;
    while (from < path.size() && (static_cast<unsigned char>(path[from]) & 0xC0) == 0x80) ++from;  // not inside a letter
    return "..." + path.substr(from);
}

}  // namespace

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

// As OpenSSL looks for a CA in a folder: eight digits of its name's hash, a dot and a number.
bool is_hash_name(const std::string& name) {
    return name.size() > 9 && name[8] == '.' && name.find_first_not_of("0123456789abcdef") == 8 &&
           name.find_first_not_of("0123456789", 9) == std::string::npos;
}

}  // namespace

bool load_named_cas(SSL_CTX* ctx, const std::string& file, const std::string& folders, std::string& error) {
    if (!file.empty() && SSL_CTX_load_verify_file(ctx, file.c_str()) != 1) {
        ERR_clear_error();
        error = "no CA certificate can be read from the file that SSL_CERT_FILE names: " + end_of(file);
        return false;
    }
    if (folders.empty()) return true;
    // OpenSSL looks into a folder when a certificate needs it, and says nothing of one that it cannot open or that has no
    // name it could look for, such as one with all CAs in one file.
    bool some = !file.empty();
    std::istringstream each(folders);
    for (std::string folder; std::getline(each, folder, ':');) {
        if (folder.empty()) continue;
        std::error_code failed;
        std::filesystem::directory_iterator entry(folder, failed);
        for (; !failed && !some && entry != std::filesystem::directory_iterator(); entry.increment(failed)) {
            some = is_hash_name(entry->path().filename().string());
        }
        if (failed) {
            error = "SSL_CERT_DIR names a folder that cannot be read: " + end_of(folder);
            return false;
        }
    }
    if (!some) {
        error = "SSL_CERT_DIR names no folder with a CA under its hash (openssl rehash): " + end_of(folders);
        return false;
    }
    if (SSL_CTX_load_verify_dir(ctx, folders.c_str()) != 1) {
        error = "SSL_CERT_DIR: " + last_openssl_error();
        ERR_clear_error();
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
        error = "no CA certificate can be read from the configured ca_bundle_path: " + end_of(*cfg.ca_bundle_path);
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
