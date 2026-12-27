#pragma once

#include <openssl/crypto.h>
#include <openssl/ssl.h>

namespace https_fetch {

// Stands before any use of OpenSSL in a function, and lives as long as the use.
//
// OpenSSL reads a configuration file at its first use, from OPENSSL_CONF or from a folder of the machine that built it. That
// folder does not exist here, and on Windows another user may be able to make it. So the first use says that none is
// read. A call after the first one does nothing.
//
// On Windows a program or library with OpenSSL linked in has to say itself when a thread is done with it.
struct OpenSslUse {
    OpenSslUse() noexcept { ::OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr); }
    ~OpenSslUse() {
#ifdef _WIN32
        ::OPENSSL_thread_stop();
#endif
    }
    OpenSslUse(const OpenSslUse&) = delete;
    OpenSslUse& operator=(const OpenSslUse&) = delete;
};

}  // namespace https_fetch
