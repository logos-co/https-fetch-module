#pragma once

// The sockets of the system, for http_client.cpp and url_ssrf.cpp: BSD sockets, and Winsock on Windows. What to connect
// to, and whether it is allowed, is decided in the files that use this one.

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOGDI
#define NOGDI  // its ERROR macro
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <system_error>
#endif

#include <cstddef>
#include <string>

namespace https_fetch::net {

#ifdef _WIN32

using Socket = SOCKET;
inline constexpr Socket kNoSocket = INVALID_SOCKET;

// Winsock has to be started once in a process. It is never ended: the module's library stays loaded.
inline bool start() noexcept {
    static const bool started = [] {
        WSADATA data;
        return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return started;
}

inline void close(Socket s) noexcept { ::closesocket(s); }
inline bool set_nonblocking(Socket s) noexcept {
    u_long on = 1;
    return ::ioctlsocket(s, FIONBIO, &on) == 0;
}
// Of the last call that failed.
inline int last_error() noexcept { return ::WSAGetLastError(); }
inline bool interrupted() noexcept { return false; }
inline bool would_block() noexcept { return ::WSAGetLastError() == WSAEWOULDBLOCK; }
inline bool still_connecting() noexcept { return would_block(); }

// Windows reports a refused connection here since Windows 10, version 2004; before, it took until the deadline.
inline int poll(pollfd& one, int timeout_ms) noexcept { return ::WSAPoll(&one, 1, timeout_ms); }

inline std::ptrdiff_t send(Socket s, const void* data, std::size_t len) noexcept {
    constexpr std::size_t kMost = 1u << 20u;
    return ::send(s, static_cast<const char*>(data), static_cast<int>(len < kMost ? len : kMost), 0);
}
inline std::ptrdiff_t recv(Socket s, void* data, std::size_t len) noexcept {
    constexpr std::size_t kMost = 1u << 20u;
    return ::recv(s, static_cast<char*>(data), static_cast<int>(len < kMost ? len : kMost), 0);
}
inline int socket_error(Socket s) noexcept {
    int err = 0;
    int len = sizeof err;
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) != 0) return -1;
    return err;
}
// The text of the system's own function is not safe with several threads.
inline std::string resolve_error(int code) { return "Windows error " + std::to_string(code); }
inline std::string error_text(int code) { return "Windows error " + std::to_string(code); }

#else

using Socket = int;
inline constexpr Socket kNoSocket = -1;

inline bool start() noexcept { return true; }
inline void close(Socket s) noexcept { ::close(s); }
inline bool set_nonblocking(Socket s) noexcept {
    const int flags = ::fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return ::fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
inline int last_error() noexcept { return errno; }
inline bool interrupted() noexcept { return errno == EINTR; }
inline bool would_block() noexcept { return errno == EAGAIN || errno == EWOULDBLOCK; }
inline bool still_connecting() noexcept { return errno == EINPROGRESS; }
inline int poll(pollfd& one, int timeout_ms) noexcept { return ::poll(&one, 1, timeout_ms); }

inline std::ptrdiff_t send(Socket s, const void* data, std::size_t len) noexcept {
#ifdef MSG_NOSIGNAL
    return ::send(s, data, len, MSG_NOSIGNAL);
#else
    return ::send(s, data, len, 0);
#endif
}
inline std::ptrdiff_t recv(Socket s, void* data, std::size_t len) noexcept { return ::recv(s, data, len, 0); }
inline int socket_error(Socket s) noexcept {
    int err = 0;
    socklen_t len = sizeof err;
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) != 0) return -1;
    return err;
}
inline std::string resolve_error(int code) { return ::gai_strerror(code); }
inline std::string error_text(int code) { return std::error_code(code, std::generic_category()).message(); }

#endif

}  // namespace https_fetch::net
