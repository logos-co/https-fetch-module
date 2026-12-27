#include "files.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <aclapi.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#endif

#include <algorithm>
#include <memory>

namespace https_fetch::file {

std::filesystem::path path_of(const std::string& utf8) {
    return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
}

#ifdef _WIN32

namespace {

// Empty when it is not UTF-8.
std::wstring wide(const std::string& utf8) {
    const int from = static_cast<int>(utf8.size());
    const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), from, nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), from, out.data(), n);
    return out;
}

HANDLE open_file(const std::string& path, DWORD access, DWORD share, DWORD how) noexcept {
    try {
        const std::wstring name = wide(path);
        if (name.empty()) return INVALID_HANDLE_VALUE;
        return ::CreateFileW(name.c_str(), access, share, nullptr, how,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    } catch (...) {
        return INVALID_HANDLE_VALUE;
    }
}

struct LocalFreed {
    void operator()(void* p) const noexcept { ::LocalFree(p); }
};

}  // namespace

bool File::create(const std::string& path) noexcept {
    close();
    const HANDLE h = open_file(path, GENERIC_WRITE, 0, CREATE_NEW);
    if (h == INVALID_HANDLE_VALUE) return false;
    h_ = h;
    return true;
}

bool File::open(const std::string& path) noexcept {
    close();
    const HANDLE h = open_file(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    if (!::GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        ::CloseHandle(h);
        return false;
    }
    h_ = h;
    return true;
}

bool File::write_all(std::span<const std::uint8_t> data) noexcept {
    while (!data.empty()) {
        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(data.size(), 1u << 30u));
        DWORD n = 0;
        if (!::WriteFile(h_, data.data(), want, &n, nullptr) || n == 0) return false;
        data = data.subspan(n);
    }
    return true;
}

bool File::read_at(std::uint8_t* dst, std::size_t len, std::uint64_t offset) const noexcept {
    std::size_t done = 0;
    while (done < len) {
        const std::uint64_t at = offset + done;
        OVERLAPPED where{};
        where.Offset = static_cast<DWORD>(at & 0xFFFFFFFFu);
        where.OffsetHigh = static_cast<DWORD>(at >> 32u);
        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(len - done, 1u << 30u));
        DWORD n = 0;
        if (!::ReadFile(h_, dst + done, want, &n, &where) || n == 0) return false;
        done += n;
    }
    return true;
}

void File::seal() noexcept {}

void File::close() noexcept {
    if (h_ != nullptr) ::CloseHandle(h_);
    h_ = nullptr;
}

bool rename(const std::string& from, const std::string& to) noexcept {
    try {
        const std::wstring a = wide(from), b = wide(to);
        return !a.empty() && !b.empty() && ::MoveFileExW(a.c_str(), b.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
    } catch (...) {
        return false;
    }
}

void remove(const std::string& path) noexcept {
    try {
        if (const std::wstring name = wide(path); !name.empty()) ::DeleteFileW(name.c_str());
    } catch (...) {  // no memory: the file stays until the next start
    }
}

void make_private(const std::string& dir) noexcept {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return;
    alignas(TOKEN_USER) unsigned char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD len = 0;
    const BOOL known = ::GetTokenInformation(token, TokenUser, user, sizeof user, &len);
    ::CloseHandle(token);
    LPWSTR sid_text = nullptr;
    if (!known || !::ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user)->User.Sid, &sid_text)) return;
    const std::unique_ptr<void, LocalFreed> sid(sid_text);
    try {
        // This user and the system, for the folder and what comes into it; nothing from the folder above.
        const std::wstring rights = L"D:P(A;OICI;FA;;;" + std::wstring(sid_text) + L")(A;OICI;FA;;;SY)";
        PSECURITY_DESCRIPTOR made = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.c_str(), SDDL_REVISION_1, &made, nullptr)) return;
        const std::unique_ptr<void, LocalFreed> descriptor(made);
        BOOL present = FALSE, by_default = FALSE;
        PACL list = nullptr;
        if (!::GetSecurityDescriptorDacl(made, &present, &list, &by_default) || !present) return;
        std::wstring name = wide(dir);
        if (name.empty()) return;
        ::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, list, nullptr);
    } catch (...) {
    }
}

#else

bool File::create(const std::string& path) noexcept {
    close();
    h_ = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    return h_ >= 0;
}

bool File::open(const std::string& path) noexcept {
    close();
    h_ = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
    return h_ >= 0;
}

bool File::write_all(std::span<const std::uint8_t> data) noexcept {
    while (!data.empty()) {
        const ssize_t n = ::write(h_, data.data(), data.size());
        if (n > 0) {
            data = data.subspan(static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool File::read_at(std::uint8_t* dst, std::size_t len, std::uint64_t offset) const noexcept {
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(h_, dst + done, len - done, static_cast<off_t>(offset + done));
        if (n > 0) {
            done += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

void File::seal() noexcept { (void)::fchmod(h_, 0400); }

void File::close() noexcept {
    if (h_ >= 0) ::close(h_);
    h_ = -1;
}

bool rename(const std::string& from, const std::string& to) noexcept {
    return ::rename(from.c_str(), to.c_str()) == 0;
}

void remove(const std::string& path) noexcept { ::unlink(path.c_str()); }

void make_private(const std::string& dir) noexcept { (void)::chmod(dir.c_str(), 0700); }

#endif

}  // namespace https_fetch::file
