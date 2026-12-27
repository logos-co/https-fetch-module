#pragma once

// The spool's files, with the calls of the system. Paths are UTF-8. No call here follows a link in the last part of a
// path, and a file that is open for reading can be removed.

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>

namespace https_fetch::file {

#ifdef _WIN32
using Handle = void*;
#else
using Handle = int;
#endif

class File {
public:
    File() noexcept = default;
    ~File() { close(); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    // A new file for writing, for this user alone. Fails when there is something with this name.
    bool create(const std::string& path) noexcept;
    bool open(const std::string& path) noexcept;
    bool write_all(std::span<const std::uint8_t> data) noexcept;
    // Exactly `len` bytes.
    bool read_at(std::uint8_t* dst, std::size_t len, std::uint64_t offset) const noexcept;
    // No more writing by anyone, as far as the system has that. Windows has no such right beside the user's own.
    void seal() noexcept;
    void close() noexcept;

private:
#ifdef _WIN32
    Handle h_ = nullptr;
#else
    Handle h_ = -1;
#endif
};

bool rename(const std::string& from, const std::string& to) noexcept;
void remove(const std::string& path) noexcept;
// This user alone has the folder from now on. False when that is not so on Windows, where a file has only the rights that
// its folder gives it. Elsewhere the folder gets 0700 where the file system has rights, and each file has its own besides.
bool make_private(const std::string& dir) noexcept;
std::filesystem::path path_of(const std::string& utf8);

}  // namespace https_fetch::file
