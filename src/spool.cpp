#include "https_fetch/spool.hpp"

#include "https_fetch/url_ssrf.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>

namespace https_fetch {

namespace {

constexpr std::uint64_t kMaxInMemoryFallbackBytes = 16ull * 1024ull * 1024ull;  // 16 MiB

bool write_all_fd(int fd, std::span<const std::uint8_t> data) noexcept {
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool pread_exact(int fd, std::uint8_t* dst, std::size_t len, std::uint64_t offset) noexcept {
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(fd, dst + done, len - done, static_cast<off_t>(offset + done));
        if (n > 0) {
            done += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::string clip_detail(std::string s) {
    if (s.size() > 256u) s.resize(256u);
    return s;
}

}  // namespace

SpoolManager::EntryPin::~EntryPin() {
    if (mgr != nullptr && entry) {
        mgr->release_pin(entry);
    }
}

SpoolManager::SpoolManager(SpoolConfig cfg, FetchFn fetch_fn)
    : cfg_(std::move(cfg)), fetch_fn_(std::move(fetch_fn)) {
    cfg_.http.max_object_bytes = cfg_.max_object_bytes;
}

SpoolManager::~SpoolManager() {
    shutdown();
}

std::string SpoolManager::sha256_hex(std::string_view data) {
    std::array<unsigned char, 32> digest{};
    unsigned int dlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx != nullptr) {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(ctx, data.data(), data.size()) == 1 &&
            EVP_DigestFinal_ex(ctx, digest.data(), &dlen) == 1) {
            EVP_MD_CTX_free(ctx);
            std::string hex;
            hex.reserve(64u);
            static constexpr char kHex[] = "0123456789abcdef";
            for (unsigned char b : digest) {
                hex.push_back(kHex[b >> 4u]);
                hex.push_back(kHex[b & 0x0Fu]);
            }
            return hex;
        }
        EVP_MD_CTX_free(ctx);
    }
    // Fallback should never trigger under OpenSSL
    return "0000000000000000000000000000000000000000000000000000000000000000";
}

bool SpoolManager::init(std::string& error_out) {
    if (!cfg_.spool_dir.has_value()) return true;

    std::error_code ec;
    const std::filesystem::path dir(*cfg_.spool_dir);
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        error_out = "failed to create spool directory: " + ec.message();
        return false;
    }
    ::chmod(cfg_.spool_dir->c_str(), 0700);

    // Clean up any leftover `.tmp-*` or `.spool` files from a prior crashed instance so every
    // object spooled by this realization is freshly fetched and bounded cleanly.
    for (const auto& item : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        const std::string name = item.path().filename().string();
        if (name.rfind(".tmp-", 0) == 0 ||
            (name.size() > 6 && name.compare(name.size() - 6, 6, ".spool") == 0)) {
            std::error_code rm_ec;
            std::filesystem::remove(item.path(), rm_ec);
        }
    }
    return true;
}

void SpoolManager::shutdown() noexcept {
    std::vector<std::string> to_unlink;
    {
        std::unique_lock<std::mutex> lock(mu_);
        stopping_ = true;
        fetch_slots_cv_.notify_all();
        for (auto& [k, ent] : entries_) {
            if (!ent->file_path.empty()) to_unlink.push_back(ent->file_path);
        }
        entries_.clear();
        lru_.clear();
        total_spool_bytes_ = 0;
    }
    unlink_paths(to_unlink);
}

void SpoolManager::unlink_paths(const std::vector<std::string>& paths) noexcept {
    for (const auto& p : paths) {
        if (!p.empty()) ::unlink(p.c_str());
    }
}

void SpoolManager::release_pin(const std::shared_ptr<Entry>& entry) noexcept {
    std::string unlink_now;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (entry->active_readers > 0u) --entry->active_readers;
        if (entry->active_readers == 0u && entry->pending_unlink && !entry->file_path.empty()) {
            unlink_now = entry->file_path;
        }
    }
    if (!unlink_now.empty()) ::unlink(unlink_now.c_str());
}

void SpoolManager::sweep_expired_locked(std::chrono::steady_clock::time_point now,
                                        std::vector<std::string>& files_to_unlink) {
    if (cfg_.spool_ttl_seconds == 0u) return;
    const auto ttl = std::chrono::seconds(cfg_.spool_ttl_seconds);
    for (auto it = lru_.rbegin(); it != lru_.rend();) {
        auto map_it = entries_.find(*it);
        if (map_it == entries_.end()) {
            ++it;
            continue;
        }
        auto& ent = map_it->second;
        if (ent->active_readers == 0u && (now - ent->last_access) >= ttl) {
            total_spool_bytes_ -= ent->size;
            if (!ent->file_path.empty()) files_to_unlink.push_back(ent->file_path);
            auto fwd = std::next(it).base();
            entries_.erase(map_it);
            lru_.erase(fwd);
            it = lru_.rbegin();
        } else {
            ++it;
        }
    }
}

void SpoolManager::evict_to_budget_locked(std::uint64_t incoming_bytes,
                                          std::vector<std::string>& files_to_unlink) {
    for (auto it = lru_.rbegin(); it != lru_.rend();) {
        const bool over_bytes = (incoming_bytes > cfg_.max_spool_bytes) ||
                                (total_spool_bytes_ > cfg_.max_spool_bytes - incoming_bytes);
        const bool over_entries = (entries_.size() >= cfg_.max_spool_entries);
        if (!over_bytes && !over_entries) break;

        auto map_it = entries_.find(*it);
        if (map_it == entries_.end()) {
            ++it;
            continue;
        }
        auto& ent = map_it->second;
        if (ent->active_readers > 0u) {
            ++it;
            continue;
        }
        total_spool_bytes_ -= ent->size;
        if (!ent->file_path.empty()) files_to_unlink.push_back(ent->file_path);
        auto fwd = std::next(it).base();
        entries_.erase(map_it);
        lru_.erase(fwd);
        it = lru_.rbegin();
    }
}

bool SpoolManager::ensure_spooled(const std::string& locator_str,
                                  const std::string& key_hex,
                                  const std::function<bool()>& is_cancelled,
                                  EntryPin& pin_out,
                                  SpoolErrorCode& err_out,
                                  std::string& detail_out) {
    for (;;) {
        std::shared_ptr<InFlight> wait_inflight;
        std::shared_ptr<InFlight> own_inflight;
        std::uint64_t seq = 0;
        std::vector<std::string> expired_files;

        {
            std::unique_lock<std::mutex> lock(mu_);
            if (stopping_) {
                err_out = SpoolErrorCode::NotReady;
                detail_out = "module is shutting down";
                return false;
            }
            const auto now = std::chrono::steady_clock::now();
            sweep_expired_locked(now, expired_files);

            // Cache hit: serve deterministically from immutable spool entry!
            if (auto it = entries_.find(key_hex); it != entries_.end()) {
                auto& ent = it->second;
                if (ent->locator_key == locator_str) {
                    ent->last_access = now;
                    lru_.splice(lru_.begin(), lru_, ent->lru_it);
                    ++ent->active_readers;
                    pin_out.mgr = this;
                    pin_out.entry = ent;
                    lock.unlock();
                    unlink_paths(expired_files);
                    return true;
                }
            }

            // Already being fetched by another concurrent call? Wait for it.
            if (auto it = in_flight_.find(key_hex); it != in_flight_.end()) {
                wait_inflight = it->second;
            } else {
                // Wait for a bounded concurrent fetch slot.
                fetch_slots_cv_.wait(lock, [&] {
                    return stopping_ || active_fetches_ < cfg_.max_concurrent_fetches ||
                           (is_cancelled && is_cancelled());
                });
                if (stopping_) {
                    err_out = SpoolErrorCode::NotReady;
                    detail_out = "module is shutting down";
                    lock.unlock();
                    unlink_paths(expired_files);
                    return false;
                }
                if (is_cancelled && is_cancelled()) {
                    err_out = SpoolErrorCode::Unavailable;
                    detail_out = "fetch cancelled";
                    lock.unlock();
                    unlink_paths(expired_files);
                    return false;
                }
                // Re-check cache and in_flight after waking
                if (auto it2 = entries_.find(key_hex); it2 != entries_.end() && it2->second->locator_key == locator_str) {
                    auto& ent = it2->second;
                    ent->last_access = std::chrono::steady_clock::now();
                    lru_.splice(lru_.begin(), lru_, ent->lru_it);
                    ++ent->active_readers;
                    pin_out.mgr = this;
                    pin_out.entry = ent;
                    lock.unlock();
                    unlink_paths(expired_files);
                    return true;
                }
                if (auto it2 = in_flight_.find(key_hex); it2 != in_flight_.end()) {
                    wait_inflight = it2->second;
                } else {
                    ++active_fetches_;
                    seq = ++temp_seq_;
                    own_inflight = std::make_shared<InFlight>();
                    in_flight_.emplace(key_hex, own_inflight);
                }
            }
        }
        unlink_paths(expired_files);

        if (wait_inflight) {
            std::unique_lock<std::mutex> wlock(wait_inflight->mu);
            wait_inflight->cv.wait(wlock, [&] { return wait_inflight->done; });
            if (wait_inflight->error != SpoolErrorCode::None) {
                err_out = wait_inflight->error;
                detail_out = wait_inflight->detail;
                return false;
            }
            continue;  // Loop to acquire pin on newly inserted entry
        }

        // We own the fetch for `key_hex`. Stream directly into immutable temp spool file (or memory fallback).
        std::string tmp_path;
        std::string final_path;
        int tmp_fd = -1;
        std::vector<std::uint8_t> mem_buf;

        const bool disk_backed = cfg_.spool_dir.has_value();
        SpoolErrorCode fetch_err = SpoolErrorCode::None;
        std::string fetch_detail;
        std::uint64_t fetched_size = 0;

        if (disk_backed) {
            tmp_path = *cfg_.spool_dir + "/.tmp-" + key_hex + "-" + std::to_string(seq);
            final_path = *cfg_.spool_dir + "/" + key_hex + ".spool";
            tmp_fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (tmp_fd < 0) {
                fetch_err = SpoolErrorCode::Unavailable;
                fetch_detail = "failed to create spool temp file";
            }
        }

        if (fetch_err == SpoolErrorCode::None) {
            HttpClientConfig eff_http = cfg_.http;
            eff_http.max_object_bytes =
                disk_backed ? cfg_.max_object_bytes : std::min(cfg_.max_object_bytes, kMaxInMemoryFallbackBytes);

            const FetchResult fr = fetch_fn_(
                locator_str,
                eff_http,
                [&](std::span<const std::uint8_t> chunk) -> bool {
                    if (disk_backed) {
                        return write_all_fd(tmp_fd, chunk);
                    }
                    mem_buf.insert(mem_buf.end(), chunk.begin(), chunk.end());
                    return true;
                },
                is_cancelled);

            if (!fr.ok) {
                fetch_err = (fr.error_kind == FetchErrorKind::InvalidLocator) ? SpoolErrorCode::InvalidLocator
                                                                              : SpoolErrorCode::Unavailable;
                fetch_detail = clip_detail(fr.detail);
            } else {
                fetched_size = fr.bytes_written;
            }
        }

        if (disk_backed) {
            if (tmp_fd >= 0) {
                if (fetch_err == SpoolErrorCode::None && ::fchmod(tmp_fd, 0400) != 0) {
                    // Best-effort read-only hardening; continue even if filesystem ignores chmod
                }
                ::close(tmp_fd);
                tmp_fd = -1;
            }
            if (fetch_err != SpoolErrorCode::None) {
                if (!tmp_path.empty()) ::unlink(tmp_path.c_str());
            } else {
                if (::rename(tmp_path.c_str(), final_path.c_str()) != 0) {
                    ::unlink(tmp_path.c_str());
                    fetch_err = SpoolErrorCode::Unavailable;
                    fetch_detail = "failed to commit immutable spool file";
                }
            }
        }

        std::vector<std::string> evicted_files;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (fetch_err == SpoolErrorCode::None && !stopping_) {
                evict_to_budget_locked(fetched_size, evicted_files);
                if (fetched_size > cfg_.max_spool_bytes ||
                    total_spool_bytes_ > cfg_.max_spool_bytes - fetched_size) {
                    fetch_err = SpoolErrorCode::Unavailable;
                    fetch_detail = "spool capacity exhausted";
                    if (disk_backed && !final_path.empty()) evicted_files.push_back(final_path);
                } else {
                    auto ent = std::make_shared<Entry>();
                    ent->key_hex = key_hex;
                    ent->locator_key = locator_str;
                    if (disk_backed) {
                        ent->file_path = final_path;
                    } else {
                        ent->mem = std::move(mem_buf);
                    }
                    ent->size = fetched_size;
                    ent->last_access = std::chrono::steady_clock::now();
                    ent->active_readers = 1u;
                    lru_.push_front(key_hex);
                    ent->lru_it = lru_.begin();
                    entries_[key_hex] = ent;
                    total_spool_bytes_ += fetched_size;
                    pin_out.mgr = this;
                    pin_out.entry = ent;
                }
            } else if (stopping_) {
                fetch_err = SpoolErrorCode::NotReady;
                fetch_detail = "module is shutting down";
                if (disk_backed && !final_path.empty()) evicted_files.push_back(final_path);
            }

            in_flight_.erase(key_hex);
            if (active_fetches_ > 0u) --active_fetches_;
        }

        // Wake waiters & fetch slot waiters
        {
            std::lock_guard<std::mutex> wlock(own_inflight->mu);
            own_inflight->done = true;
            own_inflight->error = fetch_err;
            own_inflight->detail = fetch_detail;
        }
        own_inflight->cv.notify_all();
        fetch_slots_cv_.notify_all();
        unlink_paths(evicted_files);

        if (fetch_err != SpoolErrorCode::None) {
            err_out = fetch_err;
            detail_out = fetch_detail;
            return false;
        }
        return true;
    }
}

StatOutcome SpoolManager::stat_object(std::span<const std::uint8_t> locator,
                                      const std::function<bool()>& is_cancelled) {
    StatOutcome out;
    if (locator.empty() || locator.size() > kMaxLocatorBytes) {
        out.error = SpoolErrorCode::InvalidLocator;
        out.detail = "locator must be 1..4096 UTF-8 URL bytes";
        return out;
    }
    const std::string url_str(reinterpret_cast<const char*>(locator.data()), locator.size());
    const UrlValidationResult vr =
        parse_and_validate_url(url_str, cfg_.http.allow_insecure_loopback_for_tests);
    if (!vr.ok) {
        out.error = SpoolErrorCode::InvalidLocator;
        out.detail = clip_detail(vr.error);
        return out;
    }

    const std::string key_hex = sha256_hex(url_str);
    EntryPin pin;
    SpoolErrorCode err = SpoolErrorCode::None;
    std::string detail;
    if (!ensure_spooled(url_str, key_hex, is_cancelled, pin, err, detail)) {
        out.error = err;
        out.detail = clip_detail(detail);
        return out;
    }
    out.ok = true;
    out.size = pin.entry->size;
    return out;
}

ReadOutcome SpoolManager::read_object(std::span<const std::uint8_t> locator,
                                      std::uint64_t offset,
                                      std::uint32_t length,
                                      const std::function<bool()>& is_cancelled) {
    ReadOutcome out;

    // STORAGE-FETCH §3 check order: length -> locator -> availability -> range.
    if (length == 0u || length > kMaxReadLength) {
        out.error = SpoolErrorCode::InvalidLength;
        out.detail = "length must be 1 to 1048576";
        return out;
    }
    if (locator.empty() || locator.size() > kMaxLocatorBytes) {
        out.error = SpoolErrorCode::InvalidLocator;
        out.detail = "locator must be 1..4096 UTF-8 URL bytes";
        return out;
    }
    const std::string url_str(reinterpret_cast<const char*>(locator.data()), locator.size());
    const UrlValidationResult vr =
        parse_and_validate_url(url_str, cfg_.http.allow_insecure_loopback_for_tests);
    if (!vr.ok) {
        out.error = SpoolErrorCode::InvalidLocator;
        out.detail = clip_detail(vr.error);
        return out;
    }

    const std::string key_hex = sha256_hex(url_str);
    EntryPin pin;
    SpoolErrorCode err = SpoolErrorCode::None;
    std::string detail;
    if (!ensure_spooled(url_str, key_hex, is_cancelled, pin, err, detail)) {
        out.error = err;
        out.detail = clip_detail(detail);
        return out;
    }

    const auto& ent = *pin.entry;
    if (offset > ent.size) {
        out.error = SpoolErrorCode::OutOfRange;
        out.detail = "offset is past the object's end";
        return out;
    }
    if (offset == ent.size) {
        out.ok = true;
        return out;  // empty data at EOF per STORAGE-FETCH §3
    }

    const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(length, ent.size - offset));
    out.data.resize(to_read);

    if (!ent.file_path.empty()) {
        const int fd = ::open(ent.file_path.c_str(), O_RDONLY | O_NOFOLLOW);
        if (fd < 0) {
            out.data.clear();
            out.error = SpoolErrorCode::Unavailable;
            out.detail = "failed to open spooled object";
            return out;
        }
        const bool ok = pread_exact(fd, out.data.data(), to_read, offset);
        ::close(fd);
        if (!ok) {
            out.data.clear();
            out.error = SpoolErrorCode::Unavailable;
            out.detail = "failed to read spooled object";
            return out;
        }
    } else {
        std::memcpy(out.data.data(), ent.mem.data() + offset, to_read);
    }

    out.ok = true;
    return out;
}

bool SpoolManager::evict_object(std::span<const std::uint8_t> locator) {
    if (locator.empty() || locator.size() > kMaxLocatorBytes) return false;
    const std::string url_str(reinterpret_cast<const char*>(locator.data()), locator.size());
    const std::string key_hex = sha256_hex(url_str);

    std::string unlink_now;
    bool evicted = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (auto it = entries_.find(key_hex); it != entries_.end()) {
            auto& ent = it->second;
            total_spool_bytes_ -= ent->size;
            if (ent->active_readers == 0u) {
                unlink_now = ent->file_path;
            } else {
                ent->pending_unlink = true;
            }
            lru_.erase(ent->lru_it);
            entries_.erase(it);
            evicted = true;
        }
    }
    if (!unlink_now.empty()) ::unlink(unlink_now.c_str());
    return evicted;
}

std::pair<std::uint64_t, std::uint64_t> SpoolManager::clear_spool() {
    std::vector<std::string> unlink_now;
    std::uint64_t count = 0;
    std::uint64_t freed = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& [k, ent] : entries_) {
            ++count;
            freed += ent->size;
            if (ent->active_readers == 0u) {
                if (!ent->file_path.empty()) unlink_now.push_back(ent->file_path);
            } else {
                ent->pending_unlink = true;
            }
        }
        entries_.clear();
        lru_.clear();
        total_spool_bytes_ = 0;
    }
    unlink_paths(unlink_now);
    return {count, freed};
}

SpoolStats SpoolManager::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return SpoolStats{
        .spooled_objects = entries_.size(),
        .spool_bytes = total_spool_bytes_,
    };
}

}  // namespace https_fetch
