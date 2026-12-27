#pragma once

#include "https_fetch/http_client.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace https_fetch {

struct SpoolConfig {
    std::optional<std::string> spool_dir;  // nullopt -> bounded in-memory fallback (for no-state_dir conform checks)
    std::uint64_t max_object_bytes = 1073741824ull;  // 1 GiB
    std::uint64_t max_spool_bytes = 2147483648ull;   // 2 GiB
    std::uint32_t max_spool_entries = 64u;
    std::uint32_t max_concurrent_fetches = 8u;
    std::uint32_t spool_ttl_seconds = 1800u;
    HttpClientConfig http;
};

enum class SpoolErrorCode : std::uint8_t {
    None = 0,
    InvalidLength,
    InvalidLocator,
    NotReady,
    Unavailable,
    OutOfRange,
};

struct StatOutcome {
    bool ok = false;
    std::uint64_t size = 0;
    SpoolErrorCode error = SpoolErrorCode::None;
    std::string detail;
};

struct ReadOutcome {
    bool ok = false;
    std::vector<std::uint8_t> data;
    SpoolErrorCode error = SpoolErrorCode::None;
    std::string detail;
};

struct SpoolStats {
    std::uint64_t spooled_objects = 0;
    std::uint64_t spool_bytes = 0;
};

// Bounded, content-immutable per-locator spool backing `lcn.storage_fetch`.
//
// Once a locator is fetched, its bytes are written atomically into an immutable file
// `<spool_dir>/<sha256(locator)>-<number of the fetch>.spool` and served from it, so concurrent
// remote server mutations can never produce torn reads (STORAGE-FETCH §3, BC-C8).
class SpoolManager {
public:
    using FetchFn = std::function<FetchResult(
        std::string_view url,
        const HttpClientConfig& cfg,
        const std::function<bool(std::span<const std::uint8_t>)>& write_chunk,
        const std::function<bool()>& is_cancelled)>;

    explicit SpoolManager(SpoolConfig cfg, FetchFn fetch_fn = fetch_url_streaming);
    ~SpoolManager();

    SpoolManager(const SpoolManager&) = delete;
    SpoolManager& operator=(const SpoolManager&) = delete;

    // Initializes spool directory if configured; cleans up stale temporary files.
    bool init(std::string& error_out);

    // Stops accepting new fetches and cleans up owned spool files.
    void shutdown() noexcept;

    StatOutcome stat_object(std::span<const std::uint8_t> locator,
                            const std::function<bool()>& is_cancelled = {});

    ReadOutcome read_object(std::span<const std::uint8_t> locator,
                            std::uint64_t offset,
                            std::uint32_t length,
                            const std::function<bool()>& is_cancelled = {});

    bool evict_object(std::span<const std::uint8_t> locator);
    std::pair<std::uint64_t, std::uint64_t> clear_spool();
    SpoolStats stats() const;
    const SpoolConfig& config() const noexcept { return cfg_; }

private:
    struct Entry {
        std::string key_hex;
        std::string locator_key;
        std::string file_path;          // non-empty when disk-backed
        std::vector<std::uint8_t> mem;  // used only when spool_dir is absent
        std::uint64_t size = 0;
        std::chrono::steady_clock::time_point last_access{};
        std::uint32_t active_readers = 0;
        bool pending_unlink = false;
        std::list<std::string>::iterator lru_it;
    };

    struct InFlight {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        SpoolErrorCode error = SpoolErrorCode::None;
        std::string detail;
    };

    struct EntryPin {
        SpoolManager* mgr = nullptr;
        std::shared_ptr<Entry> entry;
        ~EntryPin();
    };

    bool ensure_spooled(const std::string& locator_str,
                        const std::string& key_hex,
                        const std::function<bool()>& is_cancelled,
                        EntryPin& pin_out,
                        SpoolErrorCode& err_out,
                        std::string& detail_out);

    void release_pin(const std::shared_ptr<Entry>& entry) noexcept;
    void sweep_expired_locked(std::chrono::steady_clock::time_point now,
                              std::vector<std::string>& files_to_unlink);
    void evict_to_budget_locked(std::uint64_t incoming_bytes,
                                std::vector<std::string>& files_to_unlink);
    static void unlink_paths(const std::vector<std::string>& paths) noexcept;
    static std::string sha256_hex(std::string_view data);

    SpoolConfig cfg_;
    FetchFn fetch_fn_;

    mutable std::mutex mu_;
    std::condition_variable fetch_slots_cv_;
    bool stopping_ = false;
    std::uint32_t active_fetches_ = 0;
    std::uint64_t temp_seq_ = 0;
    std::uint64_t total_spool_bytes_ = 0;

    std::list<std::string> lru_;  // front = most recently used, back = least recently used
    std::unordered_map<std::string, std::shared_ptr<Entry>> entries_;
    std::unordered_map<std::string, std::shared_ptr<InFlight>> in_flight_;
};

}  // namespace https_fetch
