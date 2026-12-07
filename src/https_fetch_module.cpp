// https_fetch_module.cpp: Logos Core C++20 module implementation for `https_fetch_module`.
//
// Implements `lcn.storage_fetch` (`stat_object`, `read_object`, `fetch_readiness`)
// plus `https_fetch.{status, evict_object, clear_spool}`.
//
// Security & spec guarantees (BC-C8, STORAGE-FETCH §3):
// - Strictly `https://` URLs only (optional test-only loopback `http://127.0.0.1` / `http://[::1]`
//   only when `allow_insecure_loopback_for_tests: true` in startup configuration; default `false`).
// - SSRF IPv4/IPv6 blocklist enforced on literal hosts, initial DNS resolution, and every HTTP
//   redirect target (blocking loopback, RFC1918, link-local/cloud metadata, unspecified, multicast).
// - Bounded content-immutable per-locator spooling under `state_dir` so remote mutations can never
//   produce torn reads across `stat_object` / `read_object` chunks.

#include "https_fetch_module.hpp"

#include "https_fetch/spool.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace {

using namespace logos::sdk;
using logos::module::HttpsFetchModuleBase;

constexpr std::uint64_t kDefaultMaxObjectBytes = 1073741824ull;  // 1 GiB
constexpr std::uint64_t kMaxAllowedObjectBytes = 4294967296ull;  // 4 GiB hard ceiling
constexpr std::uint64_t kDefaultMaxSpoolBytes = 2147483648ull;   // 2 GiB
constexpr std::uint32_t kDefaultMaxSpoolEntries = 64u;
constexpr std::uint32_t kDefaultMaxConcurrentFetches = 8u;
constexpr std::uint32_t kDefaultSpoolTtlSeconds = 1800u;
constexpr std::uint32_t kDefaultMaxRedirects = 5u;
constexpr std::uint32_t kDefaultRequestTimeoutMs = 30000u;

::lcn::storage_fetch::Failure_Code map_error_code(https_fetch::SpoolErrorCode code) noexcept {
    switch (code) {
        case https_fetch::SpoolErrorCode::InvalidLength:
            return ::lcn::storage_fetch::Failure_Code::Invalid_length;
        case https_fetch::SpoolErrorCode::InvalidLocator:
            return ::lcn::storage_fetch::Failure_Code::Invalid_locator;
        case https_fetch::SpoolErrorCode::NotReady:
            return ::lcn::storage_fetch::Failure_Code::Not_ready;
        case https_fetch::SpoolErrorCode::OutOfRange:
            return ::lcn::storage_fetch::Failure_Code::Out_of_range;
        case https_fetch::SpoolErrorCode::Unavailable:
        case https_fetch::SpoolErrorCode::None:
            return ::lcn::storage_fetch::Failure_Code::Unavailable;
    }
    return ::lcn::storage_fetch::Failure_Code::Unavailable;
}

::lcn::storage_fetch::Failure make_failure(https_fetch::SpoolErrorCode code, const std::string& detail) {
    ::lcn::storage_fetch::Failure f;
    f.code = map_error_code(code);
    if (!detail.empty()) {
        f.detail = detail.size() > 256u ? detail.substr(0, 256u) : detail;
    }
    return f;
}

class HttpsFetchModule final : public HttpsFetchModuleBase {
public:
    explicit HttpsFetchModule(std::unique_ptr<https_fetch::SpoolManager> spool)
        : spool_(std::move(spool)) {}

    void destroy() noexcept override {
        stopping_.store(true, std::memory_order_release);
        if (spool_) spool_->shutdown();
    }

    Result<::lcn::storage_fetch::Fetch_readiness_response> fetch_readiness(
        Invocation&, const ::lcn::storage_fetch::Fetch_readiness_request&) override {
        ::lcn::storage_fetch::Fetch_readiness_response resp;
        resp.readiness = stopping_.load(std::memory_order_acquire)
                             ? ::lcn::storage_fetch::Readiness::Offline
                             : ::lcn::storage_fetch::Readiness::Ready;
        return resp;
    }

    Result<::lcn::storage_fetch::Stat_object_response> stat_object(
        Invocation& inv, const ::lcn::storage_fetch::Stat_object_request& req) override {
        ::lcn::storage_fetch::Stat_object_response resp;
        if (stopping_.load(std::memory_order_acquire)) {
            ::lcn::storage_fetch::Stat_object_response_AR_Map_failure fail;
            fail.failure = make_failure(https_fetch::SpoolErrorCode::NotReady, "module is stopping");
            resp.arm = std::move(fail);
            return resp;
        }
        auto outcome = spool_->stat_object(req.object, [&inv, this] {
            return stopping_.load(std::memory_order_acquire) || inv.is_cancelled();
        });
        if (!outcome.ok) {
            ::lcn::storage_fetch::Stat_object_response_AR_Map_failure fail;
            fail.failure = make_failure(outcome.error, outcome.detail);
            resp.arm = std::move(fail);
            return resp;
        }
        ::lcn::storage_fetch::Stat_object_response_AR_Map_size ok;
        ok.size = outcome.size;
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::lcn::storage_fetch::Read_object_response> read_object(
        Invocation& inv, const ::lcn::storage_fetch::Read_object_request& req) override {
        ::lcn::storage_fetch::Read_object_response resp;
        auto outcome = spool_->read_object(req.object, req.offset, req.length, [&inv, this] {
            return stopping_.load(std::memory_order_acquire) || inv.is_cancelled();
        });
        if (!outcome.ok) {
            ::lcn::storage_fetch::Read_object_response_AR_Map_failure fail;
            fail.failure = make_failure(outcome.error, outcome.detail);
            resp.arm = std::move(fail);
            return resp;
        }
        ::lcn::storage_fetch::Read_object_response_AR_Map_data ok;
        ok.data = std::move(outcome.data);
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::https_fetch::Status_response> status(
        Invocation&, const ::https_fetch::Status_request&) override {
        const auto st = spool_->stats();
        const auto& cfg = spool_->config();
        ::https_fetch::Status_response resp;
        resp.readiness = stopping_.load(std::memory_order_acquire)
                             ? ::https_fetch::Readiness::Offline
                             : ::https_fetch::Readiness::Ready;
        resp.spooled_objects = st.spooled_objects;
        resp.spool_bytes = st.spool_bytes;
        resp.max_object_bytes = cfg.max_object_bytes;
        resp.max_spool_bytes = cfg.max_spool_bytes;
        resp.allow_insecure_loopback_for_tests = cfg.http.allow_insecure_loopback_for_tests;
        return resp;
    }

    Result<::https_fetch::Evict_object_response> evict_object(
        Invocation&, const ::https_fetch::Evict_object_request& req) override {
        ::https_fetch::Evict_object_response resp;
        resp.evicted = spool_->evict_object(req.object);
        return resp;
    }

    Result<::https_fetch::Clear_spool_response> clear_spool(
        Invocation&, const ::https_fetch::Clear_spool_request&) override {
        const auto [count, freed] = spool_->clear_spool();
        ::https_fetch::Clear_spool_response resp;
        resp.evicted_objects = count;
        resp.freed_bytes = freed;
        return resp;
    }

private:
    std::unique_ptr<https_fetch::SpoolManager> spool_;
    std::atomic<bool> stopping_{false};
};

}  // namespace

namespace logos {
namespace module LOGOS_SDK_HIDDEN {

::logos::sdk::Result<std::unique_ptr<HttpsFetchModuleBase>> create_https_fetch_module(
    const ::logos::sdk::ModuleInit& init, const ::https_fetch::config::Configuration& config) {
    https_fetch::SpoolConfig cfg;
    cfg.max_object_bytes = config.max_object_bytes.value_or(kDefaultMaxObjectBytes);
    if (cfg.max_object_bytes == 0u || cfg.max_object_bytes > kMaxAllowedObjectBytes) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "max_object_bytes must be 1..4294967296"));
    }

    cfg.max_spool_bytes = config.max_spool_bytes.value_or(std::max(kDefaultMaxSpoolBytes, cfg.max_object_bytes));
    if (cfg.max_spool_bytes < cfg.max_object_bytes) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "max_spool_bytes must be >= max_object_bytes"));
    }

    cfg.max_spool_entries = config.max_spool_entries.value_or(kDefaultMaxSpoolEntries);
    if (cfg.max_spool_entries == 0u || cfg.max_spool_entries > 1024u) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "max_spool_entries must be 1..1024"));
    }

    cfg.max_concurrent_fetches = config.max_concurrent_fetches.value_or(kDefaultMaxConcurrentFetches);
    if (cfg.max_concurrent_fetches == 0u || cfg.max_concurrent_fetches > 64u) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "max_concurrent_fetches must be 1..64"));
    }

    cfg.spool_ttl_seconds = config.spool_ttl_seconds.value_or(kDefaultSpoolTtlSeconds);

    cfg.http.max_object_bytes = cfg.max_object_bytes;
    cfg.http.max_redirects = config.max_redirects.value_or(kDefaultMaxRedirects);
    if (cfg.http.max_redirects > 10u) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "max_redirects must be 0..10"));
    }

    cfg.http.request_timeout_ms = config.request_timeout_ms.value_or(kDefaultRequestTimeoutMs);
    if (cfg.http.request_timeout_ms < 100u || cfg.http.request_timeout_ms > 300000u) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::InvalidParams, "request_timeout_ms must be 100..300000"));
    }

    cfg.http.ca_bundle_path = config.ca_bundle_path;
    cfg.http.allow_insecure_loopback_for_tests = config.allow_insecure_loopback_for_tests.value_or(false);

    if (config.spool_dir.has_value() && !config.spool_dir->empty()) {
        cfg.spool_dir = *config.spool_dir;
    } else if (init.state_dir.has_value() && !init.state_dir->empty()) {
        cfg.spool_dir = *init.state_dir + "/spool";
    }

    auto spool = std::make_unique<https_fetch::SpoolManager>(std::move(cfg));
    std::string init_err;
    if (!spool->init(init_err)) {
        return ::logos::sdk::unexpected(::logos::sdk::Failure(
            ::logos::sdk::ErrorCode::Module, init_err));
    }

    return std::unique_ptr<HttpsFetchModuleBase>(std::make_unique<HttpsFetchModule>(std::move(spool)));
}

}  // namespace module
}  // namespace logos
