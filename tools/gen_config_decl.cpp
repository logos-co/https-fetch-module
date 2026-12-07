// Generate `configuration-declaration.cbor` (and optional `conform-config-input.hex`
// for `lcn-conform check --config:...`) for `https_fetch_module`.
#include "https_fetch_module.hpp"

#include <logos/sdk/cbor.hpp>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

void write_schema_commitment(::logos::sdk::cbor::Writer& w, const ::logos::sdk::ConfigurationRoots& roots) {
    w.map(5);
    w.text("hash_suite");
    w.text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL);
    w.text("schema_root");
    w.bytes(roots.schema_root);
    w.text("hash_profile");
    w.text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL);
    w.text("commitment_model");
    w.text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL);
    w.text("schema_subtree_root");
    w.bytes(roots.subtree_root);
}

std::string to_hex(const std::vector<std::uint8_t>& bytes) {
    std::string out;
    out.reserve(bytes.size() * 2u);
    char buf[3];
    for (std::uint8_t b : bytes) {
        std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(b));
        out += buf;
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) {
        std::cerr << "usage: gen_config_decl <config.cddl> <output.cbor> [conform-config-input.hex]\n";
        return 2;
    }

    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
        std::cerr << "gen_config_decl: cannot read " << argv[1] << "\n";
        return 1;
    }
    const std::string doc((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (doc.empty()) {
        std::cerr << "gen_config_decl: empty configuration document\n";
        return 1;
    }

    const auto& roots = ::logos::sdk::gen::desc_https_fetch_module::configuration_roots;

    std::vector<std::uint8_t> decl_bytes;
    {
        ::logos::sdk::cbor::Writer w(decl_bytes);
        w.map(1);
        w.text("schema");
        w.map(3);
        w.text("root");
        w.text("https_fetch.config.configuration");
        w.text("document");
        w.text(doc);
        w.text("schema_commitment");
        write_schema_commitment(w, roots);
    }

    std::ofstream out(argv[2], std::ios::binary);
    if (!out) {
        std::cerr << "gen_config_decl: cannot write " << argv[2] << "\n";
        return 1;
    }
    out.write(reinterpret_cast<const char*>(decl_bytes.data()), static_cast<std::streamsize>(decl_bytes.size()));
    if (!out) {
        std::cerr << "gen_config_decl: write failed for " << argv[2] << "\n";
        return 1;
    }

    if (argc == 4) {
        // Minimal valid https_fetch.config.configuration (`{}` — all fields optional, safe defaults).
        ::https_fetch::config::Configuration minimal_cfg;
        auto val_bytes = ::logos::sdk::encode(minimal_cfg);
        if (!val_bytes) {
            std::cerr << "gen_config_decl: failed to encode minimal configuration value\n";
            return 1;
        }

        std::vector<std::uint8_t> input_bytes;
        {
            ::logos::sdk::cbor::Writer w(input_bytes);
            w.map(3);
            w.text("value");
            w.bytes(*val_bytes);
            w.text("value_revision");
            w.uint(1u);
            w.text("schema_commitment");
            write_schema_commitment(w, roots);
        }

        std::ofstream hex_out(argv[3], std::ios::binary);
        if (!hex_out) {
            std::cerr << "gen_config_decl: cannot write " << argv[3] << "\n";
            return 1;
        }
        hex_out << to_hex(input_bytes);
        if (!hex_out) {
            std::cerr << "gen_config_decl: write failed for " << argv[3] << "\n";
            return 1;
        }
    }

    return 0;
}
