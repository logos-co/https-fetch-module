# `https_fetch_module`

**Author:** Logos Core Team  
**SDK:** `logos-sdk-cpp v0.1.4` (100% Qt-free C++20, static PIC OpenSSL)  
**Implemented Interface:** `lcn.storage_fetch` (`h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429'`)

Sandboxed HTTPS/TLS implementation of `lcn.storage_fetch` replacing legacy `logos-package-downloader-module` (`AD-3`, `§2.5`, `BC-C8`, `STORAGE-FETCH §3`).

## Security & Contract Guarantees

1. **Strict `https://` Only:** Rejects `http://`, `file://`, `ftp://`, empty/oversized (>4096 bytes), fragments, userinfo, and control characters. Insecure loopback `http://127.0.0.1` / `http://[::1]` is permitted **only** when startup config explicitly sets `allow_insecure_loopback_for_tests: true` (default `false`).
2. **SSRF Defense (Initial DNS + Every HTTP Redirect Hop):** Resolves hostnames with `getaddrinfo`, refuses ANY target resolving to loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fc00::/7`), unspecified (`0.0.0.0/8`, `::`), CGNAT (`100.64.0.0/10`), multicast, or reserved ranges, and connects directly to the validated `sockaddr` (no DNS-rebinding TOCTOU). Redirects never downgrade `https://` to `http://`.
3. **Immutable Bounded Spooling (`state_dir`):** Fetches stream directly into `<state_dir>/spool/<sha256(locator)>.spool` (`0400` read-only after atomic rename), enforcing `max_object_bytes` (default 1 GiB), `max_spool_bytes` (default 2 GiB), `max_spool_entries` (default 64), and `max_concurrent_fetches` (default 8). Subsequent `read_object` chunks serve deterministically via `pread` from the immutable spool file so remote mutations cannot produce torn reads.

## Recommended `logos-core-nim.permission-profile.v2` (`placement: "sandbox"`)

- **Linux (Landlock ABI >= 4) & macOS:**
  - `net-outbound`: `{ protocols: ["tcp"], scope: "any", tcp_ports: [443] }`
  - `resources`: `{ max_open_files: 256, max_file_size_bytes: 1073741824 }`
- **Windows:**
  - `net-outbound`: `{ scope: "any" }`
  - `resources`: `{ max_memory_bytes: 268435456 }`
