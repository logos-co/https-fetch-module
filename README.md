# `https_fetch_module`

**Author:** Logos Core Team  
**SDK:** `logos-sdk-cpp` (100% Qt-free C++20, static PIC OpenSSL)  
**Implemented Interface:** `lcn.storage_fetch` (`h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429'`)

Sandboxed HTTPS/TLS implementation of `lcn.storage_fetch` replacing legacy `logos-package-downloader-module` (`AD-3`, `§2.5`, `BC-C8`, `STORAGE-FETCH §3`).

## Security & Contract Guarantees

1. **Strict `https://` Only:** Rejects `http://`, `file://`, `ftp://`, empty/oversized (>4096 bytes), fragments, userinfo, and control characters. Insecure loopback `http://127.0.0.1` / `http://[::1]` is permitted **only** when startup config explicitly sets `allow_insecure_loopback_for_tests: true` (default `false`).
2. **SSRF Defense (Initial DNS + Every HTTP Redirect Hop):** Resolves hostnames with `getaddrinfo`, refuses ANY target resolving to loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fc00::/7`), unspecified (`0.0.0.0/8`, `::`), CGNAT (`100.64.0.0/10`), multicast, or reserved ranges, and connects directly to the validated `sockaddr` (no DNS-rebinding TOCTOU). Redirects never downgrade `https://` to `http://`.
3. **Immutable Bounded Spooling (`state_dir`):** Fetches stream directly into `<state_dir>/spool/<sha256(locator)>-<number>.spool` (`0400` read-only after atomic rename; on Windows the folder is this user's alone, and the module does not start when it cannot be made so), enforcing `max_object_bytes` (default 1 GiB), `max_spool_bytes` (default 2 GiB), `max_spool_entries` (default 64), and `max_concurrent_fetches` (default 8). Subsequent `read_object` chunks serve deterministically via `pread` from the immutable spool file so remote mutations cannot produce torn reads.

4. **Which servers are trusted:** TLS 1.2 or later, and a certificate for the host or address that was asked for, below a CA of `ca_bundle_path` if that is set. If not, the system's CAs count:
   - **Linux and macOS:** what `SSL_CERT_FILE` and `SSL_CERT_DIR` name, or else the system's list, the first of `kSystemCaFiles` (`src/tls_trust.hpp`) that has a CA. A named place that is not there refuses every server and says so; there is no next one for it. So does a file without a CA, a `SSL_CERT_DIR` alone in which no folder has a CA under its hash (`openssl rehash`), and a system without a list. The CAs are read at each connection, so a renewed list counts at once. On macOS this is the file that comes with the system, not the keychain: a CA that a person or a company has added there is not in it, and one that was withdrawn there counts until an update of the system renews the file.
   - **Windows:** Windows judges the certificate, by the current user's certificates and its rules for strong signatures, and OpenSSL verifies it again below the root that Windows accepted. Both have to accept. So a CA that a company or a person has installed works. Windows may fetch a root of its own list from Microsoft for this; that request does not go through the check of addresses in point 2. It fetches nothing from an address that a certificate names.
   - The certificate has to name the host in an entry for names or addresses (`subjectAltName`). A name in the `CN` alone, as an old CA of a company may issue it, does not count.
   - Revocation is not checked on any system.
5. **OpenSSL reads no configuration file,** neither from `OPENSSL_CONF` nor from the folder built into it.

## Building

```bash
nix build                                            # result/lib/liblogos_https_fetch_module.{so,dylib}
nix build .#checks.x86_64-linux.unit-and-contract-tests   # or your system
```

For x86_64 Windows, on x86_64 Linux: `nix build .#https-fetch-module-windows` builds the module as a DLL and
`.#https-fetch-module-tests-windows` its tests. Copy the tests' directory to a Windows machine and run `run-tests.ps1` there.
`lib.x86_64-linux.windowsFor { windowsPkgs = …; }` gives both with your own MinGW package set, which should be the one
that everything else in the package has. The first build builds the compiler, for more than an hour.

## Recommended `logos-core-nim.permission-profile.v2` (`placement: "sandbox"`)

- **Linux (Landlock ABI >= 4) & macOS:**
  - `net-outbound`: `{ protocols: ["tcp"], scope: "any", tcp_ports: [443] }`
  - `resources`: `{ max_open_files: 256, max_file_size_bytes: 1073741824 }`
- **Windows:** none. There is no sandbox for a module there (`G998`): it runs with the rights of the person.
