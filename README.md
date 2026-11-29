# Sich Clean-Room `GW_Server.DLL` v1 (`sich.gg`)

Clean-room, MIT-licensed 32-bit x86 Windows implementation of the `GW_Server.DLL` lobby transport ABI and NAT-relay extension for **Sich (`sich.gg`)**, built strictly against the open external contract in [docs/GW_SERVER_CLEAN_SPEC.md](docs/GW_SERVER_CLEAN_SPEC.md).

## Clean-Room & Legal Guarantees
- **Two-Team Wall:** Written from scratch in standard C11 using only the external binary ABI and wire framing spec. Zero source code or assets from proprietary or unlicensed repositories.
- **Zero DRM Bypass:** Never modifies `csbtw.exe` or `csemu.dll`. Retail Steam (`app 4850`) copies always launch via `steam://rungameid/4850`.
- **Zero External DLL Dependencies:** Links only Win32 system DLLs (`kernel32.dll`, `ws2_32.dll`, `secur32.dll`, `crypt32.dll`, `bcrypt.dll`, `advapi32.dll`).

## Security Features (vs. Legacy 2002 DLL)
1. **Background I/O Worker Thread:** Event-driven (`WSAWaitForMultipleEvents`); zero dependency on `GW_Process()`. Supports >= 64 (256 slots) out-of-order concurrent requests matched by wire `num`, and automatic fire-and-forget cleanup.
2. **SChannel TLS 1.2/1.3 + SPKI Pinning:** Validates SSL certificate chains via `Crypt32` and enforces SHA-256 `SubjectPublicKeyInfo` pin matching via `BCrypt`. Plaintext TCP is disabled in production builds.
3. **Ed25519 Signed Allowlist:** Verifies `Internet\sich_servers.json` + `.sig` against embedded release public key (`seq` anti-rollback + `expires_at` UTC check). Refuses unauthorized lobby hosts and relay IPs.
4. **Anti-Zlib-Bomb Streaming Inflate:** Rejects `size < 12`, `size > 256 KiB`, `len > 512 KiB` before inflating, and enforces a 512 KiB hard ceiling during inflate.
5. **Mandatory L7 Sanitizer:** Rebuilds every inbound `CommandSet` before exposing it to `IntExplorer.dll`:
   - Hard-blocks `LW_proc`, `LW_abort`, `LW_xcfile`, `LW_compose`, `LW_bonus`, `LW_message`, `LW_mpt`.
   - Enforces strict allowlist (`LW_show`, `LW_gvar`, `LW_key`, `LW_tbl`, `LW_dtbl`, `LW_echo`, restricted `LW_cfile`/`LW_file`/`LW_time`).
   - Recursively inspects `#exec(...)` (case-insensitive & `\XX` hex-unescaped) and `{...}` actions in `LW_show`.
6. **NAT-Relay Module (`WS2_32`):** Advertises `SICH_RELAY=1`, consumes one-time auth token `Internet\cash\sich_token.dat` on login, emits `HELLO (0x21)` / `PUNCH (0x20)` from game `UDP:34000`, and routes host peer traffic through `sich.gg` relay behind CGNAT.

## Build & Test
```bash
# Host core unit tests + MinGW x86 DLL builds
make host-tests
make all

# Full automated suite (PE ABI check, core unit tests, Wine Win32 integration & security negative suite)
python3 tests/run_tests.py
```
