# Clean-Room Specification: `GW_Server.DLL` v1 & NAT-Relay Module (Sich Platform — `sich.gg`)

**Status:** Draft v1.0 (Stage 1, Track 1.2)  
**License of this specification:** CC0 1.0 / Public Domain (intended as an open Clean-Room boundary document)  
**Target implementation license:** MIT or Apache-2.0 (in a separate clean repository)  
**Clean-Room Rule (Two-Team Wall):** This document describes **exclusively external, observable binary ABI and wire-protocol contracts** required for interoperability with official retail Steam (`app 4850`) and GOG (`2.1.0.18`) installations of *Cossacks: Back to War*. It contains **zero** source code, algorithms, or internal identifiers from proprietary or unlicensed repositories. Implementers MUST build from this specification alone without reading any proprietary/unlicensed game source code.

---

## 1. Scope & Non-Goals

### 1.1 Goals
1. Provide a drop-in, 32-bit x86 Windows DLL (`GW_Server.DLL`) implementing the lobby transport ABI expected by the retail game client (`IntExplorer.dll` device `"GW"`).
2. Protect retail players from legacy client-side vulnerabilities via transport encryption (**SChannel TLS 1.2/1.3** with SPKI pinning) and a strict **Layer-7 CommandSet / CML sanitizer** applied before any server payload is returned to the host process.
3. Enable players on official Steam (`app 4850`) and GOG editions behind NAT/CGNAT (without a public IPv4 address or port forwarding) to host and join multiplayer rooms via the `sich.gg` UDP relay.
4. Restrict connections to servers authorized by the platform's Ed25519-signed manifest (`sich.gg`).

### 1.2 Strict Non-Goals (Compliance & DRM Policy)
- **Zero DRM bypass:** The DLL MUST NOT modify, patch, hook, or bypass SteamStub DRM (`csbtw.exe`) or the Steam launcher interface check (`csemu.dll`). Steam copies are always launched via `steam://rungameid/4850`.
- **Zero game asset redistribution:** The DLL and its companion overlay package contain `0` bytes of copyrighted game assets (`.gsc`, `.gp`, `.bmp`, `.exe`, or proprietary DLLs).
- **Zero game-logic tampering:** The DLL MUST NOT alter gameplay simulation, unit statistics, or deterministic lockstep packets (`0xAE`).

---

## 2. External Binary ABI (`GW_Server.DLL`, Win32 x86)

### 2.1 Target Platform & Calling Convention
- Architecture: **Win32 x86** (`i686`, 32-bit PE DLL).
- Calling convention: **`__cdecl`** (MSVC C++ name decoration, as expected by `GetProcAddress` in the host process).
- Runtime dependencies: Win32 system DLLs only (`kernel32.dll`, `ws2_32.dll`, `secur32.dll`, `crypt32.dll`, `bcrypt.dll`, `advapi32.dll`). **No** third-party OpenSSL or Visual C++ Redistributable runtime DLLs (static CRT `/MT` or MinGW static libgcc/libstdc++).

### 2.2 Required Exported Symbols (6 Exports)
The DLL MUST export the following exact MSVC-decorated names (matching retail `gw_server.dll` observed via PE export table inspection):

| Exported Symbol Name | C++ Signature | Semantics |
|---|---|---|
| `?GW_InitAll@@YAHXZ` | `int __cdecl GW_InitAll(void)` | Optional explicit initialization. Returns non-zero (`1`) on success, `0` on failure. **Important:** The host process may call `GW_SendRequest` without calling `GW_InitAll` first, so lazy initialization MUST be supported inside `GW_SendRequest`. |
| `?GW_SendRequest@@YAKPADH@Z` | `unsigned long __cdecl GW_SendRequest(char* data, int size)` | Submits a serialized outbound `CommandSet` buffer (`data`, length `size` bytes). Returns a non-zero opaque request handle (`DWORD`, monotonic handle `>= 1`), or `0` on immediate error. The DLL MUST copy `data` before returning (caller may free/reuse buffer immediately). |
| `?GW_GetRequestResult@@YAKKPAPADPAH@Z` | `unsigned long __cdecl GW_GetRequestResult(unsigned long handle, char** out_data, int* out_size)` | Polls request completion. Return codes: **`128`** = completed and response payload is ready (`*out_data` points to DLL-owned buffer, `*out_size` = byte length); **`0`** (or any value `!= 128` and non-error pending code, e.g. `1`) = still in progress; error code (e.g. `0xFFFFFFFF` or `2`..`127`) = failed/aborted. The buffer `*out_data` MUST remain valid until `GW_CloseRequest(handle)` or `GW_CloseAll()` is called. |
| `?GW_Process@@YAXXZ` | `void __cdecl GW_Process(void)` | Polling hook. **CRITICAL OBSERVED BEHAVIOR:** The retail host application does **not** invoke `GW_Process()` in its main loop. Therefore `GW_Process()` may be a no-op (or lightweight tick), and **all socket connect, TLS handshake, send, receive, and timeout logic MUST execute on an internal background worker thread** managed by the DLL. |
| `?GW_CloseRequest@@YAXK@Z` | `void __cdecl GW_CloseRequest(unsigned long handle)` | Releases resources and response buffer associated with `handle`. Must tolerate invalid or already-closed handles safely (no-op). |
| `?GW_CloseAll@@YAXXZ` | `void __cdecl GW_CloseAll(void)` | Cancels all pending requests, closes TCP/TLS and UDP relay sockets cleanly, joins background worker thread(s), and frees all internal state. Must be idempotent and safe to call from `DLL_PROCESS_DETACH` or host shutdown. |

### 2.3 Request Completion & No-Response Commands
- The lobby protocol includes **fire-and-forget commands** for which the server intentionally sends **no response frame**: `alive`, `stats`, `leave`, `start`, `endgame`, `upfile`, `unsync`, `norate`.
- For fire-and-forget commands, once the frame is flushed to the TCP/TLS socket, the DLL may either mark the handle completed with an empty `CommandSet` (`0x00, 0x00`, 2 bytes) or keep the handle lightweight and reap it after `GW_CloseRequest` / TTL (30 s) so internal tables never leak memory.
- Maximum concurrent in-flight requests: at least 64; handles MUST be matched strictly by the 16-bit wire `num` field because the server may reply out of order.

---

## 3. Configuration & Server Trust Contract

### 3.1 Configuration File (`Internet\ggwdc.ini`)
Located relative to the game's working directory (`bin\Internet\ggwdc.ini` on Steam `4850`; `Internet\ggwdc.ini` on GOG). Line-oriented ASCII/UTF-8 (`CR/LF` or `LF`), `#` comments ignored:

```ini
ggwdserver_addr lobby.sich.gg
ggwdserver_port 34001
ggwdserver_lang 0
ggwdserver_vers 2
```

- `ggwdserver_addr`: DNS hostname or IPv4 address (max 128 chars).
- `ggwdserver_port`: TCP port (`1..65535`, default `34001`; TLS port e.g. `34443` or TLS-over-34001 negotiated by manifest/config).
- `ggwdserver_lang`: `uint8` (`0..255`, default `0`).
- `ggwdserver_vers`: `uint8` (`0..255`, default `2` for *Back to War*).

### 3.2 Anti-Phishing & Signed Endpoint Policy
- The DLL embeds the platform's **Ed25519 public key** (`sich.gg` release signing key) and reads an optional signed server allowlist (`Internet\sich_servers.json` + `.sig`, verified via Windows CNG `BCrypt` or pure-C Ed25519).
- In production builds:
  - Refuse connections to any host not matching the signed allowlist (except `127.0.0.1` / `192.168.64.0/24` when built with `-DSICH_ALLOW_LOCAL_LAB=1` for development).
  - Require **TLS 1.2/1.3** via Windows **SChannel** (`AcquireCredentialsHandleA` / `InitializeSecurityContextA` / `EncryptMessage` / `DecryptMessage`) with certificate chain validation + **SPKI SHA-256 pin verification** (at least 2 pins: active leaf/intermediate + backup pin).
  - Fallback to plaintext TCP is **disabled by default** in production builds.

### 3.3 Companion Text Configs (Pure White Overlay v0)
Official Steam `4850` already ships `bin\ALL.GSC` with lobby UI sprites (`INTERNET\PIX\*.GP`, backgrounds) and only lacks ~3 KB of text files in `bin\Internet\`:
- `ggwdc.ini`, `gscchat.ini`
- `cash\login.cmd` (replaces the 52-byte `LogDisabled.cml` stub), `cash\home.cmd`, `cash\home1.cmd`, `cash\rooms.cmd`, `cash\t100.cmd`, `cash\join_pl.cmd`, `cash\pl_info.cmd`, `cash\cancel.cml`, `cash\unlock.cml`.
- **Single-use auth token:** The launcher may write a short-lived one-time session token into `Internet\cash\sich_token.dat` (0600 / deleted on read), which `GW_Server.DLL` injects into the login exchange over TLS — so the player's account password never enters the legacy game UI.
- **Overlay protocol hash (`SICH_PROTO`):** The launcher writes the signed manifest's `protocol_hash` (`sha256:<64-lowercase-hex>`) into `Internet\cash\sich_proto.dat` (persistent, NOT deleted on read). On `go try_enter`, `GW_Server.DLL` validates the strict `sha256:<64hex>` format and injects `SICH_PROTO=sha256:...` alongside `SICH_RELAY=1` so the lobby can detect outdated mandatory overlays/maps and prompt an update before matchmaking.

---

## 4. Wire Protocol Specification (TCP/TLS Lobby)

### 4.1 Frame Format (Little-Endian)
Each message on the persistent TCP/TLS stream is framed as:

```
Offset  Size  Type    Field   Description
0       2     uint16  num     Request sequence ID (1..65535, echoed in reply)
2       1     uint8   lang    Client language ID (from ggwdserver_lang)
3       1     uint8   ver     Game version ID (from ggwdserver_vers, 2 = BtW)
4       4     uint32  size    Total frame size in bytes = 12 + compressed_len
8       4     uint32  len     Uncompressed CommandSet size in bytes
12      var   bytes   zlib    RFC 1950 zlib stream, exact length = size - 12
```

**Hard Defensive Limits (Client-Side):**
- Reject and close connection if `size < 12` or `size > 262144` (256 KiB).
- Reject and close connection if `len > 524288` (512 KiB) **before** decompression.
- Streaming zlib inflate MUST enforce a hard output ceiling of `524288` bytes (anti-zlib-bomb) and verify actual decompressed length equals `len`.

### 4.2 `CommandSet` Binary Format (Uncompressed Payload)
Both the `data` passed to `GW_SendRequest` and `*out_data` returned by `GW_GetRequestResult` use this exact binary layout (little-endian):

```
uint16  ncmds                    (0..64 enforced on inbound)
repeat ncmds:
    uint8   name_len             (1..15)
    bytes   name[name_len]       (ASCII command name, no NUL required)
    uint16  nargs                (0..4096 enforced on inbound)
    repeat nargs:
        uint32  arg_len          (0..65536 enforced on inbound)
        bytes   arg[arg_len]     (binary-safe payload)
```

Every offset and length MUST be bounds-checked against total buffer size using overflow-safe arithmetic (`size_t`) before allocating or reading.

---

## 5. Mandatory Layer-7 Security Sanitizer (Pre-`IntExplorer.dll`)

Because the unmodified retail `IntExplorer.dll` trusts server responses implicitly and executes dangerous local directives, `GW_Server.DLL` MUST parse, validate, and re-serialize **every inbound `CommandSet`** before exposing it via `GW_GetRequestResult`:

### 5.1 Command Allowlist
Only the following inbound command names are permitted (all others are **dropped** and logged locally):
- `LW_show`, `LW_gvar`, `LW_key`, `LW_tbl`, `LW_dtbl`, `LW_echo`, `LW_cfile` *(restricted)*, `LW_time` *(restricted)*, `LW_file` *(restricted)*.

### 5.2 Hard Deny List (MUST NEVER Reach Host Process)
- **`LW_proc`** (arbitrary function-pointer call RCE) — **HARD BLOCK**.
- **`LW_abort`** (remote `ExitProcess`) — **HARD BLOCK**.
- **`LW_xcfile`**, **`LW_compose`** (arbitrary file write/delete) — **HARD BLOCK**.
- **`LW_bonus`**, **`LW_message`**, **`LW_mpt`** (fixed stack buffer overflow primitives) — **HARD BLOCK** (or strict length cap `< 30` / `< 512` / `< 60` if ever needed; default: block).

### 5.3 Argument & Embedded CML Directive Sanitization
1. **`LW_time`:** Allow ONLY `open:https://...` where the host is in the strict allowlist (`sich.gg`, `*.sich.gg`, `cossacks.wiki`, `store.steampowered.com`, `www.gog.com`). Block all `file:`, UNC `\\...`, local `.exe`/`.bat`/`.cmd`/`.ps1`, and non-HTTPS schemes.
2. **`LW_file` / `LW_cfile`:** Filename MUST match `^[A-Za-z0-9_.-]{1,64}$`, MUST NOT contain `..`, `/`, `\`, `:`, or NUL, and extension MUST be in `{.cml, .dcml, .txt, .dat}` (never `.dll`, `.exe`, `.bat`, `.scr`).
3. **`LW_tbl`:** Validate row count `0 <= Nne <= 512`, verify exact cell count matches remaining arguments, and strip control bytes `< 0x20` (except allowed color/icon marker `\x7F` followed by 4 hex digits).
4. **`LW_show` (CML markup body):**
   - Scan every `#exec(...)` directive (case-insensitive, including nested/escaped variants) and apply the **exact same command allowlist / deny list** (§5.1–§5.2) to every command inside `#exec(...)`.
   - Reject or strip any `#exec(...)` containing `LW_proc`, `LW_abort`, `LW_xcfile`, `LW_compose`, path traversal `..`, or unapproved `LW_time open:` targets.
   - Enforce maximum single-argument length (64 KiB) to prevent stack overflows in legacy UI parsers.

---

## 6. NAT-Relay Extension (`WS2_32` Compatibility for Steam / GOG)

### 6.1 Problem Statement
- Retail Steam `4850` and GOG `dmcr.exe` bind their P2P gameplay socket to `UDP INADDR_ANY:34000` via **`WS2_32.dll`** and place their local LAN IPv4 address into the host entry (`peer[0]`) of `SERVER_LIST`.
- Players behind NAT/CGNAT without UDP 34000 port forwarding cannot accept incoming `TRY_CONNECT` packets directly.

### 6.2 Capability Negotiation & Relay Wire Contract
1. **Capability flag:** On login (`go try_enter` or dedicated header/extension), `GW_Server.DLL` advertises `SICH_RELAY=1` to the lobby server (eliminating the legacy workaround of a separate TCP port `34002`).
2. **Lobby-to-client variables:** When creating a room (`CGAME`), the lobby sets `%RELAY_IP` (IPv4 dotted literal of the `sich.gg` EU relay, validated against the signed allowlist) and `%RELAY_TOKEN` (short-lived HMAC/nonce bound to room + profile).
3. **Relay control datagrams (from the game's UDP 34000 socket):**
   - Magic prefix: 12 bytes `0xFF * 12` (distinguishable from gameplay frames which start with `'GSCp'` = `0x47534370`).
   - **`HELLO` (host → `relay:34000`, every 3 s while in room/match):** type `0x21`, `is_host = 1`, room/nick/token payload. Establishes and keeps alive the host's NAT UDP pinhole to the relay.
   - **`PUNCH` (guest/host → `relay:34100..34105`):** type `0x20`, opens NAT pinholes to assigned relay slot ports so symmetric/port-restricted NATs accept relayed peer traffic.
4. **Clean-Room Implementation Constraints (Gate G1 / AV Hygiene):**
   - Prefer minimal, transparent, open-source socket mediation without obfuscation, packers, or stealth injection.
   - Must pass reproducible **GitHub Actions** build, **VirusTotal** scan, and **SignPath Foundation** code signing before public distribution.
   - Must work cleanly on **native Windows 10/11 (x64/WoW64)**, **Wine / Proton (Linux / Steam Deck)**, and **CrossOver (macOS)**.

---

## 7. Verification & Acceptance Criteria

Every release of `GW_Server.DLL` MUST pass automated CI tests before signing:
1. **ABI Export Test:** PE export table contains the exact 6 MSVC-decorated symbols from §2.2; `dumpbin /imports` confirms only standard Windows system DLLs.
2. **Framing & Concurrency Test:** Out-of-order responses matched by `num`; 50 concurrent requests without deadlock; fire-and-forget commands (`stats`, `alive`, `leave`) do not leak handles; zero calls to `GW_Process()` required.
3. **Security Negative Suite (100% pass required):**
   - `size < 12`, `size > 256 KiB`, `len > 512 KiB`, 1 GiB zlib bomb → connection dropped, RSS < 16 MiB.
   - Truncated `CommandSet`, integer overflow `nargs`/`arg_len` → rejected safely.
   - Inbound `LW_proc`, `LW_abort`, `LW_xcfile`, `LW_compose`, `#exec(LW_proc&...)`, `LW_time&0&open:calc.exe`, `LW_cfile&..\..\evil.dll` → blocked/stripped before returning to caller.
   - Wrong TLS SPKI pin or untrusted host → connection refused.
4. **Live End-to-End Integration Test:** Official Steam `app 4850` (launched via `steam://rungameid/4850`) + GOG `2.1.0.18` connect to `sich.gg` lab cluster, host & join behind NAT via relay, complete a multi-minute `Random Map` match with `GRES check: confirmed`, and exit cleanly.
