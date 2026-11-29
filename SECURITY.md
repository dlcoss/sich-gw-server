# Security Policy & Threat Model (`GW_Server.DLL`)

## Scope
This library sits between an untrusted network (or potentially compromised lobby relay) and the legacy 2002 retail game host (`IntExplorer.dll` / `dmcr.exe`), which implicitly trusts server `CommandSet` payloads.

## Mitigated Threats
1. **MITM / Rogue Server RCE:** Mitigated by SChannel TLS 1.2/1.3, certificate chain validation, SPKI SHA-256 pinning, and Ed25519-signed endpoint allowlists (`sich_servers.json.sig` with `seq` and `expires_at`).
2. **Legacy Client RCE Primitives (`LW_proc`, `LW_abort`, `LW_xcfile`, `LW_compose`, `LW_time open:`, `LW_cfile` traversal):** Blocked by `sich_sanitize_inbound_cmdset()` before any payload leaves `GW_GetRequestResult()`.
3. **Zlib Bombs & Integer Overflows:** Hard frame caps (`size <= 256 KiB`, `len <= 512 KiB`) checked prior to inflate, streaming inflate cap (`512 KiB`), and `size_t` overflow-safe bounds checks in `CommandSet` parsing.
4. **Credential Leakage:** Supports single-use token injection from `Internet\cash\sich_token.dat` (deleted immediately on read and wiped with `SecureZeroMemory`) over TLS.

## VirusTotal Verification
- **Artifact:** MSVC Win32 x86 Release `GW_Server.dll` (`186,880` bytes, `/MT`, 5 standard Win32 system DLL imports, zero packers)
- **SHA-256:** `c7d705d43bfb185c93e16095774cf9f3d27f9c19b9276cb4566e3231656bfcd1`
- **Result:** `2/68`, **Microsoft Defender: `Undetected`** (0 sandbox detections)
- **Permalink:** https://www.virustotal.com/gui/file/c7d705d43bfb185c93e16095774cf9f3d27f9c19b9276cb4566e3231656bfcd1

## Gate G1 Compliance Checklist
- [x] Zero packers/obfuscators
- [x] Reproducible GitHub Actions CI builds (MinGW i686 & MSVC x86)
- [x] VirusTotal release scan report attached (`2/68`, Microsoft Defender `Undetected`)
- [ ] SignPath Foundation open-source code signing enrollment
