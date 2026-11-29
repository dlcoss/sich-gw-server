# Code Signing Policy (`sich-gw-server`)

## Purpose & Attribution
This project applies for and intends to use free open-source code signing provided by [SignPath.io](https://signpath.io/), with certificates issued by the [SignPath Foundation](https://signpath.org/).

## Project Governance & Roles
- **Authors / Committers:** Project maintainers of `dlcoss/sich-gw-server` (`@dlcoss`).
- **Reviewers & Approvers:** `@dlcoss` (manual approval required for every production release signing request in SignPath).
- **Signing Scope:** Exclusively clean-room MIT-licensed `GW_Server.dll` (Win32 x86) binaries compiled directly from this repository on standard GitHub-hosted runners (`windows-latest`, MSVC x86 `/MT`) from tagged releases (`refs/tags/v*`). No third-party or closed-source binaries are ever signed.

## Privacy Policy
`GW_Server.dll` does not collect, store, or transmit personal data, analytics, or telemetry. Network connections are strictly limited to the user-initiated game lobby transport (`lobby.sich.gg:34443` over TLS with SPKI pinning and Ed25519 allowlist verification) and NAT-relay UDP packets (`sich.gg` relay) when joining or hosting an online match. Single-use auth tokens (`Internet\cash\sich_token.dat`) are deleted immediately upon read and wiped from memory via `SecureZeroMemory`.
