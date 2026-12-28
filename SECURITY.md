# L_AUTH Security Model & Known Design Limits

This document states the hard architectural boundaries of L_AUTH so operators and integrators know what is enforced on the Cloudflare Workers control plane versus what is only deterrence on an untrusted client machine.

## 1. Client-Side Verdicts Are Patchable

Any decision executed inside the client binary — Ed25519 signature verification, local token parsing/emulation, HWID comparison, or local expiry checks — runs under the attacker's control and can be bypassed by patching the EXE or DLL. Treat local verification as a convenience/offline layer; enforce high-value operations on the server via `/api/compute/:action`.

## 2. PE `.text` Seal & Anti-Debug Are Cost-Raisers Only

The build-time PE `.text` integrity seal raises tampering effort but is not a cryptographic proof of binary authenticity: the stamping algorithm is public in `cli/src/index.ts`, so an attacker who patches `.text` can re-stamp the seal slot with the hashes of the patched image. Likewise, anti-debug checks (`NtQueryInformationProcess`, hardware debug registers, PEB flags) can be defeated by kernel debugger-hiding plugins or clearing debug registers.

## 3. DPAPI Watermark Is Not Hardware-Monotonic

Windows DPAPI protects confidentiality/integrity of local files per user/machine, not monotonic state. An attacker who snapshots `vault.dat`, `wm.dat`, and `HKCU\Software\LAuth\<hash>` and later restores them while rolling the OS clock backward can keep an expired or revoked offline token working until the client goes online. Only a live server check prevents rollback; the default 12-hour `TOKEN_HARD_EXPIRY_SECONDS` (`43200`) caps the offline revocation window.

## 4. HWID Is Self-Reported Without Attestation

Hardware identifiers (`smbios`, `machine_guid`, `disk`, `cpu`) are collected and submitted by the client without TPM quote or remote hardware attestation. While the server enforces `>= 3` populated components, requires `>= 2` non-CPU matches, blocks drift laundering, and logs/throttles cross-IP or duplicate-HWID seat sharing, seat enforcement remains deterrence rather than cryptographic proof of a distinct physical machine.

## 5. `asset_key` Exposure in RAM (and Disk if Opted In)

Any code executing under the same Windows user account (or a local debugger/dumper) can read the decrypted `asset_key` and unlocked `LAUTH1` asset plaintext from client RAM while in use, or invoke `CryptUnprotectData` if disk caching is explicitly re-enabled. Keep `LAUTH_FLAG_NO_DISK_ASSET_KEY` enabled (default in `LAUTH_FLAG_DEFAULT`) so `asset_key` never touches `vault.dat`, and rotate the project `asset_key` (with a new `kid`) on every release.

## 6. Optional TLS SPKI Pinning vs. `kex_sig`

TLS SPKI pinning (`tls_spki_sha256_pin`) is optional: when omitted, a local machine with an attacker-installed trusted root CA can intercept HTTPS transport (and observe plaintext request fields such as `license_key` and `hwid`). Even without a pin, the server's Ed25519-signed X25519 key-exchange transcript (`kex_sig`) prevents MITM response tampering, key substitution, and envelope decryption. Configure `tls_spki_sha256_pin` on production builds where feasible.

## 7. Development Secrets Must Be Rotated Before Deploy

Values in `server/.dev.vars` are strictly for local development and must never be committed or reused in production. Before deploying to Cloudflare Workers, generate fresh 32+ byte random secrets via `wrangler secret put MASTER_ENCRYPTION_KEY` and `wrangler secret put ADMIN_API_KEY`, replace `ALLOWED_ORIGINS` in `server/wrangler.toml` with your real dashboard origin, and never set `ALLOW_LOCAL_DEV_IP=true` in production.
