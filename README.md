# L_AUTH — Multi-Project License & Anti-Tamper Authentication System

Centralized, reusable software licensing and core-logic-gating architecture designed to protect multiple Windows desktop EXEs (C++, C#/.NET, Python, Electron, Go) from a single Cloudflare Workers control plane.

## Architecture Overview

| Component | Path | Stack | Role |
| :--- | :--- | :--- | :--- |
| **Control Plane API** | `server/` | Cloudflare Workers + Hono + D1 + Durable Objects | Per-project Ed25519 keys, atomic seat locking (`max_machines`), 2-step Challenge-Response, X25519+AES-256-GCM encrypted envelopes, Tier-3 server-offloaded compute |
| **Native Client SDK** | `sdk/` | Zero-dependency Windows C++20 (MSVC + CNG + DPAPI + WinHTTP) | Builds `lauth_static.lib` (C/C++ static link) + `lauth.dll` (C-ABI for C#, Python, Electron, Go), fuzzy HWID, DPAPI vault, anti-rollback watermark, PE `.text` self-integrity |
| **Packager CLI** | `cli/` | TypeScript / Node 24 | Keygen, project creation, XOR-obfuscated C/C++ public key header generator, build-time AES-256-GCM gated asset encryptor (`LAUTH1`) |
| **Admin Dashboard** | `dashboard/` | React + Vite + TypeScript (Cloudflare Pages) | Multi-project management, key rotation, batch license generation, revocation, seat unbinding, audit log viewer |

## Security Highlights (v2 Hardened)

- **Per-Project Isolated Keys + Dual Key-Ring Rotation (`kid`):** Each `project_id` owns its own Ed25519 signing keypair and 32-byte AES-256-GCM build-time asset key (versioned `v1.` encrypted at rest in D1 with `MASTER_ENCRYPTION_KEY` + seamless `MASTER_ENCRYPTION_KEY_PREV` rotation). Client SDK accepts primary + optional secondary Ed25519 public key for zero-downtime key rotation.
- **Authenticated 2-Step Challenge-Response + Anti-MITM KEX Signing:** `POST /api/challenge` mints a persisted 60s one-time nonce inside a per-license Durable Object. `POST /api/verify` signs the full X25519 key-exchange transcript (`LAUTH-KEX-V1:<project>:<nonce>:<client_eph_pub>:<server_eph_pub>`) with Ed25519 (`kex_sig`) and seals the response (`token`, `asset_key`, `feature_config`) using **X25519 + HKDF-SHA256 + AES-256-GCM**, defeating active MITM key-substitution.
- **TLS SPKI Pinning:** Client SDK supports pinning the server certificate's SubjectPublicKeyInfo SHA-256 (`tls_spki_sha256_pin`) via WinHTTP + CryptoAPI and refuses plain HTTP downgrades when a pin is set.
- **True Core-Logic Gating:** Critical project data/configs/modules are encrypted at build time (`lauth-cli encrypt-asset`) and decrypted **only in RAM** via `lauth_decrypt_asset()` using the server-delivered `asset_key`. `LAUTH_FLAG_NO_DISK_ASSET_KEY` is enabled by default in `LAUTH_FLAG_DEFAULT` so `asset_key` never touches `vault.dat`.
- **Atomic Seat Binding, Compute Quota & Key-Leak Defense:** `LicenseGate` Durable Object persists rate limits, enforces per-license compute quotas (`COMPUTE_PER_LICENSE_PER_MINUTE`, default `"30"`), deduplicates denied-challenge audit rows (1/hour per `(license_key, reason)`), serializes all activations per `(project_id, license_key)`, triggers configurable cooldowns (`ABUSE_COOLDOWN_SECONDS`, default `"600"`) at `>= 3` distinct IPs on one HWID, logs same-IP duplicate-HWID seat sharing, and keeps `ABUSE_AUTO_SUSPEND_THRESHOLD = "0"` (log/cooldown only) unless explicitly opted in.
- **Live Server-Side Entitlements:** `/api/compute/:action` and `/api/heartbeat` evaluate entitlements directly from D1 `licenses.entitlements_json` (falling back to token claims only if the row is missing), so entitlement downgrades take effect immediately before token expiry.
- **Cryptographic Cloudflare Access Admin Auth:** Admin middleware cryptographically verifies Cloudflare Access RS256 JWTs against the team's JWKS (`cdn-cgi/access/certs`), rejecting spoofed `Cf-Access-*` headers.
- **Fuzzy Windows HWID (No MAC Address):** Combines salted SHA-256 hashes of SMBIOS System UUID + Windows `MachineGuid` + System Disk Serial + CPU signature (3/4 match drift tolerance).
- **Strict DPAPI Vault + Anti-Rollback:** Offline tokens are bound to the Windows user/machine via `CryptProtectData` with HWID-mixed entropy (no silent downgrade in release builds), soft-refresh every 6h (`21600s`) when online, expire hard offline after 12h (`TOKEN_HARD_EXPIRY_SECONDS = "43200"`), and wipe the cached vault immediately on backward clock rollback.
- **Binary Hardening & Fail-Closed Dual `.text` Seal:** Compiled with MSVC CFG (`/GUARD:CF`), 64-bit ASLR (`/DYNAMICBASE /HIGHENTROPYVA`), DEP (`/NXCOMPAT`), stripped debug/PDB paths (`/DEBUG:NONE`), compile-time string encryption (`LAUTH_STR`), background `.text` integrity monitor, default-on kernel anti-debug, optional Authenticode check, and fail-closed post-build disk + memory `.text` hash sealing (`lauth-cli stamp-binary`).

## Known Limits

See [SECURITY.md](SECURITY.md) for the complete list of architectural limits and threat boundaries. Summary:

- **Client-side verification is NOT a security boundary:** All local checks (`lauth_verify`, signature verification, `.text` integrity sealing, anti-debug, local `std::time` expiry/rollback checks, and TLS SPKI pinning) execute on the attacker's machine. A determined patcher who reverse-engineers the binary can bypass local checks; client hardening raises effort only.
- **In-memory asset key exposure (Tier-1/Tier-2):** When using build-time encrypted assets (`LAUTH-ASSET-V1:<project>:<kid>`) decrypted locally via `lauth_decrypt_asset()`, the decrypted `asset_key` and asset plaintext reside in client RAM while in use (`LAUTH_FLAG_NO_DISK_ASSET_KEY` is on by default in `LAUTH_FLAG_DEFAULT`), so an authorized user with memory access can extract them. Rotate asset keys per release.
- **Same-user DPAPI access:** Even with HWID-mixed DPAPI entropy, malicious software running under the exact same Windows user account on the licensed PC can invoke `CryptUnprotectData` if it replicates the project/HWID entropy.
- **Offline bearer token & revocation window tradeoff:** Default `TOKEN_HARD_EXPIRY_SECONDS` is **12 hours (`43200s`)** with a **6-hour (`21600s`)** soft-refresh. A stolen offline token remains valid offline until `exp` (and local clocks are attacker-controlled), while a revoked license or downgraded entitlement stops working immediately on the next online check or `/api/compute` call.
- **Key rotation grace default (`0`):** `KEY_ROTATION_GRACE_SECONDS` defaults to `"0"`, meaning rotating a project signing key immediately invalidates existing tokens on server endpoints (`/api/heartbeat`, `/api/compute`) unless you set a non-zero grace window (e.g., `"86400"`) and embed the rotated key in clients via `secondary_public_key_32` before rotating.
- **Dev secrets:** Rotate `server/.dev.vars` values and provision distinct random secrets via `wrangler secret put` before any deployment; known dev values are rejected with HTTP 500 on admin routes.
- **What IS enforced outside the client:** Only **Tier-3 server-side compute** (`/api/compute/:action`, bound to live D1 entitlements + machine HWID + active key `kid` + per-license quota) and server-side verification/revocation checks execute outside the client's control.

---

## Quick Start (Local Development)

### 1. Install dependencies & run local D1 migrations
```powershell
pnpm install
pnpm --filter @lauth/server db:migrate:local
```

### 2. Start the local Cloudflare Worker (`http://127.0.0.1:8787`)
```powershell
pnpm dev:server
```
*(Local dev secrets live in `server/.dev.vars`, gitignored.)*

### 3. Build the Native Windows C++ SDK (`lauth_static.lib`, `lauth.dll`, `demo_app.exe`)
```powershell
cmd /c sdk\build.bat
sdk\build\sdk_tests.exe
```

### 4. Provision a project, encrypt a gated asset & test `demo_app.exe`
```powershell
# Create project + emit XOR-obfuscated public key header
pnpm cli create-project --server http://127.0.0.1:8787 --admin-key <ADMIN_API_KEY> --id demo_app --name "Demo App" --out-header sdk/build/demo_key.h

# Generate a license key
pnpm cli generate-license --server http://127.0.0.1:8787 --admin-key <ADMIN_API_KEY> --project demo_app --max-machines 1 --days 365 --entitlements pro,export

# Encrypt a gated config/module with the project's active kid + asset_key
pnpm cli encrypt-asset --project demo_app --kid demo_app_k1 --key <ASSET_KEY> --in secret_config.json --out sdk/build/secret.lauth

# Run the native EXE (1st run: online X25519 verify; 2nd run: instant offline DPAPI verify!)
sdk\build\demo_app.exe --server http://127.0.0.1:8787 --project demo_app --pubkey <ED25519_PUBKEY> --key <LICENSE_KEY> --asset sdk\build\secret.lauth --compute
```

### 5. Start the Admin Dashboard (`http://localhost:5173`)
```powershell
pnpm dev:dashboard
```

---

## Production Deployment (Cloudflare)

1. Create D1 database & update `database_id` in `server/wrangler.toml`:
   ```powershell
   pnpm --filter @lauth/server exec wrangler d1 create l_auth_db
   pnpm --filter @lauth/server db:migrate:remote
   ```
2. Set Worker secrets:
   ```powershell
   pnpm --filter @lauth/server exec wrangler secret put MASTER_ENCRYPTION_KEY
   pnpm --filter @lauth/server exec wrangler secret put ADMIN_API_KEY
   ```
3. Deploy Worker:
   ```powershell
   pnpm --filter @lauth/server deploy
   ```
4. Deploy `dashboard/dist` (`pnpm build:dashboard`) to **Cloudflare Pages** and protect the Pages domain behind **Cloudflare Access (Zero Trust)**.

## Multi-EXE Integration Guide

- **C / C++ EXEs (Recommended — Strongest):** Link `sdk/build/lauth_static.lib` statically into your EXE, include `sdk/include/lauth.h` and your project's XOR-masked header generated by `lauth-cli emit-key-header`. Never ship raw plaintext assets; decrypt them in RAM with `lauth_decrypt_asset()` and wipe via `lauth_secure_free()`.
- **C# / .NET EXEs:** Copy `sdk/build/lauth.dll` alongside your EXE and use `sdk/bindings/csharp/LAuthClient.cs`.
- **Python / PyInstaller EXEs:** Bundle `sdk/build/lauth.dll` via `--add-binary` and import `sdk/bindings/python/lauth_client.py`.
- **Electron / Node EXEs:** Load `lauth.dll` via `koffi` / `ffi-napi` using the C exports in `sdk/include/lauth.h`.
