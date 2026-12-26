# WOOV (`ckb-wots-lock`)

[![CI](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml/badge.svg)](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml)

**WOOV** (*WOTS One-Off Vault*) — Post-quantum **one-time Lock Scripts** for Nervos CKB built on **RFC 8391 WOTS+ (`WOTSP-SHA2_256`)** and pruned **One-Off `WOTS+C` (292 B)**, paired with a security-hardened Tauri v2 desktop vault.

> **⚠️ Testnet / Devnet Technical Preview Only — Not for Real Long-Term Assets**
>
> WOOV (`v0.2.3`) is a **Testnet / local Devnet technical preview only**. **Do NOT store real or long-term assets in it.** Mainnet is not deployed (`deployment/scripts.json` `"mainnet": {}`). Open security review items include mutable shared testnet code (`hashType: "type"` code cell locked by a single secp256k1 key, **P0-1**), local key erasure occurring before on-chain script precheck with overloaded `broadcast_completed` status (**P0-2**), and Mobile Guard's non-2FA threat-model limits (**P0-3**). Full evidence: [`docs/product-security-review.md`](docs/product-security-review.md).

> **Status**: **M1–M8 + CI & Cross-Platform Desktop Releases (`v0.2.3`) complete** — v2 `wots-c-lock` (Type ID, `47.37 KiB`) is live on **CKB Pudge Testnet** and verified end-to-end on-chain. **WOOV** ([`apps/wots-vault`](apps/wots-vault)) ships standalone installers with embedded `deployment/scripts.json` fallback, **Argon2id + AES-256-GCM per-vault encrypted keystore with local active-key removal & zeroize on signing**, **WOOV Mobile Guard** (phone-assisted anti-misoperation coordination & encrypted shadow backup via one-way static QR + 6-digit HMAC confirmation codes, AEAD burn tombstones, and fail-closed recovery — *not* a hardware wallet or malware-resistant 2FA), **English (default) / 中文** localization, **Testnet / Devnet switching**, **v2/v1 dual support**, **Vault Self-Paid (`All 0x00`)** + optional **BYO Fee Payer (`Partial 0x01`)** keyless RBF bumps, and a **3-layer post-quantum hash chain inspector**.

## Desktop Wallet Preview (WOOV — WOTS One-Off Vault)

| Vault Assets View (Dark Mode) | Partial Sighash Keyless RBF Bump |
| :---: | :---: |
| ![WOOV Home](docs/images/app-home-dark.png) | ![Partial Sighash Keyless RBF Speed Up](docs/images/app-speedup-rbf.png) |

| 3-Layer Post-Quantum Hash Chain Inspector (Pipeline · Chain Microscope · 4x4 Matrix) |
| :---: |
| ![Post-Quantum Hash Chain Inspector](docs/images/app-principle-microscope.png) |

- **Multi-language UI**: Defaults to **English**, with one-click switching to **中文** in the sidebar footer or Settings.
- **Standalone Out of the Box (`All 0x00`)**: Uses **Vault Self-Paid (`All 0x00`)** sweeps out of the box with no bundled shared hot wallet or exposed test private keys (note: fixed fee rate and local key removal on signing mean a stuck `All` tx cannot be re-signed — preview use only, not "safe for real funds by default"). Choosing **Partial Sighash (`0x01`)** lets you supply your own Secp256k1 fee-payer key in Settings (held in WebView React memory — **P1-2**) for keyless RBF fee bumps.

## Desktop Keystore Security Architecture

WOOV leverages the native Rust Tauri backend so secret keys never rely on plaintext JSON or WebView memory:

1. **Per-Vault Independent Random Keys**: Each one-off vault generates an independent `OsRng` secret seed (`sk_seed`), public seed (`pk_seed`), and randomizer `r` (no static HD root seed that could re-derive spent keys).
2. **Local Active-Keystore Key Removal on Signing**: Upon signing, `sk_seed` is zeroized in RAM, removed from the active entry, and re-saved to `~/.woov/keystore.enc` via atomic write + `fsync` **before** the witness leaves Rust, and a local `burn_record` blocks a second signature from this keystore. This is **not** physical media erasure or per-vault DEK crypto-shredding: the envelope is re-encrypted under the **unchanged** passphrase-derived `enc_key`, so old disk blocks, APFS/Time Machine snapshots, previously exported `.woov` files, and the phone's shadow patch (until BURN sync) can still hold decryptable ciphertext. Chain consensus (`DeadCell`) prevents double-spending the already-spent OutPoint, **but a spent address must never be reused for receiving** (late deposits can neither be safely swept nor protect against double-signing from residual copies). **Open P0-2 caveat**: chain script precheck (`estimateCycles`) currently runs *after* local key erasure and `broadcast_completed` can be set on a still-`pending` tx — only run BURN sync after confirming the transaction is committed on-chain.
3. **Argon2id + AES-256-GCM (`0600`)**: Keys are encrypted at rest with a user passphrase (`~/.woov/keystore.enc`, directory `0700`, file `0600`), with full encrypted `.woov` backup export/import and passphrase rotation.
4. **Rust-Only Key Isolation & Memory Hardening**: Secret seeds are never returned over Tauri IPC to the React frontend; `crates/wots-plus` and `src-tauri` wipe stack key buffers with `zeroize`, and Unix builds disable process core dumps (`RLIMIT_CORE = 0`). (Note: the Partial mode Sponsor secp256k1 key is an exception today — it is entered in and held by WebView React state in memory, **P1-2**.)

### Mobile Guard Threat Model Boundary (P0-3)

**Mobile Guard is an anti-misoperation and encrypted shadow-backup tool — not a hardware wallet, and not a reliable 2FA if the PC is controlled by malware.**

- **What it protects (with honest software on both machines)**: phone-side `approvedVaults` (`lock_args -> approved_digest`) persisted via Web Locks + `localStorage` fail-closed writes can block a user from accidentally signing a second, different transaction on a second computer; paired `BACKUP` confirmation keeps an encrypted shadow copy on the phone before address unlock.
- **Why it cannot defend a compromised PC**: `pairing_secret` is a **symmetric** HMAC key also stored in plaintext on the PC (`~/.woov/device.json`, mode `0600`). Verified static code paths show that on an unlocked PC a caller able to invoke Tauri commands / run JS in the WebView can re-initiate pairing without passphrase or old-phone approval (`begin_pairing` blocks only `needs_handover`, not `paired`), attempt 6-digit `APPROVE` codes without rate limit or lockout (wrong codes fail before key erasure), exploit lost-phone reset inputs that are caller-reported rather than node-verified, and supply QR `destination` / `amount_shannons` fields that the phone displays without recomputing them from `sighash_digest`. Full code evidence and attack-path details: [`docs/product-security-review.md`](docs/product-security-review.md) (P0-3).
- **Unpaired default mode**: `backup_confirmed` is set to `true` automatically on new vaults (`P1-4`), so the phone-backup gate does not apply and keys exist only on this PC unless you export `.woov`. Chain-check quarantine on restored backups also cannot prove an old PC never signed an unbroadcast transaction.
- **Verification boundary**: items above are confirmed by source tracing on `origin/main`; automated bypass scripts were not dynamically executed inside a packaged `.app`, and online brute-force wall-clock throughput was not benchmarked.

## Download & Install Desktop App

Prebuilt desktop bundles for **x86_64 Linux** (`.deb`, `.AppImage`) and **macOS Apple Silicon** (`aarch64` `.dmg`) are published on [**GitHub Releases**](https://github.com/RetricSu/ckb-wots-lock/releases/latest).

> **macOS First-Launch Note (Gatekeeper)**
> Open-source builds are currently ad-hoc signed without paid Apple Developer ID notarization. When launching a `.dmg`-installed app downloaded in a browser, macOS Gatekeeper may warn: *`"WOOV" is damaged and can't be opened. You should move it to the Trash.`*
>
> Drag **`WOOV.app`** into **`/Applications`**, click **Cancel**, and clear the browser quarantine attribute once:
> ```bash
> xattr -cr "/Applications/WOOV.app"
> ```

## Why This Project

- **Foundation of Hash-Based PQC**: WOTS+ is the underlying one-time signature primitive behind XMSS, [`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script) (live on CKB Mainnet), and [`SHRINCS`](https://github.com/XuJiandong/shrincs-lock) (324 B WOTS+C/XMSS on Testnet). It relies strictly on standard SHA-256 with zero elliptic-curve or lattice arithmetic.
- **Natural Fit for CKB Cells & DevRel Education**: Account-model blockchains cannot safely enforce one-time keys at the UTXO layer; CKB Cells are inherently spent once (One-Off). This repo implements RFC 8391 WOTS+ and One-Off WOTS+C in pure **`no_std` / zero-`unsafe` / zero-alloc** Rust as an interactive bridge toward SPHINCS+ and SHRINCS.

## Repository Structure

```text
ckb-wots-lock/
├── crates/
│   ├── wots-plus/            # Pure no_std / 0 unsafe / 0 alloc: RFC 8391 WOTS+ & One-Off WOTS+C (292 B)
│   └── wots-lock-common/     # Pure no_std / 0 unsafe: RFC PR #446 (Proposal) CKB_TX_MESSAGE_ALL, Partial Sighash & error codes
├── contracts/
│   ├── wots-plus-lock/       # v1 CKB Lock Script (RFC 8391 WOTS+, 66.45 KiB)
│   └── wots-c-lock/          # v2 CKB Lock Script (One-Off WOTS+C 292 B, 63.11 KiB / 47.37 KiB no-debug)
├── apps/
│   └── wots-vault/           # Tauri v2 + React + CCC One-Off Vault desktop wallet & hash-chain inspector
├── deployment/               # offckb deployment records (testnet & devnet scripts.json / migrations)
├── scripts/
│   └── verify_rfc446.py      # Independent Python verifier for RFC PR #446 (Proposal) digest & Molecule WitnessArgs
├── tests/                    # ckb-testtool Layer 2/3 integration suite & cycles benchmarks
├── docs/
│   ├── spec.md               # Cryptographic parameters, CKB wire format, security model & roadmap
│   ├── testing.md            # Four-layer testing & differential cross-verification plan
│   └── mobile-guard.md       # WOOV Mobile Guard: phone single-active arbiter & encrypted shadow backup spec
├── Cargo.toml
└── Makefile
```

## Post-Quantum Lock Comparison

| Scheme | Role | Signature Size | CKB-VM Cycles | State Model |
| :--- | :--- | :--- | :--- | :--- |
| **v1 (This Repo): RFC 8391 WOTS+** | Standard Educational Baseline / One-Off | `2,144 B` (Partial `2,145 B`) | **14.6M – 18.9M** (measured, ELF `66.45 KiB`) | Strict One-Off |
| **v2 (This Repo): One-Off WOTS+C** | Pruned Blockchain One-Off Vault | **`292 B`** (Partial `293 B`) | **~10.4M** (pure Safe Rust, ELF `63.11 KiB`) | Strict One-Off |
| **[`SHRINCS`](https://github.com/XuJiandong/shrincs-lock)** | General Wallet (Stateful + Stateless Fallback) | `324 B` / `2,568 B` | **9.5M** (stateful) / **19.4M** (stateless) | Stateful (normal) |
| **[`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script)** | Mainnet Stateless General Wallet | `7,856 B+` | **11M – 150M** | Stateless |

## Pudge Testnet Deployment (`v2 wots-c-lock`, Type ID)

- **Contract Binary**: `48,504 B` (`47.37 KiB`, compiled without `debug-assertions` via [`make deploy-testnet`](Makefile))
- **Type ID `codeHash`**: `0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f` (`hashType: "type"`, see [`deployment/scripts.json`](deployment/scripts.json))
- **Deploy Transaction**: `0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53` (`outPoint.index = 0`)
- **Live Testnet Regressions ([`apps/wots-vault/scripts/e2e-testnet-wots-c.ts`](apps/wots-vault/scripts/e2e-testnet-wots-c.ts))**:
  - **Single-Input `All` (`292 B`)**: `0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8` (`9,793,226 cycles`)
  - **Multi-Input Same Lock Group `All` (`292 B`)**: `0x05233e5bb34ef4e03e7df9beeb240e60b1da093915fb0cad67a210b3af208150` (`9,802,454 cycles`)
  - **Partial Sighash RBF Bump (`293 B`)**: `txA` `0x36e39815...` (2,000 shannons, `11,444,597 cycles`) replaced in the mempool and confirmed via frozen-signature `txB` `0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0` (500,000 shannons, `11,452,227 cycles`)

## Quick Start

### 1. Prerequisites

Ensure Rust, Clang/LLVM (16+), and the CKB RISC-V target are installed:

```bash
rustup target add riscv64imac-unknown-none-elf
```

### 2. Build Contracts & Run Tests

```bash
# Build RISC-V contract binaries (build/release/) and workspace crates
make build

# Run full test suite (wots-plus KAT + SHRINCS differential tests + ckb-testtool + Python RFC PR #446 cross-check)
make test CARGO_ARGS="-- --nocapture"
```

### 3. Devnet Deployment & Desktop App Development

```bash
# 1) Start local offckb Devnet (if not already running)
offckb node

# 2) Build and deploy contracts to local Devnet
make deploy-devnet

# 3) Run the Tauri v2 desktop wallet in dev mode
cd apps/wots-vault
pnpm install
pnpm tauri dev
```

### 4. Build Desktop Releases (`x86_64 Linux` & `macOS ARM64`)

[`deployment/scripts.json`](deployment/scripts.json) is embedded directly into the desktop binary at compile time as a fallback (while `WOTS_DEPLOYMENT_PATH` or a local repo checkout takes precedence), so standalone `.dmg`, `.deb`, and `.AppImage` packages work out of the box against Pudge Testnet.

```bash
# Build & install WOOV.app directly into /Applications (macOS) and launch it
make install-mac

# Build Apple Silicon macOS bundles locally (.app & .dmg)
CI=true pnpm --dir apps/wots-vault tauri build \
  --target aarch64-apple-darwin \
  --bundles app,dmg
```

Cached GitHub Actions workflows handle continuous checks ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) and cross-platform release builds ([`.github/workflows/release-desktop.yml`](.github/workflows/release-desktop.yml), targeting `ubuntu-22.04` `x86_64-unknown-linux-gnu` and `macos-latest` `aarch64-apple-darwin`):

```bash
# Tag and push to trigger cross-platform builds & publish .dmg / .deb / .AppImage assets
git tag -a v0.2.0 -m "v0.2.0" && git push origin v0.2.0
```

## Milestones

- [x] **M1 — Project Scaffolding & Spec**: Workspace initialized from `ckb-script-templates`, error codes & protocol wire format specified in [`docs/spec.md`](docs/spec.md).
- [x] **M2 — `wots-plus` Core & Security Tests**: Full RFC 8391 `WOTSP-SHA2_256` with `base_w` + checksum, unit tests, double-sign forgery proof test, and official `XMSS/xmss-reference` KAT byte-for-byte match.
- [x] **M3 — `wots-plus-lock` On-Chain Verification & Benchmark**: SHA-256 `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal), `ckb-testtool` boundary/tamper/multi-input tests, and independent Python verification (`65.77 KiB` ELF, **15.2M – 18.7M cycles**).
- [x] **M4 — Devnet Dogfooding & Desktop Wallet v1**: `offckb` Devnet deployment and Tauri v2 + CCC One-Off Vault (`Unused → Funded → Burned` lifecycle, Sweep, 67-chain inspector, real Devnet E2E at **15,981,962 cycles**).
- [x] **M5 — Blockchain Pruning Upgrade (v2: `WOTS+C` + Partial Sighash)**: **One-Off `WOTS+C` (292 B)** verified against `XuJiandong/shrincs-rs` (100 differential cases), pure lock-level **Partial Sighash** fee bumping (zero CKB L1 changes), and four-tier cycles comparison.
- [x] **M6 — Pudge Testnet Deployment & Live Regression**: Deployed v2 `wots-c-lock` (Type ID, `47.37 KiB`) to **CKB Pudge Testnet** and verified single-input (`9,793,226 cycles`), multi-input (`9,802,454 cycles`), and keyless Partial Sighash RBF replacement (`txB = 0x8ba362b1...`, `11,452,227 cycles`).
- [x] **M7 — Desktop App Refining, i18n & Security Hardening (`v0.2.2`)**: Rebranded to **WOOV**, Dark/Light UI, Testnet/Devnet & v2/v1 switching, persisted keyless Partial Sighash **Bump Fee**, 3-layer hash-chain walkthrough, **EN (default) / 中文** i18n, removal of bundled shared hot wallet, and **Argon2id + AES-256-GCM** per-vault keystore with local active-key removal on signing (`zeroize` + `.woov` encrypted backup).
- [x] **CI & Cross-Platform Desktop Releases**: Cached GitHub Actions CI (`Swatinem/rust-cache@v2` + `pnpm`) and `x86_64 Linux` (`.deb`/`.AppImage`) + `macOS ARM64` (`.dmg`/`.app`) release pipeline with embedded `scripts.json` fallback and 1024px icons.
- [x] **M8 — WOOV Mobile Guard (`v0.2.3`)**: Phone acts as a zero-passphrase **single-active arbiter + automatic encrypted shadow backup** while desktop WOOV holds the primary keystore. Uses **one-way static QR (PC → Phone) + 6-digit HMAC confirmation codes (Phone → PC)** with 256-bit QR origin HMACs (`authTagHex`), AEAD-authenticated burn tombstones, fail-closed `device.json` reconciliation & `recovery_pending` gating, per-vault `BACKUP` before address unlock when paired (1:1 incremental backup model; `create_new` pre-creates two initial vaults `v2#0` + `v1#0`, and unpaired mode auto-marks `backup_confirmed = true` — see P1-4), `APPROVE` anti-double-sign gating among honest clients (not malware-resistant 2FA), crash-safe frozen-tx `Retry Broadcast` (see P0-2 caveat on `broadcast_completed`), and `.woov` `HANDOVER` on device replacement ([`docs/mobile-guard.md`](docs/mobile-guard.md)). The desktop app embeds a built-in **LAN HTTPS server** that auto-starts on launch and serves the Mobile Guard page directly to the phone via a **LAN entry QR code** (no user self-hosting needed; local self-signed HTTPS preserves secure-context camera, WebCrypto & Web Locks, with optional external HTTPS hosting for remote access). Run `pnpm --dir apps/wots-vault verify:lan` for end-to-end LAN HTTPS browser verification.
- [ ] ~~**CCC Remote Signing (Deprioritized / Likely Dropped)**~~: Superseded in priority by **WOOV Mobile Guard**; exposing an external dApp remote-signing surface conflicts with the strict one-off cold vault model and is likely not going to be built.

## Documentation

- Technical Specification: [`docs/spec.md`](docs/spec.md)
- Four-Layer Testing & Verification Plan: [`docs/testing.md`](docs/testing.md)
- Mobile Guard Architecture & Protocol: [`docs/mobile-guard.md`](docs/mobile-guard.md)
- Block Capacity, Cycles & Mobile Guard Backup Benchmark (实测报告): [`docs/capacity-benchmark.md`](docs/capacity-benchmark.md)
- Plain-Language Block Capacity Summary (人话版链上容量报告): [`docs/block-benchmark-plain.md`](docs/block-benchmark-plain.md)
- Product & Security Design Review (产品与安全设计评审报告): [`docs/product-security-review.md`](docs/product-security-review.md)
