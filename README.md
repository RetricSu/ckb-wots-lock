# WOOV · WOTS One-Off Vault

[![CI](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml/badge.svg)](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml)
[Desktop wallet](#desktop-wallet) · [Mobile Guard](#mobile-guard) · [Lock scripts](#ckb-lock-scripts) · [Build from source](#build-from-source)

WOOV is a desktop wallet for trying hash-based one-time signatures on Nervos CKB. Each vault has its own key and signs once. You can pair a phone to review transfers and keep an encrypted backup.

> [!WARNING]
> **CKB Pudge Testnet and local Devnet only.** There is no Mainnet deployment. Never use WOOV for real funds or long-term storage. See the [open security issues](docs/product-security-review.md).

## Desktop wallet

[Download the latest release](https://github.com/RetricSu/ckb-wots-lock/releases/latest) for **macOS on Apple Silicon** (`.dmg`) or **Linux x86_64** (`.deb`, `.AppImage`). The macOS build is ad hoc signed and lacks Apple notarization. See the release notes for first-launch instructions.

![WOOV on Testnet showing a 150 CKB balance and four vaults in Ready, Unused, Pending and Burned states](docs/images/app-home-dark.png)

1. **Create a vault.** Back up each new vault before receiving test CKB.
2. **Send the full balance.** WOOV spends all the vault's live cells in one transfer, with no change back to the vault.
3. **Use a fresh address next time.** Signing removes the active key from this computer, even before confirmation. Never sign again from an old backup or send funds to the spent address.

## Mobile Guard

1. Connect both devices to the same local network. On your computer, open **Settings → Mobile Guard**.
2. Scan the **LAN QR code** with your phone's camera to open Mobile Guard in the browser.
3. Tap **Scan pairing code** on that page. Follow the prompts to verify the encrypted backup and enter the six digits on your computer.

![Mobile Guard in English showing the pairing screen, a transfer review and a six-digit approval code](docs/images/mobile-guard-en.png)

For a transfer, scan the request inside Mobile Guard. Check the recipient, amount and fee before approving. Enter the six digits on your computer. The screenshots use sample data.

Mobile Guard helps prevent accidental repeat signing. It relies on transfer details supplied by the computer, so it cannot protect you from a compromised desktop or replace a hardware wallet. Keep a `.woov` backup outside the browser. See the [Mobile Guard guide](docs/mobile-guard.md) and [LAN security review](docs/lan-guard-security-review.md).

## CKB lock scripts

New vaults use [WOTS+C](contracts/wots-c-lock) with a 292-byte signature in the default `All` mode. The [RFC 8391 WOTS+ implementation](contracts/wots-plus-lock) provides a 2,144-byte baseline. In `Partial` mode, a separate fee payer can raise the fee without another vault signature.

[Specification](docs/spec.md) · [Deployment addresses](deployment/scripts.json) · [Test plan](docs/testing.md) · [Block capacity](docs/block-benchmark-plain.md) · [Benchmarks](docs/capacity-benchmark.md)

## Build from source

Install Rust, Clang/LLVM 16+, Node.js 22, pnpm 10 and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/). Run these commands from the repository root.

```sh
rustup target add riscv64imac-unknown-none-elf
make build
make test

cd apps/wots-vault
pnpm install --frozen-lockfile
pnpm dlx @tauri-apps/cli@2 dev
```

For local Devnet, start `offckb node` in a separate terminal, run `make deploy-devnet` from the repository root and select **Devnet** in WOOV.
