# ckb-wots-lock

[![CI](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml/badge.svg)](https://github.com/RetricSu/ckb-wots-lock/actions/workflows/ci.yml)

基于 **RFC 8391 WOTS+ (`WOTSP-SHA2_256`)** 与极限剪枝 **One-Off `WOTS+C`（292 B）** 的 Nervos CKB 一次性抗量子 Lock Script 工程。

> **当前状态**：已完成 **M1 ~ M7 + CI/桌面端 Release 打包**——v2 `wots-c-lock`（Type ID，`47.37 KiB`）已部署至 CKB Pudge Testnet 并完成实弹回归；[`apps/wots-vault`](apps/wots-vault) 桌面端支持独立离线配置（内置 `deployment/scripts.json` fallback）、**Testnet / Devnet 一键切换**、**v2/v1 双版本支持**、**Partial Sighash 免重签一键 Bump Fee**、**三层抗量子哈希链原理透视**，以及带缓存的 **x86_64 Linux (`deb`/`AppImage`) & macOS ARM64 (`dmg`/`app`)** Release 自动化构建。**M8（CCC Remote Signing）暂缓延后**。

## 桌面钱包界面预览（WOTS One-Off Vault）

| 一次性保险库资产视图（Dark Mode） | Partial Sighash 免重签加速（RBF） |
| :---: | :---: |
| ![WOTS One-Off Vault 主界面](docs/images/app-home-dark.png) | ![Partial Sighash 免重签 RBF 加速弹窗](docs/images/app-speedup-rbf.png) |

| 抗量子哈希链三层原理透视（实签链步数追踪 + 单链放大镜） |
| :---: |
| ![抗量子哈希链三层原理透视](docs/images/app-principle-microscope.png) |

## 为什么做这个项目

- **抗量子签名基石**：WOTS+ 是 XMSS、[`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script)（主网已部署）与 [`SHRINCS`](https://github.com/XuJiandong/shrincs-lock)（测试网已部署的 324 B WOTS+C/XMSS 方案）的底层一次性签名原语，仅依赖标准哈希函数（SHA-256），没有任何椭圆曲线或格密码大数依赖。
- **契合 CKB Cell 模型 & DevRel 阶梯教材**：账户模型链无法直接使用一次性签名；而 CKB 的 Cell 天生只能被消费一次（One-Off）。本项目用零 `unsafe`、零堆分配的纯 Rust 讲透标准 RFC 8391 WOTS+，并作为理解 SPHINCS+ 与 SHRINCS（WOTS+C）的桥梁。

## 工程结构

```text
ckb-wots-lock/
├── crates/
│   ├── wots-plus/            # 纯 no_std / 0 unsafe / 0 alloc：RFC 8391 WOTS+ 与 One-Off WOTS+C (292 B)
│   └── wots-lock-common/     # 纯 no_std / 0 unsafe：RFC 446 CKB_TX_MESSAGE_ALL、Partial Sighash 与错误码
├── contracts/
│   ├── wots-plus-lock/       # v1 CKB Lock Script（RFC 8391 WOTS+，66.45 KiB）
│   └── wots-c-lock/          # v2 CKB Lock Script（One-Off WOTS+C 292 B，63.11 KiB）
├── apps/
│   └── wots-vault/           # Tauri v2 + React + CCC One-Off Vault 桌面钱包与哈希链原理透视
├── deployment/               # offckb 部署记录（devnet scripts.json / migrations）
├── scripts/
│   └── verify_rfc446.py      # 独立 Python RFC 446 摘要与 Molecule WitnessArgs 交叉验算脚本
├── tests/                    # ckb-testtool Layer 2/3 集成测试与 cycles 基准测试
├── docs/
│   ├── spec.md               # 密码学参数、CKB 协议格式、安全模型与演进规范
│   └── testing.md            # 四层测试与外部交叉验证方案
├── Cargo.toml
└── Makefile
```

## 四档抗量子方案对比定位

| 方案 | 定位 | 签名大小 | CKB-VM Cycles | 状态需求 |
| :--- | :--- | :--- | :--- | :--- |
| **本仓库 v1：RFC 8391 WOTS+** | 标准教学基线 / One-Off | `2,144 B`（Partial `2,145 B`） | **14.6M ~ 18.9M**（实测，ELF `66.45 KiB`） | 严格一次性 |
| **本仓库 v2：One-Off WOTS+C** | 区块链极致剪枝 One-Off | **`292 B`**（Partial `293 B`） | **~10.4M**（纯 Safe Rust 实测，ELF `63.11 KiB`） | 严格一次性 |
| **[`SHRINCS`](https://github.com/XuJiandong/shrincs-lock)** | 通用钱包（有状态 + 无状态灾备） | `324 B` / `2,568 B` | **9.5M**（有状态）/ **19.4M**（无状态） | 日常有状态 |
| **[`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script)** | 主网通用无状态钱包 | `7,856 B+` | **11M ~ 150M** | 无状态 |

## Pudge Testnet 部署记录（v2 `wots-c-lock`, Type ID）

- **合约二进制**：`48,504 B`（`47.37 KiB`，关闭 `debug-assertions` 编译，[`make deploy-testnet`](Makefile)）
- **Type ID `codeHash`**：`0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f`（`hashType: "type"`，见 [`deployment/scripts.json`](deployment/scripts.json)）
- **部署交易**：`0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53`（`outPoint.index = 0`）
- **实弹回归（[`apps/wots-vault/scripts/e2e-testnet-wots-c.ts`](apps/wots-vault/scripts/e2e-testnet-wots-c.ts)）**：
  - **单输入 `All`（292 B）**：`0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8`（`9,793,226 cycles`）
  - **多输入同 Group `All`（292 B）**：`0x05233e5bb34ef4e03e7df9beeb240e60b1da093915fb0cad67a210b3af208150`（`9,802,454 cycles`）
  - **Partial Sighash Bump Fee（293 B）**：`txA` `0x36e39815...`（2,000 shannons，`11,444,597 cycles`）在内存池被冻结合约签名的 `txB` `0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0`（500,000 shannons，`11,452,227 cycles`）RBF 替换并上链确认

## 快速开始

### 1. 环境准备

确保已安装 Rust、Clang（LLVM）以及 CKB RISC-V 编译目标：

```bash
rustup target add riscv64imac-unknown-none-elf
```

### 2. 编译合约与测试

```bash
# 编译 RISC-V 合约二进制 (build/release/wots-plus-lock) 与 workspace crate
make build

# 运行全量测试（wots-plus 单测/KAT + ckb-testtool 集成测试 + Python RFC 446 互验）
make test CARGO_ARGS="-- --nocapture"
```

### 3. Devnet 部署与启动桌面钱包（Dogfooding）

```bash
# 1) 启动 offckb 本地 devnet（若尚未启动）
offckb node

# 2) 构建并部署 wots-plus-lock（Type ID）到 devnet
make deploy-devnet

# 3) 启动 Tauri v2 One-Off Vault 桌面钱包
cd apps/wots-vault
pnpm install
pnpm tauri dev
```

### 4. 桌面端 Release 构建（x86_64 Linux & macOS ARM64）

`apps/wots-vault` 在编译期已将 [`deployment/scripts.json`](deployment/scripts.json) 作为 fallback 内嵌进二进制（同时保留 `WOTS_DEPLOYMENT_PATH` / 本地仓库覆盖优先），因此打包后的独立安装包（`.dmg` / `.deb` / `.AppImage`）无需额外配置即可直连 Pudge Testnet。

```bash
# 本地构建 macOS Apple Silicon (.app & .dmg)
CI=true pnpm --dir apps/wots-vault tauri build \
  --target aarch64-apple-darwin \
  --bundles app,dmg
```

仓库已配置带缓存的 GitHub Actions CI（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）与跨平台桌面端 Release 构建流（[`.github/workflows/release-desktop.yml`](.github/workflows/release-desktop.yml)，初期覆盖 `ubuntu-22.04` `x86_64-unknown-linux-gnu` 与 `macos-latest` `aarch64-apple-darwin`）：

```bash
# 打 tag 自动触发跨平台桌面端 Release 并上传 .dmg / .deb / .AppImage
git tag v0.1.0 && git push --tags
```

## 里程碑规划

- [x] **M1 — 工程脚手架与 Spec 定稿**：基于 `ckb-script-templates` 初始化 workspace，定义接口骨架与错误码，完成 [`docs/spec.md`](docs/spec.md)。
- [x] **M2 — `wots-plus` 核心库与安全验证测试**：实现完整 RFC 8391 `WOTSP-SHA2_256`、`base_w` + checksum，以及单元测试与“双签伪造”演示测试（含 `XMSS/xmss-reference` 官方 KAT 全字节比对）。
- [x] **M3 — `wots-plus-lock` 链上验证与 Benchmark**：实现 SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446) 与合约验签，完成 `ckb-testtool` 全错误码/32KB 流式边界/输入篡改/多输入同 Group 测试与独立 Python 互验，实测 ELF 体积 **65.77 KiB**、CKB-VM **15.2M ~ 18.7M cycles**。
- [x] **M4 — Devnet 狗粮闭环与桌面端 `One-Off Vault` v1（Tauri v2 + CCC）**：通过 `offckb` 部署至本地 devnet，完成桌面钱包（`Unused → Funded → Burned` 不可逆生命周期锁、Devnet 一键注资、Sweep 扫空、67 链原理透视 Inspect 视图），并在真实 devnet 节点完成全流程 E2E 验证（**15,981,962 cycles**）。
- [x] **M5 — 协议层区块链实战升级（v2：`WOTS+C` + Partial Sighash）**：实现极限剪枝 **One-Off `WOTS+C`（292 B）**（与 `XuJiandong/shrincs-rs` 100 组差分互验全绿）与纯合约层 **Partial Sighash**（免重签提费，无需改动 CKB L1），在 `ckb-testtool` 与 `offckb` devnet 跑通真实 E2E 并产出四档实测 cycles 对比表。
- [x] **M6 — Pudge Testnet 部署与实弹回归**：将主力合约 v2 `wots-c-lock`（Type ID，`47.37 KiB`）部署至 **CKB Pudge Testnet**，完成真实节点上的单输入（`9,793,226 cycles`）、多输入同 Group（`9,802,454 cycles`）以及 Partial Sighash 替换手续费 RBF 重发（`txB = 0x8ba362b1...`，`11,452,227 cycles`）实弹回归验证（供后续 `apps/wots-vault` 对接）。
- [x] **M7 — 桌面应用打磨（App Refining）**：完成 `apps/wots-vault` 精修（OneKey 风格暗色/浅色 UI、Pudge Testnet / Devnet 与 v2/v1 双版本切换、已持久化冻结签名的钱包内一键 Partial Sighash **Bump Fee**，以及三层 **WOTS+ vs WOTS+C 哈希链透明透视**）。
- [x] **CI 与桌面端跨平台 Release 打包**：配置带缓存（`Swatinem/rust-cache@v2` + `pnpm`）的 GitHub Actions CI 与 **x86_64 Linux (`deb`/`AppImage`) + macOS ARM64 (`dmg`/`app`)** 发布流；内置 `deployment/scripts.json` fallback 与 1024px 应用图标。
- [ ] **M8 — CCC Remote Signing 集成（延后）**：后续迭代实现 `SignerCkbWots*` 适配器并通过 `@ckb-ccc/core` `SignerJsonRpcProviderSession` + `@ckb-ccc/libp2p` 接入远程签名，强制落地禁用 `sign_message`、单签熔断、单 Vault 配对 3 条硬护栏。

## 文档索引

- 完整技术规范：[`docs/spec.md`](docs/spec.md)
- 四层测试与验证方案：[`docs/testing.md`](docs/testing.md)
