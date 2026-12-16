# ckb-wots-lock

基于 **RFC 8391 WOTS+ (`WOTSP-SHA2_256`)** 与极限剪枝 **One-Off `WOTS+C`（292 B）** 的 Nervos CKB 一次性抗量子 Lock Script 工程。

> **当前状态**：已完成 **M1 ~ M5**——`crates/wots-plus` 已通过 `XMSS/xmss-reference` 官方 KAT 与 `XuJiandong/shrincs-rs` 100 组双向差分互验；`wots-plus-lock`（`66.45 KiB`，**14.6M ~ 18.9M cycles**）与 `wots-c-lock`（`63.11 KiB`，**~10.4M cycles**）均已部署至 `offckb` devnet，并在真实 devnet 节点上跑通 **`WOTS+C` 293 B Partial Sighash 免重签切换 Sponsor 10x 提费上链**（`apps/wots-vault` Tauri v2 桌面钱包 v1 同库集成）。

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

## 里程碑规划

- [x] **M1 — 工程脚手架与 Spec 定稿**：基于 `ckb-script-templates` 初始化 workspace，定义接口骨架与错误码，完成 [`docs/spec.md`](docs/spec.md)。
- [x] **M2 — `wots-plus` 核心库与安全验证测试**：实现完整 RFC 8391 `WOTSP-SHA2_256`、`base_w` + checksum，以及单元测试与“双签伪造”演示测试（含 `XMSS/xmss-reference` 官方 KAT 全字节比对）。
- [x] **M3 — `wots-plus-lock` 链上验证与 Benchmark**：实现 SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446) 与合约验签，完成 `ckb-testtool` 全错误码/32KB 流式边界/输入篡改/多输入同 Group 测试与独立 Python 互验，实测 ELF 体积 **65.77 KiB**、CKB-VM **15.2M ~ 18.7M cycles**。
- [x] **M4 — Devnet 狗粮闭环与桌面端 `One-Off Vault` v1（Tauri v2 + CCC）**：通过 `offckb` 部署至本地 devnet，完成桌面钱包（`Unused → Funded → Burned` 不可逆生命周期锁、Devnet 一键注资、Sweep 扫空、67 链原理透视 Inspect 视图），并在真实 devnet 节点完成全流程 E2E 验证（**15,981,962 cycles**）。
- [x] **M5 — 协议层区块链实战升级（v2：`WOTS+C` + Partial Sighash）**：实现极限剪枝 **One-Off `WOTS+C`（292 B）**（与 `XuJiandong/shrincs-rs` 100 组差分互验全绿）与纯合约层 **Partial Sighash**（免重签提费，无需改动 CKB L1），在 `ckb-testtool` 与 `offckb` devnet 跑通真实 E2E 并产出四档实测 cycles 对比表。
- [ ] **M6 — Pudge Testnet 部署与实弹回归**：将合约部署至 **CKB Pudge Testnet**，完成真实节点上的单输入、多输入同 Group、以及 Partial Sighash 替换手续费重发回归验证。
- [ ] **M7 — 桌面应用打磨（App Refining）**：打磨 `apps/wots-vault` 交互体验、支持 Devnet / Testnet 网络切换、钱包内一键 Partial Sighash **Bump Fee（免重签提费）**，以及 v1（2,144 B）与 v2（292 B）Inspector 对比视图。
- [ ] **M8 — CCC Remote Signing 集成**：实现 `SignerCkbWots*` 适配器并通过 `@ckb-ccc/core` `SignerJsonRpcProviderSession` + `@ckb-ccc/libp2p` 接入远程签名，强制落地禁用 `sign_message`、单签熔断、单 Vault 配对 3 条硬护栏。

## 文档索引

- 完整技术规范：[`docs/spec.md`](docs/spec.md)
- 四层测试与验证方案：[`docs/testing.md`](docs/testing.md)
