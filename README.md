# ckb-wots-lock

基于 **RFC 8391 WOTS+ (`WOTSP-SHA2_256`)** 的 Nervos CKB 一次性抗量子 Lock Script（Rust 原型工程）。

> **当前状态**：已完成 Workspace 脚手架搭建与协议规范（`docs/spec.md`），核心密码学库与链上合约处于骨架就绪阶段。

## 为什么做这个项目

- **抗量子签名基石**：WOTS+ 是 XMSS、[`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script)（主网已部署）与 [`SHRINCS`](https://github.com/XuJiandong/shrincs-lock)（测试网已部署的 324 B WOTS+C/XMSS 方案）的底层一次性签名原语，仅依赖标准哈希函数（SHA-256），没有任何椭圆曲线或格密码大数依赖。
- **契合 CKB Cell 模型 & DevRel 阶梯教材**：账户模型链无法直接使用一次性签名；而 CKB 的 Cell 天生只能被消费一次（One-Off）。本项目用零 `unsafe`、零堆分配的纯 Rust 讲透标准 RFC 8391 WOTS+，并作为理解 SPHINCS+ 与 SHRINCS（WOTS+C）的桥梁。

## 工程结构

```text
ckb-wots-lock/
├── crates/
│   └── wots-plus/            # 纯 no_std RFC 8391 WOTS+ (SHA2-256) 核心库骨架
├── contracts/
│   └── wots-plus-lock/       # CKB Lock Script 合约（基于 ckb-script-templates）
├── tests/                    # ckb-testtool 集成测试
├── docs/
│   └── spec.md               # 密码学参数、CKB 协议格式、安全模型与演进规范
├── Cargo.toml
└── Makefile
```

## 四档抗量子方案对比定位

| 方案 | 定位 | 签名大小 | 状态需求 |
| :--- | :--- | :--- | :--- |
| **本仓库 v1：RFC 8391 WOTS+** | 标准教学基线 / One-Off | `2,144 B` | 严格一次性 |
| **本仓库 v2：One-Off WOTS+C** | 区块链极致剪枝 One-Off | **`292 B`** | 严格一次性 |
| **[`SHRINCS`](https://github.com/XuJiandong/shrincs-lock)** | 通用钱包（有状态 + 无状态灾备） | `324 B` / `2,568 B` | 日常有状态 |
| **[`SPHINCS+`](https://github.com/nervosnetwork/quantum-resistant-lock-script)** | 主网通用无状态钱包 | `7,856 B+` | 无状态 |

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

# 运行测试（当前为脚手架基线冒烟测试）
make test
```

## 里程碑规划

- [x] **M1 — 工程脚手架与 Spec 定稿**：基于 `ckb-script-templates` 初始化 workspace，定义接口骨架与错误码，完成 [`docs/spec.md`](docs/spec.md)。
- [ ] **M2 — `wots-plus` 核心库与单元测试**：实现完整 RFC 8391 `WOTSP-SHA2_256`、`base_w` + checksum，以及覆盖边界与篡改校验的单元测试。
- [ ] **M3 — `wots-plus-lock` 链上验证与 Testnet 部署**：实现 SHA-256 `CKB_TX_MESSAGE_ALL` (RFC 446) 与合约验签，补充 `ckb-testtool` 测试，实测二进制体积与 CKB-VM cycles，部署至 CKB Testnet。
- [ ] **M4 — 区块链极限剪枝（v2 `WOTS+C`）**：实现极致精简的 **One-Off `WOTS+C`（292 B）**，输出与 `SHRINCS` / `SPHINCS+` 的四档实测横向评测。
- [ ] **M5 — Desktop 一次性钱包 & 哈希链可视化**：基于 **Tauri v2 + CCC (`@ckb-ccc/core`)** 构建真正可用的 **One-Off Vault**（`Unused → Funded → Burned` 生命周期管理 + Testnet 真实存币/Sweep）与交互式 **哈希链 X-Ray 可视化**（展示 64+3 哈希链签名/恢复步数、`L-tree` 压缩及 `2,144 B → 292 B` 对比）。

## 文档索引

- 完整技术规范：[`docs/spec.md`](docs/spec.md)
