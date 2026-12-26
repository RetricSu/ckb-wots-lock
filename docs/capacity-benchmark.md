# WOOV 区块容量 / Cycles 与手机扫码备份容量实测报告

> **历史测试对象**：测量时仓库 `v0.2.3`（commit `2864187`，PR #2）应用与合约，未改动任何生产代码与合约代码。
>
> **使用范围警示**：本报告仅涉及 Testnet / Devnet 技术预览环境参数；项目当前不建议存放真实长期资产。
>
> **历史快照说明（2026-12-25 补充，2026-12-26 扩充核对）**：本文对应测量时的 commit **`2864187`（PR #2）**。**§一.2 与 §三、§四 中以现在时写出的手机二维码 / 备份 / 存储问题（例如“BURN 码全部超容抛错”“无 ErrorBoundary”“`quiet = 1` / 130px 内层 SVG”“`saveMobileGuardState` 无 try/catch”“HANDOVER 只允许 `+2` 窗口”“`mark_burn_synced_to_guard` 不缩小文件”“仓库无内置局域网服务”）均为该历史快照当时的结论，不代表当前 `main` 代码行为。** 此后合入的 PR #3（`c940a4d`）与 PR #4（`69c1ce3`）等已修复或改变：① BURN URI 已压缩为 v2 紧凑二进制（约 **244 B**）；② `qrUtils.ts` 捕获 `QRCode.create` 异常并渲染带「Copy URI」的降级卡片，另有 `ErrorBoundary.tsx`，`QrCodeBox` 现用 `quiet = 2` 且各弹窗二维码 `size` 已调大；③ 手机存储改用 `tryPersistMobileGuardState` 配额失败 fail-closed 不发码 + Web Locks 跨标签互斥（备份+批准稳态容量口径见 `mobile-guard.md`，不再是本节旧的 ~3,645 静态估算）；④ 已内置自签局域网 HTTPS 服务（`0.0.0.0:17820–17829`）与入口 QR（仅下发静态页与配对窗口基座，业务仍走扫码，见 `lan-guard-security-review.md`）；⑤ `HANDOVER` 版本安全窗口已从 `+2` 放宽至 **`+10,000`**（`MAX_HANDOVER_REV_JUMP = 10_000`）；⑥ `mark_burn_synced_to_guard` 在 `broadcast_completed` 为真时现已清理 `prepared_tx_json`（见 `keystore.rs`；但与 P0-2 的 `broadcast_completed` 语义缺陷叠加需警惕）；⑦ PAIR 码已改为轻量码（约 196 B 起）+ 独立 `.woov` 基座或 LAN 拉取，不再内嵌大信封（`inline_envelope` 在 `begin_pairing` 中恒为 `None`）。
>
> **仍然存在**的是：手机端仍为网页 `localStorage`（非原生沙盒，有 5 MiB 硬顶与 iOS ITP / origin 随 IP:端口变化风险，需手动导出影子 `.woov` 冷备）、自签证书手动放行与 LAN 换证书指纹信任问题；原 v1 Partial 默认 2,000 shannons 低费率被拒已由本分支修复（改为按字节 × 费率动态计算，默认/最低 1,000 sh/KB 且不低于节点 min_fee_rate）。§一.1 与 §二 的链上 cycles / 区块容量数据对应未变的生产合约 ELF（`48,504 B`），仍然有效。最新当前问题清单与状态请以 [`product-security-review.md`](product-security-review.md) 与 [`mobile-guard.md`](mobile-guard.md) 为准。
>
> 测试环境：macOS arm64；合约 RISC-V 目标 `riscv64imac-unknown-none-elf`；链上验证使用真实 CKB-VM（`ckb-testtool 1.1.1`）与真实全节点 **`ckb v0.210.0`**（官方 `aarch64-apple-darwin-portable` 发布二进制，`IntegrationTest` / `Miner` RPC 实跑 `send_transaction`、`generate_block`、`get_block_template`、`generate_block_with_template`、`test_tx_pool_accept`）。

---

## 一、结论速览

### 1. 一个 CKB 区块能装多少笔我们的一次性抗量子交易？Cycles 多少？

先说口径：在 WOOV App 里，一次「扫尾 / 转账」是 **1 个 Vault（一套一次性 WOTS 密钥 `lock_args`）扫掉它名下全部 `liveCells` 到 1 个目标地址**。因此：
- 同一 Vault 有多个 Cell 时，它们在**同一个 Script Group**，只跑一次 WOTS 验签；
- **不同 Vault 不会合并进一笔交易**，每笔交易各自独立跑一组 WOTS 验签。所以「一个区块多少笔」=「一个区块能烧掉多少个独立的一次性 Vault」。

CKB 主网与 Pudge Testnet 共识硬上限（已通过线上 RPC `get_consensus` 核实一致）：
- `max_block_cycles = 3,500,000,000`（**35 亿 cycles / 块**）
- `max_block_bytes = 597,000`（**597,000 字节 / 块**，按 `serialized_size_without_uncle_proposals()` 计算）
- 内存池单笔大小上限 `tx_size_limit = 512,000 B`（`0x7d000`），最低费率 `min_fee_rate = 1,000 shannons/KB`，单笔验证上限 `max_tx_verify_cycles = 70,000,000`（默认）。

**按 App 当前部署的 v2 生产二进制（`wots-c-lock` 48,504 B，无 `debug-assertions`，已与 Pudge Testnet 链上代码逐字节比对一致）实测：**

| 交易类型（App 路径） | 单笔序列化字节（入块计） | 单笔 Cycles | 理论上限瓶颈 | 理论每块最多笔数 | 真 CKB v0.210.0 节点 BlockAssembler 实测每块笔数 | 实测满块时块占用 | 折合 TPS（按 8s / 9.38s 出块） |
| :--- | :---: | :---: | :--- | :---: | :---: | :--- | :--- |
| **v2 `WOTS+C` `All` 自付**（App 默认，`ckb.ts` `prepareSweepTx`） | **578 B**（**582 B**） | **9,793,226**（几乎恒定） | **Cycles**（字节仅用 ~35%） | **357**（按字节可到 1,024） | **357 笔/块** | 3,496,180,989 cycles（99.9%）；208,409 B（34.9%） | **44.6 / 38.1 TPS** |
| **v2 `Partial` + BYO secp256k1 代付**（`broadcastSponsoredPartialTx`） | **862 B**（**866 B**） | **~11.42M–11.47M** | **Cycles** | **~305–306**（按字节可到 ~688） | **306 笔/块** | 3,499,531,393 cycles（99.99%）；265,631 B（44.5%） | **38.3 / 32.6 TPS** |
| **v1 `WOTS+` `All` 自付**（v1 兼容模式） | **2,462 B**（**2,466 B**） | 中位 **~14.7M**，均值 ~14.66M（样本分布 12.5M–18.4M） | **Cycles 与字节几乎同时触顶** | **238–241**（高 cycle 批次可低至 ~207） | **241 笔/块**（字节先满） | 3,355,381,029 cycles（95.9%）；**594,941 B（99.65% 字节顶满）** | **30.1 / 25.7 TPS** |
| 参考：普通 `secp256k1` 1-in-1-out | **351 B**（**355 B**） | **~1.64M** | **字节** | **1,680**（含 2 叔块+500 proposal 时 1,664） | — | — | ~208 TPS（8s，理论满字节） |

补充说明：
- **精确边界实测（真节点）**：在同一高度上，用节点自己的 `get_block_template` 产出的 **357 笔**调 `generate_block_with_template` -> **节点接受并出块**（块高 60，块内 cycles = `3,496,180,989`，块体积 `208,409 B`）；在**先测试 `N+1`**（`set_pass` 原封不动再加 1 笔，共 **358 笔**，合计 `3,505,974,215 cycles`）时，节点直接拒绝并返回：
  `CKBInternalError: Block(ExceededMaximumCycles)`。
- 若本地 `make build` / `make test` 默认开启 `-C debug-assertions` 的 ELF（`wots-c-lock` **64,624 B = 63.11 KiB**，`wots-plus-lock` **68,040 B = 66.45 KiB**）：
  - v2 `All` 单笔 **10,364,230 cycles** -> 每块上限 **337 笔**（真节点如用该 ELF 部署同理按 cycles 上限走）；
  - v2 `Partial` 单笔 **~12.0M cycles** -> 每块约 **291 笔**；
  - v1 `All` 中位 **15.76M cycles** -> 每块按中位约 **222 笔**（样本 max 18.47M 时约 189 笔）。
- **与 Pudge Testnet 已上链交易交叉验证**：本仓库基准脚本构造的 v2 交易在 `ckb-testtool` 里测出的 cycles 与 README 记录的真实上链交易**逐 cycle 一致**：
  - 单输入 `All`：`9,793,226`（上链 tx `0xcfd33ba6...` 同为 `9,793,226`）；
  - 双输入同组 `All`：`9,802,454`（上链 tx `0x05233e5b...` 同为 `9,802,454`）。
- **注意本地 devnet 和测试网不一样**：`offckb` / `ckb init --chain dev` 默认链规格把 `max_block_cycles` 改成了 **10,000,000,000（100 亿）**，而 `max_block_bytes` 仍是 `597,000`。在本地默认 devnet 上测容量，v2 `All` 大约能装 **~965–1,020 笔/块**（碰到字节顶），是主网/测试网容量的约 3 倍，不要拿 devnet 的装块数当主网上限。
- **同一 Vault 多 Cell 合并扫尾很省**：同一组下每多 1 个输入 Cell，交易体积只增加 **~52 B**，cycles 只增加 **~7,000–28,000**（2 输入 634 B / 9.80M；4 输入 738 B / 9.82M；8 输入 946 B / 9.85M；16 输入 1,362 B / 9.92M）。所以「1 个 Vault 攒了很多零散 UTXO 一次扫掉」非常划算；反过来，想提高区块吞吐受限于**不同一次性密钥必须各自验签**，省不下来。

### 2. 手机和电脑扫码 + 备份，能撑多大的使用？

> 📸 **历史快照提示**：本小节及第三节的扫码 / `localStorage` 上限均为 commit `2864187` 的旧版测量值，多项已被后续修复（见文首历史快照声明），当前协议参数与存储设计请读 [`mobile-guard.md`](mobile-guard.md)。

一句话总结：**瓶颈完全不在链上容量，也不主要在 `.woov` 文件格式大小，而是卡在三个地方——① `BURN` 二维码全部超出单张 QR 容量会直接抛错；② 日常扫码的 `APPROVE` / `BACKUP` 二维码密度偏高；③ 手机影子状态目前存在网页 `localStorage`（5 MiB 硬顶 + 非原生沙盒可靠性风险），而 PC 备份里的已烧毁数据从不清理。**

分场景看「能撑多大」：

| 使用维度 | 实测能撑到的规模 | 主要限制 / 到达边界时的现象 |
| :--- | :--- | :--- |
| **单区块链上吞吐** | **357 笔独立 Vault 扫尾 / 块**（v2 默认） | 全网络独占整块 cycles 上限；普通个人使用绰绰有余（1 个区块顶个人几年用量） |
| **新库创建 + 扫码备份（未花费）容量** | `localStorage` 理论硬顶约 **~5,090 个**；对应影子 `.woov` 约 **~0.97 KB/库**（1,000 个库 ≈ 975 KB） | `BACKUP` 码是 V31/V32-M 高密度码（1,450–1,518 B URI），不是文档说的“180 B 大格子秒扫”；每库都要手输 6 位码，量大时操作耗时线性累积 |
| **当前最真实的日常稳态（BACKUP + APPROVE 都做了，BURN 因码太大扫不了）** | WebKit 5 MiB `localStorage` 下精确上限 **~3,645 个 Vault**（超 1 个即抛 `QuotaExceededError`） | 超上限时手机 `persistState` 未捕获异常，**点确认后不显示 6 位码**，PC 端拿不到确认码卡住（fail-closed，不直接丢币） |
| **若修好 BURN 扫码、每条都走完整烧毁同步** | WebKit 5 MiB 下精确上限反而降到 **~1,907 个 Vault** | 烧毁后 `incrementalPatches`（~0.8 KB）被更大的 `publicBurnReceipts`（~2.2 KB）替换，且 `approvedVaults` + `everPatchedLockArgs` **从不清理**，单库占手机空间从 ~1.43 KB 升到 ~2.7 KB |
| **换机 / 手动 `.woov` 文件冷备（文件传输路径）** | 文件本身可撑 **数万级 Vault**（电脑端 1,000 个已烧 v2 Vault 的 `.woov` 约 **3.2 MB**；1 万个约 **32 MB**） | 文件大小本身不是问题；问题是你把大 `.woov` **再附加进手机当 `baseEnvelope` 时也会进 `localStorage`**：累计烧毁约 **~1,600 个 v2 Vault**（或 **~350–400 个 v1 Vault**）的 `.woov` 就会超 5 MiB 导致手机端写入失败 |
| **跨端备份恢复的数据正确性** | 手机已备未花费库（A）恢复成功；已烧且 BURN 同步库（B）私钥正确擦除 | **已烧在 PC、但 BURN 未同步到手机的库（C）**，用影子备份恢复到新电脑时 **`sk_seed` 会被完整复活（与烧毁前逐字节一致）且 `burn_record` 为空** |

以「个人冷钱包自用，每月新开 20–50 个一次性 Vault」估：
- **1–2 年（累计几百个 Vault）**：`localStorage` 空间完全够（几百 KB 到 ~1 MB 级），链上容量更是零压力；**真正影响日常体验的是 `APPROVE` 码太小难扫、`BURN` 码直接出不来（同步提醒一直挂账）**。
- **超过 ~3,600 个历史 Vault（当前 BURN 扫不了的常态下）**：会正面撞上手机 `localStorage` 5 MiB 硬顶，出现扫码后手机不出码、流程卡死。

---

## 二、第一问详细实测数据：交易体积、Cycles 与区块打包

### 2.1 为什么要区分 `debug-assertions` 与生产 ELF？

根目录 `Makefile` 默认 `CUSTOM_RUSTFLAGS := -C debug-assertions`，所以 `make build` 和 `make test` 跑的是带断言的 ELF：
- `wots-c-lock`：**64,624 B**（63.11 KiB）
- `wots-plus-lock`：**68,040 B**（66.45 KiB）

而 `make deploy-testnet` 用 `CUSTOM_RUSTFLAGS=""` 构建并部署到 Pudge Testnet 的 `wots-c-lock` 是 **48,504 B**（47.37 KiB）。我们从链上 `get_live_cell` 拉取部署 outPoint `0xa6bd7e62...:0` 的代码数据做比对，clang 18（Ubuntu 24.04 CI 同款版本）构建出的二进制与之**逐字节完全相同**。真实用户花钱转账在链上跑的是后者，因此报告以生产 ELF 为主，`debug-assertions` ELF 作对照。

### 2.2 `ckb-testtool` 真实 RISC-V VM 实测（生产 ELF，无 `debug-assertions`）

完全按 `apps/wots-vault/src/ckb.ts` 构造交易：
- `All`：`cellDeps` 仅 1 个 `depType: Code` 合约依赖；`outputs` 为 1 个目标 secp256k1 锁输出（若收款地址本身是 WOTS 锁则体积 +12 B、in-block 为 594 B）；非首个 witness 为 `"0x"`；`WitnessArgs.lock` 直接放 **292 B** 签名（不带 `0x00` 前缀，与 `keystore.rs` 一致）；手续费按 App 公式 `ceil((txBytesLen + 4) * 2000 / 1000)` = **1,164 shannons**（约 2.00 shannons/KB）。
- `Partial`：`WitnessArgs.lock` = `0x01` + 292 B = **293 B**；额外加 1 个 secp256k1 sponsor 输入、1 个 sponsor 找零输出、secp256k1 `depGroup` cellDep 和 65 B 签名 witness；WOTS 组 + secp256k1 组共两组验签。

| 指标 | v2 `wots-c-lock` `All`（默认） | v2 `Partial` 代付 | v1 `wots-plus-lock` `All` | secp256k1 1-in-1-out 基准 |
| :--- | :---: | :---: | :---: | :---: |
| `tx.toBytes()` 字节数 | 578 B | 862 B | 2,462 B | 351 B |
| 入块计 `serialized_size_in_block()`（+4 B） | 582 B | 866 B | 2,466 B | 355 B |
| 32 次独立采样 cycles min | 9,793,226 | ~11.42M（样本均值 ~11.44M） | 12,520,534 | ~1.64M |
| cycles P50（中位） | **9,793,226** | ~11.44M | 14,705,735 | — |
| cycles P95 | 9,793,226 | — | 16,526,810 | — |
| cycles max（样本内） | 9,793,226 | — | 16,891,114 | — |
| 均值 | 9,793,226 | ~11.44M | 14,660,175 | — |

**为什么 v2 cycles 几乎是一条直线，v1 却在 12.5M–18.5M 大幅波动？**
- v2 `WOTS+C` 有固定常量和 `SWN = 2040`（`grind_preview` 磨出 `ctr` 使 16 个 digit 之和恒为 2040），链上补跑链步数恒定，验签哈希次数几乎不变。
- v1 `WOTS+` 链上补跑步数为 `67×15 - sum(digits)`（`1005 - sum(digits)`），直接取决于 `CKB_TX_MESSAGE_ALL` 摘要的 64 个 nibble 和校验和 digit 之和。我们对 20 万个随机摘要统计 `digit sum`：最小 330、中位 495、最大 645；再在 VM 中实测极端摘要：最低 digit-sum 交易 **18,352,362 cycles**，最高 digit-sum 交易 **11,431,743 cycles**（极端下可冲到 ~20M）。因此 v1 的装块数必须看具体批次，不能按单一均值估死。

**纯字节 vs 纯 cycles 谁先到顶（共识 `3.5B cycles / 597,000 B`）：**

| 场景 | 按 cycles 可装 | 按字节可装（0 叔块/0 proposal，`basic_block` ≈ 594 B） | 实际硬顶（不含 2 叔块/500 proposal 影响时同左） | 含 2 叔块+500 proposals 时（`basic_block` ≈ 6,050 B） |
| :--- | :---: | :---: | :---: | :---: |
| v2 `All`（生产，9,793,226 cycles） | **357** | 1,024 | **357** | **357** |
| v2 `Partial` 代付（生产，11.42M cycles） | **306** | 688 | **306** | **306** |
| v1 `All`（生产中位 14.71M cycles） | 238 | 241 | **238**（批次均值偏快时可到 241，慢批次降到 207） | 238（字节基本同步触顶） |

### 2.3 真 CKB v0.210.0 节点全流程实测（部署合约 → 注资 → 入池 → BlockAssembler 出块）

节点配置经 RPC `get_consensus` 核对为 `max_block_cycles = 0xd09dc300 (3.5B)`、`max_block_bytes = 0x91c08 (597,000)`，`tx_pool_info` 为 `min_fee_rate = 0x3e8 (1000)`、`tx_size_limit = 0x7d000 (512,000)`，默认 proposal window `(2, 10)` 未改。合约以 `hashType = "type"`（VM v2，与线上部署一致）上链，均成功验证。每笔扫尾交易都花费**不同 `lock_args` 的不同 Vault**（各自独立验签），由节点真实内存池和真实 BlockAssembler 自动组块：

1. **v2 `All` 自付（投入 900 笔独立扫尾交易）**：
   - 900 笔全部成功进入内存池（`mempool_wait` 8 ms），随后由节点自身打包确认：
     - 块 #31：**357 笔**，总 cycles **3,496,180,593**，Molecule 块大小 **208,409 B**；
     - 块 #32：**357 笔**，总 cycles **3,496,180,989**，块大小 **208,409 B**；
     - 块 #33：剩余 **186 笔**，全部确认。
   - 满块时 cycles 用掉 **99.89%**，字节只用 **34.91%** —— **纯粹是 cycles 封顶，块体积还剩约 65% 空间**。由于普通转账脚本都要耗 cycles，剩下这 65% 字节无法再塞普通脚本交易（只能塞几乎不耗 cycles 的脚本）。
2. **v2 `Partial` + 代付（默认 Low 手续费 2,000 shannons，投入 480 笔）**：
   - 全部 480 笔被内存池接受并确认；满块 #48 装了 **306 笔**，总 cycles **3,499,531,393**（占 99.99%），块大小 **265,631 B**（44.5%）。剩余 174 笔在 #49 确认。
3. **v1 `All` 自付（投入 450 笔）**：
   - 全部 450 笔确认；满块 #52 装了 **241 笔**，块内总 cycles **3,355,381,029**（只用 95.9%），但块大小 **594,941 B**（**顶到 99.65% 字节上限**），剩余 209 笔在 #53 确认。说明 v1 在 App 默认统一 2,000 shannons/KB 费率下，实际打包**先撞到字节天花板**。

### 2.4 顺手实测出的链上 / 手续费陷阱（与区块测试直接相关）

1. **v1 `Partial` 默认 Low 手续费 2,000 shannons 会被节点直接拒收**（App 切到 v1 + Partial 时踩坑）：
   - v1 `Partial` 1-input 入块 **2,750 B**，2,000 shannons 折算下来只有 **727 shannons/KB < 1,000 `min_fee_rate`**。
   - 真节点 `test_tx_pool_accept` 返回（code `-1104`）：
     `PoolRejectedTransactionByMinFeeRate: The min fee rate is 1000 shannons/KW, requiring a transaction fee of at least 2750 shannons, but the fee provided is only 2000`。
   - 对比 **v2 `Partial`** 1-input 入块只有 866 B，同样默认 Low 2,000 shannons 折算下来 **2,309 shannons/KB**，真节点**接受**；v2 Partial 即使 Vault 有 4 个输入（1,022 B），2,000 shannons 仍有 ~1,957 sh/KB（要到约 23 个输入使交易超过 2,000 B 才会跌破 1,000 sh/KB）。所以「默认低手续费被拒」主要是 v1 Partial 的问题（v1 Partial 起步手续费建议至少 `ceil(size*1000/1000)`，例如 3,000–5,000 shannons）。
2. **合约部署的 `hashType` 不能写成 `"data"`**：
   - 在真节点测试初期我们用 `hashType: "data"` 部署代码引用，真节点执行直接报 `VM Internal Error: MemWriteOnExecutablePage`；改为项目正式的 `hashType: "type"` 后正常通过。
   - 原因在 `ckb-script` `select_version`：`hash_type = Data` 固定映射到 **CKB-VM v0**（2019 老 VM 内存模型），而 `Type`（在 `ckb2023` 后，主网/测试网/devnet 均已激活）映射到 **VM v2**。因此这里说 `type` “是对的”仅指 **VM 版本选择**（当前 `data` 会进老 VM v0；若用不可变哈希部署应选 **`data2`** 而非 `data`）。就长期信任根而言，当前测试网 `type` 代码 cell 的 lock 是一把单签 secp256k1 私钥（`args = 0x8e42...`），持钥者可替换代码内容或销毁代码 cell 冻结存量地址（**P0-1**）；生产主网建议改用 `hashType: "data2"`（不可变代码内容、不依赖固定 outpoint 存活）或将 Type ID 代码 cell 置于不可花费 lock 下。
3. **多版本 Vault 打包进一笔交易并非 App 行为，且会撞上内存池 `max_tx_verify_cycles = 70M`**：App 一次只扫一个 Vault（加最多 1 个代付组），单笔 ~9.8–18M cycles，离 70M 很远；但如果有人自己拼一笔交易同时解锁多个不同 `lock_args` 的 Vault 组，组数多了总 cycles 会逼近 70M 被内存池拒收（按 v2 `All` 每组 ~9.8M 粗算约 7 组以上即需警惕，此为按组叠加推算，非 App 路径）。

---

## 三、第二问详细实测：手机扫码、影子备份与恢复

> 📸 **历史快照提示**：本节正文保留 commit `2864187` 的原始实测记录（包括当时确实失败的 BURN QR、旧 `+2` HANDOVER 窗口、旧 `prepared_tx_json` 不清理行为等），未逐段改写为现在时以保留可复现性；引用前请先对照文首历史快照声明。

### 3.1 二维码硬上限与 UI 实际像素（很多人忽略的两层折扣）

1. **编码与容量上限**：
   - `QrCodeBox.tsx` 固定调用 `QRCode.create(value, { errorCorrectionLevel: "M" })`（`qrcode` 1.5.4），SVG `viewBox` 的 `quiet = 1`。
   - EC 等级 M 下纯字节模式上限是 **2,331 B**（Version 40-M）；我们用项目真实 URI 前缀（`woov://guard/...?p=` + base64url JSON）实测二分，`QRCode.create` 在 URI 长度 **2,331–2,332 B** 处封顶，**2,332 B（及更大）直接抛 `Error: The amount of data is too big to be stored in a QR Code`**。
   - URI 编码方式是「JSON（长字段名）→ base64url（膨胀 4/3）→ 拼 URI」，没有压缩、没有二进制紧凑编码，因此**同样信息量的字节数比紧凑二进制编码大约膨胀 2 倍左右**。
2. **UI 显示像素比 `size` prop 更小**：
   - `QrCodeBox` 把 `size` 直接写在 `.qr-frame` 外层 `div` 的 `style={{ width: size, height: size }}` 上，而 `.qr-frame` 全局 `box-sizing: border-box`、`padding: 12px`、`border: 1px`（背景 `#fbfbfc`）。
   - 所以**内层真正画二维码模块的 `<svg>` 宽度只有 `size - 26px`**：
     - 弹窗 `size={220}`（`App.tsx:3942`，用于 PAIR / BACKUP / BURN / HANDOVER）-> **内层 SVG 只有 194px**；
     - 发送确认页 `APPROVE` 二维码 `size={156}`（`App.tsx:3660`）-> **内层 SVG 只有 130px**！
   - 好处是 12px 浅色 padding 提供了充足白色静区（比 `quiet=1` 本身好）；坏处是模块像素宽度进一步缩水。

### 3.2 五类二维码逐个实测（真实 `guard.rs` 生成的生产 URI）

| 动作（变体） | 实测 URI 长度 | `QRCode.create` 结果 | QR 版本与模块数 | 内层 SVG 宽度 | 每模块宽度（CSS px / Retina 物理 px） | `jsQR` 实测表现（见下方口径） |
| :--- | :---: | :--- | :--- | :---: | :--- | :--- |
| `PAIR`（正式 app 新库，含 `meta`，不内嵌信封） | **440 B** | 成功 | V16-M（81×81） | 194 px | **2.34 / 4.67** | 理想整数相机像素比 4/4 过；轻度模糊+梯度通过率 **72.7%**；精确 2x Retina 栅格 PASS |
| `PAIR`（假设去掉 `meta` 触发内嵌分支） | **2,438 B** | **抛错超容量** | —（>V40-M 上限） | — | — | **根本生成不出来** |
| `HANDOVER`（换机交接） | **456 B** | 成功 | V17-M（85×85） | 194 px | **2.23 / 4.46** | 理想 4/4 过；轻度模糊+梯度 **54.5%**；2x Retina PASS（另有 `rev` 窗口限制，见 3.4） |
| `BACKUP`（v2 `wots-c`） | **1,450 B** | 成功 | V31-M（141×141） | 194 px | **1.36 / 2.71** | 理想 4/4 过；轻度模糊+梯度仅 **36.4%**；2x Retina 可过但余量小 |
| `BACKUP`（v1 `wots-plus`） | **1,518 B** | 成功 | V32-M（145×145） | 194 px | **1.32 / 2.64** | 理想 4/4 过；轻度模糊+梯度仅 **36.4%**；**精确 2x Retina 栅格也 FAIL** |
| `APPROVE`（v2 `All`，真实 97 字符 `ckt1qzda...` 收款地址） | **781 B** | 成功 | V23-M（109×109） | **130 px** | **1.17 / 2.34** | 理想 4/4 过；轻度模糊+梯度仅 **45.5%**；**精确 2x Retina 栅格也 FAIL** |
| `APPROVE`（45 字符短地址） | **706 B** | 成功 | V21-M（101×101） | **130 px** | **1.26 / 2.52** | 理想 4/4 过；轻度模糊+梯度 **36.4%**；2x Retina PASS |
| `BURN`（v2 `All`） | **3,123–3,124 B** | **抛错超容量** | — | 194 px（尝试渲染即抛） | — | **生成失败** |
| `BURN`（v2 `Partial`，含 2 个 `partialInputs`） | **5,876–5,878 B** | **抛错超容量** | — | 同上 | — | **生成失败** |
| `BURN`（v1 `All`） | **3,084 B** | **抛错超容量** | — | 同上 | — | **生成失败** |
| `BURN`（v1 `Partial`，含 2 个 `partialInputs`） | **4,011 B** | **抛错超容量** | — | 同上 | — | **生成失败** |

> `jsQR` 测试口径（使用与手机端 `MobileGuardApp.tsx` 完全相同的 `jsqr` 库与默认参数调用）：
> - **理想整数相机像素比**：干净无模糊、平整光照，以 1、2、3、4 相机像素/模块渲染成图送 `jsQR`，所有非超容二维码都 4/4 通过。
> - **轻度模糊+梯度通过率**：模拟手机拍照常见的 1 次 3×3 离焦模糊、±10% 屏幕亮度梯度、轻微传感器噪声，在 1.5–4.0 相机像素/模块之间取 11 档比例测试通过率。模块越小越密，非整数采样造成的网格摩尔纹越明显，通过率越低（表现到现实就是“有时候一扫就过，有时候要晃手机、凑很近、扫好几秒”）。
> - **精确 1x / 2x 像素栅格**：把浏览器按 `viewBox` 在 1x（非 Retina 外接显示器）或 2x（Mac Retina）像素栅格上光栅化后的精确像素直接喂给 `jsQR`。全部用例在精确 1x 显示器像素下均 FAIL（模块只有 1.17–2.34 CSS px，抗锯齿后摩尔纹明显）；2x Retina 下高密度用例也出现 FAIL。真机拍照不是逐像素对齐屏幕栅格，所以这项主要用来暴露**高密度码在普通非 Retina 显示器上的物理像素不足风险**。

实拍 1x 显示器栅格样图（可直接肉眼看模块糊成一片的程度）：

- 弹窗 4 张（从左到右：`PAIR` 81×81、`HANDOVER` 85×85、`BACKUP v2` 141×141、`BACKUP v1` 145×145，均画在 194px 内层 SVG 上）：

  ![1x 弹窗 QR 样例](images/qr-1x-modal-samples.png)

- 发送确认页 2 张（从左到右：`APPROVE` 97 字符地址 109×109、`APPROVE` 短地址 101×101，均画在 130px 内层 SVG 上，注意定位角也只剩几个像素）：

  ![1x 发送页 QR 样例](images/qr-1x-send-samples.png)

### 3.3 为什么 `BURN` 码会爆，以及后果链（本次最严重的实测发现）

`GuardBurnPayload`（`guard.rs`）同时包含：
1. `tombstoneCipherB64`：用 keystore 密钥加密的一整份 `BurnTombstonePayload`（内含 compact `BurnRecord`），原始密文实测 **915 B（v2 All）/ 1,799 B（v2 Partial）**（base64 后 1,220 / 2,400 字符）；
2. 外层又重复塞了一份 `burnRecord` 对象（含 97 字符 `destination`、66 字符 `txHash` 等）、`pkRootHex`（66 字符）、`pubSeedHex`（66 字符）、`tombstoneNonceB64`、`authTagHex`（66 字符）；
3. `Partial` 模式下 `compact_burn_record_for_sync` 因为 `witness_lock_hex.len() <= 700`（v2 Partial 为 588 字符）还会**保留 588 字符的 `witnessLockHex`**，外加 `partialInputs` 数组——导致 v2 Partial 的 BURN URI 飙到 **~5.9 KB**。

最终结果：**4 种 BURN QR 全部远超单张 QR 约 2,331–2,332 B 的物理上限**。
- 即使把 EC 等级降到最低的 L（字节上限 2,953 B），`v2 All`（3.12 KB）和 `v2 Partial`（5.88 KB）、`v1 Partial`（4.01 KB）依然放不下。
- PC 端 `App.tsx:3942` 在渲染 `guardModal`（含 `kind === "burn"`）时同步执行 `<QrCodeBox value={uri} size={220}>`，`QRCode.create` 在 `useMemo` 里抛异常；仓库 `src/` **没有任何 React ErrorBoundary**，未捕获渲染错误会让 React 根组件卸载（白屏/崩溃）。
- **资金安全性**：走到这一步时，Rust 已经完成了「签名 → 冻结交易落盘 → 擦除 `sk_seed` → 广播」（或已广播后打开回执弹窗），**币本身不会因为弹窗崩溃而丢**。
- **备份/防复活链条却被打断**：
  - 手机端收不到这条 `publicBurnReceipts`，因此不会执行 `delete nextPatches[key]` 去删掉该库在手机上留存的加密私钥 patch；
  - PC 端 `burn_synced_to_guard` 一直为 `false`（`unsyncedBurns` 计数一直挂着），不过代码里 `ensure_operational()` 只检查 `recovery_pending / needs_handover / needs_resync`，**不会阻止后续建新库或花别的库**，所以日常使用能继续下去，只是烧毁回执同步这一环形同虚设；
  - 用户有 3 个手动绕行办法：① PC 弹窗旁边的 `Copy URI` 复制 URI 文本，传到手机后用底部的 URI 粘贴输入框（`MobileGuardApp.tsx` `uriInput`）提交（能走通 HMAC 校验并触发 `handleConfirmBurn`，但这就退化成手动传文本，不是扫码了）；② 点弹窗的 `Skip for now`；③ 每次直接手动导出 `.woov` 文件冷备。
  - 注：预览模式（`previewMode`）走的是前端 mock 的小 URI，所以在 UI 预览/联调时看不到这个真实超容问题。

**用真实代码做的「未同步烧毁库恢复」闭环验证（A/B/C 实验）**：
我们在一台测试 PC keystore 上用真实 Rust 生产函数创建并确认了 3 个新 Vault（A、B、C），手机侧通过 `BACKUP` patch 持有它们的加密备份；随后：
- A 保持未花费；
- B 在 PC 真实签名烧毁，并模拟手机扫了 BURN 回执（手机删掉 B 的 patch、写入 `receipt_B`）；
- C 在 PC 真实签名烧毁（链上交易已确认），但 **BURN 未同步到手机**（模拟 BURN QR 超容失败或点 Skip）。

然后用与 `MobileGuardApp` 相同的规则调用 `assemblePhoneShadowBackupEnvelope` 组装出手机影子 `.woov`（实测组装逻辑产出的文件 6,153 B，合法），再用电脑端**真实的** `UnlockedKeystore::import_encrypted_backup`（输入原密码 Argon2id + AES-256-GCM 解密）导入到新电脑：

| 库 | 导入是否成功 | 新电脑上是否找回 `sk_seed` | 是否带 `burn_record` | 结论 |
| :--- | :---: | :---: | :---: | :--- |
| **A**（手机有 patch，未花费） | 成功 | **是**（私钥完整找回） | 否 | 手机增量备份对「新建后还没花」的库**确实有效**，能救回刚收钱的库 |
| **B**（已烧 + BURN 已同步） | 成功 | **否**（私钥已擦除） | **有** | 正常完成 BURN 同步后，恢复端不会复活私钥 |
| **C**（已烧 + BURN 未同步） | 成功 | **是（`sk_seed` 被复活，且与 PC 烧毁前私钥逐字节完全一致）** | **无** | 手机上残留的增量 patch 把已花库的私钥在新电脑上复活了 |

补充客观边界：C 的原 Cell 在链上已经花掉，所以**链共识不允许再把同一个旧 OutPoint 花第二次**（`DeadCell`）。但本地密钥库会把它视为「有私钥、未烧毁」，风险在于：
- 若这个一次性地址之后**又收到了新的 Cell 转账**（用户复用了旧地址收款），本地私钥还在，就可能对两笔不同交易签出两份同一 WOTS 私钥的签名，触发一次性签名双签暴露；
- 失去了项目宣传的「物理烧毁 / 绝不复活已用私钥」保证。

### 3.4 `PAIR`、`HANDOVER` 流程上的实测/代码边界

- **`PAIR` 内嵌信封两头落空（`MAX_INLINE_ENVELOPE_BYTES = 1600` 阈值设计失配）**：
  - 正式 App 的 `create_keystore`（`lib.rs`）在创建时就调 `save_durable_with_meta` 把 `meta` 写进 `keystore.enc`。实测带 `meta` 的全新 2-Vault 信封紧凑 JSON 已经是 **1,656 B > 1,600 B**（不带 `meta` 是 1,480 B）。因此正常创建的钱包从第 0 个区块起 `inline_envelope_included` 永远是 **`false`**，`PAIR` URI 固定只有 **440 B**，UI 会提示 `modalPairSubExternal`（需先导 `.woov`）。
  - 手机端确认配对（`handleConfirmPair`）要求 `pairAttachedEnv` 非空（要么 QR 里带 `inlineEnvelope`，要么用户手动在手机上选择 `.woov` 文件且 digest 匹配），否则报 `pairNeedBase`、按钮禁用。所以**当前正常流程下，首次配对必须先把 `.woov` 文件传到手机上一次**（一次手动传文件做基座，后续增量走扫码——基座思路本身合理，只是 `inline_envelope` 代码路径成了摆设）。
  - 而如果哪天 `meta` 缺省导致 1,480 B 信封落入 `<= 1600` 内嵌分支，`GuardPairPayload` 再套一层 JSON 并 base64url 后 URI 达 **2,438 B**，刚好超 2,331 B 让 `QRCode.create` 抛错（实测确认抛 `The amount of data is too big to be stored in a QR Code`）。即**这个内嵌分支只要触发就超 QR 上限**，阈值 1,600 是按裸信封 JSON 而不是最终 URI 长度拍的，漏算了外层 JSON 字段和 4/3 base64 膨胀。
- **`HANDOVER` 版本窗口限制（有界面提示，非静默）**：
  - 手机端 `handleConfirmHandover`（`MobileGuardApp.tsx:645`）要求 `p.rev >= phone.revision` 且 `p.rev <= phone.revision + 2`，超窗会显示对应阻断卡片并拒绝确认。
  - 而 PC 上每次 `create_next_vault`（**包括用户建了之后没确认备份就关掉弹窗**）、`change_passphrase`、`sign_vault_tx`、`confirm_burn_receipt_sync` 都会把 `guard_st.revision` 加 1。虽然下一次 `BACKUP` / `APPROVE` 的 `Math.max` 能把手机 `revision` 追平到 PC 最新值，但如果用户连续几笔签名后没再建库、PC `revision` 领先手机超过 2，就直接点「换机交接」，手机会因超出 `+2` 窗口拒绝确认。换机前在 Settings 重新同步一次（或先扫一次 `BACKUP`）即可对齐。

### 3.5 手机 `localStorage` 容量精确实测与备份体积曲线

**存储位置与配额来源**：
- 手机端全部影子状态都存在 `localStorage["woov-mobile-guard-state-v1"]`（`mobileGuardProtocol.ts` `saveMobileGuardState` 直接 `localStorage.setItem`），调用处 `MobileGuardApp.tsx:130` `persistState` 是：
  ```ts
  saveMobileGuardState(next); // 先同步写 localStorage，失败直接抛异常
  setGuardState(next);        // 后更新 React 内存状态
  void navigator.storage?.persist?.().catch(() => {});
  ```
  没有 `try/catch` 包 `saveMobileGuardState`。
- **配额是 WebKit 源码级核实的**：WebKit `StorageNamespaceProvider.cpp` 中 `localStorageDatabaseQuotaInBytes = 5 * 1024 * 1024`（**5,242,880 B = 5 MiB**）；`StorageMap::setItem` 检查 `key.sizeInBytes() + value.sizeInBytes()`，而 ASCII（`is8Bit()`）的 `StringImpl::sizeInBytes() = length()`。因此 iPhone Safari / WKWebView 对纯 ASCII JSON 的实际容量就是约 **524 万字符**（含字符串头几十字节开销，我们在模拟中已计入）。
- 下面三组上限均通过**二分搜索找到精确最大可写入的 Vault 数 N，并实测 `N+1` 调用 `saveMobileGuardState` 确实抛出 `QuotaExceededError`**：

| 手机侧 Vault 生命周期状态 | WebKit 5 MiB 下精确最大 N（N+1 实测抛 `QuotaExceededError`） | 每个新增 Vault 的 `localStorage` 边际增量 | 1,000 个 Vault 时的 `localStorage` JSON 大小 | 1,000 个 Vault 时导出的影子 `.woov` 文件大小 |
| :--- | :---: | :---: | :---: | :---: |
| ① 已 BACKUP、未花费（`incrementalPatches` + `everPatchedLockArgs`） | **5,090 个** | **~1.05 KB/个**（平均斜率） | ~1.00 MiB（1,052,068 B） | **~0.93 MiB（974,938 B）** |
| ② 已 BACKUP + APPROVE、BURN 未同步（**当前因 BURN 码爆而最接近现实的稳态**） | **3,645 个** | **~1.43 KB/个** | ~1.39 MiB（1,459,460 B） | **~0.93 MiB（974,938 B）**（注意导出的 `.woov` 不含 `approvedVaults`） |
| ③ 已走完 BACKUP + APPROVE + BURN 同步（假设修复 BURN QR 后） | **1,907 个** | **~2.7 KB/个** | ~2.63 MiB（2,762,960 B） | ~2.36 MiB（2,479,438 B） |

**超配额时的具体表现（fail-closed，但流程卡死）**：
- 在 `handleConfirmBackup` 或 `handleConfirmApprove` 里，`persistState(next)` 位于「计算 6 位码之前」，且调用方都是 `onClick={() => void handleConfirm...()}`（没有 catch Promise rejection）。一旦 `localStorage.setItem` 抛 `QuotaExceededError`，后续算码代码不会执行，**手机不显示 6 位确认码**，电脑端也无法完成确认。只能导出 `guard-state` 文件备份后清理浏览器站点数据再恢复，属于需要人工干预的卡死点。

**电脑端 `.woov` 文件增长实测（`keystore.rs` 序列化实测，`ks_growth_probe`）**：

| PC 钱包内累计内容 | `.woov` 文件大小 | 每增加 1 个的边际体积 |
| :--- | :---: | :--- |
| 全新 keystore（初始 2 个库：1 v2 + 1 v1，无 `meta`） | **1,538 B**（带 `meta` 为 1,757 B） | — |
| 未烧毁、已确认备份的 v2 Vault（总库数 100 / 1,000） | 100 个：**55,882 B**（~55.9 KB） | **~555 B / 个**（加密紧凑密文内只存私钥与公钥种子，体积小） |
| 其中存在「未确认备份」Vault 时 | 单个未确认 Vault 比确认后多 **~1,164 B** | 因 `VaultEntry.pending_backup_patch` 又把整个加密 patch 嵌套存进了明文里再加密 |
| **v2 `All` 已烧毁 Vault**（用 20 个独立烧毁样本线性拟合） | 每多烧 1 个净增 **~3,189 B（≈3.11 KiB）** | `burn_record` 中 **`witnessLockHex`（586 字符）和 `preparedTxJson`（约 1.25 KB 的未签名交易 hex）永久保留**；`mark_burn_synced_to_guard` 只把 `burn_synced_to_guard` 改为 `true`，**文件大小同步前后一个字节都不变**（实测前后均为同值） |
| **v1 `All` 已烧毁 Vault** | 每多烧 1 个净增 **~13,204 B（≈12.9 KiB）** | v1 `witnessLockHex` 达 **4,354 字符**，`preparedTxJson` 内嵌 2,462 B 交易 hex（~4.9 KB 字符） |

> **为什么大 `.woov` 附加回手机时，比「新建库慢慢攒满 localStorage」更早爆 5 MiB？**
> 手机在「附加基础 `.woov` 文件」或导入状态文件时，会把整个 `baseEnvelope` 对象存进 `localStorage` 的 `baseEnvelope` 字段。`baseEnvelope.ciphertextB64` 就是上述 PC `.woov` 的密文 base64（占 envelope JSON 体积约 95% 以上）。
> 因此：**一份累积烧毁了约 ~1,550–1,600 个 v2 Vault（或约 ~350–400 个 v1 Vault）的 PC `.woov`**，大小就会逼近/超过 5 MiB。把它附加到手机浏览器存储时就会超配额失败（文件本身通过 AirDrop 传给新电脑、在新电脑 Tauri 原生文件系统里导入是毫无问题的）。

### 3.6 运行环境与长期可靠性约束（代码事实）

1. **手机端怎么打开 `?mode=guard` 页面（当前缺口）**：
   - `main.tsx` 通过 URL 查询参数 `?mode=guard` 或 hash `#guard` 进入 `MobileGuardApp`。
   - 但桌面设置页的 `openCompanionBtn`（`App.tsx:3167` 附近）**只有在 `previewMode` 下才会 `window.open` 打开新标签页**；正式打包的 Tauri App 里点击它只会 `setNotice` 弹一句提示文字 `Open ?mode=guard on your phone or browser tab`。
   - 仓库也没有内置给手机提供静态页面的局域网 HTTP 服务或部署地址。所以现实中用户要让手机打开 `MobileGuardApp`，得自己把前端静态构建产物（`dist`）部署到 HTTPS 站点，或在开发模式下自己把局域网 dev server 地址发给手机访问。**这不是“开箱扫一下就连上”的独立手机 App，而是一个需要自备网页入口的 PWA/网页伴侣页**。
2. **局域网非 HTTPS 访问会直接挂掉（`crypto.subtle` 只在安全上下文可用）**：
   - `mobileGuardProtocol.ts` 的 `sha256Hex`、`hmacSha256Bytes`（分别用于算 digest、6 位码和 256-bit QR HMAC `authTagHex`）都直接调用 `globalThis.crypto.subtle.digest` / `importKey`（无存在性保护，`mobileGuardProtocol.ts:221,233`）。
   - 浏览器只在 **Secure Context**（`https://` 或 `localhost`）提供 `crypto.subtle`。如果用户自己在局域网起服务，手机用 **`http://192.168.x.x:1420/?mode=guard`** 打开，IP 地址 HTTP 不是安全上下文 -> `crypto.subtle === undefined` -> **扫完码算 hash 或 HMAC 时直接抛 `TypeError: undefined is not an object` 类异常**，核心扫码确认流程跑不通。
   - 可靠打开方式只有：**HTTPS 托管页面**（配合 PWA 加到主屏幕）或在**本机电脑浏览器**用 `localhost` 打开 `?mode=guard`（但同机标签页就失去了“手机独立防双签/防同毁”的意义）。
3. **iOS ITP / 浏览器缓存清理风险仍在（设计文档自己预警过，代码尚未落地原生沙盒）**：
   - `docs/mobile-guard.md` §3 漏洞 3 明确提出“正式形态使用原生 App 沙盒文件，不能把浏览器缓存当唯一副本”。但当前 `v0.2.3` 仍是网页 `localStorage`。
   - `navigator.storage.persist()` 只能请求浏览器在磁盘紧张时不清理 storage bucket，**不能豁免 iOS Safari 对非添加到主屏幕网页的 7 天脚本可写存储限制（ITP）**，也挡不住用户手动清网站数据或换浏览器。
   - 代码对此有一定缓解：手机 UI 对 `unsavedChanges > 0` 会高亮提示「Save Shadow .woov」（导出 `.woov` 文件），并且支持 `handleExportGuardState` 导出完整 Guard 状态 JSON。所以**只要用户勤点导出影子 `.woov` 并保存到「文件」/iCloud Drive，浏览器存储被清也不丢备份**；如果完全依赖手机浏览器自动留着，那就是有窗口期的。
   - 另外导出走的是 `<a download>` 点击下载（不是原生系统分享面板），在部分手机浏览器/PWA 里下载体验因环境而异（未在真机 iOS Safari 实测 `<a download>` 的落盘路径，列入未验证事项）。

### 3.7 手机备份容量小结：「撑得住多大」分三层看

1. **文件格式 / 加密信封本身能撑多大？**
   - 非常大。`.woov` 就是带 Argon2id + AES-256-GCM 的 JSON 信封（外加密文内的 patch / tombstone 增量列表），电脑端导入/导出几万甚至几十万条记录都没有协议瓶颈。1,000 个已烧 v2 Vault 的 `.woov` 才约 **3.2 MB**，1 万个约 **32 MB**。**限制完全不在 `.woov` 文件格式上。**
2. **手机浏览器当影子备份库能撑多大？**
   - 容量上限：**不爆 `localStorage` 5 MiB 的话，当前 BURN 扫不了的常态下约 ~3,645 个 Vault；若只做 BACKUP 不花掉约 ~5,090 个；若完整 BURN 同步则约 ~1,907 个。**（若附加的是已经很旧的 `.woov` 大基座，可能几百到一千多个库就会提前把基座撑爆配额。）
   - 可靠性上限：**不如原生冷钱包备份可靠**（网页 localStorage + 非 HTTPS 打不开 crypto + 7 天 ITP 风险），必须配合**手动导出 `.woov` / `guard-state` 文件做冷备**才稳。
3. **扫码交互本身能撑多大 / 多频繁？**
   - 单次交互没有频率计数器或锁死限制（6 位 HMAC 码是按 `(lock_args, digest)` 域绑定的，不存在“一天只能扫 N 次”或“第 N 次码失效”的计数器限制；手机端 `approvedVaults` 幂等设计只防同一个 Vault 不同内容重签）。
   - 真正限制高频使用体验的是**每库的二维码密度和操作秒数**：`APPROVE` 码 109×109 模块只有 130px 内层大小，光线/显示器稍差就要扫几次；`BACKUP` 是 141–145 模块高密度码；`BURN` 码完全扫不了。按一个 Vault 完整走「扫码 + 输 6 位码」约 5–10 秒估算，建 100 个新库要纯手动操作约 **8–17 分钟**，建 1,000 个要 **1.4–2.8 小时**（时间成本为按操作耗时的估算，非实测批量跑出的工时）。

---

## 四、改进优先级建议（本次只测量未改生产逻辑，供后续排期参考）

1. **P0 — 修 `BURN` QR 超容与崩溃兜底**：
   - 立即在 `QrCodeBox` 加 `try/catch`（或包一层 ErrorBoundary）并在超容时降级展示「Copy URI」按钮和错误提示，**绝不能因为画二维码失败把主钱包 UI 搞白屏**。
   - 压缩 `GuardBurnPayload`：外层 `burnRecord` 与 `tombstoneCipherB64` 高度重复，`tombstone` 密文本身已 AEAD 认证且自包含（内含全部 `BurnRecord`），外层重复字段可以大幅砍掉；同时把传输格式从「JSON 字段名 → base64url」改为**紧凑二进制结构（定长字段 hex/raw bytes 拼接或 CBOR）再 base64url**，可省掉近一半体积，让所有正常 BURN QR 回到 < 1 KB。
   - 同步补齐「BURN 未同步时恢复不复活私钥」的保护：例如新电脑导入影子备份恢复私钥前，强制联网按 `lock_args` 核对链上 `findTransactionsByLock` / 输入 live 状态，凡链上已有花费历史的 Vault 一律按已烧毁处理、不恢复 `sk_seed`（代码里 `fetchVaultChainStatus` 已有链上历史查询能力，只是导入 keystore 这一步是纯本地离线逻辑）。这是治本补丁。
2. **P1 — 把日常 `APPROVE` 与 `BACKUP` 码的像素密度降下来**：
   - 最小成本改 UI：`APPROVE` 的 `QrCodeBox` 不要放在挤在表单里的小角落 `size={156}`（内层才 130px），改到弹窗或更大容器，并把 `size` 提到 **300–360px**（甚至按模块整数倍放大，避免非整数像素宽度）；`BACKUP` 弹窗 `size` 提到 **360–400px**。改动 2 行 prop 就能显著改善扫码成功率。
   - 根因优化：`APPROVE` 的 `destination` 用地址字符串（97 字符）占空间，若改为传输出 script/lock hash 或紧凑字节编码、去掉外层 JSON 冗长 key，URI 可从 ~780 B 压到 ~350–450 B，QR 版本能从 V23 降回 V14 左右，模块直接大一倍。
3. **P1 — 理顺 `PAIR` inline 逻辑**：
   - `MAX_INLINE_ENVELOPE_BYTES` 不应按裸信封 JSON 判断，而应**按编码后的最终 `pair` URI 字节长度判定**（例如 `uri.len() <= 2_200` 才内嵌，留出 QR V36 以下的安全密度上限）；或者干脆删除内嵌分支，统一走清晰的「导 `.woov` 基座文件 → 手机导入 → 扫码配对」三步，少一套死代码。
4. **P1/P2 — 手机存储加固与 PC 备份瘦身**：
   - `persistState` 的 `saveMobileGuardState` 包 `try/catch`：捕获 `QuotaExceededError` 后在手机界面明确弹「手机浏览器存储已满，请立即导出 Guard 状态与影子 `.woov` 文件并清理/迁移」提示，而不是静默卡在不出 6 位码。
   - 正式形态按 `docs/mobile-guard.md` 原规划迁移到原生文件沙盒（Tauri Mobile FS）或 IndexedDB 持久化文件；至少把「导出影子 `.woov`」在每次 BACKUP 后做成醒目的强引导，并提示使用 HTTPS 入口。
   - PC `.woov` 的 `prepared_tx_json`（`All` 冻结重推用）在**广播确认完成（`broadcast_completed == true`）后已无重推必要**（链上已成交，UTXO 已花），可在 `update_burn_receipt` 标记 `mark_broadcast_completed = true` 时清掉 `prepared_tx_json`（注意：不要在未确认前清，保留崩溃重推能力；`witness_lock_hex` 对 Partial 加费 RBF 有用，清理前需区分模式或等链上确认后再评估），能直接砍掉大部分 `.woov` 增长。
5. **P2 — 顺手小修**：
   - v1 `Partial` 默认初始手续费已改为按交易字节数 × 费率计算（默认/最低 1,000 sh/KB，且不低于节点 `min_fee_rate`），不再固定 2,000 shannons。
   - 根 `Makefile` / `contracts/*/Makefile` 对路径含空格（如 macOS `Application Support` 目录下的 worktree）不兼容（`TOP` 的 `abspath` 和 recipe 未加引号，以及空 `CLANG=""` 导出导致 `clang-finder` 失败）；`scripts/find_clang` 在 macOS 只搜了 `llvm`/`llvm@19+`，本机装的是 `llvm@18` 时 fallback 到了不支持 RISC-V 的 Apple `/usr/bin/clang`，可用 `CLANG=/opt/homebrew/opt/llvm@18/bin/clang` 显式指定。

---

## 五、复现步骤与本次验证记录

### 5.1 复现命令

在仓库根目录执行（需安装 LLVM clang 16+，本机使用 `/opt/homebrew/opt/llvm@18/bin/clang`，clang 18 产出的生产 `wots-c-lock` 与 Pudge Testnet 链上二进制逐字节一致）：

```bash
# 0) 准备测试脚本依赖（tests 的 dev-dependencies 均为已发布 crate）
# 生产合约 ELF（无 debug-assertions）-> build/release-nodebug/
./scripts/build-prod-contracts.sh

# 默认 make build 风格合约 ELF（含 debug-assertions）-> build/release/（避免 make 在含空格路径下的问题，直接用等价 cargo 命令）
RUSTFLAGS="-C target-feature=+zba,+zbb,+zbc,+zbs -C passes=lower-atomic -C debug-assertions" \
CLANG=/opt/homebrew/opt/llvm@18/bin/clang TARGET_CC=/opt/homebrew/opt/llvm@18/bin/clang \
TARGET_AR=/opt/homebrew/opt/llvm@18/bin/llvm-ar \
  cargo build --target=riscv64imac-unknown-none-elf --release -p wots-c-lock -p wots-plus-lock
mkdir -p build/release
for b in wots-c-lock wots-plus-lock; do
  cp target/riscv64imac-unknown-none-elf/release/$b build/release/$b
  /opt/homebrew/opt/llvm@18/bin/llvm-objcopy --strip-debug --strip-all build/release/$b
done

# 1) CKB-VM 单笔 cycles / 字节 / 理论区块打包测试（输出 build/bench-chain-results.json）
cargo test -p tests bench_block_capacity -- --ignored --nocapture

# 2) 真实 CKB v0.210.0 节点 E2E（下载官方 release 二进制后指定 CKB_BIN）
# 下载地址：https://github.com/nervosnetwork/ckb/releases/tag/v0.210.0 （ckb_v0.210.0_aarch64-apple-darwin-portable.zip）
CKB_BIN=/path/to/ckb-v0.210.0 cargo run -p tests --release --example node_block_e2e
# 输出 build/bench-node-e2e-results.json（可用 BENCH_RPC_PORT / BENCH_P2P_PORT 改端口）

# 3) 手机 Guard / 备份真实 Rust 序列化探针（输出 build/bench-guard-rust.json 与 recovery case）
cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --release --example guard_backup_probe
cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --release --example ks_growth_probe

# 4) QRCode / jsQR / localStorage 模拟（需先在 apps/wots-vault 跑过 pnpm install）
(cd apps/wots-vault && node scripts/bench-guard-qr.mjs)
# 输出 build/bench-guard-node.json，并组装 build/bench-phone-shadow-assembled.woov

# 5) 用真实 Rust import_encrypted_backup 验证手机组装的影子 .woov 恢复结果
cargo run --manifest-path apps/wots-vault/src-tauri/Cargo.toml --release --example guard_backup_probe -- \
  --verify-shadow build/bench-phone-shadow-assembled.woov
# 输出 build/bench-guard-recovery-verify.json
```

### 5.2 本次已跑通的检查

- 合约生产构建 `./scripts/build-prod-contracts.sh`：`wots-c-lock` **48,504 B**（与 Pudge Testnet 链上 code cell 字节完全一致）、`wots-plus-lock` **52,344 B**。`build/release` 默认 `make build` 风格 ELF 为 **64,624 B** 和 **68,040 B**（合约源码未改动，体积与基线相比**无变化**，远低于 100 KB 建议线与 500 KB 上限）。
- 基准测试 `cargo test -p tests bench_block_capacity -- --ignored --nocapture`：**通过**（所有构造交易均通过 `ckb-testtool` 真实 RISC-V CKB-VM 验签，区块打包 molecule 字节数精确公式断言通过）。
- 真节点 E2E（`ckb v0.210.0` 隔离进程、独立 `/tmp` 数据目录、Dummy PoW、无外部节点连接，测试结束自动 kill 子进程）：全部跑通，357 笔块被接受上链，358 笔块被 `ExceededMaximumCycles` 拒绝。
- `make test`（因 worktree 路径包含 `Application Support` 空格，运行时加了命令行覆盖 `TOP="$PWD"` 和 `CLANG=/opt/homebrew/opt/llvm@18/bin/clang` 以避免 Makefile 导出空 `CLANG` 导致 `clang-finder` 失败）：**exit code 0**，workspace 共 **25 个测试通过，0 失败**（`tests` 13 通过 + 我们 1 个基准按 `#[ignore]` 跳过，`wots-plus` 12 通过）。
- `src-tauri` `cargo test --lib`：**19 passed, 0 failed**。
- `cargo clippy -p tests --all-targets -- -D warnings` 与 `cd apps/wots-vault/src-tauri && cargo clippy --all-targets -- -D warnings`：均 **0 warning / 0 error**。
- 前端 `pnpm --dir apps/wots-vault build`（`tsc && vite build`）：**通过**（仅有原有的单 chunk >500 KB 提示）。
- `make build`（原样不带覆盖在此含空格 worktree 路径运行）：**exit code 2**，失败原因为既有 `contracts/*/Makefile` 的 `TOP` 计算未处理路径空格（`cd: /Users/retric/Library/ Support/...: No such file or directory`），与本次改动无关；合约已用相同 `RUSTFLAGS` 的等价 cargo + `llvm-objcopy` 命令构建并核对体积。

### 5.3 未做/未覆盖的实测边界（诚实声明）

- 未用真实物理 iPhone / Android 手机对真实屏幕做摄像头扫码测试（`jsQR` 结果为软件模拟光栅与模糊/亮度模型下的结果；真机摄像头有自动对焦、多帧曝光、原生条码预处理等因素，实际体感可能好于或差于模型）。
- 未实测 iOS Safari 真机上 `<a download>` 导出 `.woov` 的实际保存位置、7 天 ITP 清理是否在实际设备上触发，以及 Tauri 打包后 `.app` 内打开 `?mode=guard` 的真实窗口/路由行为（依据代码静态确认 `window.location.search` 分支与按钮逻辑）。
- 未向公共 Pudge Testnet 广播新的大批量测试交易（避免占用公共测试网资源；链上对比使用了已在 Pudge Testnet 链上的只读部署代码与共识 RPC 数据，全部批量上链验证在本地隔离真节点 `ckb v0.210.0` 上完成）。
