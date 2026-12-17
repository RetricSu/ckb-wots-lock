# `ckb-wots-lock` 测试与验证方案（Testing & Verification Plan）

> 版本：`v0.1.0`  
> 目标：通过 **外部权威参考实现 + 跨语言独立验算 + CKB-VM 安全边界审计 + Testnet 实弹回归** 四层验证体系，杜绝“自己写 `sign` + 自己写 `verify` = 自己测自己”的假绿陷阱，确保密码学与链上行为与生产标准严格对齐。

---

## 0. 核心测试原则

1. **禁止只做自循环 Round-Trip**：如果 `ADRS` 字节序、位偏移或域标签在 `sign` 与 `verify` 两端同时写错，内部 round-trip 测试照样 100% 通过。核心密码学必须对接第三方参考实现（`XMSS/xmss-reference` 与 `XuJiandong/shrincs-rs`）。
2. **协议摘要必须跨语言双端校验**：`CKB_TX_MESSAGE_ALL`（RFC 446）极易在长度前缀与字段顺序上出现链上/链下分歧，必须用独立脚本对照验证。
3. **合约安全按生产审计标准把关**：参考 [`shrincsnet/shrincs.review`](https://github.com/shrincsnet/shrincs.review) 与 [`ckb-devrel/ccc#667`](https://github.com/ckb-devrel/ccc/pull/667) 的验证实践，覆盖所有畸形输入、32 KB 流式边界与最坏情况 cycles。

---

## 1. Layer 1 — 密码学核心层（`crates/wots-plus`）

### 1.1 v1 (RFC 8391 `WOTSP-SHA2_256`) 官方 KAT 向量测试

- **参考实现**：[`XMSS/xmss-reference`](https://github.com/XMSS/xmss-reference)（`wots.c`、`xmss_commons.c`、`hash_address.c`）。
- **验证方式**：使用官方 C 参考实现针对固定测试种子 `(sk_seed, pub_seed)` 与固定消息生成确定性 Known Answer Tests（KAT），固化在 `crates/wots-plus/tests/kat_rfc8391.rs` 中，**逐字节比对**：
  - `derive_sk(sk_seed)` 产出的 67 个私钥链起始节点；
  - `chain(...)` 中间与末端节点；
  - `ltree(...)` 输出的 32 字节 `pk_root`；
  - `sign(...)` 输出的完整 **2,144 字节** 签名；
  - `recover_pk_root(...)` 恢复结果与 `pk_root` 必须 **bit-for-bit 一致**。
- **意义**：后续无论对 `wots-plus` 做任何纯 Rust 优化或切换 `ckb-opt-sha256`，只要 KAT 全过即可确保算法零偏移。

### 1.2 v2 (One-Off `WOTS+C`) 差分测试（Differential Testing）

- **参考实现**：[`XuJiandong/shrincs-rs`](https://github.com/XuJiandong/shrincs-rs)（仅作为测试期 `[dev-dependencies]` 引入，绝不污染 `no_std` 合约产物）。
- **验证方式**：随机生成 100+ 组种子与消息，跑双向交叉验证：
  1. `shrincs-rs`（`wots_c`）签名 → 本仓库 `wots-plus`（`wots_c`）验签，**100% 通过**；
  2. 本仓库 `wots-plus`（`wots_c`）签名 → `shrincs-rs` 验签，**100% 通过**；
  3. 篡改任意字段后，两边必须同时拒绝。

### 1.3 密码学属性与边界单元测试

| 用例类别 | 具体验证内容 | 预期结果 |
| :--- | :--- | :--- |
| **`ADRS` 规范性** | Big-Endian 字节布局 + `set_type()` 必须清零 Words 4..7 | 字节逐位符合 RFC 8391 Section 2.5 |
| **`base_w` 极值** | 全 `0x00` 消息（`csum = 960 = [3, 12, 0]`）；全 `0xff` 消息（`csum = 0 = [0, 0, 0]`） | 边界数字与校验和精确匹配 |
| **单比特雪崩篡改** | 分别翻转 `msg`、`sig`、`pub_seed`、`lock_args` 的任意 1 bit | `verify(...)` 全部返回 `false` |
| **Checksum 防推进验证** | 仅持有一份 `sig1`，将某消息位从 $d_1[i]$ 增大到 $d_2[i]$ 并手动推进链条 | 至少一个 Checksum digit 必然减小，无法前进，验签必败 |
| **双签伪造自证测试** | 用同一把私钥签署不同消息 $m_1, m_2$，在**不知 `sk_seed`** 的前提下拼出第 3 条消息 $m_3$ 的签名 | `verify(..., m3)` 必须返回 `true`，从代码层实证防双签必要性 |

---

## 2. Layer 2 — `CKB_TX_MESSAGE_ALL` (RFC 446) 跨语言互验

### 2.1 三方逐字节比对（参考 `ccc#667` 验证做法）

交易摘要构造必须在以下三处实现中**逐字节一致**：
1. **链上实现**：`contracts/wots-plus-lock`（`no_std` 流式读取 syscalls）；
2. **Rust 测试/签名辅助端**：`tests/`（以及后续 M5 Tauri 后端）；
3. **独立极简参考脚本**：约 30 行的独立 Python（或 TypeScript）脚本，直接读取 `mock_tx` JSON 按 RFC 446 拼接字节计算 SHA-256。

### 2.2 RFC 446 结构与流式边界用例

| 测试用例 | 覆盖目的 |
| :--- | :--- |
| **跨 32 KB 流式分块边界** | 分别构造 `32 KB - 1`、`32 KB`、`32 KB + 1`、`70 KB` 的 `CellData` 与 `Witness`，专门捕获 `LOAD_BATCH_LENGTH = 32 * 1024` 分块循环中的 off-by-one bug |
| **Input 内容篡改测试** | 签完交易后篡改 Input Cell 的 `capacity`、1 字节 `data` 或 `type_script` → **验签必败**（验证 RFC 446 真正承诺了输入内容） |
| **多 Input 同 Script Group** | 2 个共享相同 `lock_args` 的 Input Cell 在同一笔交易中花费 + Group 内多个 witnesses + 超出 `inputs.len()` 的尾部 witness → 仅验签一次且成功；篡改其中任意多余 witness 的 1 字节 → **必败** |
| **混合异构 Lock Group** | 交易同时包含 `always-success` / `secp256k1` Input 与 `wots-plus-lock` Input → 各自 Group 互不干扰，正确通过 |
| **`input_type` / `output_type` 绑定** | 保持 `WitnessArgs.lock` 不变，修改 `WitnessArgs.input_type` 或 `output_type` → **必败** |

---

## 3. Layer 3 — CKB-VM 链上执行与安全边界

借鉴 [`shrincsnet/shrincs.review`](https://github.com/shrincsnet/shrincs.review) 审计要点，所有链上验证均通过 `ckb-testtool`（真实 RISC-V 虚拟机执行 `build/release/wots-plus-lock`）完成：

### 3.1 错误码全覆盖与畸形输入防 Panic

| 错误码 | 名称 | 必测失败用例 |
| :--- | :--- | :--- |
| `6` | `ItemMissing` | GroupInput 缺失对应 witness |
| `8` | `Encoding` | 损坏的 Molecule `WitnessArgs` 字节 |
| `10` | `InvalidArgsLength` | `script.args` 为 `0 B`、`20 B`、`31 B`、`33 B` |
| `11` | `EmptyWitnessLock` | `WitnessArgs.lock` 为 `None` |
| `12` | `InvalidWitnessLockLength` | `WitnessArgs.lock` 为 `0 B`、`2,175 B`、`2,178 B`、`291 B`、`294 B`、`100 KB` |
| `13` | `SignatureVerificationFailed` | 签名翻转 1 bit / 篡改 Output `capacity` 或 `lock` |
| `14` | `CkbTxMessageAll` | `WitnessArgs` 解析或摘要构造异常 |
| `15` | `InvalidSighashMode` | 显式模式字节非 `0x00` (`All`) / `0x01` (`PartialSingle`) |
| `16` | `MissingTargetOutput` | `PartialSingle` 模式下交易缺少 `Output[0]` |

> **防 Panic 铁律**：任何上述畸形输入或超大输入，在 CKB-VM 中只能返回对应错误码，**严禁发生 slice 越界 panic 或 OOM**。

### 3.2 最坏情况 Cycles 与二进制体积审计

1. **均值 vs 最坏峰值 Cycles**：
   - 使用 `ckb-testtool`（配合 `ckb-debugger`）同时测量：
     - **常规随机交易**的消耗 cycles；
     - **最坏情况交易**：通过调整输出/时间戳使 `CKB_TX_MESSAGE_ALL` 摘要的 64 个 nibble 尽量接近 `0`（让链上 `chain` 补跑接近上限 `15 × 64` 步），记录峰值 cycles，确保留有充足安全余量。
2. **RISC-V 二进制体积与内存审计**：
   - 监控 `build/release/wots-plus-lock` 文件大小（目标 **< 100 KB**，严格远低于 500 KB 上限）；
   - 验证 `crates/wots-plus` 与核心验签路径保持 **0 `unsafe`** 与 **0 动态堆分配（zero-alloc）**。

### 3.3 v2 Partial Sighash 攻防用例（M5）

针对 Lock Script 级 `SIGHASH_SINGLE | ANYONECANPAY` 模式，必须包含以下 Mempool 模拟测试：

- **替换手续费 Input + 找零 Output（加费重发）**：保持 `Input[0]`、`Output[0]` 与 WOTS+ 签名一字不变，将 `Input[1]` 与 `Output[1]` 替换为另一组更高手续费的 Cell → **必须通过**；
- **篡改目标 Output**：修改 `Output[0]` 收款 `lock` 或少转 `1 shannon` → **必须失败**；
- **重放攻击**：将同一份签名搬运到另一笔交易消费不同 `OutPoint` 的相同 `lock_args` Cell → **必须失败**；
- **缺省或错位 Output**：故意删除 `Output[0]` 或使目标 Output 索引不匹配 → **必须返回明确错误码，绝不 panic**。

---

## 4. Layer 4 — Pudge Testnet 实弹回归与钱包端验收

### 4.1 Pudge Testnet 真实链上验证（M6，已完成）

- 已通过 `make deploy-testnet` 将主力合约 v2 `wots-c-lock`（Type ID，`48,504 B` / `47.37 KiB`）部署到 **CKB Pudge Testnet**（`codeHash = 0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f`，部署 tx `0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53`），并通过 `apps/wots-vault/scripts/e2e-testnet-wots-c.ts` 在真实测试网节点与矿工共识下跑通：
  1. 单 Input 解锁交易：`0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8`（`9,793,226 cycles`）；
  2. 多 Input 同 Script Group 合并解锁交易：`0x05233e5bb34ef4e03e7df9beeb240e60b1da093915fb0cad67a210b3af208150`（`9,802,454 cycles`）；
  3. Partial Sighash 替换手续费 Cell RBF 重发交易：单次签名后先发 `txA`（`0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7`），未重签 WOTS+C 切换 Sponsor B 加费 250x 后发 `txB`（`0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0`，`11,452,227 cycles`），成功替换 `txA` 并上链确认。

### 4.2 桌面钱包与 CCC Remote Signing 护栏验收（M4 / M7 / M8）

- **状态机防复签（M4 已实现）**：同一 Vault 完成一次签名后，本地立即持久化为 `Burned`；模拟强行再次发起本地签名 → **必须被拒绝**。
- **桌面钱包精修（M7）**：Devnet / Testnet 网络切换、钱包内一键 Partial Sighash Bump Fee 真实上链验证、v1/v2 Inspector 数据一致。
- **CCC Remote Signing 三条硬护栏（M8）**：
  1. 外部 dApp 发起 `sign_message` → **必须返回 `UserRejected` / 方法禁止**；
  2. 外部 dApp 连续发起两笔不同 `sign_transaction`（哪怕仅改动手续费）→ 第二笔 **必须触发单签熔断直接拒绝**；
  3. 同一 `requestId` 在 120 秒内因网络抖动重传 → 走 CCC `get_result` 缓存返回原结果，**绝不重新调起 WOTS+ 私钥签名**。

---

## 5. 按里程碑的验收门禁（Exit Criteria）

| 里程碑 | 必须满足的合入门禁 |
| :--- | :--- |
| **M2（`wots-plus` 核心）** | ✅ `cargo test -p wots-plus` 全绿：包含 `XMSS/xmss-reference` 官方 KAT 全字节匹配、极值边界、Checksum 拦截、双签伪造自证测试，且零编译警告、零 `unsafe`。 |
| **M3（v1 链上锁）** | ✅ `make build` 零警告且二进制 < 100 KB（实测 65.77 KiB）；`make test` 覆盖 Layer 2 全边界 + Layer 3 全错误码 + 独立 Python RFC 446 互验 + 最坏情况 cycles 记录。 |
| **M4（Devnet 狗粮 + 钱包 v1）** | ✅ `make deploy-devnet` 部署 `offckb` devnet；`apps/wots-vault` 后端 `cargo test` + `clippy` + 前端 `pnpm build` 通过，真实 devnet 节点完成注资→Sweep 全流程 E2E（实测 15,981,962 cycles）。 |
| **M5（v2 `WOTS+C` + Partial Sighash）** | ✅ `WOTS+C` (292 B) 与 `XuJiandong/shrincs-rs` 100 组双向差分互验全绿；两套合约 ELF 体积 `66.45 KiB` / `63.11 KiB`；Partial Sighash 攻防用例与 `offckb` devnet 实测 E2E 全绿，并产出四档方案实测 cycles 对比表（`wots-c` **~10.4M** cycles）。 |
| **M6（Pudge Testnet 回归）** | ✅ v2 `wots-c-lock`（Type ID，`47.37 KiB`）部署至 Pudge Testnet 并留存部署记录（`codeHash = 0xfe32c5bd...`）；真实 Testnet 上跑通单输入（`9,793,226 cycles`）、多输入同 Group（`9,802,454 cycles`）及 Partial Sighash RBF 提费重发交易（`0x8ba362b1...`，`11,452,227 cycles`）。 |
| **M7（桌面应用打磨）** | ✅ `apps/wots-vault` 支持 Testnet / Devnet 切换、v2 `WOTS+C` 默认接入与 v1 兼容、持久化冻结签名的一键 Partial Sighash Bump Fee 与 v1/v2 Dual Inspector 对比（后端 5 个单测 + `clippy` + 前端 `tsc && vite build` 全绿，且脚本层已在 Pudge Testnet 端到端验证）。 |
| **M8（CCC Remote Signing，延后）** | （延后至后续迭代）完成 `SignerCkbWots*` + `SignerJsonRpcProviderSession` + `@ckb-ccc/libp2p` 集成；3 条单签安全护栏集成测试全绿。 |
