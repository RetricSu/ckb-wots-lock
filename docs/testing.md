# `ckb-wots-lock` 测试与验证方案（Testing & Verification Plan）

> 版本：`v0.1.0`（已同步当前 `M8` 与 `RFC PR #446` 状态）
>
> 目标：通过 **外部权威参考实现 + 跨语言独立验算 + CKB-VM 安全边界审计 + Testnet 实弹回归** 四层验证体系，杜绝“自己写 `sign` + 自己写 `verify` = 自己测自己”的假绿陷阱。当前项目仅处于 **Testnet / Devnet 技术预览**，测试通过不等于主网真金安全审计通过。

---

## 0. 核心测试原则

1. **禁止只做自循环 Round-Trip**：如果 `ADRS` 字节序、位偏移或域标签在 `sign` 与 `verify` 两端同时写错，内部 round-trip 测试照样 100% 通过。核心密码学必须对接第三方参考实现（`XMSS/xmss-reference` 与 `XuJiandong/shrincs-rs`）。
2. **协议摘要必须跨语言双端校验**：`CKB_TX_MESSAGE_ALL`（RFC PR #446 Proposal，尚未定稿为正式 RFC）极易在长度前缀与字段顺序上出现链上/链下分歧，必须用独立脚本对照验证。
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

## 2. Layer 2 — `CKB_TX_MESSAGE_ALL` (RFC PR #446 Proposal) 跨语言互验

### 2.1 三方逐字节比对（参考 `ccc#667` 验证做法）

交易摘要构造必须在以下三处实现中**逐字节一致**：
1. **链上实现**：共享库 `crates/wots-lock-common`（被 `wots-plus-lock` 与 `wots-c-lock` 两个合约共同调用，`no_std` 流式读取 syscalls）；
2. **Rust 测试参考端**：`tests/src/tests.rs` 中的测试辅助构造函数（`compute_tx_message_all`，配合 `ckb-testtool` 真实 VM 验签）；
3. **独立极简参考脚本**：`scripts/verify_rfc446.py`（解析 Molecule `WitnessArgs` 表偏移提取原始 `BytesOpt` 切片，按提案字段顺序 + 本仓库 16 B 私有域标签 `b"ckb-wots-msg----"` 拼接后用 SHA-256 计算）。

> 范围说明：PR #446 本身仅定义字节拼接顺序（哈希算法可选），本仓库自定义了 16 B 域前缀与 SHA-256，因此上述互验验证的是**本仓库采用的变体**。除了 `tests/src/tests.rs` 的 `test_rfc446_python_crosscheck` 外，桌面端 Rust 后端 `apps/wots-vault/src-tauri/src/tx_builder.rs` 现已通过 `rfc446_message_all_matches_python_reference` 对 `scripts/verify_rfc446.py` 完成了**空 `None` 与非空 `Some(...)` `WitnessArgs` `BytesOpt` 切片、多输入及尾部 witness** 的逐字节交叉比对；正式签名链路（`prepare_vault_sweep_tx` / `sign_and_precheck_vault_tx`）均已改用 Rust `tx_builder` 而非前端 TS。

### 2.2 RFC PR #446 提案布局与流式边界用例

| 测试用例 | 覆盖目的 |
| :--- | :--- |
| **跨 32 KB 流式分块边界** | 分别构造 `32 KB - 1`、`32 KB`、`32 KB + 1`、`70 KB` 的 `CellData` 与 `Witness`，专门捕获 `LOAD_BATCH_LENGTH = 32 * 1024` 分块循环中的 off-by-one bug |
| **Input 内容篡改测试** | 签完交易后篡改 Input Cell 的 `capacity`、1 字节 `data` 或 `type_script` → **验签必败**（验证摘要布局真正承诺了输入内容） |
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
- **缺省目标 Output**：Partial 模式下交易没有任何 `Output[0]`（0 输出）→ **必须返回明确错误码 `MissingTargetOutput (16)`，绝不 panic**。

> 当前合约与测试口径说明：`PartialSingle` 固定绑定**全局 `Output[0]`**（`Source::Output, index = 0`），不存在按组输入位置对齐的 `Output[i]` 索引检查；因此测试覆盖的是“缺 `Output[0]` 报 16”和“篡改 `Output[0]` capacity/lock 报 13”，不包含也不声称实现“输入输出绝对位置错位检测”。现有 Partial 测试用例（`tests/src/tests.rs`）将 WOTS 组输入放在交易输入前部；合约通过 `GroupInput` syscall 按组绑定输入，未校验组在全局输入列表中的起始下标。

---

### 4.3 Partial 动态手续费与 Sponsor 冲突选币验收（P1-3）

- 确定性单测/失败用例（离线 mock，不触链）：`cd apps/wots-vault && pnpm verify:partial`（覆盖 v1 默认费率达标、30 输入 v2、多小 UTXO 合并、txA 未确认找零按 origin status 与冲突族双重排除、手动目标费不被 dust 找零静默抬高、签名前报价变化中止、分页去重与 RBF/预检拒绝）。
- 本地真 Devnet 预检（可选 opt-in，节点需 `min_rbf_rate > min_fee_rate`，如 offckb 默认 1,500/1,000）：先 `make build` 并编译 `wots_cli`，再运行 `CKB_RPC_URL=http://127.0.0.1:8114 pnpm e2e:partial`。实测在 `ckb 0.208.0` 隔离 devnet 全通过：v1 Partial 2,750 B→2,750 sh 上链确认；30 输入 v2 Partial 2,374 B→2,374 sh 上链确认；多张小额 Sponsor cell 合并上链确认；txA pending 时免重签 RBF 替换 txB 上链确认且不含 txA 未确认找零；篡改 `Output[0]` 被 VM 以错误码 13 拒绝。

## 4. Layer 4 — Pudge Testnet 实弹回归与钱包端验收

### 4.1 Pudge Testnet 真实链上验证（M6，已完成）

- 已通过 `make deploy-testnet` 将主力合约 v2 `wots-c-lock`（Type ID，`48,504 B` / `47.37 KiB`）部署到 **CKB Pudge Testnet**（`codeHash = 0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f`，部署 tx `0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53`），并通过 `apps/wots-vault/scripts/e2e-testnet-wots-c.ts` 在真实测试网节点与矿工共识下跑通：
  1. 单 Input 解锁交易：`0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8`（`9,793,226 cycles`）；
  2. 多 Input 同 Script Group 合并解锁交易：`0x05233e5bb34ef4e03e7df9beeb240e60b1da093915fb0cad67a210b3af208150`（`9,802,454 cycles`）；
  3. Partial Sighash 替换手续费 Cell RBF 重发交易：单次签名后先发 `txA`（`0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7`），未重签 WOTS+C 切换 Sponsor B 加费 250x 后发 `txB`（`0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0`，`11,452,227 cycles`），成功替换 `txA` 并上链确认。

### 4.2 桌面钱包与 Mobile Guard 验收（M4 / M7 / M8）

- **状态机防复签（M4 已实现）**：同一 Vault 完成一次签名后，本地立即持久化为 `Burned`（本机活跃库 `sk_seed` 置空 + `burn_record`）；模拟强行再次发起本地签名 → **必须被拒绝**（仅限本机活跃库，旧备份/快照的残余密文不在此保证内，见 P2-1）。
- **桌面钱包精修（M7 已实现）**：Devnet / Testnet 网络切换、钱包内一键 Partial Sighash Bump Fee 真实上链验证、v1/v2 Inspector 数据一致。
- **Mobile Guard 验收（M8 已实现，协议 `v: 2`）**：
  - Rust 后端 `guard.rs` / `keystore.rs` / `chain.rs` / `tx_builder.rs` / `lan_server.rs` / `mobile_sandbox.rs` 单元测试（当前共 **88 个测试全过**）覆盖：6 位 HMAC 码与 URI 编码、认证 tag 防篡改、tombstone AAD 绑定防伪造擦除、跨会话 5 次失败锁定与重配对验密、Rust 预检先于擦钥、原生沙盒反双签账本单调校验与 TLS 指纹钉扎、按需启停 Token/TTL LAN HTTPS 服务、`>= 12` 位弱口令拦截与旧 8 位兼容、分离备份门与 `DISK ONLY` 确认、恢复库链上核对隔离与防复活合并等；
  - 前端/跨语言脚本：`pnpm --dir apps/wots-vault verify:guard`（53 组生产参数 QR 体积与 `jsQR` 解码、超容降级卡片、无 Web Locks fail-closed、TS 组装影子 `.woov` → Rust 真实导入的 A/B/C 防复活闭环）、`verify:guard-tabs`（真实双 Chrome 标签 Web Locks 并发互斥）、`verify:guard-ux`（配对/交接重显与内联报错 UX 回归）、`verify:lan`（局域网 HTTPS `403`/`200` Token 鉴权、证书指纹与配对全链路）、`verify:remediations`（密码策略与 Token 一致性、扫空文案、金库接力、非 PQ 警告、未配对备份向导与二次入账红警）；
  - **未作为已验收项的安全边界**：Mobile Guard 在“PC 已被恶意软件完全控制”模型下的拦截能力仍不成立（P0-3 Route A 边界，详见 [`product-security-review.md`](product-security-review.md)）；真机 iOS 签名/相机扫码/文件导出与 Android SDK 构建尚未在实体设备上实跑（当前环境无 Apple 签名证书与 Android SDK）。

> **历史口径修正**：M8 在早期草案中指 “CCC Remote Signing”，后来已正式改为 **WOOV Mobile Guard** 并完成（README 与 `spec.md` 一致）。CCC Remote Signing 已降级为“可能取消”，不再占用 M8 编号，相关旧护栏设想不再作为当前 M8 验收门禁。

## 5. 按里程碑的验收门禁（Exit Criteria）

> 注：下表为各里程碑合入时的历史验收记录；其中体积 / cycles / 单测数量为当时里程碑快照值（例如 M3 的 `65.77 KiB`、M7 的“后端 5 个单测”——截至当前分支实测 `src-tauri` `cargo test --offline` 已为 **88 个测试全过**）。当前未解决问题与威胁模型边界以 [`product-security-review.md`](product-security-review.md) 为准。

| 里程碑 | 必须满足的合入门禁 |
| :--- | :--- |
| **M2（`wots-plus` 核心）** | ✅ `cargo test -p wots-plus` 全绿：包含 `XMSS/xmss-reference` 官方 KAT 全字节匹配、极值边界、Checksum 拦截、双签伪造自证测试，且零编译警告、零 `unsafe`。 |
| **M3（v1 链上锁）** | ✅ `make build` 零警告且二进制 < 100 KB（实测 65.77 KiB）；`make test` 覆盖 Layer 2 全边界 + Layer 3 全错误码 + 独立 Python RFC PR #446 Proposal 布局互验 + 最坏情况 cycles 记录。 |
| **M4（Devnet 狗粮 + 钱包 v1）** | ✅ `make deploy-devnet` 部署 `offckb` devnet；`apps/wots-vault` 后端 `cargo test` + `clippy` + 前端 `pnpm build` 通过，真实 devnet 节点完成注资→Sweep 全流程 E2E（实测 15,981,962 cycles）。 |
| **M5（v2 `WOTS+C` + Partial Sighash）** | ✅ `WOTS+C` (292 B) 与 `XuJiandong/shrincs-rs` 100 组双向差分互验全绿；两套合约 ELF 体积 `66.45 KiB` / `63.11 KiB`；Partial Sighash 攻防用例与 `offckb` devnet 实测 E2E 全绿，并产出四档方案实测 cycles 对比表（`wots-c` **~10.4M** cycles）。 |
| **M6（Pudge Testnet 回归）** | ✅ v2 `wots-c-lock`（Type ID，`47.37 KiB`）部署至 Pudge Testnet 并留存部署记录（`codeHash = 0xfe32c5bd...`）；真实 Testnet 上跑通单输入（`9,793,226 cycles`）、多输入同 Group（`9,802,454 cycles`）及 Partial Sighash RBF 提费重发交易（`0x8ba362b1...`，`11,452,227 cycles`）。 |
| **M7（桌面应用打磨）** | ✅ `apps/wots-vault` 支持 Testnet / Devnet 切换、v2 `WOTS+C` 默认接入与 v1 兼容、持久化冻结签名的一键 Partial Sighash Bump Fee 与 v1/v2 Dual Inspector 对比（后端 5 个单测 + `clippy` + 前端 `tsc && vite build` 全绿，且脚本层已在 Pudge Testnet 端到端验证）。 |
| **M8（WOOV Mobile Guard，`v0.2.3` 已完成，协议 `v: 2`）** | ✅ `src-tauri` 88 个单测、`pnpm verify:guard`、`verify:guard-tabs`、`verify:guard-ux`、`verify:lan`、`verify:remediations`、`verify:partial`、`test:lifecycle` 全绿，并新增 `mobile_sandbox.rs` 与 `tauri.ios.conf.json`（`cargo tauri ios init`）。⚠️ 验收范围仍限于“防误操作 + 加密影子备份”威胁模型；P0-1、P1-2 与真机 iOS/Android 签名构建仍待后续完成。 |
