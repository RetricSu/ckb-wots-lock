# WOOV（`ckb-wots-lock`）产品与安全设计评审报告

> - **评审基线**：commit `f4c1bb7`（`v0.2.3`，`main` 合并 PR #4 之后）
> - **评审日期**：2026-12-25
> - **评审性质**：只读产品与安全设计评审（未修改任何生产代码与合约，工作树评审前后保持干净）
> - **核验方法**：源码静态审计与调用链追踪 + 依赖源码核对（`ckb-script 1.2.1`、`ckb-gen-types 1.1.2`、`molecule`、`@ckb-ccc/core 1.25.0`）+ GitHub `nervosnetwork/rfcs` PR #446 原文核对 + Pudge Testnet 只读 RPC（`get_live_cell`）核验 + 独立只读交叉复核
> - **关联文档**：[`spec.md`](spec.md)、[`mobile-guard.md`](mobile-guard.md)、[`capacity-benchmark.md`](capacity-benchmark.md)、[`../README.md`](../README.md)

---

## 0. 结论速览（TL;DR）

1. **产品定位必须收敛**：WOTS+C（292 B 签名、严格一次一密、签后擦除私钥）**不适合做通用日常钱包**，适合明确定位为 **One-Off Cold Vault / Sweep Tool（一次性抗量子冷金库 / 扫尾器）**。链上体积与 cycles 不是瓶颈（实测单笔约 578 B、约 9.79M cycles、主网共识参数下每块约 357 笔独立扫尾，手续费约 0.0000116 CKB），真正的瓶颈是**非 HD 随机密钥带来的备份负担、不可逆操作心智与分发信任**。
2. **链上密码与合约骨架扎实**：WOTS+C 常量和 `SWN=2040` 防链拼接推进自洽、每库固定 32 B 随机盐 `r` 让同一摘要重签幂等、`pk_seed` 每库独立随机、合约正确排除 `lock` 字段并做域分离与分块流式加载；同一台电脑上签后擦除 `sk_seed` 能阻断本机重签。**主要漏洞不在 WOTS+C 数学本身，而在部署信任根、钱包不可逆操作时序、密钥库导入覆盖，以及 Mobile Guard 的安全边界宣传错位。**
3. **当前状态不具备上主网存放真实长期资产的条件**：本报告列出 **4 个 P0 级问题**（可导致全库集中盗币/冻结、单库永久锁币或本地私钥批量丢失）、**4 个 P1 级问题**（定位/可用性/私钥边界缺陷）以及若干 **P2 级表述与文档一致性问题**。建议在完成链上不可变代码部署与 P0 时序修复、并完成第三方审计前，仅限 Testnet / Devnet 与明确警示下的自用测试。

### 严重度定义

| 级别 | 定义 | 发布门槛 |
| :--- | :--- | :--- |
| **P0** | 可导致集中盗币、资金永久锁死、私钥不可恢复丢失，或核心安全承诺在其隐含威胁模型下被直接绕过 | 主网部署 / 接触真实资金前必须修复或完成架构整改 |
| **P1** | 显著放大人身/环境失误风险、破坏核心产品叙事、导致主要流程失败或安全保护静默失效的设计缺陷 | 公开测试网推广或内测扩大前优先修复 |
| **P2** | 参数/标准状态表述不准确、文档口径不一致、安全加固与默认值改进建议 | 纳入近期迭代排期 |

### 问题总览表

| 编号 | 级别 | 问题摘要 | 核心后果 | 核验状态 |
| :--- | :--- | :--- | :--- | :--- |
| **P0-1** | P0 | 全部金库共用 `hashType: "type"` 代码 cell，而该 Type ID cell 由单把 secp256k1 私钥控制 | 持钥者（或攻破 secp256k1 的量子攻击者）可替换代码解锁全部存量金库，或销毁代码 cell 冻结全部旧地址交易 | **OPEN（需不可变 `data2` 或永久不可花 lock 部署）** |
| **P0-2** | P0 | 擦私钥早于链上预检；`broadcast_completed` 混淆“已发送/待确认/已上链”；CCC 缓存掩盖交易被淘汰 | 低费率或异常 `All` 交易卡内存池 → 误同步 BURN 删除 PC 冻结交易原文与手机私钥补丁 → 交易掉出内存池后永久锁币 | **REMEDIATED（PR #11 + P0-2 Phase 2：Rust 组装 + `test_tx_pool_accept` 预检先于擦钥 + `BurnLifecycle` `>= 6` 块无缓存确认）** |
| **P0-3** | P0 | Mobile Guard 实为“防误操作锁”，但可被 PC 侧单方面绕过（自配对、6 位码无限制爆破、展示字段与 digest 未绑定） | 在“PC 前端被污染 / 能调 Tauri IPC”模型下，手机授权可被完全绕过；用户却容易把手机核对当成硬件 2FA | **MITIGATED (Route A)：跨会话 5 次尝试锁定、密码门槛重配对、Rust RPC tip 核验、严格 CSP；对称密钥与非硬件 2FA 边界仍在** |
| **P0-4** | P0 | 导入 `.woov` 直接覆盖本地 `keystore.enc`，不合并、不自动备份原库 | 导入旧备份会不可恢复地抹掉当前本地未包含于该备份的新建金库私钥（未配对时无其他副本即永久丢币） | **REMEDIATED（PR #8：按 `lock_args` 安全合并 + 写前快照 + 隔离核验）** |
| **P1-1** | P1 | “Send”实为全额无找零扫空，且可扫往非 PQ 地址；已烧毁地址二次入账无专门告警 | 部分支付需多跳中转；转出到普通 secp 地址后抗量子保护终止；旧地址收到延迟/误转款后不可花 | **REMEDIATED（Sweep-All 文案、Vault Relay、非 PQ 警告、已烧毁地址二次入账红警与禁用发送）** |
| **P1-2** | P1 | Partial 代付要求把 secp256k1 热钱包私钥粘贴进 WebView | 热钱包私钥暴露在前端 JS / React state 环境，破坏冷私钥隔离边界 | **OPEN（需将 Sponsor 签名进一步下沉或接入外部签名器）** |
| **P1-3** | P1 | Partial sponsor 单 UTXO 选取 + CCC 缓存优先 + 固定 2,000 shannons 初始手续费 | Bump Fee 可能选中上笔未确认找零导致替换失败；多输入或 v1 Partial 费率低于 `min_fee_rate` 被节点拒收 | **REMEDIATED（PR #10：动态费率、多 UTXO 合并、无缓存排除冲突族）** |
| **P1-4** | P1 | 未配对默认模式下所有新库直接 `backup_confirmed = true`，且建库预生成两个随机金库 | UI 与字段语义显示“备份已确认”，实际除本机硬盘外无任何副本，主打的防忘备份门默认不生效 | **REMEDIATED（分离 `addressUnlocked` 备份门、三选一向导、`DISK ONLY` 显式确认与诚实徽章）** |
| **P2-1** | P2 | “True Cryptographic Burn / 数学上不存在”表述过度 | 同一 `enc_key` 重加密覆盖无法抹除 SSD/快照/旧备份中的旧密文；BURN 同步前手机本就保留 `sk_seed` | **REMEDIATED（PR #9 文案校准）** |
| **P2-2** | P2 | 密钥库密码最低长度仅 8 字符 | 冷存储文件失窃后，离线 Argon2id 字典破解门槛偏低 | **REMEDIATED（新建/改密强制 `>= 12` 字符 + 弱模式拦截 + 实时熵值强度条；旧 8–11 位备份仍可解锁导入）** |
| **P2-3** | P2 | v2 `N=16` 注释写 “128-bit PQ security”；PR #446 被当作已定稿 RFC 引用；`PartialSingle` 文档写 `Output[i]` 实现为 `Output[0]` | 技术表述精度不足，易误导外部评审与第三方集成 | **REMEDIATED（PR #9 已校准 `wots_c.rs` 注释、`spec.md` RFC PR #446 提案状态与 `PartialSingle` 全局 `Output[0]` 规范）** |
| **P2-4** | P2 | 文档时效与产品暴露面不一致（M8 状态、旧基准报告、v1 真金可用、无严格 CSP / `xattr -cr`） | 读者误把已修复 Bug 当当前问题，或误判当前能力边界 | **REMEDIATED（严格 CSP、v1 仅保留教学/历史恢复并禁用新建资金金库、文档同步）** |

---

## 1. 评审边界与已经做对的设计（应当保留的部分）

在列举漏洞前，先明确哪些设计是合理且经得起代码核对的，避免修复时误伤正确架构：

1. **WOTS+C 常量和机制（`crates/wots-plus/src/wots_c.rs`）**
   - `L=16, W=256, SWN=2040`：验证端要求每条链 `digits_new[i]` 对应节点能推进到公钥（即隐式要求 `digits_new[i] >= digits_old[i]`）。两条合法签名的 digit 总和都等于 2040，因此若所有分量都 `>=` 另一组，则必有 `digits_new == digits_old`。攻击者不能通过“取两条签名各链最小值再补步数”来构造新摘要的签名。
   - **每库固定 32 B 随机盐 `r`**（`keystore.rs` `create_vault_entry` 生成一次后随 vault 持久化）：对**同一个** `msg` 重复签名会磨出同一个 `ctr`、得到逐字节相同的签名（幂等），不会像“每次随机新 `r`”那样在同一消息上额外泄露链位置。固定 `r` 也是签名公开字段，放 witness 中传输没有泄密问题。
   - `pk_seed`（16 B）与 `sk_seed`（16 B）每库独立 `OsRng` 生成，`hash_message` 绑定 `pk_root`、使用预填充 `pk_seed` 的 64 B 块与 `SF_*` 域分离标签，核心验签常数时间比较（`diff |= ...`）。
2. **链上摘要与脚本组处理（`crates/wots-lock-common/src/lib.rs`）**
   - 使用 `load_witness(0, Source::GroupInput)` 取当前锁组首 witness，并在摘要中排除 `lock` 字段（Molecule 严格模式 `WitnessArgsReader::from_slice` 与 PR #446 的 `compatible mode turned off` 要求一致）。
   - `All` 与 `PartialSingle` 使用不同 16 B 域标签（`ckb-wots-msg----` / `ckb-wots-part---`），杜绝跨模式重放；`lock` 长度严格匹配 `raw_len` 或 `raw_len+1` 并校验模式字节。
   - 32 KiB 缓冲分块流式哈希，避免 CKB-VM 4 MiB 内存下的大 witness / cell data OOM；多组混花、篡改输出、重放 OutPoint、翻转模式字节等均有失败测试（`tests/src/tests.rs`）。
3. **Partial 模式的安全经济模型**
   - 合约绑定了当前 `GroupInput` 所有输入的 `CellInput`（含 `OutPoint` 与 `since`）、`CellOutput`、`CellData` 以及 `Output[0]` 完整内容与 `data`。
   - 在当前 App 路径下，`Output[0]` 容量等于金库全部组输入总额（`ckb.ts:333`），因此**外部 Sponsor 无法从金库本金中抽走任何一分钱**；`Output[1..]` 与追加的非组输入完全由 Sponsor 自己出资、Sponsor 自负盈亏。
   - **不绑定 Sponsor 身份**是一个真正的亮点：一旦交易卡内存池或原 Sponsor 热私钥不可用，用户可换任意一个新的手续费赞助者重新组包提费，WOTS 私钥无需再接触。
4. **本机防重签与诚实用户防多机误操作**
   - `sign_once_and_burn_with_meta`（`keystore.rs:1527-1650`）在返回 witness 前先 `entry.wipe_secret()` 并 `fsync` 落盘（`keystore.rs:1636-1643`），本机第二次调用会被 `burn_record.is_some() || sk_seed_hex.is_none()` 拒绝。因此在**单台电脑、软件诚实**的前提下，“私钥本地不再重签”是成立的。
   - Mobile Guard 手机端 `approvedVaults` 使用 Web Locks 跨标签互斥 + `localStorage` 先落盘再发码 + 按 `lock_args` 锁死首个 `sighash_digest`（`MobileGuardApp.tsx`）。在**两台电脑的前端代码都诚实、由同一个诚实用户操作**的场景下，确实能拦住“第二台电脑用同一金库签另一笔交易”的人为失误。
5. **“非 HD 独立随机密钥”是一种自觉的安全取舍，而非疏漏**
   - 若所有 WOTS 密钥都由单一 HD 主种子派生，主种子可随时重新导出所有已花金库的私钥，无法销毁单个私钥。
   - WOOV 选择每库 `OsRng` 随机种子，正是为了让“本地销毁单把已用私钥”在逻辑上可表达。代价是备份集合随使用不断增长、不能靠一句助记词恢复——Mobile Guard 的增量加密 patch、burn tombstone、`HANDOVER` 本质上都是在为这一取舍提供工程补偿。**理解这一点，就能理解为什么不能简单地“退回普通助记词钱包”来解决备份问题。**

### 当前真正的威胁模型边界

- **合约与本机防重签能防住的**：链上 OutPoint 双花（共识保证）、单台诚实电脑上的本机重签（擦私钥保证）。
- **Mobile Guard 实际能防住的**：两台**软件诚实**的电脑被用户先后误操作时签出两笔不同交易（需手机 `localStorage` 状态完好）；新建金库在已配对且完成 `BACKUP` 后未手动导出备份的丢私钥问题（前提是手机网页存储未被清理且能找回对应 origin）。
- **Mobile Guard 防不住、但当前文案容易让人误以为能防的**：被污染或被攻击者脚本控制的 PC 前端 / WebView / Tauri IPC 调用方、伪造的手机端收款地址与金额标签、以及 PC 端单方面重置绑定。

---

## 2. P0 问题详述

### P0-1：共享 `hashType: "type"` 代码 cell 由单把 secp256k1 锁控制——全局托管后门、冻结开关与量子旁路

- **核验状态**：源码与配置核对一致；已通过 Pudge Testnet 公共 RPC 实时查询确认链上 cell 当前状态。
- **关键位置**：
  - `deployment/scripts.json:34-48`（测试网 `wots-c-lock`：`codeHash = 0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f`，`hashType = "type"`，`cellDeps[0].outPoint = 0xa6bd7e62...:0`）
  - `deployment/testnet/wots-c-lock/deployment.toml:8-11`（代码 cell 的部署 lock：`code_hash = 0x9bd7e06f...` 即 `secp256k1_blake160`，`args = 0x8e42b1999f265a0078503c4acec4d5e134534297`，`hash_type = "type"`）
  - `deployment/testnet/wots-c-lock/migrations/2026-12-16-220331.json`（`type_id = 0xfe32c5...`）
  - `apps/wots-vault/src-tauri/src/lib.rs:47-70`（`find_deployment_scripts_json` 优先读环境变量 `WOTS_DEPLOYMENT_PATH`、CWD 祖先 `deployment/scripts.json`、仓库路径，最后才回退编译期内嵌 JSON）与 `lib.rs:74-105`（`parse_deployment_entry` 硬编码 `depTxHash` / `codeHash`）
  - `apps/wots-vault/src/ckb.ts:75-83, 285-293`（地址 lock 使用 `deployment.codeHash` + `hashType`，交易 `cellDeps` 使用固定 `deployment.depTxHash` / `depIndex`）

**代码与链上证据**

1. CKB 的 Type ID 脚本（`type` 脚本，`code_hash = 0x0000...5459455f4944`）只约束同一 `type` script 的 **live cell 唯一性（0→1 创建、1→1 更新、1→0 销毁）**，并**不限制 `data`（代码内容）改变**。能否更新或销毁完全取决于该 cell 的 `lock` 脚本。
2. 我们实时调用了 `https://testnet.ckb.dev/rpc` 的 `get_live_cell`（参数 `tx_hash = 0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53`, `index = 0x0`），返回结果确认：
   - `status`: `"live"`；
   - `lock.code_hash`: `0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8`（标准 secp256k1）；
   - `lock.args`: `0x8e42b1999f265a0078503c4acec4d5e134534297`；
   - `type.code_hash`: `0x00000000000000000000000000000000000000000000000000545950455f4944`（Type ID）。
3. 核对了本地 cargo registry 中 `ckb-script-1.2.1/src/types.rs` 的 `extract_script_and_dep_index` 与 `select_version`：
   - `hashType = Type` 时从 `binaries_by_type_hash.get(&script.code_hash())` 取代码，**只匹配 `type` script 哈希，不校验 `data_hash`**；
   - `hashType = Data | Data1 | Data2` 时从 `binaries_by_data_hash.get(&script.code_hash())` 取代码，**强制要求代码字节哈希等于 `code_hash`**；
   - `Data`（`0x00`）固定映射到 `ScriptVersion::V0`，`Data2`（`0x04`）在 VM v2 激活后映射到 `ScriptVersion::V2`。这解释了 `docs/capacity-benchmark.md` 里用 `"data"` 实测报 `MemWriteOnExecutablePage` 的原因——它跑的是 2019 年的 VM v0，而不是代码坏了。

**攻击与事故场景**

- **集中盗币（含抗量子旁路）**：持有 `0x8e42b199...` 对应 secp256k1 私钥的一方（部署者本人、窃取开发者电脑或备份的攻击者，或**未来能破解 secp256k1 的量子计算机——这恰是 PQ 钱包的目标敌手**）可以消费 `0xa6bd...:0` 并重建相同 Type ID、但 `data` 为恶意锁代码（例如直接 `return 0` 恒通过）的新 cell。随后只需在花费存量金库的交易中把 `cell_deps` 指向新 outpoint，`codeHash = 0xfe32...` 对应的所有存量金库都会执行攻击者的代码，**无需破解任何一把 WOTS+C 私钥**。
  - 补充说明：存量用户的旧客户端虽然硬编码了旧 `depTxHash`（因旧 outpoint 已被消费而暂时 `DeadCell` 无法交易），但只要攻击者发布更新后的 `scripts.json`（或用户按指引恢复同步新部署配置），或攻击者通过任何途径让用户交易引用新 `cell_dep`，金库即被盗。
- **全局冻结（DoS）**：若代码 cell 被销毁（或被持有者单纯花掉且未在同交易中重建同 Type ID cell），链上将不存在 `type` script 哈希等于 `0xfe32...` 的代码 cell，所有硬编码引用旧 `depTxHash` 的金库交易均无法通过验证（死 cell 或找不到代码），所有未花费金库冻结。
- **公平性说明**：`hashType: "type"` 可升级在 CKB 通用 dApp 中是常见的有意设计（便于修 Bug）。问题在于 **WOOV 的产品承诺是“抗量子、长期冷存储、密码学隔离”**，却让全部金库的验证代码永远听命于一把经典椭圆曲线私钥，两者在信任模型上直接冲突。

**修复建议**

1. **首选：改用 `hashType: "data2"` 部署并引用代码**（绝不能用 `"data"`）：
   - 代码内容被 `data2` 哈希锁死，任何人都无法替换代码字节；
   - 不依赖固定代码 cell 永远存活：原代码 cell 即使被花掉，任何人都可以重新创建一份含相同代码字节的 cell 并作为 `cell_dep` 引用，其 `data_hash` 仍等于 `code_hash`，金库永久可验证；
   - 部署前在 `ckb-testtool` 与本地真节点（开启与主网一致的 CKB2023 规则）下实测 `"data2"` 下 ELF 验签与 cycles。
2. **若坚持 Type ID（保留固定 outpoint 的优点）**：代码 cell 部署完成后，将其 lock 换成**不可花费锁**（任何交易都无法满足的花费条件），使其永远不能被消费、更新或销毁。这样 Type ID 只是不可变代码的永久指针，任何单一私钥都无法改代码或删代码。若需升级版本，发布新的代码哈希与新的金库地址版本，**绝不让存量金库地址自动继承可变代码**。
3. 客户端清理 `find_deployment_scripts_json` 对环境变量和外部路径的隐式覆盖优先级（至少对生产真金构建关闭静默外部 `scripts.json` 覆盖，或对配置做哈希固定校验），降低本地配置被篡改后替换 `codeHash`/`cellDeps` 的风险。

**验收标准**
- Given 任一已部署生产金库地址，When 检查其 lock script 的 `hashType`，Then 必须是 `data2`（或引用已置于不可花费 lock 下的代码 cell），且不存在任何单一把 ECC 私钥能改变其所执行代码字节的路径。
- Given 原部署代码 cell outpoint 被消费/不存在，When 使用另一份含相同代码字节的 live cell 作为 `cell_dep` 花费该金库，Then 交易正常验签通过（针对 `data2` 方案）。

---

### P0-2：私钥擦除早于链上预检，且 `broadcast_completed` 状态失真与 CCC 缓存共同构成“永久锁币”事故链

> **修复状态（已闭环）**：Phase 1（PR #11：4 状态 `BurnLifecycle`、`getTransactionNoCache` 去缓存、`>= 6` 块确认后才允许 BURN 归档与清理、原样 Retry 与 HEX 导出）与 Phase 2（Rust 原生 `prepare_vault_sweep_tx` / `sign_and_precheck_vault_tx` 交易构造与摘要复核、擦私钥前强制执行 `estimate_cycles` + `test_tx_pool_accept` 预检、禁用旧 `sign_vault_tx` 裸摘要入口、动态 `All` 矿工费率档位）均已落地，详见 [`docs/p0-2-broadcast-lifecycle-remediation.md`](./p0-2-broadcast-lifecycle-remediation.md)。剩余固有边界为单一 CKB RPC 节点信任假设。

- **核验状态**：每一环代码逻辑均已核实；CCC 1.25.0 缓存源码已核实；完整事故链未在运行节点上动态实跑（见文末未验证事项）。
- **关键位置**：
  - `apps/wots-vault/src/App.tsx:238`（`sighashMode` 默认 `"all"`）、`App.tsx:239`（`partialInitFee` 默认 `"2000"`）
  - `apps/wots-vault/src/ckb.ts:339-351`（`All` 费率固定 `ceil(bytes * 2000 / 1000)`，无用户费率档；摘要由 TS 计算）
  - `apps/wots-vault/src/ckb.ts:364-387`（`finalizeAndBroadcastSweep` 在签名烧私钥之后才调 `estimateCycles`，且 `catch {}` 静默吞错后仍调 `sendTransaction`）
  - `apps/wots-vault/src/ckb.ts:182-197, 511-528`（`getTxStatus` / `waitForTxCommitted` 使用带缓存的 `client.getTransaction`）
  - `apps/wots-vault/src-tauri/src/keystore.rs:1636-1643`（`wipe_secret` + `save_durable_with_meta` 先落盘擦除 `sk_seed`）、`keystore.rs:1379-1401`（`mark_burn_synced_to_guard` 在 `broadcast_completed` 为真时删除 `prepared_tx_json`）
  - `apps/wots-vault/src/App.tsx:1662-1696`（`All` 分支拿到 `finalizeAndBroadcastSweep` 结果后无条件 `markBroadcastCompleted: true`，弹成功提示并自动 `handleOpenBurnSyncQr`）、`App.tsx:2611-2623` 与 `3060-3068`（`Retry` 按钮仅在 `broadcastCompleted === false` 时展示）
  - `apps/wots-vault/src/components/MobileGuardApp.tsx:929-938`（手机确认 BURN 时 `delete nextPatches[key]` 删除 `incrementalPatches` 并写入 `publicBurnReceipts`）

**问题分解**

1. **不可逆擦除发生在“交易能被链上脚本接受”被证明之前**
   - `All` 摘要由前端 TS 的 `computeCkbTxMessageAll`（`rfc446.ts`）计算，输入 `inputCells` 来自前端调用 `findCellsByLock` 返回的 `cell.cellOutput` / `outputData`（`ckb.ts` `prepareSweepTx`）。链上合约则用 `syscalls::load_cell` / `load_cell_data` 重新读取真实输入 cell 计算摘要。
   - 如果 RPC 在分页/游标扫描过程中遇到新区块、节点缓存不一致或恶意 RPC 返回了与真实输入 OutPoint 不完全对应的 `CellOutput`（例如 capacity/type/lock 字段差异），前端算出的 `messageDigestHex` 就不等于链上合约算出的摘要。**交易签名在链上永远无效，但 Rust 已把 `sk_seed` 擦除。**
   - `Partial` 同理（`computeCkbTxPartialMessage` 依赖前端传入的 `groupInputCells` 与 `tx.outputsData[0]`），只是 Partial 因可换 sponsor 重发而更容易暴露错误、且外部还有未签名前检查的机会——但当前流程同样先擦私钥再 `estimateCycles`。
   - 签名前没有任何 `test_tx_pool_accept` 或脚本干跑；签名后的第一次 `estimateCycles` 若因验签失败而抛错，还会被 `ckb.ts:380-382` 的 `catch {}` 当作“普通估算异常”吞掉并继续 `sendTransaction`。
2. **“已提交给 RPC”与“已确认上链”共用一个 `broadcast_completed` 布尔值**
   - `sign_once_and_burn_with_meta` 创建 `burn_record` 时先写 `broadcast_completed: false`（设计意图是此时可用 `prepared_tx_json` 做 crash-safe 重推，这一步是对的）。
   - 但 `finalizeAndBroadcastSweep` 在 `sendTransaction` 成功进入内存池后只是继续等 `waitForTxCommitted`；若超时返回 `"pending"`（测试网 180 秒、devnet 30 秒，网络拥堵时极易发生），前端**照样**把 `markBroadcastCompleted` 传 `true` 落盘，并立即弹出 BURN 同步二维码。
3. **BURN 同步删掉了重建交易与重新签名的全部材料**
   - 对 `All` 模式而言，重推交易必须同时具备“原始未签名交易字节（`unsignedTxBytesHex`）”和“冻结的 `witness_lock_hex`”。
   - 一旦用户在交易仍 `pending`（甚至后来已被内存池淘汰）时扫了 BURN：
     - PC 端 `mark_burn_synced_to_guard` 清掉 `record.prepared_tx_json`（`keystore.rs:1396-1398`）——`unsignedTxBytesHex` 丢失；而 `BurnRecord` 对 `All` 模式不保存完整交易输出字节（`partial_inputs` 为空、`partial_output_shannons` 为 `null`），只剩下单签名字符串 `witness_lock_hex` 和文本 `destination`，**无法重建出原交易**。
     - 手机端删掉 `incrementalPatches[key]`（手机原本持有的最后一份加密 `sk_seed` 副本），写入 tombstone 回执；以后再从手机影子备份恢复时，该库也是“已烧毁无私钥”。
     - UI 隐藏 Retry 按钮（因为 `broadcastCompleted !== false`），且 `hasLocalBurnRecord = true` 让 `fetchVaultChainStatus` 把生命周期固定显示为 `BURNED`，禁止再发起 Sweep。
4. **CCC 1.25.0 的内存缓存让“交易已被节点丢弃”看起来永远像“pending/sent”**
   - 核对 `@ckb-ccc/core@1.25.0`（`package.json` `^1.25.0`，`pnpm-lock.yaml` 锁定 `1.25.0`）`src/client/` 源码：
     - `client.ts:70`：`this.cache = config?.cache ?? new ClientCacheMemory()`（默认启用内存缓存）。
     - `client.ts:1034-1037` 及 `cache/cache.ts:38-48`：`sendTransaction` 在 RPC 发送成功后调用 `this.cache.markTransactions(tx)`，把该交易以 `status: "sent"` 记录进缓存。
     - `client.ts:1061-1072`：`getTransaction` 先调 `getTransactionNoCache`（真实 RPC），若 RPC 返回空（节点内存池已无此交易）则回退 `this.cache.getTransactionResponse(txHash)`，返回缓存中的 `status: "sent"`。
   - 因此当低费率 `All` 交易因内存池满或重启被节点淘汰时，WOOV 的 `waitForTxCommitted` 拿到的始终是 `"sent"`（既不匹配 `committed` 也不匹配 `rejected`），只会每 1.2 秒轮询直至超时返回 `"pending"`——**永远不会报告交易已丢失**。

**完整事故链复盘**

```text
用户用默认 All（2 sh/KB 固定费率）发起全额扫尾到外部地址
  -> sign_vault_tx 擦除 PC sk_seed 并落盘 burn_record(broadcast_completed=false, prepared_tx_json=原文)
  -> sendTransaction 进入节点内存池，180s 内未上链，waitForTxCommitted 返回 "pending"
  -> 前端无视 pending 写入 markBroadcastCompleted=true，弹绿色“交易已广播 (pending)”并自动打开 BURN QR
  -> 用户完成 BURN 扫码：
       PC 删除 prepared_tx_json（unsignedTxBytesHex 丢失）；
       手机删除 incrementalPatches[key]（最后一份加密 sk_seed 被删）；
       UI 隐藏 Retry 按钮，金库标记 BURNED。
  -> 该低费率交易后续被节点内存池淘汰/掉出池（旧 OutPoint 在链上重新变为未花费 live 状态）；
     前端因 CCC 缓存返回 "sent" 仍感知不到异常。
  -> 最终结果：链上 UTXO 真实存在且有钱，但全世界不再有任何私钥，也没有足够数据用残留 witness 重组交易，资金永久锁死。
```

另外，即使没有走到 BURN 同步：只要交易因低费率在内存池长期卡着而密钥已毁，`All` 模式既不能重签加费，也不能对“付给外部商户/交易所”的输出自己做 CPFP（子交易花的是收款方输出），用户没有任何自助出路。`docs/spec.md` §4.2 把 CPFP 列为首选缓解，前提是**收款地址也属于自己**，WOOV 当前 UI 并不检查或提示这一点。

**修复建议**

1. **把摘要与交易构造收口到 Rust 原生层**：Rust 接收明确的交易参数（输入 OutPoint 列表、目标地址、模式、费率）或完整交易字节，在 Rust 内组装交易、读取/核对输入 cell 并计算 `All`/`Partial` 摘要，不再信任 WebView 传来的独立 `messageDigestHex` 与 `inputCells`。
2. **擦私钥前必须过链上预检**：在 Rust 内完成签名与自验（`wots_c::verify` / `verify`），将 witness 填入完整交易后，先通过 RPC 做 `estimateCycles` + `test_tx_pool_accept`（或等价的脚本执行预检，**严禁吞掉验签失败错误**），确认费率 ≥ `min_fee_rate` 且脚本验签通过后，才执行 `sk_seed` 擦除与落盘。
3. **重写状态机，拆分状态字段**（废弃用 `broadcast_completed` 同时表达多种含义）：
   - `signed_and_frozen`：私钥已擦、冻结完整已签交易字节已 `fsync` 持久化（此时必须始终可重推）；
   - `mempool_accepted`：RPC 明确接受进池（仍必须保留冻结完整交易字节，允许随时手动重推与导出原始交易）；
   - `confirmed_on_chain`：通过 `getTransactionNoCache` 直连节点 RPC 查询到 `committed` 并经确认块数阈值（例如 ≥ 1 或按价值设 1–6 块）核对，或确认对应输入 OutPoint 已在链上索引中被该交易花费；
   - `guard_burn_archived`：在 `confirmed_on_chain` 成立之后才允许生成 BURN QR / 确认 BURN 同步 / 删除 `prepared_tx_json` / 删除手机 `incrementalPatches`。
4. **消除 CCC 缓存盲区**：`getTxStatus` 与 `waitForTxCommitted` 改用 `client.getTransactionNoCache(txHash)`（或构造 `client` 时禁用本地缓存层对发送状态的回退），当 RPC 返回 `undefined` 时返回 `"unknown"`/`"dropped"` 并明确提示用户“交易当前不在节点内存池中，请点击重新广播冻结交易（无需重签）”。
5. **`All` 费率动态化与清晰引导**：从节点估算或近期区块费率推荐档位（Low/Normal/High），允许用户在签名前选择费率并展示绝对手续费；文案明确提示“`All` 模式支付外部不可控地址时若卡费无法自行加费，急用或拥堵期请用 Partial 代付”。

**验收标准**
- Given 一笔构造后与链上真实输入 cell 摘要不符或低于节点 `min_fee_rate` 的交易，When 用户发起签名，Then 系统在进行任何 `sk_seed` 擦除之前拒绝并保留私钥可重试。
- Given 一笔已广播但在超时窗口内未 committed 的交易，When 超时发生，Then `burn_record` 保持未确认状态、PC `prepared_tx_json` 完整保留、Retry 按钮可见，且 `get_burn_receipt_qr` / `confirm_burn_receipt_sync` 明确拒绝执行。
- Given 交易已被节点内存池淘汰（RPC `get_transaction` 返回 null），When 前端查询状态，Then 显示“未在内存池中/可重推”而非无限 `pending`，并提供一键原样重推按钮。

---

### P0-3：Mobile Guard 的安全边界与宣传错位——不是独立 2FA，且可被 PC 侧单方面绕过

> **缓解状态（Route A 已落地）**：已实现跨会话按 `lock_args` 持久化 5 次失败锁定（`approve_failed_attempts` + `PendingApprovalSession`）、已配对 / `needs_resync` 状态下 `begin_guard_pairing` 强制验密、`reset_guard_for_lost_phone` 改为 Rust 直连 RPC 查 live tip（忽略调用方 `syncedTipBlock`）、严格 CSP（`tauri.conf.json`），并在设置页与发送审批卡明确标注非硬件 2FA 边界。对称 `pairing_secret` 仍存于 PC `device.json`，因此若 PC 被恶意软件完全控制，仍不能代替独立硬件签名设备。

- **核验状态**：所有路径均已对照 Rust 与 TS 源码核实（纯代码路径推导，未在编译后的 App 上动态执行绕过脚本）。
- **关键位置**：
  - `apps/wots-vault/src-tauri/src/lib.rs:571-612`（`begin_guard_pairing` / `confirm_guard_pairing`）
  - `apps/wots-vault/src-tauri/src/guard.rs:1412-1459`（`DeviceGuardState::begin_pairing`）、`guard.rs:1460-1500`（`confirm_pairing`）、`guard.rs:69-118`（`compute_guard_code6` / `verify_guard_code6`）、`guard.rs:1706-1730`（`verify_approve_code`）
  - `apps/wots-vault/src-tauri/src/lib.rs:416-491`（`sign_vault_tx`）、`lib.rs:660-700`（`get_sign_approval_qr`）、`lib.rs:797-835`（`reset_guard_for_lost_phone`）
  - `apps/wots-vault/src/components/MobileGuardApp.tsx:790-850`（`handleConfirmApprove` 与 6 位码计算）与 `1630-1760`（APPROVE 确认卡 UI 展示）
  - `apps/wots-vault/src-tauri/tauri.conf.json:23`（`"csp": null`）
  - `apps/wots-vault/src/App.tsx`（`authPassphrase` 在 WebView 输入并通过 IPC 传 `unlock_keystore`）
  - `apps/wots-vault/src-tauri/src/keystore.rs:1827-2005`（恢复库链上隔离与 `confirm_restored_vaults_chain_status`）

**核心定性：Mobile Guard 不是密码学意义上的“手机授权因子”**

`pairing_secret` 本质上是 PC 与手机共享的对称 HMAC 密钥：PC 端 `device.json` 明文保存 `active_pairing_secret_hex`（文件权限 `0600`），所有确认码都是 `HMAC-SHA256(pairing_secret, ...)` 的确定性计算结果。只要 `pairing_secret` 对 PC 端软件可见、且配对更换不需要旧手机授权，持有 PC 执行权的调用方就既能当“发码器”又能当“验码器”。

这并不否定它在“两台诚实电脑防误操作”场景的价值，但与 README、`mobile-guard.md` 和 UI 给普通用户营造的“手机是 Source of Truth / 单端授权签名 / 手机核对交易要素后放行”的心智存在明显落差。在 **威胁模型 B（PC WebView 前端被污染、存在 XSS / 恶意 npm 依赖，或任何能调用 Tauri command 的本地代码）** 下，存在以下已核实的绕过路径（任意一条都足够）：

1. **免密码、免手机重配对劫持（最直接）**
   - `begin_guard_pairing`（`lib.rs:571-589`）不要求输入密码、不检查用户二次确认；`guard_st.begin_pairing`（`guard.rs:1418`）只检查 `self.needs_handover`，**不检查 `self.paired == true`**，已配对状态可直接重新发起 `PAIR`。
   - 该方法生成新的随机 `secret_hex` 存入 `pending_pairing_secret_hex`，并把它编码进 `GuardPairPayload` 的 PAIR URI（`pairing_secret_hex` 字段就是原始 32 B 明文编码）。随后返回给调用方的 `GuardQrSession` 里同时包含 `uri` 和 `digest_hex`（即 `keystore_digest`）。
   - 调用方在本地从 `uri`（base64url 解码）解析出 `pairing_secret_hex`，调用前端现成的 `computeGuardCode6(secret, "PAIR", deviceId, "pair", keystoreDigestHex)` 算出正确 6 位码，再调用 `confirm_guard_pairing(code)`。
   - Rust 端 `confirm_pairing` 仅校验该 6 位码即把 `active_pairing_secret_hex` 替换为该新 secret、设 `paired = true`，**真实手机全程不知情、也不收到任何消息**。
   - 此后调用方自己知道 `pairing_secret`，可对任意 `sighash_digest` 本地算出有效 `APPROVE` 码并调用 `sign_vault_tx`。同时 `confirm_guard_pairing` 还会调用 `ks.mark_all_backups_confirmed`（`lib.rs:605`），把所有未确认备份金库的 `backup_confirmed` 直接置为 `true`，连 `BACKUP` 扫码门也一并绕过。
2. **6 位 APPROVE 码是无次数限制、无退避、不消费会话的在线爆破 oracle**
   - `verify_guard_code6`（`guard.rs:91-118`）把 HMAC 截断为 `% 1_000_000` 的 6 位十进制数（码空间仅 100 万）。
   - `sign_vault_tx`（`lib.rs:451-459`）先调 `guard_st.verify_approve_code(...)?`：若码错误，函数提前 `return Err(...)`，**不会烧掉私钥、不记录失败次数、不锁定、不增加退避、不失效任何会话**；只有码正确才会走到 `lib.rs:469` 的 `sign_once_and_burn_with_meta`。
   - 这意味着被污染的前端**甚至不需要劫持配对**：直接针对攻击者构造的交易摘要 `D_attacker` 循环调用 `invoke("sign_vault_tx", { ..., messageDigestHex: D_attacker, guardApprovalCode: "000000" ... "999999" })`。期望约 50 万次尝试命中，每次在 Rust 中只是一次微秒级 HMAC 比较，瓶颈仅是本地 IPC 往返，可在用户无感知（手机不弹窗、不响铃）的情况下完成。命中后 Rust 立即签名并擦除私钥。
3. **`lost-phone reset` 的检查项完全由前端自报**
   - `reset_guard_for_lost_phone`（`lib.rs:797-835`）只要求 `confirmed_primary == true`、`synced_tip_block > 0`（两者都是调用方传入的普通整数/布尔值，Rust 不自己发 RPC 验证 tip）以及一个正确的 keystore 密码。
   - 而密码本就由用户在 WebView `<input type="password">` 输入后通过 IPC 发送（`App.tsx` `authPassphrase`），被污染的 renderer 可以截获。随后同样走上面的自配对路径完成劫持。即便 `device.json` 丢失进入 `needs_handover` 走 HANDOVER 流程，`HANDOVER` QR 同样不含旧手机 `pairing_secret` 的授权签名（见 `guard.rs` `GuardHandoverPayload` 只有新 secret、rev、salt 与 keystore digest）。
4. **即便用户真的扫了真手机的码：手机展示的收款人/金额与所签 `digest` 之间没有哈希绑定**
   - `get_sign_approval_qr`（`lib.rs:660-700`）把调用方独立传入的 `sighash_digest_hex`、`destination`、`amount_shannons`、`fee_shannons`、`sighash_mode` 直接打包成 QR，用 `pairing_secret` 计算 `auth_tag`（`guard.rs:1659-1705`）。Rust **不解析交易、不根据交易计算 `sighash_digest`**。
   - 手机端 `handleConfirmApprove`（`MobileGuardApp.tsx`）验证 `auth_tag` 后，把 `p.destination`、`p.amountShannons` 展示给用户（UI 层只展示文本），随后调用 `computeGuardCode6(secret, "APPROVE", deviceId, lockArgs, sighashDigestHex)`。
   - **手机从不检查 `sighashDigestHex` 是否真的是 `destination` + `amount` + 输入构造出的交易摘要**；PC 的 `sign_vault_tx` 也只验证 `code` 是否对应传入的 `normalized_msg`（`lib.rs:436-458`），且接收独立的 `preparedTxJson` 存盘、不验证 `preparedTxJson` 与 `messageDigestHex` 的一致性。
   - 因此在“被污染的前端”场景下，即使不用自配对也不用爆破：前端直接调用正规 `get_sign_approval_qr`，传 `destination = 用户本来想付的正常地址`、`amount = 正常金额`、`sighash_digest_hex = H(付给攻击者地址的真实交易)`。Rust 打出完全合法的 `auth_tag`，**真手机上显示的就是正常地址和正常金额**，真手机发出 6 位码后，前端拿着它对攻击者交易签名，链上交易合法有效。

**非对抗环境下也存在的一处防复活软肋**

- 恢复导入的库会被正确隔离（`chain_unverified = true`），链上花费检查（`fetchVaultChainSafetyObservation` 查 `findTransactionsByLock`）能可靠识别**已经上链**的花费并擦除私钥。
- 但链上索引看不到“旧电脑已签名、但尚未广播或已被内存池淘汰”的交易。对这种“链上无花费、但有 live cell”的恢复库，代码最终依赖用户在 UI 上点击一次 `confirm_restored_vaults_chain_status`（`keystore.rs:1957-2000`）把脚本加入 `chain_confirmed_script_ids` 放行。
- 冷钱包灾难恢复的真实高风险场景恰恰是“旧电脑签名后还没广播就坏了”。用户为了把钱转走很容易点下确认再签一笔，随后旧电脑重启自动重推冻结交易——两笔不同摘要的有效签名进入网络即构成 WOTS 双签暴露。链上核对给不了“从未签过其他交易”的证明，这一点文档虽承认，但产品交互上只靠一次普通按钮确认，强度不足。

**修复建议（分两步走，先做诚实的边界声明）**

- **第一步（立即做，低成本）——校准威胁模型与文案**：
  - 在 README、`docs/mobile-guard.md`、设置页 Mobile Guard 卡片和 APPROVE 手机上明确写清：**“Mobile Guard 是防误操作与防丢备份的多机协同工具，不是硬件钱包或抗恶意 PC 的二次验证器；若电脑被恶意软件完全控制，不能依赖手机确认阻止盗币。”**
  - 若产品希望抵御“PC 恶意软件偷币”，真正有效的方向是把 WOTS 签名放到独立硬件（硬件钱包/安全芯片/隔离签名设备），或引导用户使用 Partial 让冷金库只向预先固定的收款地址打款。
- **第二步（若仍希望把它做成更强的授权门，必须同时补齐以下四点，缺一不可）**：
  1. **重配对与换绑必须获得旧手机密码学授权**：`begin_guard_pairing` 在 `paired == true` 时要求携带由**当前旧 `pairing_secret`** 对 PC 新生成的随机挑战 + 新设备公钥/ID 计算的有效 HMAC（且只能由旧手机端验证旧 secret 后产生——注意：若 PC 端也明文持有同一个 `pairing_secret`，PC 恶意代码照样能自己算旧 secret 的 HMAC！）。
     - **这是对称密钥方案的结构性上限**：只要 `pairing_secret` 同时存放在 PC 上，任何能读 PC 进程内存/IPC 的恶意代码都能拿到它自己签 HMAC。**因此若真要防“PC 被完全控制”，配对/审批必须使用非对称签名：手机持有只存在于手机端的私钥（如 WebCrypto 不可导出 ECDSA/Ed25519 密钥），PC 只存公钥**，所有审批 token 由手机私钥签名、PC Rust 用公钥验签。仅靠共享 `pairing_secret` 永远无法把 PC 本身排除出信任圈。
  2. **一次性审批会话 + 严格限次熔断（防在线爆破，对非对称方案同样必要）**：`get_sign_approval_qr` 在 Rust 持久化生成 `approval_session_id`（含目标 digest、交易哈希、全部展示参数、`max_attempts = 5`、过期时间）；`sign_vault_tx` 必须携带 `approval_session_id` 且参数与之完全一致，错码 5 次即永久作废该会话并写盘退避；签名成功立即消费会话（重放返回错误）。
  3. **交易要素与摘要原生绑定**：交易由 Rust 构造并计算摘要，`destination/amount/fee` 由 Rust 从同一交易提取；更进一步，手机端也不直接相信 QR 里的 `sighash_digest_hex`，而是在手机上根据 QR 里编码的紧凑交易字段（输入 OutPoint、金额、收款 lock script 哈希、模式等）用 JS 本地哈希重算 digest 后再参与签名/HMAC，使手机上展示的地址金额与被签名摘要密码学等价。
  4. **收紧 WebView 攻击面**：`tauri.conf.json` 配置严格 `csp`（仅允许 `self`、按需放行 RPC `connect-src`、禁内联脚本）；缩短解锁密码在 WebView 的驻留（用原生系统钥匙串或原生解锁窗口替代 WebView 密码框长期传递）；Lost-phone reset 的链上 tip 由 Rust 原生 RPC 获取而非接收前端整数。

**验收标准（针对“校准文案”与“升级为真授权门”分别验收）**
- 文案验收：Given 用户打开 Mobile Guard 设置卡片与 APPROVE 弹窗，When 阅读说明，Then 明确看到“防误操作/防丢备份而非抗 PC 恶意软件”的边界声明。
- 授权门验收（若升级为非对称方案）：Given 攻击者脚本控制 WebView 但无法接触手机私钥，When 尝试调用 `begin_guard_pairing`、伪造 APPROVE 签名或连续猜错 6 位码 5 次，Then 均无法产生签名；Given QR 中展示的收款地址与实际签名交易输出 lock 不一致，When 手机重算交易摘要，Then 手机拒绝发码。

---

### P0-4：导入 `.woov` 备份直接覆盖当前 `keystore.enc`——不合并、不留底，可抹掉本地新建金库私钥

- **核验状态**：源码已证实。
- **关键位置**：
  - `apps/wots-vault/src-tauri/src/lib.rs:316-349`（`import_encrypted_backup` 命令）
  - `apps/wots-vault/src-tauri/src/keystore.rs:1752-1786`（`import_encrypted_backup_with_meta` 直接 `store.save_durable_with_meta(path, ...)`）、`keystore.rs:1077-1115`（`write_atomic_secure` 通过 `.tmp` + `fs::rename` 原子替换原文件）
  - `apps/wots-vault/src/App.tsx:1914-1953`（`handleImportBackup` 直接调用，成功后显示 `importedOk`）
  - `apps/wots-vault/src/i18n.ts:1228-1229`（中文 `importModalSub`：“将先使用备份密码验证解密完整性，通过后原子覆盖本地密钥库。”）

**问题分析**

- 后端在解密备份信封成功后，直接把它写到当前钱包正在使用的 `~/.woov/keystore.enc` 路径：
  - **不与当前已存在的本地库按 `lock_args` 合并**（当前 `UnlockedKeystore` 若已解锁在内存，也直接被 `*ks_guard = Some(store)` 替换）；
  - **不先把原 `keystore.enc` 复制成 `.bak` 留存**；
  - 校验的只是**导入备份文件自己的密码**，不要求验证当前本地库的密码；
  - UI 虽然有一行副标题小字提到“原子覆盖”，但没有列出差异，也没有二次勾选确认，更不提示“当前库中有 N 个未烧毁私钥不在这份备份里，导入后将丢失”。
- 同时 `quarantine_restored_secrets_for_chain_check()` 会把导入库中所有私钥标记为 `restored_from_backup = true` 并进入链上核对隔离（这本身符合防复活设计），但**对当前库原本持有的本地原生私钥没有任何保护**。

**事故场景**

1. 用户在未配对 Mobile Guard 的情况下（默认状态）于本地陆续新建了 Vault #6–#10 并各收了 500 CKB。这些私钥**只存在于本机 `~/.woov/keystore.enc`**（未配对的库 `backup_confirmed` 也是 `true`，没有任何手机备份）。
2. 用户为了找回某个旧金库或测试恢复，打开“导入 .woov”，选择了上周导出的只含 Vault #0–#5 的 `.woov` 文件并输入其密码。
3. 本地 `keystore.enc` 被直接替换为上周快照。Vault #6–#10 的 `sk_seed` 从当前库中消失，且无自动 `.bak` 可还原。**链上 2,500 CKB 对应的私钥永久丢失。**
4. 次生问题：若导入的旧备份 KDF salt 与当前配对时记录的 `paired_kdf_salt_b64` 不同，下次解锁会在 `reconcile_with_unlocked_keystore`（`guard.rs:1344` 附近）判定 `binding_ok == false`，进入 `needs_handover = true` 并禁用常规 Guard 操作。

**修复建议**

1. **默认且唯一推荐的导入行为是“按 `lock_args` 合并”**：
   - 若本地已存在 `keystore.enc`（无论当前是否解锁），先读取并解密本地库（已解锁则直接用内存中的明文；已锁定则要求先输入当前库密码解锁后再合并）；
   - 以 `lock_args` 为主键求并集：本地已存在的未烧毁私钥一律保留（若本地已有 `burn_record`，绝不用导入项复活私钥）；仅把导入备份中**本地没有的**金库合并进来（若 `index` 与本地不同金库冲突，为合并进来的新条目重新分配 `max(index)+1` 的新 index 并更新映射）；
   - 合并后的库继承当前库的 `kdf` / `enc_key`（或提示用户设置新密码），写盘前再次保留一份合并前快照。
2. **若保留“完全替换（灾难恢复专用）”选项**：
   - 必须放在独立“灾难恢复”入口（日常解锁后的 Settings 里默认只显示合并导入）；
   - 强制先把当前 `~/.woov/keystore.enc` 复制到 `~/.woov/backups/keystore-pre-import-<unix>.enc` 并 `fsync` 校验可读；
   - 在弹窗中明确列出“本地独有、将被替换掉的未烧毁金库数量与地址前几位”，要求用户输入当前库密码 + 手动输入确认短语（如 `OVERWRITE`）后才允许执行。

**验收标准**
- Given 本地库含有备份文件中没有的未烧毁金库 #10，When 用户执行常规导入备份，Then 导入完成后 `load_wallet` 仍能找到金库 #10 且 `has_secret_key == true`（或完全替换流程已在写盘前生成经校验的本地 `.bak` 文件并展示给用户）。
- Given 导入备份与本地库存在同一 `lock_args` 但本地已 `burn_record`，When 合并导入，Then 该金库私钥绝不因导入而复活。

**修复状态（P0-4 已落地默认合并）**

- `import_encrypted_backup` 常规导入已移除“完全替换/覆盖”路径：仅当磁盘上不存在本地 `keystore.enc` 且进程内无已解锁会话时执行全新灾难恢复；一旦本地已有密钥库，一律执行按 `lock_args` 的并集合并（`import_backup_transactional`）。锁定时导入需额外提供当前本地密码以解密本地库，且与正常 `unlock_keystore` 一样先执行 `reconcile_with_unlocked_keystore`（device.json 丢失/绑定不符时 fail-closed 进入 `needs_handover`）。合并继承本地 `kdf`/`enc_key`/本地密码与 Guard 绑定，不因旧备份 KDF salt 触发误 handover。
- 冲突规则：本地 `burn_record` 或无密钥条目绝不从备份恢复私钥、不被修改也不因导入侧元数据差异报错；本地未烧毁私钥优先；若导入侧有经认证的 `burn_record`，按 `lock_args`+`variant` 身份对本地对应未烧毁条目执行擦除（保留本地真实公参与 `randomizer`，不覆盖为墓碑占位公参；保留 `broadcast_completed` 原值、`burn_synced_to_guard` 重置为本机未同步），因此手机 v2 占位公参墓碑经桌面落盘/重开/导出后可与含真实公参的库双向合并。未烧毁活钥之间若 `variant`/`pk_root`/`pub_seed`/`randomizer`/`sk_seed` 不一致则 fail-closed 报错且不写盘。导入侧同一 `lock_args` 多条目做确定性折叠（不同 `sk_seed` 或不同 burn `tx_hash` 直接拒绝；同 `tx_hash` 才按全序键选代表并合并 broadcast/synced/缺失 destination 字段；信封内外部回执集合独立 fail-closed 校验，同 tx 与 base 合并进度，不同 tx_hash 时优先已广播记录（同已广播则 base 优先）），本地库全局唯一 `lock_args` 与分 `variant` 唯一 `index` 不满足时拒绝合并。新合入 `lock_args` 按各 `variant` `max(index)+1` 重新分配 `index`（同步修正 `burn_record.index`），丢弃跨密钥库 `pending_backup_patch`，强制 `restored_from_backup = true`、`chain_unverified = true` 并清空验证/确认列表；`backup_confirmed` 在本地存在任何 Guard 绑定/handover/resync/recovery 状态时为 `false`（只有纯未绑定未配对本地才沿用未配对策略），绝不继承来源值。配对/Guard 绑定本地的新合入私钥可通过设置里的“重新配对手机 / Re-Pair Phone”走已验证的完整 base 信封归档（附带全量更新密钥库并核验 digest/6 位码后确认备份），避开旧增量补丁槽位冲突。重复导入幂等，不改写密钥库也不重置已完成的链上确认。
- 写盘与崩溃安全：应用启动持有数据目录排他单实例文件锁（`flock`），阻止两个进程并发操作同一密钥库；所有原子写经 `<file>.lock` 跨进程写锁串行化并传播文件 fsync 与目录 fsync 错误（不为“回读相同”伪造持久化成功）。有变更合并严格按：① 写并校验精确原盘字节预导入快照（含父目录 fsync）→ ② 先持久化清除 pending PAIR/handover 会话后的 `device.json`（旧 PAIR 码绝不跨重启/崩溃确认合并后新条目）→ ③ 带期望磁盘字节比对的 CAS 原子替换 `keystore.enc`。若发生 rename 后目录 fsync 失败（已替换但持久化未确认），合并报错并锁定当前内存会话（密钥清零），解锁与导入发布新会话前均强制做父目录 fsync（失败则不解锁/不发布），通过后才能以本地密码加载实际磁盘状态。另对共享签名写盘路径补齐失败收敛：`sign_once_and_burn` 在落盘失败（无论 rename 前后）均返回 Err 不返回 witness，rename 前失败回滚内存明文，rename 后目录同步未确认则置冻结并立即锁定会话、擦除全部 RAM 私钥（重解锁强制父目录 fsync 后才读盘），杜绝 `load_wallet` 暴露未提交 burn 记录。UI 只在导入事务成功后展示合并结果（含新增数、保留本地独有未烧毁数、执行烧毁数与快照提示），后续 RPC 刷新失败不会把已提交导入误报为失败，且文案明确合并导入不等于已备份到 Mobile Guard。
- **剩余工作（如未来重新引入“完全替换”灾难恢复）**：当前未提供非空本地库的一键完全替换入口；若未来需要，必须另设独立灾难恢复入口，在写盘前强制生成并校验预导入快照、向用户明确列出将被替换掉的本地独有未烧毁金库数量与地址前缀，并要求当前本地密码 + 手动输入确认短语。跨平台注意：进程级单实例锁与目录 fsync 在 Unix（`#[cfg(unix)]`）上强制生效；非 Unix 平台沿用原有写入路径，需另行验证目录句柄持久化语义。

---

## 3. P1 问题详述

### P1-1：“Send”实为全额无找零扫空；可扫往非 PQ 地址终止抗量子保护；已烧毁地址二次入账缺专门告警

> **修复状态（已落地）**：已将发送按钮与确认页文案改为「Sweep All & Burn Key (No Change) / 全额扫空并永久销毁此金库私钥（无找零）」，新增一键「Vault Relay / 金库接力」与非 PQ 目标地址警告（`non-pq-dest-warning`），并在已烧毁/无密钥地址收到新余额时展示红色高危告警（`burned-late-deposit-alert`）且保持禁用发送。

- **关键位置**：`apps/wots-vault/src/ckb.ts:259-362`（`prepareSweepTx` 只接收 `destinationAddress`，把全部 `liveCells` 合并成单个 `outputs[0]`）、`apps/wots-vault/src/ckb.ts:94-122`（`fetchVaultChainStatus` 在 `hasLocalBurnRecord` 为真时 `lifecycle` 恒为 `BURNED`，同时 `balanceShannons` 仍累加 live cells）。

**问题说明**

1. **产品叫“转账/Send”，实际是不可逆的“全额 Sweep & Burn”**：
   - 用户不能输入“只转 30 CKB”；一个金库一旦发起 Sweep，就是把里面所有 UTXO 全部转出到单一目标地址，然后该金库私钥永久销毁。
   - 想分多次付款只能预先把钱拆进很多个小金库（每个新金库创建时如果启用了 Guard，还要逐个扫 BACKUP 码 + 输 6 位码），或者先整库扫到一个外部中转地址再分笔付（多一跳、多一次手续费、多一个普通锁的暴露环节）。UI 必须把按钮与确认页直白写成“全额转出并永久焚毁此金库私钥（无找零）”，而不是让用户以为是普通部分转账。
2. **抗量子保护在转出后可能立刻终止**：
   - 目标地址 `destAddress` 接受任意合法 CKB 地址。基准报告里使用的目标就是普通 secp256k1 `ckb1...` 地址。
   - 用户把 PQ 金库里的钱“扫尾”到自己的日常 secp256k1 热钱包后，**这笔钱立刻回到经典椭圆曲线保护之下，抗量子属性归零**。对长期冷储用户，应该提供“一键转入一个新创建并已完成备份的抗量子金库（新 `lock_args`）”的一等流程（金库接力），并在目标为非 PQ 锁时给出明确提示。
3. **旧地址二次收款（late deposit / 地址误复用）后果严重但无专门告警**：
   - WOTS 地址在第一次花掉后私钥已烧；如果之后交易所延迟打款、他人误向历史收款地址退款，资金会进入同一个 `lock` 脚本。
   - 若发生在同一地址私钥仅本地擦除、但外部备份或另一台克隆电脑仍保留 `sk_seed` 的情况下，用户在另一台机器上还能看到私钥（未配对克隆机）并尝试再签，造成同一 `lock_args` 第二次签名暴露（虽然旧 OutPoint 已花，但新 UTXO 与已泄露链位置叠加，攻击者可构造伪造签名抢花）。
   - 当前 `fetchVaultChainStatus` 在本地有 `burnRecord` 时只把状态显示为 `BURNED` 并显示余额数字，**没有针对“已烧毁金库地址收到了新资金”的醒目红色不可花警告与“切勿再尝试签名”提示**。建议在 `burnRecord != null && balanceShannons > 0n` 时显示专用高危横幅，明确告知“旧地址已烧毁，新入账资金通常无法安全取出，请勿对该地址再发起签名”。

**验收标准**
- Given 用户进入发送确认页，When 目标为非抗量子锁或模式为全额扫尾，Then 页面显著标明“全额扫空、签后私钥销毁、目标若非 PQ 锁则转出后不再抗量子”。
- Given 一个 `burnRecord` 已存在的金库在链上重新出现 `liveCells`，When 同步链上状态，Then UI 显示“烧毁地址二次入账”专属高危告警并禁用对该库的一切新签名入口。

---

### P1-2：Partial 代付要求把 secp256k1 热钱包私钥粘贴进 WebView

- **关键位置**：`apps/wots-vault/src/App.tsx:231`（`useState` 保存 `feePayerPrivKey`）、`App.tsx:3554-3574`（Settings 中 `<input type="password">` 输入）、`apps/wots-vault/src/ckb.ts:424-508`（前端 `new ccc.SignerCkbPrivateKey(client, sponsorPrivKeyHex)` 直接在 JS 内签名）。
- **问题说明**：
  - README 强调“私钥只留在 Rust 后端、不进 WebView”，这对金库自身的 WOTS `sk_seed` 成立；但 Partial 模式要顺畅使用（也是唯一能自助加费提费的模式），用户必须把一把**持有热钱包余额的 secp256k1 私钥**以明文形式输入到 WebView React 状态中。
  - 在 `tauri.conf.json` 配置 `"csp": null`、前端加载多个 npm 依赖的环境下，这把热私钥可以被任何注入脚本或供应链恶意代码直接读取，盗走 Sponsor 热钱包里的全部资产。
  - 产品引导上存在矛盾：默认推荐自付 `All`（有 P0-2 卡费不可重签风险），而更安全的 `Partial` 又要求用户交出热私钥。
- **修复建议**：
  - 最低成本：将 `feePayerPrivKey` 从 React state 移到 **Rust 后端内存**（通过专用 Tauri 命令设置，Rust 用 `Zeroizing<String>` 持有、不落盘或落盘需加密，签名在 Rust 或原生侧完成，不返给前端）。
  - 更彻底：支持外部 Sponsor 签名（例如 CCC 外部 signer、硬件钱包、或二维码/PSBT 式离线 Sponsor 签名），WOOV 金库私钥与热钱包私钥都不暴露给前端脚本。
- **验收标准**
  - Given 用户在 Partial 模式下设置并更换手续费 Sponsor，When 调用 Sponsor 签名与广播，Then 前端 JS 全局变量、React state 与 DOM 输入框中均不出现完整私钥（私钥生命周期仅在 Rust `Zeroizing` 缓冲或外部签名器内）。

---

### P1-3：Partial 提费/代付的选币与默认手续费细节缺陷

> **修复状态（本分支）**：已修复并补充确定性单测与本地真 devnet（`ckb 0.208.0`，`min_fee_rate=1,000`、`min_rbf_rate=1,500`）预检。
> - 初始手续费改为按实际序列化字节数（Molecule `toBytes().length + 4`）× 用户费率计算，默认/最低 1,000 sh/KB 且不低于节点 `min_fee_rate`；确认页与 i18n 同时展示费率与绝对手续费。
> - Sponsor 选币只走无缓存 RPC（`findCellsPagedNoCache` + `getTransactionNoCache` + `getCellLiveNoCache`），排除 `pending/proposed` 未确认来源、`unknown/rejected` 状态、冲突族交易输出与已在内存池被花费的 cell；发送走 `sendTransactionNoCache` 不再把未确认找零写入 CCC 缓存。
> - 单张 UTXO 不足时自动合并多张安全 Sponsor cell 并按需输出 ≥61 CKB 找零；加费只改 Sponsor 输入与 `Output[1..]` 找零，`Output[0]` 与 WOTS 冻结 witness 由不变量断言保护，真节点篡改 `Output[0]` 测试按预期被 VM 以错误码 13 拒绝。
> - RBF 提费显式读取节点 `tx_pool_info`：仅当 `min_rbf_rate > min_fee_rate` 且上一笔仍为 `pending/proposed` 时本地校验 `fee ≥ txA 费用 + min_rbf_rate×size` 下界（未本地展开全部冲突后代费用与 Rule #5 图约束，统一由广播前节点 `test_tx_pool_accept` 权威预检兜底，失败即中止且不广播）；上一笔 `unknown/rejected` 时不承诺 RBF 关系；`committed` 时明确拒绝重提。实测 v1 默认 2,750 B→2,750 sh、v2 30 输入 2,374 B→2,374 sh、小额 Sponsor 合并与免重签 RBF 替换均在本地 devnet 确认上链。

- **关键位置**：
  - `apps/wots-vault/src/ckb.ts:11`（`MIN_SECP_CHANGE_SHANNONS = 61n * 100_000_000n`）、`ckb.ts:446-452`（`broadcastSponsoredPartialTx` 只找第一个满足容量条件的 cell 并 `break`）
  - `apps/wots-vault/src/App.tsx:239`（`partialInitFee` 写死默认 `"2000"`）、`App.tsx:1573-1615`（初始 Partial 广播直接用该固定值）
  - `docs/capacity-benchmark.md` §2.4（已实测 v1 Partial 2,000 sh 被节点以 `min_fee_rate` 拒绝）

**问题说明**

1. **固定初始手续费不随交易字节数伸缩**：
   - 节点共识 `min_fee_rate = 1,000 shannons/KB`。
   - `docs/capacity-benchmark.md` 已用真节点实测：v1 Partial 交易约 2,750 B，默认 2,000 shannons 折合约 **727 sh/KB < 1,000 sh/KB**，被节点以 `PoolRejectedTransactionByMinFeeRate (-1104)` 拒绝；该实测给的建议（v1 Partial 起步至少 3,000–5,000 sh 或按字节算费率）**尚未在代码中落地**。
   - v2 Partial 单输入约 866 B（2,000 sh 足够），但若同一金库合并输入较多（文档估算超过约 23 个输入使交易超过 2,000 B），固定 2,000 sh 同样跌破 1,000 sh/KB。虽然 Partial 被拒后可用 Bump Fee 加费救回，但首发失败且弹错误信息会让用户恐慌。
2. **Sponsor 只选单个 UTXO，且 `findCellsByLock` 会先返回 CCC 缓存 cell**：
   - 61 CKB 的门槛本身是合理的（CKB 占用容量规则 1 byte = 1 CKB，一个无 type 的 secp256k1 lock cell 约 61 字节，找零输出必须 ≥ 约 61 CKB）。问题在于代码只挑**单张** `>= fee + 61 CKB` 的 cell，不做多 UTXO 合并——如果热钱包里只有 5 张各 20 CKB 的零钱，即使总额 100 CKB 也报“Sponsor 没有足够 cell”。
   - **缓存污染推断（未动态实跑，标为待验证）**：核对 CCC 1.25.0 `src/client/client.ts:551-574`，`client.findCells` **先 `yield` 自 `this.cache.findCells(key)` 的缓存结果**，再 yield 链上索引器结果（并跳过 `cache.isUnusable`）。首次发送 Partial 交易时，`client.sendTransaction` / `sponsorSigner` 会把该笔交易写入缓存并把其未确认输出（含 `Output[1]` Sponsor 找零）标记为 usable、把已花输入标记为 unusable。
   - 如果用户在同一浏览器会话内紧接着点 **Bump Fee** 或**重推**，`broadcastSponsoredPartialTx` 遍历 `findCellsByLock` 时，可能第一个拿到的就是**上一笔待替换交易 `txA` 的未确认找零输出 `txA:1`**。用它当 Sponsor 输入构造 `txB` 会导致 `txB` 既花掉 `txA` 的输出（依赖 `txA`）又与 `txA` 抢同一批 WOTS 输入（冲突双花）——替换交易引用被替换父交易的输出是 mempool 不允许的结构，`estimateCycles` 或 `sendTransaction` 会失败。
   - 此外 `broadcastSponsoredPartialTx` 不做 RBF 显式检查（只检查 `feeShannons > currentFee`），且每次挑第一个 cell 可能导致新旧交易引入大量非预期输入变化，触发节点 RBF 策略限制（CKB 对 replacement 数量有限制，不能假设“无限次替换”）。

**修复建议**
- 初始手续费按估算交易序列化字节数与目标 `feeRate` 动态计算，并强制 `>= ceil(size_bytes * 1000 / 1000)` 的最低费率门槛；`partialInitFee` 改成费率（sh/KB）输入或档位选择而非固定绝对 shannons。
- Sponsor 选币查询使用无缓存 RPC（如 `findCellsOnChain` 或直连 RPC `get_cells`）并额外核对 `getTransactionNoCache` 状态：显式排除所有属于当前待替换交易（含其未确认祖先/子孙）输出的 cell；当单张 UTXO 不足时支持用 CCC `completeInputsByCapacity` 合并多张 Sponsor cell 并按需处理找零。
- 文档把“无限次 RBF 替换”改成准确表述：“在 CKB 内存池 RBF 策略与替代次数/费率递增规则允许范围内可免重签提费（WOTS 签名本身不失效）”。

**验收标准**
- Given 一个含 30 个 UTXO 的 v2 金库或任意 v1 Partial 金库，When 使用默认初始费率广播，Then 计算出的手续费折算费率 ≥ 1,000 sh/KB 且通过节点预检。
- Given 同一 Sponsor 刚发出一笔未确认 Partial 交易 txA 并立即 Bump Fee，When 选择新的 Sponsor 输入，Then 选中的输入不包含 txA 的任何未确认输出。

---

### P1-4：未配对默认模式下“假备份完成”语义失真，首次收款零备份保护

> **修复状态（已落地）**：已拆分为 `guard_backup_verified` / `local_backup_exported_at` / `unbacked_risk_acknowledged` 与统一门禁 `address_unlocked`；生产建库 `create_new_production` 仅创建 `v2#0` 且默认锁地址，未配对时通过三选一备份向导解锁（配对 Guard、导出并解密校验 `.woov`、或手动输入 `DISK ONLY` 并显示诚实的 `Disk-Only (Unbacked)` 徽章）。

- **关键位置**：
  - `apps/wots-vault/src-tauri/src/keystore.rs:1126-1152`（`create_new` 预创建 v2 index 0 与 v1 index 0 两个金库，均传 `backup_confirmed = true`）
  - `apps/wots-vault/src-tauri/src/lib.rs:373`（`create_next_vault` 中 `let backup_confirmed = !guard_st.paired;`）
  - `apps/wots-vault/src/App.tsx:2547, 2648, 2671` 等（UI 通过 `selectedVault.backupConfirmed === false` 锁收款地址、显示“完成备份”按钮）
- **问题说明**：
  - UI 的“未确认备份则锁地址”逻辑本身是完整存在的（`App.tsx` 多处检查 `backupConfirmed === false`）。
  - 但因为后端在未配对 Guard 时把所有新金库都写成 `backup_confirmed = true`，这道 UI 保护**在默认未配对模式下永远不会触发**。用户在未导出任何备份文件、未配对任何设备的情况下，开箱即可复制地址并往里面打真钱。
  - `backup_confirmed` 字段混合了两种完全不同的含义：“手机已确认收到影子备份”与“用户没开 Guard，所以跳过检查”，使代码审计、UI 图标和外部统计都会误以为该金库已有冗余备份。
  - 另外 `create_new` 默认预生成 v1、v2 各一个金库，与 `mobile-guard.md` 标榜的“不批量预备份（No Batch Pre-Minting）”存在细节张力（虽然数量只有 2 个，但初始收款地址未做任何备份就已 `backup_confirmed = true`）。

**修复建议**
- 拆分语义：用 `guard_backup_verified`（手机实际扫 BACKUP 确认才为真）表达手机备份事实；本地导出验证状态单独用 `local_backup_exported_at` 记录。
- 提供明确的开箱安全引导（首启 Setup Wizard）：在第一次展示收款地址前，要求用户**二选一完成**：
  1. 配对 Mobile Guard 并验证 `.woov` 基座已保存到手机；或
  2. 导出加密 `.woov` 到用户选择的文件位置并做一次“导入测试/摘要验证”。
- 若用户坚持跳过（允许高级用户跳过），按钮文案必须写“我已了解私钥仅存于本机硬盘、损坏即永久丢币，仍要暴露地址”，且内部字段不得伪装成 `backup_confirmed = true`。

---

## 4. P2 问题（表述精度、参数说明、文档与工程口径）

### P2-1：“真物理销毁 / 数学上不存在”表述过度，应改为准确的“活跃签名器擦除”

- **位置**：`apps/wots-vault/src-tauri/src/keystore.rs:920-924`（`wipe_secret` 仅对 String 调 `zeroize` 后置 `None`）、`keystore.rs:1221-1231`（用不变的 `self.enc_key` 重新 `EncryptedEnvelope::seal`）、`keystore.rs:1077-1115`（写 `.tmp` 后 rename 覆盖）。
- **事实**：
  1. 磁盘原子覆盖是通过创建新 inode 再 rename 替换旧目录项完成，旧 inode 的数据块在 SSD 磨损均衡、APFS 快照、Time Machine、卷影副本或文件恢复工具下仍可能被读到。而且**旧密文使用的 AES-GCM 密钥仍是同一把由密码派生的 `enc_key`**——只要密码未变，拿到旧密文的人即可解出被擦的 `sk_seed`（真正的密码学销毁 Crypto-shredding 要求销毁该数据专属的加密密钥 DEK，而不是用同一把 KEK/DEK 重写密文）。
  2. 手机端在 `BACKUP` 后本就存有一份用同一 `enc_key` 加密的 `sk_seed` patch，且在用户扫完 BURN 码之前**故意不删**（用于备份安全窗口）。此外，用户先前手动导出的 `.woov` 文件、手机之前导出的影子 `.woov` 文件里也都还存有这份 `sk_seed`。
- **为什么这不直接造成链上盗币**：只要地址永不复用，该金库原来的 OutPoint 一旦在链上被消费，共识就禁止任何人再花一次旧 OutPoint，此时即使有人从旧备份恢复了 `sk_seed` 也无币可偷。**私钥复活的真正危害场景是“地址被二次充值后重签”或“把残留私钥当成可用密钥跨设备误用”。**
- **建议**：README 和 UI 将 “True Cryptographic Burn / keys cease to exist mathematically / 物理真擦除” 统一改为准确表述：“从本机活跃密钥库中删除并零化私钥，确保本机钱包无法再对该金库签名”。同时明确提醒用户妥善处置历史旧 `.woov` 备份并绝不复用已花地址。

### P2-2：密钥库密码强度下限过低

> **修复状态（已落地）**：`MIN_PASSPHRASE_LEN` 提升至 `12`，在 Rust 与前端新建/改密时拦截全同字符、短周期重复、12 位连续 ASCII 与常见弱口令并展示实时熵值强度条；旧 8–11 位 `.woov` 备份仍可正常解锁与导入。

- **位置**：`apps/wots-vault/src-tauri/src/keystore.rs:26`（`MIN_PASSPHRASE_LEN: usize = 8`）；`KdfParams::new_random`（`m_cost = 65_536`（64 MiB）、`t_cost = 3`、`p_cost = 1`）。
- **风险**：`Argon2id(64 MiB, t=3)` 参数本身合理，但 8 位字符的密码在离线 GPU/FPGA 破解下强度有限。冷存储文件或手机加密影子备份一旦泄露（它们本就是密文文件，流转渠道多），攻击者可无限离线尝试。对于要对抗量子计算、保护长期大额冷储的密钥库，8 位最小长度与之不匹配。
- **建议**：将最低要求提升为“≥ 12 位随机字符，或 ≥ 5–6 个 Diceware 随机词”，并在 UI 实时显示基于熵估算的破解时间强度条（拒绝常见弱口令与纯字典词）。

### P2-3：参数安全等级、RFC 状态与 Partial 输出绑定的表述精度

1. **v2 安全等级注释**：`crates/wots-plus/src/wots_c.rs:15` 注释写 `N = 16 for 128-bit PQ security`。
   - `N = 16` 表示哈希输出截断到 128 bit：单目标原像复杂度经典约 $2^{128}$、Grover 量子查询下界量级约 $2^{64}$（考虑量子电路深度 MAXDEPTH 限制后实际难度更高），与 SPHINCS+-128s / SLH-DSA-128s 同属 **NIST Category 1**。
   - 这本身是一个合法可用的基线抗量子等级（v1 的 `n=32` 才是“约 128-bit 量子安全余量”，`spec.md:36` 对 v1 的描述是对的），但不要把 v2 的注释写成 “128-bit PQ security”。建议改为 `NIST Security Category 1 (128-bit classical preimage / ~64-bit Grover query complexity bound)`。若产品面向 20 年以上抗量子冷储，可在路线图中评估 Category 3/5 参数集。
2. **RFC 446 状态**：`docs/spec.md` 多处称 `CKB_TX_MESSAGE_ALL (RFC 446)` 为已对齐的最新标准。核对 GitHub `nervosnetwork/rfcs` PR #446（`https://github.com/nervosnetwork/rfcs/pull/446`）：截至本次评审时 PR 状态为 **open**，文件 front-matter 为 `Number: "0000"`、`Status: Proposal`、`Created: 2025-02-05`。建议文档统一写为 `CKB_TX_MESSAGE_ALL（RFC PR #446 提案，Proposal 状态）`，避免读者误以为已是合并编号为 0446 的正式 RFC。
3. **`PartialSingle` 输出绑定与 `spec.md` 不一致**：
   - `crates/wots-lock-common/src/lib.rs:260-280` 硬编码读取 `Source::Output, index = 0`（全局第 0 个输出）。
   - `docs/spec.md:290` §4.2 不变量第 2 条写的是“必须绑定索引对齐的目标 Output（`Output[i]`……防止输入输出错位）”。
   - **风险校准**：在当前 App 中所有 WOTS 组输入排在 `inputs[0..g]`、`Output[0]` 就是收款目标且其容量等于全部组输入总额，因此**当前不存在外部 Sponsor 偷本金或组错位的漏洞**。但对于把这个合约当成通用锁复用的第三方（例如把 WOTS 输入放在非 0 输入位置、或希望一笔交易有多个目标输出），全局 `Output[0]` 规则既不直观也不支持多收款输出。建议二选一：
     - 修改 `spec.md` 明确写明 `PartialSingle` 绑定的是**全局 `Output[0]`**，且 `PartialSingle` 语义定义为“全部组输入归集到唯一 `Output[0]`，其余输入输出归外部 Sponsor”，把它与单一收款出口语义对齐；或
     - 若要支持更通用的输出布局，改为绑定 `GroupInput` 首个输入在原交易中的绝对位置所对应的 `Output[input_pos]`，并在合约中校验组位置。

### P2-4：文档时效性、v1 真金暴露与发布信任

> **修复状态（主要项已落地）**：已配置严格 CSP、默认禁用新建 `v1` 资金金库（仅保留教学透视与历史库恢复），并同步 `README.md`、`docs/spec.md`、`docs/mobile-guard.md`、`docs/testing.md` 与 `docs/lan-guard-security-review.md`。Windows 构建与 macOS Developer ID 公证仍待后续发布基建补齐。

1. **M8 完成状态口径矛盾**：`README.md` 里程碑勾选 `M8 — WOOV Mobile Guard` 已完成；`docs/spec.md:359` 与 `spec.md:377` 仍写“M8，设计定稿，待实现”和“高优先级下一阶段”。建议统一更新 `spec.md` §5.3/§5.4 为当前实现状态（并注明协议版本 `v: 2`）。
2. **`docs/capacity-benchmark.md` 属于旧快照，部分标题级结论已被后续 PR 修复**：
   - 该报告测的是 commit `2864187`（PR #2），在其后合入了 PR #3（`c940a4d`：紧凑二进制 v2 QR、配额防爆、ErrorBoundary）与 PR #4（`69c1ce3`：内置局域网 HTTPS 服务与入口 QR）。
   - 本次源码核对确认**已经修复**的项：
     - “BURN QR 全部超出 2,331 B 抛错” → 已修（v2 BURN URI 实测约 244 B，文档 `mobile-guard.md` 表中有记录）；
     - “仓库没有任何 ErrorBoundary、`QRCode.create` 抛错白屏” → 已修（`qrUtils.ts` 的 `buildQrSvgPath` 捕获异常返回 `{ ok: false, error }`，`QrCodeBox.tsx` 渲染带“Copy URI”的降级卡片，另有 `ErrorBoundary.tsx`）；
     - “手机 `persistState` 未捕获 `QuotaExceededError` 导致 Promise 静默拒绝” → 已修（`tryPersistMobileGuardState` 捕获错误返回 `{ ok: false, isQuotaExceeded }`，配合 Web Locks 内 `persistInsideLock` 失败不发码）；
     - “仓库没有内置局域网服务，手机打不开页面” → 已修（`lan_server.rs` 默认启动 `0.0.0.0:17820-17829` 自签 HTTPS 静态服务，提供局域网入口 QR，且 `/guard-pair-base.json` 仅在未确认配对窗口内开放、带摘要核对）。
   - **仍然存在**的项：
     - 手机端仍是网页 `localStorage`（非原生 App 沙盒文件），有 5 MiB 配额硬顶与 iOS 非主屏网页 ITP 清理风险（代码已通过 Web Locks + 配额失败 fail-closed 防止静默发码，但不能防止浏览器清数据导致的备份副本丢失，仍需引导用户手动导出影子 `.woov` 冷备）；
     - 自签 HTTPS 需要用户在手机浏览器手动点“高级 → 继续”，IP/端口变化会改变 origin 导致 `localStorage` 隔离；
     - v1 Partial 默认 2,000 shannons 低费率被拒（见 P1-3）；
     - 根 `Makefile` / `contracts/*/Makefile` 在含空格路径（如 macOS `Application Support` 目录下的 worktree）下 `TOP` 未加引号导致 `make build` 失败，且 `scripts/find_clang` 对 Homebrew `llvm@18` 探测不全（开发工程问题，非链上风险）。
   - 建议在 `docs/capacity-benchmark.md` 顶部加历史快照声明（本次整理文档时已同步补上），防止读者误引旧结论。
3. **v1 教学合约不应继续面向真金金库开放**：v1 `WOTS+`（2,144 B 签名、15.2M–18.9M cycles、费率/容量表现均劣于 v2）在项目文档中已明确定位为“教学基线”。建议将 v1 保留在 Chain Inspector 教学与测试模块，正式资金创建金库默认仅开放 v2（避免维护两套资金路径）。
4. **发布信任与平台覆盖**：
   - macOS ad-hoc 签名要求用户执行 `xattr -cr "/Applications/WOOV.app"` 清除隔离属性，对冷钱包用户是高门槛的信任让渡。长期建议 Apple Developer ID 签名 + Notarization；过渡方案至少在 Release 页面提供签名发布的 SHA-256 校验清单与构建可复现说明（仓库已有 `scripts/reproducible_build_docker`，应在安装指引中引导高级用户核对哈希，而不是只教 `xattr -cr`）。
   - 平台仅 `x86_64` Linux 与 `aarch64` macOS，缺少全球桌面冷钱包用户基数最大的 **Windows**；无原生手机 App（Mobile Guard 依赖网页）。
   - 主网未部署且 Rust 代码写死只读取 `testnet`/`devnet`（`lib.rs:112`），`deployment/scripts.json` `"mainnet": {}`。上主网前应先完成 P0 修复与参数/代码不可变部署。

---

## 5. 分阶段修复路线图与优先级

### 阶段 0：立即执行的止血与沟通（1–2 天，无需架构改动）

1. 在 README、发布页与 App 内醒目位置标注当前版本**仅用于 Testnet/Devnet 技术预览，不建议存放真实长期资产**。
2. 在 Mobile Guard 卡片与 APPROVE 弹窗补充威胁模型说明（防误操作/防忘备份，不防被完全控制的 PC）。
3. 修正 README 中 “物理擦除 / 数学上不存在” 的绝对化表述、v2 `128-bit PQ security` 注释、RFC #446 Proposal 状态说明；给 `docs/capacity-benchmark.md` 加历史快照提示；统一 `spec.md` M8 状态。
4. 临时禁止默认 `All` 在余额较高或拥堵费率未知场景的无提示广播（或在 UI 默认推荐 Partial / 外部支持 RBF 的路径并提示风险）。

### 阶段 1：不可变的链上信任根（上主网前置硬性条件）

1. 用 `hashType: "data2"`（VM v2）部署生产 `wots-c-lock`，或将 Type ID 代码 cell 放入不可花费 lock；在真节点与 `ckb-testtool` 核对 ELF 运行 VM 版本与 cycles。
2. 客户端去掉对可变 `depTxHash` 单点的硬编码依赖（`data2` 方案下允许客户端自动寻找或内置多个同哈希代码 cell 源，并在 RPC 找不到时明确报错不替换代码）。
3. 移除生产构建中 `WOTS_DEPLOYMENT_PATH` 等外部路径对 `scripts.json` 的隐式覆盖，或要求显式开发者模式开关。

### 阶段 2：不可逆私钥擦除的正确时序与交易状态机（最高优先级代码整改）

1. 交易构造、摘要计算、witness 组装全部下沉到 Rust（保持与链上合约共用同一份 Rust 摘要实现 `wots-lock-common` 的纯函数核心，消除 TS/Rust 两套摘要代码漂移的可能——**这是比口头约定“两边一致”更治本的方案**）。
2. 执行严格顺序：
   ```text
   Rust 组装交易与摘要
     -> Rust 签名（内存中）并本地自验 WOTS 签名
     -> 生成完整已签交易，调 RPC estimateCycles + test_tx_pool_accept 干跑通过（不吞错）
     -> 原子 fsync 持久化完整已签交易（signed_tx_bytes + witness）到 keystore
     -> 擦除 RAM 与 keystore 中的 sk_seed 并再次 fsync
     -> sendTransactionNoCache 广播
     -> 用 getTransactionNoCache 跟踪至 confirmed_on_chain
     -> confirmed_on_chain 之后才开放 BURN 同步、删除冻结交易与手机私钥 patch
   ```
3. 状态查询改用无缓存 RPC，区分 `mempool_accepted / dropped_or_unknown / confirmed_on_chain`；只要未 `confirmed_on_chain`，永久保留“原样重推已冻结交易”与“导出已签交易 HEX”两个按钮（导出已签交易 HEX 可让用户脱离本钱包用任意工具或节点重推，是极强的兜底保险）。

### 阶段 3：密钥库数据安全与 Partial 私钥边界

1. 导入默认按 `lock_args` 合并，绝不静默丢弃本地未烧毁私钥；完全替换模式强制先备份原 `keystore.enc` 并二次强确认。
2. Partial Sponsor 私钥移出 WebView（Rust `Zeroizing` 内存管理或外部签名器）；启用严格 CSP；配置严格的依赖锁定与审计。
3. 修复 Partial 初始手续费按字节与费率动态计算、Sponsor 选币走无缓存并排除冲突族未确认输出。
4. 拆分 `guard_backup_verified` 与本地备份引导，首次暴露收款地址前强制完成一次可验证备份（或显式风险知情确认）；加强密码最小长度与强度条。
5. 对已 `BURNED` 但链上仍有余额的地址显示专属高危告警，杜绝二次收款误用；提供“金库接力”（扫入新建并完成备份的新 PQ 金库）一键流程。

### 阶段 4：Mobile Guard 的长期路线抉择（二选一，不要停留在模糊中间态）

- **路线 A（推荐，符合极简冷金库定位）**：明确保留为“防误操作多机互斥 + 增量影子备份工具”，放弃把它包装成“抗恶意 PC 的二次验证授权器”。把资源投入到**原生手机 App 沙盒（替代网页 localStorage）或稳定的 AirDrop/文件级备份体验**、硬件钱包/独立离线签名设备集成上。
- **路线 B（若要升级为真正的手机 2FA 授权器）**：必须改造成**非对称签名挑战响应**（手机持有不可导出的私钥并原生计算交易哈希、PC 只存公钥），加上一次性 `approval_session`、失败 5 次持久化熔断退避、重配对必须旧手机私钥签名授权、Rust 原生解析并计算交易摘要。仅修改对称 `pairing_secret` 或扩大 6 位码位数无法解决“PC 持有对称密钥就能自签”的根本缺陷。

---

## 6. 本次核验记录与未验证事项

### 6.1 已执行的核验（结果可复现）

1. **源码追踪**：通读并交叉比对 `contracts/wots-c-lock`、`crates/wots-plus/src/wots_c.rs`、`crates/wots-lock-common/src/lib.rs`、`crates/wots-plus/src/lib.rs`（接口部分）、`apps/wots-vault/src-tauri/src/{keystore,guard,lib,vault,lan_server}.rs`、`src/{ckb.ts,rfc446.ts,mobileGuardProtocol.ts,App.tsx}` 与 `components/MobileGuardApp.tsx`。
2. **依赖源码核对**：
   - 本地 `~/.cargo/registry`：`ckb-script-1.2.1`（`extract_script_and_dep_index`、`select_version`）、`ckb-gen-types-1.1.2`（`ScriptHashType::Data2 = 4`）、`molecule-0.8/0.9`（`from_slice` 走 `compatible = false` 严格校验）。
   - `@ckb-ccc/core@1.25.0`：通过 npm 官方 tarball 核对 `src/client/client.ts`（`getTransaction`、`findCells`、`sendTransaction`）与 `src/client/cache/cache.ts`、`cache/memory.ts`（`markTransactions` 记录 `status: "sent"`、`getTransactionResponse` 返回 `knownTransactions`）。临时文件已删除。
3. **标准状态核对**：拉取 `https://github.com/nervosnetwork/rfcs/pull/446.diff` 核对 `CKB_TX_MESSAGE_ALL` 的 Proposal 状态与字节拼接规范（并核对 `verify_rfc446.py` 与合约实现一致）。临时文件已删除。
4. **链上只读 RPC 核验**：向 `https://testnet.ckb.dev/rpc` 发送 `get_live_cell`（`0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53:0`，`include_data = true`），确认代码 cell 为 `live` 且其 `lock` 为 secp256k1（`args = 0x8e42b1999f265a0078503c4acec4d5e134534297`）。
5. **协作交叉复核**：邀请两名只读成员（Reviewer、产品经理）独立复核问题清单、触发条件与市场/BTC 历史定位，对第 5 条 `PartialSingle` 的“本金可被盗”假设做了共同降级（确认当前 App 下本金被偷不成立，降级为文档/输出索引不一致）；双方已完整提交评审结论，未修改仓库文件。
6. **未运行测试原因**：本次未修改任何生产代码与测试代码，因此未执行 `make build` / `make test`（且既有 `Makefile` 在含空格的 worktree 路径下存在已知的 `TOP` 分词与 `find_clang` 探测问题，详见 `docs/capacity-benchmark.md` §5.2）。

### 6.2 未验证事项（诚实声明）

- 本文中的**代码路径与静态因果关系均已核实**，但以下**完整端到端事故/攻击序列未在运行中的链或打包 App 上动态实跑**：
  1. “`All` 卡内存池 → 超时标为 `broadcast_completed=true` → BURN 同步删除原文与手机 patch → 交易被淘汰后资金锁死”完整动态闭环（其中每一步状态变化均有代码依据，且 v2 已修 BURN QR 超容使该路径比旧版更容易真正走完）；
  2. Partial Bump Fee 在同会话内命中 CCC 缓存中上一笔未确认找零 cell 的具体失败表现（基于 `client.ts:559` 先 yield 缓存与 `ckb.ts:446` 取第一个 cell 推导）；
  3. 通过 Tauri IPC 爆破 100 万空间 6 位 APPROVE 码的实际耗时与吞吐（取决于 IPC 序列化与互斥锁开销，但“无任何限次/锁定且错码保留私钥”这一前提已由代码确定成立）；
  4. `begin_guard_pairing` → 本地解 URI 自算 PAIR code → `confirm_guard_pairing` 的自动化绕过脚本在打包 `.app` 内的实际执行（这些命令本就由 WebView 内的正式前端 `App.tsx` 通过 `@tauri-apps/api` 的 `invoke` 正常调用，因此任何在 WebView 内获得 JS 执行权的代码天然具备调用它们的入口；未在打包二进制上做注入实测）。
- 未用真实物理 iPhone / Android 设备测试扫码成功率、iOS Safari `<a download>` 保存位置与 7 天 ITP 清理触发情况。
- 未对链上部署者私钥（`0x8e42b199...`）当前的保管安全性作判断（链上只能看到 lock script 权限结构，看不到私钥是否泄露或是否已被转为多签——本次实时查询确认它是单签 secp256k1 地址锁而非多签锁）。
- 市场接受度与竞品份额判断属于产品与行业经验推演，尚需目标用户访谈与真实可用性测试验证。

### 6.3 即使修复全部代码问题后仍然存在的固有剩余风险

1. **WOTS 协议原生约束不会消失**：地址不可复用、部分支付需要新金库找零、`All` 签名无法重签加费（向外部非自有钱包付款时无法自行 CPFP）、预签名多状态协议（Lightning 类）不兼容。
2. **“防用户自己犯错”与“密码学授权”之间存在根本边界**：只要私钥以软件形式存放在通用联网电脑上，恶意软件或操作系统级妥协在理论上就有很多途径影响交易；真正的长期大额抗量子冷储最终仍需要硬件隔离或离线签名设备配合（例如气隙电脑 + QR 码单向广播签名交易）。
3. **链上查询的真理来源问题**：无论链上核对多严格，恢复时使用的 CKB RPC 节点若被攻击者控制（隐瞒已上链的某笔花费交易），都可能误导“未花费”判断。高价值恢复应支持用户配置自有全节点 RPC 或多节点交叉核对，且恢复后首次使用新金库/新地址承接资金而非复用旧 `lock_args`。
4. **不可逆性本身即是风险**：私钥擦除消除了双签泄露，也把“软件 Bug、费率错误、RPC 数据异常”的后果从“交易失败重来”放大成“可能永久丢币”。因此**所有前置验证、冻结落盘与确认状态机都必须做到极高可靠性并经过故障注入测试（断电、杀进程、断网、RPC 返回脏数据、内存池满淘汰）**。

---

## 附录 A：WOTS+C 做钱包的接受度与 BTC 历史背景摘要（供产品决策参考）

### A.1 市场接受度判断

- **通用日常钱包：接受度极低。**
  - 与地址复用（交易所充值地址、捐赠/薪资固定地址、延迟退款）冲突；签后任何再打给该地址的钱都暴露于已部分泄露的链位置。
  - 与找零/部分支付冲突（当前 WOOV 只能全额扫空）；与 RBF/CPFP、PSBT 多轮组包、CoinJoin/PayJoin、多签草稿会签、Lightning 预签名承诺交易/撤销机制冲突。
- **一次性抗量子冷金库 / 扫尾器：有小众但真实的价值。**
  - 适合“分格冷存、一格一锁、整格搬走、锁当场作废”的心智（类似 BTC 社区的 ice vault 分片冷储实践）。CKB Cell 模型天然契合，链上成本极低。
  - 竞品对比：CKB 主网已有 SPHINCS+（约 7.8 KB+、无状态、可复用地址）；测试网有 SHRINCS（本仓库记录有状态签名约 324 B、无状态兜底 2,568 B、约 9.5M / 19.4M cycles；部分外部资料按不同参数集给出更大的无状态区间）。SHRINCS 以几乎相同的签名尺寸支持日常地址复用和状态树路径，通用钱包用户更倾向选它。
  - 更远期通用抗量子钱包更可能由**无状态哈希签名（SLH-DSA/SPHINCS+）或格签名（ML-DSA/FN-DSA，可重签、可复用地址）**主导。纯 WOTS 应专注“非日常交互的长期时间胶囊/一次性金库”细分场景。
- **非 HD 是核心取舍**：为了销毁单把已用私钥而放弃 HD 助记词派生，导致每库产生独立新熵，备份不能一劳永逸。若未来要降低用户心智负担，长期方向是**原生手机/硬件安全存储 + 可靠的文件备份习惯**，而不是叠加更多脆弱的网页扫码仪式。

### A.2 为什么 Bitcoin 之前没有把 WOTS/WOTS+C 做成主流钱包

1. **不是“没人想过”，BTC 比账户链更适配 UTXO 一次性语义**：
   - Lamport（1979）、Merkle、Winternitz 早于 Bitcoin；早期比特币社区就有 Lamport/WOTS 讨论。
   - “一次一地址、整库扫走不再用”在 BTC 里早已存在，叫 **ice vault / 分片冷存储**，只是底层锁用了 secp256k1。
   - 概念延伸还有 Peter Todd 的 **single-use seals**（RGB 等协议使用）；抗量子方面 **BIP-360（P2QRH）** 正文明确讨论了 Lamport/WOTS、重复签名泄露以及与 RBF/CPFP 的冲突；此外还有 QRAMP、SLH-DSA 等提案方向。
2. **UTXO 共识只防“链上双花”，防不住“内存池重签”**：交易确认前可被替换/丢弃，钱包在 RBF、找零调整、PSBT 多方协同、多签草稿中会对同一密钥签多版冲突草稿，WOTS 一旦两签即泄露链节点，可被拼出第三笔签名盗币。
3. **备份回滚是灾难**：ECDSA 回滚备份只是余额显示回退；WOTS/XMSS 回滚备份等于交出私钥。NIST 之所以把 XMSS/LMS 限在 SP 800-208 严格有状态场景、另推**无状态** FIPS 205 SLH-DSA（SPHINCS+），正是因为行业共识认为普通软硬件环境极难保证签名状态绝不回滚。
4. **Bitcoin Script 没有循环与原生 WOTS 验证器，292 B 签名换不来小脚本**：
   - CKB-VM 用 RISC-V 循环跑补链哈希，witness 只放 292 B、消耗 cycles；
   - BTC tapscript 无循环、`OP_CAT` 未启用，必须静态展开上千个条件哈希步骤和分支选择，脚本膨胀至几十 KB 量级、按 witness vbytes 计费昂贵；另有 520 B 单栈元素上限（BIP-342 保留）与 sigops/weight 约束。292 B 单块虽小于 520 B，但展开验签脚本本身巨大（2,144 B 的 RFC WOTS+ 单块还超 520 B，需拆栈元素）。
5. **经典世界里 secp256k1 做冰库已拿到大部分隔离收益，却没有“多签一次就泄密”的脆弱性**：在量子威胁未兑现前，用户不愿为抗量子提前牺牲全部可组合性和容错率；而共识 softfork 成本极高，社区倾向等待“用起来像普通地址”的通用无状态/格签名方案（SLH-DSA、ML-DSA 等）或 BIP-360 类框架，而不是把纯 OTS 发给普通用户当默认钱包。

### 参考链接
- RFC PR #446（`CKB_TX_MESSAGE_ALL` Proposal）：<https://github.com/nervosnetwork/rfcs/pull/446>
- Bitcoin BIP-360（P2QRH）：<https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
- Bitcoin BIP-342（Tapscript 规则）：<https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki>
- Bitcoin Optech Vaults / Client-side validation：<https://bitcoinops.org/en/topics/vaults/>、<https://bitcoinops.org/en/topics/client-side-validation/>
