# P0-2 阶段性整改：广播后状态机与恢复材料生命周期

> **状态更新**：Phase 1（PR #11 广播后状态机与 `>= 6` 块无缓存确认门）与 Phase 2（Rust 侧交易构造、摘要复核、擦私钥前 `estimate_cycles` + `test_tx_pool_accept` 预检及 `All` 动态费率档位）均已落地，**P0-2 核心事故链已关闭**。本文保留 Phase 1 详细设计与 Phase 2 闭环说明，以及仍需诚实知情的单一 RPC 节点信任边界。

## 1. 明确的状态机（不再用单个 boolean 混淆 pending 与 confirmed）

`BurnRecord.lifecycle`（Rust `BurnLifecycle`）有四个显式状态：

| `lifecycle` | 含义 | 允许原样 Retry / 导出 HEX | 允许生成或确认 BURN 同步 |
| :--- | :--- | :---: | :---: |
| `signed_frozen` | WOTS 私钥已擦除，冻结交易恢复材料（`unsignedTxBytesHex` + `witnessLockHex`，随后补充 `signedTxBytesHex`）已 `fsync` 持久化；尚未确认 RPC 入池或发送超时/报错 | 是 | **否** |
| `rpc_accepted_pending` | RPC 已接收或节点查询到 pending/proposed，或旧数据迁移自 `broadcastCompleted: true`；仍**未**确认达到 BURN 阈值 | 是 | **否** |
| `confirmed_on_chain` | 后端直接通过**无缓存**节点 RPC 查询到 `committed` 且确认块数达到阈值 | 无需重推（UI 隐藏） | **可尝试**（仍会现场重查） |
| `guard_burn_archived` | 手机 BURN 回执已确认归档，PC `prepared_tx_json` / `signed_tx_bytes_hex` 与手机增量私钥 patch 已清理 | 否（终态） | 否（已完成） |

- `last_observed_status` 单独记录最近一次观测：`pending`、`committed`、`unknown`（含节点内存池查无此交易）、`dropped`、`rejected`、`rpc_error` 等；`confirmations` 记录最近一次无缓存查询到的确认块数。
- 所有 `pending`、`timeout`、`unknown`、`dropped`、`rejected`、`rpc_error` 都 **fail-closed**：绝不提升为 `confirmed_on_chain`，绝不删除 PC 或手机恢复材料。
- `confirmed_on_chain` **非粘滞**：除已进入终态 `guard_burn_archived` 外，任何新鲜的非 committed 观测（如内存池 pending、查无此交易 unknown/dropped、rejected）或重组导致确认数回落 `<6` 都会立即退回 `rpc_accepted_pending`；后端 `refresh_burn_from_uncached_rpc` 在 `require_confirmed` 时还直接检查**本次** `obs.status == "committed" && confirmations >= 6`，绝不依赖历史已确认状态。`pending_timeout` 观测记录为 `pending`；若轮询在超时窗口内最后观测为节点查无此交易（空结果）或持续 RPC 错误，则记录并展示 `unknown` / 未在内存池提示并提供原样 Retry，而不是无限把缓存 `sent` 当 pending。
- `broadcast_completed` / `broadcastCompleted` 字段仅为兼容旧 JSON 与 compact tombstone v2 AAD 的遗留镜像保留；新的授权/清理判断一律基于 `lifecycle` 和现场无缓存链上复核。

### 旧数据迁移

- 反序列化旧 `BurnRecord` 时保留全部已有字段（包括 `preparedTxJson`、`witnessLockHex`、`bumpCount`、费用与 legacy `broadcastCompleted` 原值）。
- 缺少 `lifecycle` 时：旧 `broadcastCompleted == false` 迁移为 `signed_frozen`；旧 `broadcastCompleted == true` **绝不**直接迁移为已确认，而是迁移为 `rpc_accepted_pending`，之后必须经现场无缓存查询达到确认阈值才会升级。
- 旧格式 compact tombstone（明文 tag `0x02`）或 legacy v1 JSON tombstone 仍可解密导入，**不会**让备份导入整体失败；但它们不能证明链上已确认，因此导入时**不会擦除仍存在的私钥**（保留私钥并维持/设置链上核验隔离 `chain_unverified`），也不会覆盖本地已有的 `prepared_tx_json` 恢复材料。

## 2. 确认块数策略与不可绕过的后端闸门

- **确认块数策略：`>= 6` 个区块确认**（含交易所在块：`tip - blockNumber + 1 >= 6`）。CKB 平均出块约十余秒，6 个区块通常约 1–2 分钟，为不可逆删除最后一枚私钥副本前的 PoW 重组风险留出安全余量。
- 后端 `chain.rs` 使用独立 `ureq` HTTP JSON-RPC 客户端直接请求节点：
  1. `get_transaction([txHash])`：必须返回对象且 `status == "committed"`、具有合法 `blockNumber`；
  2. `get_tip_block_number([])`：计算包含首尾的确认块数。
  这条路径不经过 CCC `Client.getTransaction`，因此不会命中 CCC 1.25 内存缓存里的乐观 `status: "sent"` 回退。
- 现场复核发生在三处：
  - `check_burn_tx_status`（UI 手动刷新与每 15 秒轮询未确认交易）；
  - `get_burn_receipt_qr`：现场查询未达到 6 块确认或 RPC 出错直接报错并拒绝出码；
  - `confirm_burn_receipt_sync`：验 6 位码前后核对交易与状态，再次现场无缓存查询达到 6 块确认后才调用 `mark_burn_synced_to_guard`。
- HTTP 查询期间不持有 keystore/guard 互斥锁；RPC 失败时记录 `rpc_error` 并返回错误，恢复材料保持不变。
- `update_burn_receipt` 的 legacy `markBroadcastCompleted: true` 参数即使被旧前端调用，也只会把状态提升到 `rpc_accepted_pending`，永远无法设置 `confirmed_on_chain`。

### 手机端双重防护与 tombstone 认证

- BURN v2 二进制 QR 新增已认证的 flag 位 `0x08`（`confirmedOnChain`），旧的 `0x04` 只代表 legacy broadcast 位。HMAC 认证标签覆盖包含新 flag 的整个二进制消息体。
- 手机 `isBurnReceiptConfirmedOnChain` 与 `handleConfirmBurn` 只有在 v2、`0x08` 与 `0x04` 同时存在时才允许确认 BURN 并删除 `incrementalPatches`。旧桌面端只带 `0x04` 的 QR 和 v1 JSON QR 一律拦截。
- 旧手机页面若尚未刷新、仍只认识 `flags & ~0x07`，会因出现非零保留位而拒绝新 QR（fail-closed，不会误删），用户刷新 Guard 页面即可。
- 新 tombstone 使用 compact 明文 tag `0x03`（长度仍为 21 字节，QR 容量不变），`seal_burn_tombstone` 仅在 `lifecycle == ConfirmedOnChain` 时允许封装。导入恢复时只有 tag `0x03` 的 tombstone 才能触发私钥擦除；tag `0x02` 仅做非破坏迁移。

## 3. 冻结交易可靠持久化、原样 Retry、HEX 兜底与去 CCC 缓存

- `All` 模式在 `sign_once_and_burn` 擦除 `sk_seed` 前强制校验 `prepared_tx_json` 包含非空合法 hex 的 `unsignedTxBytesHex`；缺失时拒绝签名且私钥保留。签名完成后，未签名交易字节 + `witnessLockHex` 与 burn record 在同一加密信封中原子写入并 `fsync` 后才返回。
- 完整已签交易字节 `signedTxBytesHex` 在首次 `sendTransactionNoCache` **之前**通过 `beforeSend` 回调持久化。Rust 对非 RBF-bump 场景强制 `signed_tx_bytes_hex` 不可篡改，防止意外覆盖原冻结交易。
- **Retry**：`broadcastFrozenSignedTxHex` 将 `signedTxBytesHex`（或从旧 All 记录 `unsignedTxBytesHex + witnessLockHex` 离线重建的字节）原封不动交给 `client.sendTransactionNoCache` 重发。该路径从不调用 `sign_vault_tx` 或任何 WOTS 签名函数。仅对没有保存完整已签字节的旧 Partial 记录提供显式降级：复用同一个冻结 WOTS witness、仅重签外部 sponsor 输入（绝不二次 WOTS 签名）。
- **导出 HEX 兜底**：未确认冻结交易旁提供「导出已签交易 HEX」按钮，下载完整 signed tx hex 文件供离线/外部钱包重推。
- **CCC 缓存隔离**：
  - 查询：`getTxStatus` 与 `waitForTxCommitted` 统一使用 `client.getTransactionNoCache`，不再调用 `client.getTransaction`。
  - 广播/重推：使用 `client.sendTransactionNoCache`，不再向 CCC 内存 cache 写入乐观 `markTransactions(status="sent")`。
  - `waitForTxCommitted` 对 `rejected`、`unknown`（查无此交易或持续 RPC 错误）和超时 `pending` 返回真实观测状态，由 UI/后端按未确认处理。
- **UI/i18n**：所有 Retry 按钮以 `canRetryFrozenBurn`（`signed_frozen` / `rpc_accepted_pending`）判断；Sync Burn 按钮仅在 `confirmed_on_chain` 且未同步时出现；`broadcastOk` / `retryBroadcastOk` / 钱包余额副标题 / 手机拦截文案均区分“已提交 RPC/pending”与“已链上确认（≥6 块）”。活动列表不再把未选中的 burn record 默认显示为 `committed`。

## 4. Phase 2 闭环与剩余固有边界

> **Phase 2 更新**：以下第 1–3 项均已通过 `tx_builder.rs`、`chain.rs`、`prepare_vault_sweep_tx`、`sign_and_precheck_vault_tx` 与桌面端动态 `All` 费率档位关闭（旧 `sign_vault_tx` 裸摘要入口已禁用）；第 4–5 项属于历史数据不可逆与单节点信任固有边界。其余独立问题（**P0-1** 可变测试网代码 cell、**P1-2** WebView Sponsor 热私钥）仍在跟进。

1. **交易构造与摘要仍在 WebView TS 计算，Rust 尚未下沉组装与输入核对**：`prepareSweepTx`、`computeCkbTxMessageAll` / `computeCkbTxPartialMessage` 仍由前端传入 `inputCells` 与摘要。被污染的前端或与链上真实 cell 不一致的分页结果，仍可能导致签出的 witness 对链上真实摘要不匹配或签名内容被前端替换。
2. **擦私钥前仍没有 Rust 侧 `test_tx_pool_accept` / 完整脚本执行预检**：当前仍是 `sign_once_and_burn` 先擦除 `sk_seed` 落盘，之后才在 TS 中做 `estimateCycles` 和广播。若脚本验证失败、交易结构无效或费率低于节点 `min_fee_rate`（尤其 `All` 模式固定约 2,000 sh/KB、拥堵时或低于 `min_fee_rate` 的边界），交易可能永远无法进入节点内存池。此时冻结交易与 witness 虽完整保留、绝不会触发二次签名或提前 BURN 清理，但 **All 模式私钥已擦且交易若永久无效，资金仍可能锁死**。
3. **post-sign `estimateCycles` 失败目前仍为非阻断**（保留重推机会，不吞掉资金安全信息但仍广播交由节点裁决）；部分费率/选币与 sponsor 热私钥在 WebView 的问题（P1-2 / P1-3）也未在本任务重构。
4. **历史事故中已经被旧版本删除的恢复材料无法由本次迁移凭空恢复**：本修复阻止新的未确认清理，并对旧记录保守迁移状态，但若旧版本已把 `prepared_tx_json` 或手机 `incrementalPatches` 删掉，只能依赖外部 `.woov` / Guard State 历史备份。
5. **无缓存 RPC 仍信任所连接的 CKB 节点**：直连 HTTP RPC 消除了 CCC 内存缓存假 `sent`，但如果用户配置的 RPC 节点本身恶意撒谎，仍可能伪造 committed 响应；本任务未引入独立全节点或轻客户端 SPV 验证。

## 6. 与最新 `origin/main`（PR #8 P0-4、PR #9、PR #10）的集成边界

本分支已 rebase 到包含以下上游 PR 的最新 `origin/main`（`2a28d5d`）：

- **PR #9 文案校准**：保留其“本机活跃私钥删除与零化、非真物理销毁、防误操作而非抗恶意软件 2FA、Testnet/Devnet 预览”全部威胁模型文案；仅把 BURN 状态相关文案改为准确的 `confirmed_on_chain` / 未确认提示。
- **PR #10 Partial 动态费率与 Sponsor 安全选币**：
  - 完整保留 `planSponsoredPartialTx`（动态 fee rate、多 Sponsor UTXO 合并、排除未确认祖先/冲突族输出）、签名前批准费用不变断言、`broadcastSponsoredPartialTx` 内的 `sendTransactionDry` / 脚本预检与 `sendTransactionNoCache`。
  - `beforeSend` 持久化钩子位于 Partial 预检**通过之后**、`sendTransactionNoCache` **之前**（签名时本机落盘的 `prepared_tx_json` + `witnessLockHex` 作为更早一层兜底）。`waitForTxCommitted` 继续使用无缓存查询并返回真实状态。
  - 上游 `verify:partial`（`verify-partial-fee.mjs`）16 项测试与本任务 `test:lifecycle` 5 项测试全部通过。
- **PR #8 P0-4 合并导入**：
  - 完整保留按 `lock_args` 合并、CAS/事务快照回滚、quarantine 与防双签合并语义（含 `apply_burn_to_entry` 对导入 burn_record 的防复活处理）。
  - 在 `open_with_key` 的外部回执合并中，仅对能证明已确认的 compact tag `0x03` 回执执行既有的手机归档墓碑语义；旧 tag `0x02` / v1 墓碑不导致备份导入失败、不擦除仍存在的本机私钥（保持 `chain_unverified` 隔离），也不覆盖本机已有冻结恢复材料。P0-4 导入/合并相关单测全部通过。
