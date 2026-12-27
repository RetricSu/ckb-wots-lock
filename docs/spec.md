# `ckb-wots-lock` 技术规范（Specification）

> 版本：`v0.1.0-draft`（同步更新至 `v0.2.3` 实现状态）
>
> 目标方案：基于 **RFC 8391 `WOTSP-SHA2_256`** 与 One-Off `WOTS+C` 的 Nervos CKB 一次性抗量子 Lock Script
>
> 当前状态：**仅限 Testnet / Devnet 技术预览**，主网未部署，不建议存放真实长期资产（见 [`product-security-review.md`](product-security-review.md)）。文中 `CKB_TX_MESSAGE_ALL` 对齐的是 **RFC PR #446（`Status: Proposal`，编号仍为 `"0000"`，尚未合入正式 RFC）**；本仓库在其字节拼接规则前额外加入 16 B 私有域标签并使用 SHA-256。

---

## 1. 概述与设计目标

### 1.1 为什么在 CKB 上做 WOTS+

大多数账户模型区块链（如 Ethereum）难以直接使用一次性签名（One-Time Signature, OTS），因为同一个外部账户需要反复签名发送多笔交易。为了安全，要么使用有状态的 Merkle 树签名 **XMSS**（面临多设备状态同步与备份回滚风险），要么使用无状态的 **SPHINCS+**（单次签名体积通常在 7.8 KB ~ 17 KB 以上，验签哈希开销高）。

Nervos CKB 的 **Cell 模型**天然具有 **One-Off（一次性消费）** 语义：每个 Live Cell 生命周期内最多被消费一次。对于一次性资产保管、冷存储扫尾、HTLC、临时托管凭证或一次性空投等场景，直接将 Cell 的 Lock Script 绑定到 **WOTS+（Winternitz One-Time Signature Plus）** 可以：

1. **完全无需链下状态维护**：一个 Cell 对应一对一次性密钥，用完即焚，不存在 XMSS 索引同步问题。
2. **大幅压缩抗量子签名体积与验签成本**：采用 $n = 32, w = 16$ 时，签名仅 **2,144 字节**（约 SPHINCS+-128s 的 1/4），链上验签仅需几百次 SHA-256 哈希。
3. **零重型密码学依赖**：不依赖椭圆曲线、格多项式或大整数运算，仅依赖标准 SHA-256，核心库可完全以纯 `no_std` Rust 实现。
4. **可平滑演进至 XMSS**：本规范严格遵循 RFC 8391 的 `ADRS` 与 `L-tree` 构造，后续只需在 Witness 中追加 `leaf_index` 与 Merkle Authentication Path 即可升级为完整 XMSS Lock。

### 1.2 核心设计原则

- **RFC 8391 对齐**：底层 WOTS+ 算法严格遵循 RFC 8391（`WOTSP-SHA2_256`），便于与现有测试向量及 XMSS 标准兼容。
- **单密码原语**：链上合约与交易摘要统一使用 **SHA2-256**，最小化 RISC-V 二进制体积与依赖面。
- **对齐 CKB 抗量子签名消息提案布局**：采用 **`CKB_TX_MESSAGE_ALL`（RFC PR #446，Proposal 提案状态）** 的字节拼接布局（与 [`XuJiandong/shrincs-lock`](https://github.com/XuJiandong/shrincs-lock) 方向一致），将 Input Cell 内容纳入承诺范围，同时直接排除 `WitnessArgs.lock` 字段。
- **公钥恢复（Public Key Recovery）**：与 CKB `secp256k1` 习惯一致，Witness 中不单独传完整公钥，而是从签名与消息摘要直接恢复出公钥根哈希 `pk_root`，再与 `lock.args` 比对。

---

## 2. 密码学原语与参数（RFC 8391 `WOTSP-SHA2_256`）

### 2.1 参数集

| 参数 | 符号 | 值 | 说明 |
| :--- | :--- | :--- | :--- |
| 哈希输出长度 | $n$ | `32` bytes (256 bits) | 使用 SHA2-256，提供 128-bit 抗量子二次原像/碰撞安全余量 |
| Winternitz 参数 | $w$ | `16` ($\log_2 w = 4$) | 每次哈希链前进 1 步，每位编码 4 bits（1 个 nibble） |
| 消息数字长度 | $len_1$ | `64` | $\lceil 8n / \log_2 w \rceil = 256 / 4 = 64$ |
| 校验和数字长度 | $len_2$ | `3` | $\lfloor \log_w(len_1 \cdot (w - 1)) \rfloor + 1 = \lfloor \log_{16}(960) \rfloor + 1 = 3$ |
| 总链数 | $len$ | `67` | $len_1 + len_2 = 64 + 3 = 67$ |
| 单条链最大步数 | $w - 1$ | `15` | 合法 digit 取值范围 `[0, 15]` |
| 原始签名长度 | `SIG_BYTES` | `2,144` bytes | $len \times n = 67 \times 32 = 2,144$ |

### 2.2 域分离哈希原语（RFC 8391 Section 2.4 & 5.1）

设 `toByte(x, 32)` 表示将非负整数 `x` 编码为 32 字节大端字节串（前 31 字节为 `0x00`，末字节为 `x`）。所有内部调用均通过前缀域分离标签隔离，防止跨函数碰撞：

| 原语 | 定义 | 输入长度 | 用途 |
| :--- | :--- | :--- | :--- |
| `F(KEY, M)` | `SHA256(toByte(0, 32) \|\| KEY \|\| M)` | `KEY`: 32B, `M`: 32B | WOTS+ 哈希链单步函数 |
| `H(KEY, M)` | `SHA256(toByte(1, 32) \|\| KEY \|\| M)` | `KEY`: 32B, `M`: 64B | `L-tree` 双节点随机化压缩 |
| `PRF(KEY, M)` | `SHA256(toByte(3, 32) \|\| KEY \|\| M)` | `KEY`: 32B, `M`: 32B | 单步 `KEY` 与位掩码 `BM` 派生 |
| `PRF_keygen(KEY, M)` | `SHA256(toByte(4, 32) \|\| KEY \|\| M)` | `KEY`: 32B, `M`: 64B | 派生私钥链（NIST SP 800-208 / `xmss-reference`：`M = pub_seed \|\| ADRS`） |

> 注：本规范在 WOTS+ 核心层不使用 `H_msg`（`toByte(2, 32)`）；交易消息摘要由 CKB 协议层的 `CKB_TX_MESSAGE_ALL`（见第 3.3 节）直接提供 32 字节 SHA-256 摘要。

### 2.3 32 字节地址结构 `ADRS`（RFC 8391 Section 2.5）

`ADRS` 为 8 个 32-bit 无符号整数（共 32 字节）按 **Big-Endian** 顺序拼接而成。调用 `set_type(t)` 修改 Word 3 时，**必须将 Words 4..7 清零**。

#### A. OTS Hash Address（`type = 0`）

| Word | 字节偏移 | 字段名 | 本规范取值 |
| :--- | :--- | :--- | :--- |
| 0 | `0..4` | `layer_address` | `0`（单层 WOTS+） |
| 1..2 | `4..12` | `tree_address` (`u64`) | `0` |
| 3 | `12..16` | `type` | `0` |
| 4 | `16..20` | `ots_address` | `0`（单个密钥对；升级 XMSS 时为 `leaf_index`） |
| 5 | `20..24` | `chain_address` | `0..66` |
| 6 | `24..28` | `hash_address` | `0..14`（链上步数索引） |
| 7 | `28..32` | `key_and_mask` | `0` = `KEY`，`1` = `BM` |

#### B. L-tree Address（`type = 1`）

| Word | 字节偏移 | 字段名 | 本规范取值 |
| :--- | :--- | :--- | :--- |
| 0 | `0..4` | `layer_address` | `0` |
| 1..2 | `4..12` | `tree_address` (`u64`) | `0` |
| 3 | `12..16` | `type` | `1` |
| 4 | `16..20` | `ltree_address` | `0` |
| 5 | `20..24` | `tree_height` | 当前压缩层高度 `0..6` |
| 6 | `24..28` | `tree_index` | 当前层节点对索引 |
| 7 | `28..32` | `key_and_mask` | `0` = `KEY`，`1` = `BM_0`，`2` = `BM_1` |

### 2.4 核心算法流程

#### 1. `base_w_with_checksum(msg: &[u8; 32]) -> [u8; 67]`（Alg 1, 5, 6）

1. 将 32 字节 `msg` 的每个字节 `b` 拆分为高 4 位 `(b >> 4) & 0x0f` 和低 4 位 `b & 0x0f`，得到 `digits[0..64]`。
2. 计算 Winternitz 校验和：
   $$\text{csum} = \sum_{i=0}^{63} (15 - \text{digits}[i])$$
   因为 $0 \le \text{csum} \le 64 \times 15 = 960$，`csum` 恒定占 12 bits（3 个 16 进制 nibble）。
3. 将 `csum` 按大端序编码为 3 个 digit（等价于 RFC 8391 的 `csum << 4` 转为 2 字节后取前 3 个 base-16 digit）：
   - `digits[64] = ((csum >> 8) & 0x0f) as u8`
   - `digits[65] = ((csum >> 4) & 0x0f) as u8`
   - `digits[66] = (csum & 0x0f) as u8`

#### 2. `chain(X, start, steps, pub_seed, adrs)`（Alg 2）

- 前置断言：`start + steps < 16`（即 `start + steps <= 15`）。
- 当 `steps == 0` 时直接返回 `X`。
- 对 `step` 从 `start` 遍历至 `start + steps - 1`：
  1. `adrs.set_hash_address(step)`
  2. `adrs.set_key_and_mask(0)` -> `key = PRF(pub_seed, adrs)`
  3. `adrs.set_key_and_mask(1)` -> `bm = PRF(pub_seed, adrs)`
  4. `tmp = F(key, tmp XOR bm)`

#### 3. 私钥派生 `derive_sk(sk_seed, pub_seed)`（Section 3.1.7 + SP 800-208）

设置 `ADRS` 为 OTS 类型（`ots_address = 0`, `hash_address = 0`, `key_and_mask = 0`），对 `i in 0..67`：
- `adrs.set_chain_address(i)`
- `sk[i] = PRF_keygen(sk_seed, pub_seed || adrs)`（与官方 `XMSS/xmss-reference` `expand_seed` 逐字节一致）

#### 4. `RAND_HASH` 与 `L-tree` 公钥压缩（Alg 7 & Alg 8）

`RAND_HASH(left, right, pub_seed, adrs)`：
1. `adrs.set_key_and_mask(0)` -> `key = PRF(pub_seed, adrs)`
2. `adrs.set_key_and_mask(1)` -> `bm0 = PRF(pub_seed, adrs)`
3. `adrs.set_key_and_mask(2)` -> `bm1 = PRF(pub_seed, adrs)`
4. 返回 `H(key, (left XOR bm0) || (right XOR bm1))`

`ltree(pk[0..67], pub_seed)`：
- 使用 `type = 1` 的 `ADRS`，`ltree_address = 0`。
- 当节点数 `len > 1` 时循环：
  - `adrs.set_tree_height(height)`
  - 对 `i in 0..(len / 2)`：`adrs.set_tree_index(i)`，`pk[i] = RAND_HASH(pk[2i], pk[2i + 1], pub_seed, adrs)`
  - 若 `len` 为奇数，将末尾孤立节点 `pk[len - 1]` 提升至 `pk[len / 2]`（不额外哈希）
  - `len = ceil(len / 2)`，`height += 1`
- 循环结束时返回 `pk[0]` 作为 32 字节 `pk_root`。

#### 5. 密钥生成、签名与验签

- **Keygen `(sk_seed, pub_seed) -> (pk_root, lock_args)`**：
  - `pk[i] = chain(sk[i], 0, 15, pub_seed, adrs_ots(i))`（$i = 0 \dots 66$）
  - `pk_root = ltree(&mut pk, pub_seed)`
  - `lock_args = SHA256(pk_root || pub_seed)`
- **Sign `(sk_seed, pub_seed, msg) -> sig`**：
  - 计算 `digits = base_w_with_checksum(msg)`
  - `sig[i] = chain(sk[i], 0, digits[i], pub_seed, adrs_ots(i))`（$i = 0 \dots 66$）
- **Verify `(expected_lock_args, pub_seed, sig, msg) -> bool`**：
  - 计算 `digits = base_w_with_checksum(msg)`
  - 对每个 $i \in [0, 66]$ 补跑剩余步数：`pk[i] = chain(sig[i], digits[i], 15 - digits[i], pub_seed, adrs_ots(i))`
  - `pk_root = ltree(&mut pk, pub_seed)`
  - 检查 `SHA256(pk_root || pub_seed) == expected_lock_args`（常时间比较）

### 2.5 v2 协议精简变体：One-Off `WOTS+C`（292 B，M5 已实现）

针对 CKB One-Off 场景，`crates/wots-plus::wots_c` 与 `contracts/wots-c-lock` 采用与 [`XuJiandong/shrincs-rs`](https://github.com/XuJiandong/shrincs-rs) `SHRINCS_B` 完全互操作的 **`WOTS+C`** 参数集，仍保持 **0 `unsafe`、0 动态堆分配** 的纯 Rust `no_std` 实现：

| 参数 | 符号 | 值 | 说明 |
| :--- | :--- | :--- | :--- |
| 哈希截断长度 | $N$ | `16` bytes (128 bits) | 经典单目标原像工作量约 $2^{128}$；通用 Grover 查询下界约 $2^{64}$（未计 MAXDEPTH/并行化开销），不等于 128-bit 量子安全 |
| 消息随机盐长度 | `R_LEN` | `32` bytes | 用于随机化 `H_msg(pk_seed, r, pk_root, msg)` |
| Winternitz 参数 | $W$ | `256` ($\log_2 W = 8$) | 每条链编码 1 个完整字节（`0..=255` 步） |
| 链总数 | $L$ | `16` | $16 \times 8 = 128$ bits，**无 Checksum 链** |
| Grinding 常量和 | `SWN` | `2040` | 签名端枚举 4B `ctr` 使 `sum(digits[0..16]) == 2040` |
| 原始签名长度 | `SIG_BYTES` | **`292` bytes** | `r (32 B) \|\| ctr (4 B BE) \|\| sig_nodes (16 × 16 B)` |

- **Simple Tweakable Hash（1 次 SHA-256 / 步）**：使用固定 64B 满块 `pk_seed (16 B) || [0u8; 48]` 预热 `Sha256` 上下文并 `.clone()` 复用，单步直接计算 `SHA256(prekeyed || adrs_be || node)[..16]`。
- **扁平公钥压缩**：取消 66 次 `RAND_HASH` 的 `L-tree`，直接单次流式计算 `pk_root = SHA256(prekeyed || adrs_pk || pk_nodes[0..16])[..16]`。
- **确定性签名扩展**：在桌面端等需要从 `(sk_seed, pk_seed, msg)` 确定性派生或重现的场景，可设 `r = SHA256("ckb-wots-c-r----" || sk_seed || pk_seed || msg)` 传给 `sign_with_randomizer`。
- **安全等级校准（P2-3）**：$N=16$（128-bit 输出）可直接确认的是哈希原像层面的量级：经典单目标原像约 $2^{128}$ 次工作量、通用 Grover 量子查询复杂度下界约 $2^{64}$ 次查询。但后者**未计入量子电路深度与并行化惩罚**（在 NIST MAXDEPTH 深度限制下需并行化，实际门/时间资源开销显著高于裸查询下界），因此不能仅凭 $N=16$ 或把 $2^{64}$ 查询等同于“128-bit 抗量子安全”。同理，NIST **Category 1** 按整套方案相对 AES-128 穷举密钥搜索的可比资源（含多种成本指标与相关安全定义）评估，$N=16$ 只能视为 **Category-1 级设计目标/基线**，本仓库不声称已证明完整 WOTS+C 方案严格达到经认证的 Category 1。32 B 每库随机盐 `r` 只缓解跨消息/多目标 Grinding 复用，不会提升单目标原像的查询下界。v1（$n=32$）的 256-bit 输出才提供约 $2^{128}$ 的 Grover 原像查询量级（另受 $len_1$ 链结构约束）。

---

## 3. CKB Lock Script 协议规范

### 3.1 `lock.args` 格式（32 bytes）

- **v1（`wots-plus-lock`）**：`SHA256(pk_root || pub_seed)`（32 bytes）。
- **v2（`wots-c-lock`）**：`pk_seed (16 B) || pk_root (16 B)`（32 bytes，与 `SHRINCS_B` / `WOTS+C` 一致）。

```text
v1:  [       SHA256(pk_root || pub_seed) : 32 bytes        ]
v2:  [    pk_seed (16 bytes)    |    pk_root (16 bytes)    ]
```

- **为什么用 32 字节而非 CKB 常见的 20 字节（blake160）**：在量子 Grover 算法下，原像搜索查询复杂度为 $O(2^{k/2})$。20 字节（160-bit）哈希在量子模型下仅剩 ~80-bit 原像查询量级；v1 采用 32 字节公钥承诺，v2 采用 $16\text{ B} + 16\text{ B}$ `pk_seed || pk_root` 绑定结构（公钥根 $N=16$ 的通用 Grover 原像查询下界约 $2^{64}$，未计 MAXDEPTH 开销；同时以 16 B `pk_seed` 区分密钥前缀缓解跨密钥多目标复用）。

### 3.2 `WitnessArgs.lock` 格式与 `SighashMode` 前缀

当前 Script Group 的首个 Witness（即 `load_witness(0, Source::GroupInput)`）必须为合法的 Molecule 编码 `WitnessArgs`，其 `lock` 字段支持**兼容定长原格式（隐式 `All`）**以及**显式 1 字节模式前缀**：

| 合约 | 模式 | `WitnessArgs.lock` 长度 | 二进制布局 |
| :--- | :--- | :--- | :--- |
| **`wots-plus-lock` (v1)** | `All`（默认/兼容） | **`2,176 B`** | `pub_seed (32 B) \|\| sig (2,144 B)` |
| **`wots-plus-lock` (v1)** | 显式 `SighashMode` | **`2,177 B`** | `mode (1 B) \|\| pub_seed (32 B) \|\| sig (2,144 B)` |
| **`wots-c-lock` (v2)** | `All`（默认/兼容） | **`292 B`** | `r (32 B) \|\| ctr (4 B BE) \|\| nodes (256 B)` |
| **`wots-c-lock` (v2)** | 显式 `SighashMode` | **`293 B`** | `mode (1 B) \|\| r (32 B) \|\| ctr (4 B BE) \|\| nodes (256 B)` |

其中 `mode` 取值定义在共享库 `crates/wots-lock-common`：
- `0x00` = `SighashMode::All`（覆盖整笔交易，使用域标签 `b"ckb-wots-msg----"`）；
- `0x01` = `SighashMode::PartialSingle`（Lock Script 级 `SIGHASH_SINGLE | ANYONECANPAY`，使用域标签 `b"ckb-wots-part---"`）；
- 其他字节均返回 `Error::InvalidSighashMode (15)`。

### 3.3 `CKB_TX_MESSAGE_ALL` 交易摘要（RFC PR #446 Proposal 布局 + 自定义域标签 + SHA-256）

参考 CKB 生态最新抗量子锁（[`shrincs-lock`](https://github.com/XuJiandong/shrincs-lock)）的实践，本规范采用 **[CKB_TX_MESSAGE_ALL (RFC PR #446)](https://github.com/nervosnetwork/rfcs/pull/446)** 的字节拼接规则构造待签名消息，底层哈希器采用 **SHA-256**（保持单原语特性）。**标准状态核验（2026-12-26）**：`nervosnetwork/rfcs` PR #446（"Add CKB_TX_MESSAGE_ALL specification proposal"）在 GitHub 上仍为 **open（未合入）**，front-matter 为 `Number: "0000"`、`Status: Proposal`、`Created: 2025-02-05`；它目前**不是已定稿或编号为 0446 的正式 RFC**。PR #446 正文定义的是字节拼接顺序（哈希算法为可选步骤），本仓库在其拼接字节流前额外加 16 B 域标签并用 SHA-256 压缩为 32 B 摘要：

- **域分离前缀**：Hasher 初始化后首先写入 16 字节域标签 `b"ckb-wots-msg----"`（类比 `shrincs-lock` 中 BLAKE2b 的 `personal = b"ckb-shrincs-msg-"`），防止跨协议签名重放。
- **摘要输入顺序**（拼接布局遵循 RFC PR #446 Proposal 提案，前缀增加私有域标签）：
  1. **交易哈希**：写入 `tx_hash`（32 bytes，通过 `load_tx_hash()` 获取）。
  2. **所有 Input Cell 的内容**：遍历 `Source::Input` 中每个索引 `i`：
     - 写入 `CellOutput` 原始 Molecule 字节（通过 `syscalls::load_cell` 读取，不额外加长度前缀）
     - 写入 `(cell_data.len() as u32).to_le_bytes()`
     - 写入 `cell_data` 原始字节（通过 `syscalls::load_cell_data` 读取）
     - 同步累计总输入数 `input_cell_count`。
  3. **当前 Script Group 的第 `0` 个 Witness**（解析为 Molecule `WitnessArgs`）：
     - **直接排除 `lock` 字段**（无需像老式 `sighash_all` 那样回填定长全零占位，天然兼容不同变体长度的签名）
     - 读取 `WitnessArgs` 中 `input_type` / `output_type` 的原始 Molecule `BytesOpt` 切片（`as_slice()`：`None` 为 0 字节空切片，`Some` 为 `len_u32_le || payload` 的 Molecule `Bytes` 编码），分别写入 `(slice.len() as u32).to_le_bytes()` 与 `slice` 原始字节。
  4. **当前 Script Group 剩余 Witnesses**（`Source::GroupInput`，`index = 1..`）：
     - 对每个 witness `w`，写入 `(w.len() as u32).to_le_bytes()` 与 `w` 原文。
  5. **无对应 Input 的尾部多余 Witnesses**（`Source::Input`，`index >= input_cell_count`）：
     - 对每个 witness `w`，写入 `(w.len() as u32).to_le_bytes()` 与 `w` 原文。
- **Lock Script 级 Partial Sighash（`SighashMode::PartialSingle`, `mode = 0x01`）**：
  - 不调用 `load_tx_hash()`，改用 16 字节域标签 `b"ckb-wots-part---"`，仅承诺当前可验证的交易核心切片：
    1. 遍历 `Source::GroupInput` 每个索引 `g`：依次写入 `CellInput` 原始 Molecule 字节（绑定 `OutPoint` 与 `since`）、`CellOutput` 原始 Molecule 字节、`(cell_data.len() as u32).to_le_bytes()` 与 `cell_data`；
    2. 强制要求**全局 `Output[0]`**（`Source::Output, index = 0`，整笔交易第 0 个输出，不是组相对索引、也不按组输入位置对齐）必须存在（否则返回 `Error::MissingTargetOutput (16)`），写入 `Output[0]` 的 `CellOutput` 原始字节、`(output_data.len() as u32).to_le_bytes()` 与 `output_data`；
    3. 按 `hash_group_witnesses` 写入当前 Script Group `witness[0]`（排除 `lock`）的 `input_type`/`output_type` 与其余 `GroupInput` witnesses。
  - **效果与边界**：非组外部手续费输入（如 `Input[1..]`）与其他输出（`Output[1..]`）不进入签名消息；在 Mempool 拥堵时可由外部 Sponsor 在 **CKB 内存池 RBF 规则（最低费率/手续费递增幅度、冲突交易及其未确认依赖关系限制等）允许范围内**替换手续费 Cell 与找零金额（Bump Fee）重新组包广播，**WOTS 私钥无需重签**（不是无条件的“无限次替换”）。合约只绑定 `GroupInput` 集合与全局 `Output[0]`，不校验组输入在整笔交易中的绝对位置。
- **内存安全实践（32 KB 分块流式加载）**：CKB-VM 总内存仅 4 MiB，而单个 `Witness` 或 `CellData` 可达数百 KB。读取 `CellOutput`、`CellData`、`CellInput` 与 `Witness` 时采用定长缓冲区（`LOAD_BATCH_LENGTH = 32 * 1024`）分块 `load` 并流式喂入 `Sha256`，避免 OOM。

### 3.4 链上执行流程

```text
[加载 Script.args] ---> len == 32 ? ---否---> Error::InvalidArgsLength (10)
        | 是
[加载 GroupInput witness[0]] ---> 解析 WitnessArgs ---> 校验 lock 长度 (raw 或 raw+1) ?
        |                                                       | 否
        |                                         Error::EmptyWitnessLock (11)
        |                                         / InvalidWitnessLockLength (12)
        |                                         / InvalidSighashMode (15)
        v 是
[流式计算 CKB_TX_MESSAGE_ALL (0x00) 或 PartialSingle (0x01)]
        |
[v1: WOTS+ 补跑剩余链 + L-tree -> SHA256(pk_root || pub_seed)]
[v2: WOTS+C 校验 SWN=2040 并补跑 16 链 -> pk_seed || pk_root]
        |
[== script.args ?] ---否---> Error::SignatureVerificationFailed (13)
        | 是
      成功 (0)
```

### 3.5 错误码表

| 错误码 | 名称 | 触发条件 |
| :--- | :--- | :--- |
| `0` | `Success` | 签名验证通过 |
| `5` | `IndexOutOfBound` | CKB syscall 越界 |
| `6` | `ItemMissing` | CKB syscall 缺少条目（例如 GroupInput 无 witness） |
| `7` | `LengthNotEnough` | CKB syscall 缓冲区不足 |
| `8` | `Encoding` | `WitnessArgs` Molecule 反序列化失败 |
| `10` | `InvalidArgsLength` | `script.args.len() != 32` |
| `11` | `EmptyWitnessLock` | `WitnessArgs.lock` 为 `None` |
| `12` | `InvalidWitnessLockLength` | `WitnessArgs.lock` 长度不匹配合约 `raw_len`（或 `raw_len + 1`） |
| `13` | `SignatureVerificationFailed` | 恢复出的 `lock_args` 与 `script.args` 不一致（含 WOTS+C `SWN != 2040`） |
| `14` | `CkbTxMessageAll` | `CKB_TX_MESSAGE_ALL` / Partial 摘要长度编码溢出或构造失败 |
| `15` | `InvalidSighashMode` | `mode` 前缀字节不是 `0x00` (`All`) 或 `0x01` (`PartialSingle`) |
| `16` | `MissingTargetOutput` | `PartialSingle` 模式下交易不存在 `Output[0]` |

---

## 4. 安全模型与使用约束

### 4.1 严格一次性原则（One-Time Use Invariant）

同一对 `(sk_seed, pub_seed)` **绝对禁止对两条不同的交易消息摘要进行签名**（无论 `All` 模式的 `CKB_TX_MESSAGE_ALL` 还是 `PartialSingle` 摘要，跨模式域标签不同但同样禁止）。

- 只要钱包对两笔不同的交易 $m_1, m_2$ 签过名，链上与内存池（Mempool）中就会暴露出两条消息在每条链上的较早节点 $\min(d_1[i], d_2[i])$。
- 攻击者无需知道 `sk_seed`，即可在本地筛选出满足 $\forall i \in [0, 66],\; d_3[i] \ge \min(d_1[i], d_2[i])$ 的第三笔交易 $m_3$，通过继续向前哈希链构造出合法签名完成盗币。

### 4.2 Mempool 重签 / RBF 风险与 CKB 解法

即使 Cell 在链上最多只能被消费一次，**交易在未上链前的重签（如手续费过低需要替换交易、或者与其他共享 Input 冲突后重新凑费组包）** 同样构成双签灾难。

推荐缓解策略：
1. **CPFP（Child Pays For Parent）提费**：绝不修改并重签已广播的 WOTS+ 交易，而是用新交易花掉其 Output 来补贴手续费（前提：收款 Output 的地址也由你控制；付给外部商户/交易所地址时无法自行 CPFP）。
2. **Lock Script 级 Partial Sighash（无需改动 CKB Layer 1）**：
   - 在 Bitcoin 中，`SIGHASH_*` 规则硬编码在 Layer 1 共识里；而在 **CKB 中，Layer 1 不规定 sighash 算法**——合约之所以默认锁死整笔交易，是因为脚本主动调用了 `load_tx_hash()`。
   - 因此，完全可以在 **Lock Script 应用层**（不调 `load_tx_hash()`，仅通过 syscalls 哈希指定交易子集）实现类似 `SIGHASH_SINGLE | ANYONECANPAY` 的 Partial 模式：

```text
[WOTS+ 签名只锁死组输入与 Output[0]]           [热钱包/Sponsor 可按 RBF 规则替换其余部分]
  GroupInput（组内全部输入） ────┐          追加的非组手续费 Input
  绑定全局 Output[0]: 收款+金额 ──┴──► TX     Output[1..]: 手续费找零（调低 = 加费）
```

   - **Partial 模式安全不变量**：
     1. 必须绑定当前 `Source::GroupInput` 每个 Cell 的 `OutPoint`（`tx_hash + index`，防重放与防花错 Cell）、`CellOutput`、`CellData` 与 `since`；
     2. 必须绑定**全局 `Output[0]`**（`Source::Output, index = 0`，完整 `CellOutput` + `CellData`），并校验其存在（缺失返回错误码 16），锁死该单一收款出口；注意这里**不是** `Output[i]` 或按 `GroupInput` 在原交易中的绝对位置对齐的 `Output[input_pos]`，合约也不强制组输入排在 `inputs[0]`；
     3. 必须绑定当前 Witness 的 `input_type` 与 `output_type`；
     4. 故意放开非组的后续手续费 Input 与 `Output[1..]` 找零——Mempool 卡单时在节点 RBF 策略允许范围内更换外部手续费 Cell 重新组包广播，**WOTS+ 冷钱包私钥无需再签**。
     - **通用复用约束**：第三方若直接把本合约当作通用锁复用（例如 WOTS 组输入排在非 0 位置、一笔交易有多个目标收款输出，或未把 `Output[0]` 容量设为组输入总额），全局 `Output[0]` 规则既不直观也不支持多收款出口。在当前 App 路径下，WOTS 组输入排在交易最前且 `Output[0]` 容量等于组输入总额，因此外部 Sponsor 无法从金库本金中抽走资金；`Output[1..]` 与额外输入由 Sponsor 自己出资并自负盈亏。

### 4.3 地址复用与 Script Group 语义

- **不要将同一个 WOTS+ `lock_args` 作为长期收款地址**。
- 如果误向同一 `lock_args` 转入多个 Cell：
  - 在**同一笔交易**中合并花掉所有这些 Cell：CKB 按 `lock_hash` 分组只执行一次脚本验证，所有 Cell 共享同一个 `CKB_TX_MESSAGE_ALL`，**安全**。
  - 分**两笔交易**先后花费：第二笔交易签名一旦广播即发生双签，存在被 Mempool 抢跑盗币的风险。

---

## 5. 性能预算与演进路径

### 5.1 实测基准数据（纯 Rust `sha2` + `ckb-testtool` RISC-V VM + Devnet）

- **v1 (`wots-plus-lock`, RFC 8391)**:
  - **ELF 二进制体积**：**68,040 bytes（66.45 KiB）**（M5 共享 `wots-lock-common` + Partial Sighash 支持后；远低于 500 KB 上限）
  - **单输入交易（2,176 B）**：**14,599,717 cycles（~14.6M）**
  - **多输入共享 Group 交易（2 输入 + `input_type`/`output_type` + 额外/尾部 witness）**：**15,774,498 cycles（~15.8M）**
  - **近最坏情况交易（`630 / 1005` 链恢复步数）**：**18,854,271 cycles（~18.9M）**
  - **Partial Sighash 提费重发交易（2,177 B）**：**15,601,960 cycles（~15.6M）**
- **v2 (`wots-c-lock`, One-Off WOTS+C)**：
  - **ELF 二进制体积**：**64,624 bytes（63.11 KiB）**（纯 Safe Rust `sha2`，零 `unsafe`、零 C FFI）
  - **单输入交易（292 B）**：**10,364,230 cycles（~10.4M）**
  - **多输入共享 Group 交易**：**10,378,799 cycles（~10.4M）**
  - **Partial Sighash 提费重发交易（293 B）**：**10,376,152 cycles（~10.4M）**
  - **真实 `offckb` Devnet E2E（注资 + Sponsor A 0.005 CKB → 切换 Sponsor B 0.05 CKB 免重签提费上链）**：**12,012,964 / 12,026,197 cycles（含外部 `secp256k1` Sponsor 验签）**

### 5.2 四档抗量子方案对比：v1 (RFC 8391) vs v2 (One-Off WOTS+C) vs SHRINCS vs SPHINCS+

| 维度 | **本仓库 v1：RFC 8391 WOTS+** | **本仓库 v2：One-Off WOTS+C** | **[`XuJiandong/shrincs-lock`](https://github.com/XuJiandong/shrincs-lock)（SHRINCS）** | **[`quantum-resistant-lock-script`](https://github.com/nervosnetwork/quantum-resistant-lock-script)（SPHINCS+）** |
| :--- | :--- | :--- | :--- | :--- |
| **定位** | 标准教学基线 / One-Off | 区块链极致剪枝 One-Off | 有状态主路径 + 无状态灾备的通用钱包锁（Testnet） | 无状态通用抗量子锁（Mainnet） |
| **底层 WOTS 参数** | $n = 32, w = 16, len = 67$ | $n = 16, w = 256, len = 16$ | $n = 16, w = 256, len = 16$（WOTS+C） | FIPS 205（$n=16/24/32, w=16$） |
| **防链路推进伪造** | 3 条 **Checksum 链** | 4B **Grinding** 常量和（`2040`） | 签名端多线程 **Grinding** 常量和（`2040`） | Checksum 链 |
| **单步 Tweaked Hash** | RFC 8391 Robust（3 次 SHA-256/步） | Simple（预热满块，**1 次** SHA-256/步） | Simple（预热 `pk_seed` 满块，**1 次** SHA-256/步） | Simple / Robust（FIPS 205 用 Simple） |
| **公钥根压缩** | `L-tree`（66 次 `RAND_HASH`） | 单次扁平 `SHA256(adrs \|\| pk_nodes)` | 单次扁平 `SHA256(adrs \|\| pk_nodes)` | `L-tree` / `WOTS+ pk` 压缩 |
| **签名大小** | **2,144 B**（Partial: `2,145 B`） | **`292 B`**（Partial: `293 B`） | 有状态 **324 B** / 无状态兜底 **2,568 B** | **7,856 B ~ 49,856 B** |
| **状态需求** | 严格一次性 | 严格一次性 | 日常有状态（带无状态兜底） | 无状态 |
| **CKB-VM Cycles** | **14.6M ~ 18.9M**（纯 Rust `sha2` 实测） | **~10.4M**（纯 Safe Rust 实测） | **9.5M**（有状态）/ **19.4M**（无状态） | **11M ~ 150M** |
| **实现复杂度** | 纯 Safe Rust、`no_std`、zero-alloc、无 `unsafe` | 纯 Safe Rust、`no_std`、无 `unsafe` | Rust + C (`ckb-opt-sha256`) `unsafe` 上下文镜像 + `alloc::Vec` | C / Rust / Hybrid |

#### 为什么 `shrincs-lock` 不直接采用 RFC 8391

1. **状态备份痛点（XMSS 死穴）**：RFC 8391 是纯有状态 XMSS；钱包在多设备间恢复静态备份极易造成 leaf 索引回滚与双签丢币。SHRINCS 在同一把公钥下保留了一条内置的 PORS+FP 无状态兜底路径，彻底消除了单点状态灾难。
2. **8 倍签名体积差距**：RFC 8391 仅底层 WOTS+ 就占 **2,144 B**（因为 $n=32, w=16$ 且带 Checksum 链）；`shrincs-lock` 通过 WOTS+C（$n=16, w=256$ + 4B Grinding 取代 Checksum 链）把底层 OTS 压到 **292 B**，套上 XMSS 整条有状态签名也才 **324 B**。
3. **3 倍哈希计算开销**：RFC 8391 沿用 2017 年前的 Robust Bitmask 构造（每步 3 次 PRF/F 调用）；而现代设计（FIPS 205 / SHRINCS）改用 Simple Tweakable Hash 并利用 `pk_seed` 填充为 64B 完整 SHA-256 block 预热上下文，每步压缩到 **1 次** SHA-256。
4. **`L-tree` 开销**：标准 XMSS 的 `L-tree` 需要 66 次 `RAND_HASH`（264 次 SHA-256）；`shrincs-lock` 直接单次哈希压缩全部叶节点。
5. **定位不同**：`shrincs-lock` 面向生产钱包极致省空间、省 cycles；而 **`ckb-wots-lock` 刻意以最干净的 RFC 8391 为起点**，用零依赖的 Safe Rust 讲透 WOTS+ 原语、Checksum、Tweakable Hash 与防双签机制，作为理解 `SPHINCS+` 与 `SHRINCS` 的桥梁，同时服务极简 One-Off 场景。

### 5.3 演进路线（v1 → Devnet 狗粮 → v2 → Testnet → App 精修 → Mobile Guard）

1. **v1 — 标准教学基线（M2 ~ M3，已完成）**：
   - 完整实现 RFC 8391 `WOTSP-SHA2_256`（`2,144 B`，0 `unsafe`、0 堆分配），结合 `CKB_TX_MESSAGE_ALL`（RFC PR #446 Proposal）与官方 `xmss-reference` KAT / 双签伪造演示测试，实测 ELF `65.77 KiB`、CKB-VM `15.2M ~ 18.7M cycles`。
2. **Devnet 狗粮闭环与钱包 v1（M4，已完成）**：
   - 通过 `offckb` 部署至本地 devnet 并构建 `apps/wots-vault`（Tauri v2 + CCC）v1，打通真实注资、Sweep 扫空（devnet 实测 `15,981,962 cycles`）与 67 链原理透视。
3. **v2 — 协议层区块链实战适配（M5，已完成）**：
   - **One-Off `WOTS+C`（`292 B`）**：已实现 $n=16$ + 32B 随机盐 `r` + $w=256$ + 4B Grinding 常量和 + Simple Tweakable Hash（1 次 SHA-256/步）+ 扁平公钥压缩（纯 Safe Rust `sha2`，`63.11 KiB` ELF，合约实测 **~10.4M cycles**），完成与 `XuJiandong/shrincs-rs` 的 100 组双向差分互验，签名体积小于 SHRINCS（`324 B`）且完全无状态。
   - **纯合约层 Partial Sighash**：基于共享库 `crates/wots-lock-common` 为 `wots-plus-lock` 与 `wots-c-lock` 统一提供 `SighashMode::PartialSingle`（`0x01`，`SIGHASH_SINGLE | ANYONECANPAY`），已在本地及 `offckb` devnet 跑通“单次签名后更换 Sponsor 手续费 Cell 与 10x 加费上链”。
4. **Pudge Testnet 部署与实弹回归（M6，已完成）**：
   - 经评估 `apps/wots-vault` 后续直接面向 v2（`wots-c-lock`）演进，故优先将 v2 `wots-c-lock`（关闭 `debug-assertions` 裁剪后 `48,504 B` / `47.37 KiB`）以 **`--type-id`** 部署至 CKB Pudge Testnet（`codeHash = 0xfe32c5bdcafb95d3f314a3856eda0c9a0c5c1db678b66918c7874b678695947f`，部署 tx `0xa6bd7e6216e5429da0c6a095875b9c8297bab37d5d53612f9f7ec01b37069d53`）。
   - 在 Pudge Testnet 真实节点跑通全部 3 项回归：
     - 单输入 `All`（292 B）：`0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8`（`9,793,226 cycles`）；
     - 多输入同 Script Group（292 B）：`0x05233e5bb34ef4e03e7df9beeb240e60b1da093915fb0cad67a210b3af208150`（`9,802,454 cycles`）；
     - Partial Sighash Bump Fee（293 B）：单次签名后广播 `txA`（`0x36e39815...`，`2,000` shannons，`11,444,597 cycles`），未重签 WOTS+C 直接替换 Sponsor 广播 `txB`（`0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0`，`500,000` shannons，`11,452,227 cycles`），成功 RBF 覆盖 `txA` 并上链确认。
5. **桌面应用精修、安全加固与 Release 打包（M7 + `v0.2.2`，已完成）**：
   - 在 `apps/wots-vault`（品牌正式定名为 **WOOV — WOTS One-Off Vault**）落地 Testnet / Devnet 切换、v2 `wots-c-lock` 默认接入（兼容 Devnet v1）、冻结 Witness 持久化的一键 Partial Sighash Bump Fee、三层原理透视、EN（默认）/ 中文多语言切换、移除内置测试热钱包；并升级为 **Per-Vault `OsRng` 独立密钥 + `Argon2id + AES-256-GCM` 本地密钥库（`~/.woov/keystore.enc` `0600`）+ 签发后从本机活跃密钥库删除并 zeroize `sk_seed`（`RLIMIT_CORE=0`）+ `.woov` 加密导出/导入与密码修改**，完成 GitHub Actions 跨平台 Release 打包（`x86_64` Linux & `macOS ARM64`）。
6. **WOOV Mobile Guard（M8，已完成，`v0.2.3` 起上线，协议 `v: 2`）**：
   - 相比让一次性金库暴露给外部 dApp，解决 **“新建库防忘备份 + 防多台诚实电脑误操作双签”** 优先级远高于远程签名；M8 已落地 `v: 2` 紧凑二进制 QR 与加密增量 patch / burn tombstone、防复活链上核对隔离、Web Locks 互斥与配额防爆、`device.json` 绑定核对和内置局域网 HTTPS 静态页与入口码，完整协议与边缘场景见 [`docs/mobile-guard.md`](mobile-guard.md)。
   - **威胁模型边界（P0-3 Route A 已加固）**：Mobile Guard 是**防误操作与加密影子备份工具**，不是硬件钱包，也不能在 PC 被恶意软件完全控制时充当可靠 2FA。已落地跨会话按 `lock_args` 5 次失败锁定、已配对重配对强制验密、`reset_guard_for_lost_phone` Rust RPC 实时 tip 核验、严格 CSP 与按需启停 Token/TTL LAN HTTPS 服务；但因 PC `device.json` 仍持有对称 `pairing_secret` 且手机未重算原始交易摘要，不宣称抵御 PC 完全失陷。
   - **关于 CCC Remote Signing（已降级 / 大概率取消，不属于 M8）**：原设想的 `@ckb-ccc/core` 远程签名扩展已被 Mobile Guard 取代优先级；由于 WOOV 定位于极简低频的抗量子一次性冷储蓄金库，对外暴露 dApp 远程签名交互会显著扩大风险面，后续大概率不再推进该方向。
7. **远期探索 — 向 XMSS 演进（v3）**：
   - 生成 $2^h$ 个 WOTS+ 公钥根作为 Merkle 树叶子，启用 `ADRS` 中的 `ots_address = leaf_index` 与 `ltree_address = leaf_index`，Witness 中追加 `leaf_index (4 B)` + `auth_path (h * 32 B)`；并探索用链上 Cell 的 Data / Type Script 强制约束 `output_state.next_leaf_index == input_state.next_leaf_index + 1`。

### 5.4 桌面钱包与协同安全规划（M4 / M7 / M8：`WOOV — WOTS One-Off Vault`）

配套构建**真正可用、克制纯粹的桌面端抗量子一次性保险库钱包**（面向一次性冷存储与长期保管，而非日常高频钱包；不在钱包产品中包含攻击演示，双签伪造验证仅保留在 `wots-plus` Rust 单元测试中）：

- **技术栈**：**Tauri v2**（Rust 后端直接复用本仓库 `crates/wots-plus`，零重复密码学实现）+ React/Vite + **CCC（`@ckb-ccc/core`）**。
- **钱包 v1（M4，已完成）**：严格不可逆生命周期状态机（`Unused → Funded → Burned`）、Devnet 注资与 Sweep 扫空、67 条哈希链原理透视面板（Inspect View）。
- **钱包 v2 精修与密钥库加固（M7 + `v0.2.2`，已完成）**：
  1. **Pudge Testnet / Devnet 与 v2/v1 切换**：自动读取 `deployment/scripts.json`（及编译期内嵌 fallback）中的 `testnet` 与 `devnet` 部署记录，支持自填 Sponsor（BYO Fee Payer）管理与 Pudge Explorer 直链；
  2. **一等公民 Partial Sighash 提费（Bump Fee）**：`WalletState` 在首次签名时持久化冻结的 `witnessLockHex`（293 B / 2,177 B）与 `partialInputs`，支持在 `BURNED` 回执面板中直接更换外部 Sponsor 手续费多次提费重发，**WOTS 密钥全程零二次接触**；
  3. **v1 / v2 Dual Inspector 对比**：新增 `DualChainInspection` 与 16 链字节视图（`ctr` + `SWN=2040`）、67 链 RFC 8391 视图及同摘要对比表；
  4. **独立加密密钥库与本机私钥擦除**：采用独立随机 `sk_seed`、Rust 后端 `Argon2id + AES-256-GCM` 持久化、签发后从活跃密钥库删除私钥并在 RAM 中 `zeroize`（配合加密 `.woov` 备份导入导出，前端 WebView 不接触 WOTS 私钥）。
- **Mobile Guard 协同防误双签与自动影子备份（M8，已完成，协议 `v: 2`）**：
  - 核心痛点：每库独立 `OsRng` 随机密钥支持本机活跃私钥擦除，但带来“新建后忘手动备份丢币”与“多台电脑误共用同一 `.woov` 触发双签”两大风险。
  - 核心方案：**电脑管主库、手机保管加密影子备份并做防误操作协同确认**——手机端支持浏览器 `localStorage`（Web Locks）以及 **Tauri v2 Mobile 原生文件沙盒**（`mobile_sandbox.rs` + `tauri.ios.conf.json`），不存解锁密码、只保存加密增量密文 + `activeDeviceId` / `revision` / `approvedVaults`。交互采用 **电脑出单张静态 QR → 手机扫码确认 → 电脑敲 6 位 HMAC 确认码**；生产建库默认仅创建 `v2#0` 并启用 `addressUnlocked` 分离备份门（详情见 [`docs/mobile-guard.md`](mobile-guard.md)）。
- **已降级 / 可能取消的探索：CCC Remote Signing**：
  - 原先曾参考 [`ckb-devrel/ccc#667`](https://github.com/ckb-devrel/ccc/pull/667) 规划过基于 `SignerJsonRpcProviderSession` + `@ckb-ccc/libp2p` 的远程 dApp 签名（含禁用 `sign_message`、单签熔断、单 Vault 配对三条护栏）。经评估与 WOOV 的“一次一库、低频冷金库”产品定位存在冲突且优先级远低于 Mobile Guard，目前已降级并大概率取消。

---

## 6. 待确认的设计权衡（Open Questions）

在进入核心代码实现前，以下几处权衡可按需要随时调整（交易摘要已确定采用 **`CKB_TX_MESSAGE_ALL` 布局 / RFC PR #446 Proposal**，配私有域标签与 SHA-256）：

1. **`CKB_TX_MESSAGE_ALL` 哈希函数：SHA-256 vs BLAKE2b**
   - 当前规范选 **SHA-256**，优点是合约只需一个密码原语（代码最简、RISC-V 体积最小）；若追求与 `shrincs-lock` 及 CKB 生态钱包基础设施完全同构，也可改为 `ckb-hash`（BLAKE2b）。
2. **SHA-256 实现：纯 Rust `sha2` vs `ckb-opt-sha256`**
   - 默认用纯 Safe Rust `sha2`（零 `unsafe`、教学友好）；M3 阶段可对比切换 `ckb-opt-sha256` 后的 RISC-V cycles 收益。
3. **Winternitz 参数：$w = 16$ vs $w = 256$**
   - 当前选 $w = 16$（签名 `2,144 B`，链长 15 步，验签 cycles 极低，与 RFC 8391 默认推荐一致）；若极致压缩 Witness 体积，可切到 $w = 256$（签名减半至 `1,088 B`，链长 255 步，验签哈希数约增 ~8.5 倍）。
4. **公钥根压缩：`L-tree` vs 扁平哈希**
   - 当前选 RFC 8391 标准 **`L-tree`**，与标准 XMSS 规范保持一致，代价是增加 264 次 SHA-256；若仅用于纯一次性 WOTS+，也可简化为单次流式 `SHA256(pk[0] || ... || pk[66] || pub_seed)`。
