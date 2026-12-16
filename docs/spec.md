# `ckb-wots-lock` 技术规范（Specification）

> 版本：`v0.1.0-draft`  
> 目标方案：基于 **RFC 8391 `WOTSP-SHA2_256`** 的 Nervos CKB 一次性抗量子 Lock Script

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
- **单密码原语**：链上合约与 Sighash 统一使用 **SHA2-256**，最小化 RISC-V 二进制体积与依赖面。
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
| `PRF(KEY, M)` | `SHA256(toByte(3, 32) \|\| KEY \|\| M)` | `KEY`: 32B, `M`: 32B | 派生密钥链、单步 `KEY` 与位掩码 `BM` |

> 注：本规范在 WOTS+ 核心层不使用 `H_msg`（`toByte(2, 32)`）；交易消息摘要由 CKB 协议层的 `sighash_all`（见第 3.3 节）直接提供 32 字节 SHA-256 摘要。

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

#### 3. 私钥派生 `derive_sk(sk_seed)`（Section 3.1.7）

设置 `ADRS` 为 OTS 类型（`ots_address = 0`, `hash_address = 0`, `key_and_mask = 0`），对 `i in 0..67`：
- `adrs.set_chain_address(i)`
- `sk[i] = PRF(sk_seed, adrs)`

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

---

## 3. CKB Lock Script 协议规范

### 3.1 `lock.args` 格式（32 bytes）

```text
+----------------------------------+
|  SHA256(pk_root || pub_seed)     |
|           32 bytes               |
+----------------------------------+
```

- **为什么用 32 字节而非 CKB 常见的 20 字节（blake160）**：在量子 Grover 算法下，原像搜索复杂度为 $O(2^{k/2})$。20 字节（160-bit）哈希在量子模型下仅剩 ~80-bit 安全强度；采用 32 字节（256-bit）可保持完整的 **128-bit 抗量子安全强度**。
- 将 `pub_seed` 一起纳入哈希承诺，防止攻击者在已知 `pk_root` 的情况下自由替换 `pub_seed`。

### 3.2 `WitnessArgs.lock` 格式（2,176 bytes）

当前 Script Group 的首个 Witness（即 `load_witness(0, Source::GroupInput)`）必须为合法的 Molecule 编码 `WitnessArgs`，其 `lock` 字段包含定长 **2,176 字节**：

```text
Offset   Length     Field
0        32 bytes   pub_seed   (RFC 8391 公开随机种子)
32       2144 bytes signature  (67 * 32 bytes，按 chain 0..66 顺序拼接)
```

### 3.3 `sighash_all` 消息摘要（SHA-256）

为保持合约仅依赖单一密码原语（SHA-256），`wots-plus-lock` 采用与 CKB 默认 `secp256k1_blake160_sighash_all` 相同覆盖范围的 **`SHA-256 sighash_all`**：

1. 写入 `tx_hash`（32 bytes，通过 `load_tx_hash()` 获取）。
2. 读取 `Source::GroupInput` 第 `0` 个 witness，解析为 `WitnessArgs`，将其 `lock` 字段替换为 **2,176 字节全零占位**（`[0u8; 2176]`），保留 `input_type` 与 `output_type`，重新 Molecule 序列化为 `zeroed_witness`；随后依次哈希 `(zeroed_witness.len() as u64).to_le_bytes()` 与 `zeroed_witness` 原文。
3. 遍历 `Source::GroupInput` 中剩余所有 witness（`index = 1..`）：对每个 `w`，依次哈希 `(w.len() as u64).to_le_bytes()` 与 `w` 原文。
4. 统计交易总 Input 数量 `input_count`，遍历 `Source::Input` 中索引 `i >= input_count` 的所有尾部多余 witness：对每个 `w`，依次哈希 `(w.len() as u64).to_le_bytes()` 与 `w` 原文。
5. 输出 32 字节 SHA-256 摘要 `msg`，交由 WOTS+ 验签。

### 3.4 链上执行流程

```text
[加载 Script.args] ---> len == 32 ? ---否---> Error::InvalidArgsLength (10)
        | 是
[加载 GroupInput witness[0]] ---> 解析 WitnessArgs ---> lock 存在且 len == 2176 ?
        |                                                       | 否
        |                                         Error::EmptyWitnessLock (11)
        |                                         / InvalidWitnessLockLength (12)
        v 是
[计算 SHA-256 sighash_all]
        |
[拆分 pub_seed (32B) || sig (2144B)]
        |
[WOTS+ 补跑剩余链 + L-tree 恢复 pk_root]
        |
[SHA256(pk_root || pub_seed) == args ?] ---否---> Error::SignatureVerificationFailed (13)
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
| `12` | `InvalidWitnessLockLength` | `WitnessArgs.lock` 长度不等于 `2,176` bytes |
| `13` | `SignatureVerificationFailed` | 恢复出的 `lock_args` 与 `script.args` 不一致 |

---

## 4. 安全模型与使用约束

### 4.1 严格一次性原则（One-Time Use Invariant）

同一对 `(sk_seed, pub_seed)` **绝对禁止对两条不同的 `sighash_all` 进行签名**。

- 只要钱包对两笔不同的交易 $m_1, m_2$ 签过名，链上与内存池（Mempool）中就会暴露出两条消息在每条链上的较早节点 $\min(d_1[i], d_2[i])$。
- 攻击者无需知道 `sk_seed`，即可在本地筛选出满足 $\forall i \in [0, 66],\; d_3[i] \ge \min(d_1[i], d_2[i])$ 的第三笔交易 $m_3$，通过继续向前哈希链构造出合法签名完成盗币。

### 4.2 Mempool 重签 / RBF 风险与 CKB 解法

即使 Cell 在链上最多只能被消费一次，**交易在未上链前的重签（如手续费过低需要替换交易、或者与其他共享 Input 冲突后重新凑费组包）** 同样构成双签灾难。

推荐缓解策略：
1. **CPFP（Child Pays For Parent）提费**：绝不修改并重签已广播的 WOTS+ 交易，而是用新交易花掉其 Output 来补贴手续费。
2. **Partial Sighash（后续扩展方向）**：若把签名范围限制在当前 WOTS+ Cell 及其目标 Output（允许外部单独追加手续费 Input 与找零 Output），手续费不足时只需更换外部手续费 Cell 重新组包，无需重签 WOTS+。

### 4.3 地址复用与 Script Group 语义

- **不要将同一个 WOTS+ `lock_args` 作为长期收款地址**。
- 如果误向同一 `lock_args` 转入多个 Cell：
  - 在**同一笔交易**中合并花掉所有这些 Cell：CKB 按 `lock_hash` 分组只执行一次脚本验证，所有 Cell 共享同一个 `sighash_all`，**安全**。
  - 分**两笔交易**先后花费：第二笔交易签名一旦广播即发生双签，存在被 Mempool 抢跑盗币的风险。

---

## 5. 性能预算与演进路径

### 5.1 理论开销估算（待实测后更新实际 CKB-VM Cycles）

- **链上验签哈希次数**：
  - 链恢复：`chain` 平均每条链约 $7.5$ 步 $\times 67 \approx 502$ 步（每步 3 次 SHA-256：`key`, `bm`, `F`），即平均约 **1,506 次** SHA-256（最坏 $15 \times 67 \times 3 = 3,015$ 次）。
  - `L-tree` 压缩：67 个叶子共有 66 次 `RAND_HASH`（每次 4 次 SHA-256：`key`, `bm0`, `bm1`, `H`），固定 **264 次** SHA-256。
  - 最终承诺：`SHA256(pk_root || pub_seed)` **1 次**，加上 `sighash_all` 约数次 SHA-256。
  - 总计平均约 **~1,775 次 SHA-256**（最坏 ~3,280 次），远低于 CKB 单笔交易默认 cycles 上限，且无堆内存动态密集分配需求。
- **体积对比（概念参考）**：
  - WOTS+（本规范）：`lock.args = 32 B`，`WitnessArgs.lock = 2,176 B`。
  - SPHINCS+-128s（SLH-DSA-128s）：签名约 `7,856 B`。

### 5.2 向 XMSS 演进路线

在当前 `WOTSP-SHA2_256` 基础就绪后，向完整 **XMSS** 演进的路径非常直接：
1. 生成 $2^h$ 个 WOTS+ 公钥根作为 Merkle 树叶子，树的根哈希作为 `lock.args`。
2. 在 `ADRS` 中启用 `ots_address = leaf_index` 与 `ltree_address = leaf_index`。
3. Witness 中在 WOTS+ 签名后追加 `leaf_index (4 B)` + `auth_path (h * 32 B)`（例如树高 $h = 10$ 支持 1,024 次签名，仅多 324 字节）。
4. **CKB 特色状态管理**：可进一步探索用链上 Cell 的 Data / Type Script 强制约束 `output_state.next_leaf_index == input_state.next_leaf_index + 1`，从共识层杜绝客户端备份回滚导致的 WOTS+ 叶子复用。

---

## 6. 待确认的设计权衡（Open Questions）

在进入核心代码实现前，以下 3 处权衡可按需要随时调整：

1. **`sighash_all` 哈希函数：SHA-256 vs BLAKE2b**
   - 当前规范选 **SHA-256**，优点是合约只需一个密码原语（代码最简、RISC-V 体积最小）；若追求与 CKB 钱包基础设施生态（如通用签名器）对齐，也可改为标准 `ckbhash`（BLAKE2b）。
2. **Winternitz 参数：$w = 16$ vs $w = 256$**
   - 当前选 $w = 16$（签名 `2,144 B`，链长 15 步，验签 cycles 极低，与 RFC 8391 默认推荐一致）；若极致压缩 Witness 体积，可切到 $w = 256$（签名减半至 `1,088 B`，链长 255 步，验签哈希数约增 ~8.5 倍）。
3. **公钥根压缩：`L-tree` vs 扁平哈希**
   - 当前选 RFC 8391 标准 **`L-tree`**，与 XMSS/SPHINCS+ 规范保持一致，代价是增加 264 次 SHA-256；若仅用于纯一次性 WOTS+，也可简化为单次流式 `SHA256(pk[0] || ... || pk[66] || pub_seed)`。
