# WOOV Mobile Guard 设计规范（手机单活裁判 + 加密影子备份）

> 状态：**协议 `v: 2` 已实现并上线桌面端**（兼容解析旧 `v: 1` JSON QR 与旧 JSON patch / JSON tombstone 备份）。
> 2026 修复要点：单张紧凑二进制二维码、加密二进制增量 patch / burn tombstone、防复活链上核对兜底、本地存储配额防爆与防白屏。实测与跨端互验脚本见 `apps/wots-vault/scripts/verify-guard-v2-qr.mjs`（`pnpm --dir apps/wots-vault verify:guard`）。
> 核心模式：**双端加密互备，单端授权签名**——电脑持有主密文与本地签名权，手机不碰密码、不解密私钥，同时担任**自动加密影子备份**与**全局唯一单活裁判（Source of Truth）**。

---

## 1. 背景与定位

### 1.1 为什么传统的“只备份一次”在 WOOV 上会丢币？

传统 HD 钱包用一套静态助记词推导全部未来地址，因此只需备份一次；但 **WOOV** 为了实现真正的**单库隔离**与**签发即物理擦除（True Cryptographic Burn）**，每个一次性保险库均由桌面端 Rust 后端调用 `OsRng` 独立随机生成（见 [`keystore.rs`](../apps/wots-vault/src-tauri/src/keystore.rs)）：

- **新建丢币风险**：一旦用户新建了保险库并收款，但忘记手动更新 `.woov` 备份，电脑损坏即永久丢币；
- **多端双签风险（State Cloning）**：由于 WOTS / `WOTS+C` 属于严格一次性哈希签名，若用户把同一份 `.woov` 备份拷贝到两台电脑并先后对同一保险库签发两笔不同内容（或不同手续费）的交易，攻击者可利用两条暴露的哈希链节点构造第三笔伪造签名盗币；同时两台离线电脑分别新建保险库还会造成版本分叉覆盖。

### 1.2 为什么选择“手机裁判 + 影子备份”，而非中心化服务器或纯云盘？

| 方案 | 防遗忘自动备份 | 无网络限制 / 抗同步延迟 | 手机摔坏会否丢钱 | 中心化运维与信任成本 |
| :--- | :---: | :---: | :---: | :--- |
| **中心化微信式单活锁** | ✅ | ❌ 强联网绑定 | ✅ | 高（依赖服务端与防回滚） |
| **纯云盘镜像（iCloud/NAS）** | ✅ | ❌ 公司网禁云盘 / 有异步窗口 | ✅ | 零 |
| **手机当硬件冷签器** | 需另建手机冷备 | ✅ | ❌ 手机端私钥孤本需防毁 | 零 |
| **WOOV Mobile Guard（本方案）** | **✅（1:1 强制备份放行）** | **✅（纯二维码穿透一切网络）** | **✅（私钥一直在电脑主库）** | **零（纯本地端到端）** |

### 1.3 架构原则与明确的非目标

1. **职责彻底解耦**：
   - **电脑（WOOV Desktop）**：主密钥库持有者，负责保存完整 `~/.woov/keystore.enc`（`Argon2id + AES-256-GCM`）、构造交易、WOTS+C 签名与物理擦除 `sk_seed`。
   - **手机（WOOV Mobile Guard）**：零密码、零明文私钥。仅存储两份轻量持久化数据：
     1. **加密影子备份**：同步镜像最新 `.woov` 密文或增量 Vault 密文条目（仅几十 KB）；
     2. **单活仲裁状态**：`activeDeviceId`、`revision`、以及已批准清单 `approvedVaults`（`lock_args -> approved_digest`）。
2. **不做批量预备份（No Batch Pre-Minting）**：
   - 坚持 **建 1 个 → 备 1 个 → 用 1 个 → 毁 1 个** 的 1:1 极简模型。
   - `v: 2` 单库加密 patch 明文固定 **65 B**（`sk_seed` + `pub_seed` + `r`），AES-256-GCM 密文 **81 B**；整张 `BACKUP` URI 实测 **284 B（V12-M，65×65 模块）**，单张低密度大格子二维码秒扫，回填 6 位确认码全程约 5 秒。
3. **安全边界声明（Threat Model Boundary）**：
   - 本设计防的是**硬件损毁丢币**、**忘记更新备份**与**跨设备误操作双签 / 状态分叉**；
   - **不防御**攻击者同时窃取电脑端加密 `.woov` 文件与用户高强度密码的场景（一旦同时丢失密文与密码，任何链下本地防呆机制都无法阻止离线破解并直接构造签名）。

---

## 2. 传输协议：单向静态 QR + 6 位 HMAC 确认码

为彻底消除局域网直连（VPN TUN 模式、公司 Wi-Fi AP 隔离、电脑插网线 + 手机走 5G）与电脑摄像头反光难扫的体验问题，本协议**只采用单一物理通道**：

- **PC → 手机**：电脑展示低密度**单张静态二维码**，手机扫一次；
- **手机 → PC**：手机本地计算并显示 **6 位数字确认码**，用户在电脑键盘输入确认（类似 2FA 动态口令，台式机无摄像头亦可使用）。

### 2.1 配对密钥与 HMAC 确认码计算

首次配对时，电脑使用 `OsRng` 生成 256-bit 会话对称密钥 `pairing_secret` 并通过配对二维码传递给手机（双方持久化保存）。后续所有确认码采用与上下文强绑定的 6 位 HMAC：

```text
tag = HMAC-SHA256(
    key = pairing_secret,
    msg = domain || "|" || device_id || "|" || lock_args || "|" || payload_digest
)
code_6 = uint32_be(tag[0..4]) % 1_000_000   // 格式化为 6 位十进制（补前导零）
```

> 关键性质：6 位确认码虽然只有 6 位数字，但每次只对应**当前屏幕上这唯一一笔请求**；因为攻击者没有 `pairing_secret` 且电脑界面不无限重放不同请求，该短码足以提供可靠的抗手滑与设备身份绑定，同时免除了反向扫屏幕的硬件门槛。

### 2.2 五大交互流程（v2 实测与协议细则）

#### 2.2.1 紧凑二进制编码与 QR 实测指标

URI 统一为 `woov://guard/{action}?p=<base64url(binary)>`，`binary` 第 0 字节为协议版本 `0x02`，第 1 字节为 action 编号（`pair=1, backup=2, approve=3, burn=4, handover=5`），后续字段使用定长小端整数 + 原始字节 + 显式长度前缀（`u8/u16` 长度），不含英文 JSON key 和 hex 字符串。认证码（`auth_tag`）为原始 32 B HMAC-SHA256。

`QRCode.create(uri, { errorCorrectionLevel: "M" })` 实测（脚本 `verify-guard-v2-qr.mjs` 输出 52 组生产 Rust 参数组合）：

| Action | URI 字节数 | QR 版本（EC-M） | 模块数 | 桌面渲染 `size`（内层 SVG） | 模块 CSS px | `jsQR` 单码解码（1–4 ppm / 2x SVG） |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `PAIR`（普通 / 64 ASCII 名 / 64 CJK 名） | 196–424 | V10–V16 | 57–81 | 356（330px） | 3.88–5.41 | 全部 100% 通过 |
| `BACKUP`（v2/v1、多 index 位数） | **284** | **V12-M** | **65×65** | 356（330px） | **4.78** | 全部 100% 通过 |
| `APPROVE`（97/45 字符地址、All/Partial、大额/小额） | 259–345 | V12–V14 | 65–73 | 336（310px） | **4.03–4.49** | 全部 100% 通过 |
| `BURN`（v2/v1 × All/Partial，1/2/4 `partialInputs`） | **244** | **V11-M** | **61×61** | 356（330px） | **5.08** | 全部 100% 通过 |
| `HANDOVER` | 199–256 | V10–V12 | 57–65 | 356（330px） | 4.78–5.41 | 全部 100% 通过 |

- 协议版本处理：`parseGuardUri` / `decode_guard_uri` 支持解析 `v: 2` 二进制与旧 `v: 1` JSON；遇到不支持版本（如 JSON `v: 99` 或二进制首字节 `0x03`）返回清晰报错（含版本号），不 panic、不白屏。
- `QrCodeBox` 对 `QRCode.create` 使用 `try/catch` 并外加 React `ErrorBoundary`；即使传入超容字符串也只渲染带「复制 URI」按钮的错误卡片，不会白屏。SVG `quiet = 2` 叠加 `.qr-frame` 12px 白底内边距，总静区 ≥ 4 模块。

#### 2.2.2 各包字段与 6 位确认码入参（Rust / TS 严格一致）

6 位码公式保持不变：`HMAC-SHA256(pairing_secret, "{domain}|{device_id}|{subject}|{digest}")` 前 4 字节大端 mod 1,000,000。

| Action | 编码要点 | `domain` | `subject` | `digest` |
| :--- | :--- | :--- | :--- | :--- |
| `PAIR` | `deviceId`（标准 `dev_<32hex>` 压成 16B）、`deviceName`（u16 长度前缀 UTF-8）、`pairing_secret` 32B、`rev` u64、`kdf_salt` 原始字节、`keystore_digest` 32B；**不内嵌 `baseEnvelope`** | `PAIR` | `pair` | `keystore_digest_hex` |
| `BACKUP` | `deviceId`、`rev`、`variant`、`index` u32、`created_at_unix` u32、`lock_args` 32B、`nonce` 原始字节、`patch_cipher` 原始字节 + `auth_tag`；`contentHashHex` 双方本地按原公式算出 | `BACKUP` | 小写 `0x` `lock_args` | 本地计算的 `content_hash_hex` |
| `APPROVE` | `deviceId`、`rev`、`variant`/`sighash_mode` 位标志、`index`、`lock_args`、`sighash_digest`、最小大端字节表示的 `amount`/`fee`、`destination` UTF-8 + `auth_tag` | `APPROVE` | 小写 `0x` `lock_args` | 小写 `sighash_digest_hex` |
| `BURN` | `deviceId`、`rev`、flags（variant、mode、`broadcast_completed`）、`index`、`created_at_unix`、`lock_args`、`tx_hash`、紧凑 tombstone nonce + 21B 密文 + `auth_tag`（不带 `partialInputs`/`witness`/`pkRoot` 冗余） | `BURN` | 小写 `0x` `lock_args` | 小写 `tx_hash` |
| `HANDOVER` | `newDeviceId`、`newDeviceName`、新 `pairing_secret` 32B、`rev`、KDF salt、`keystore_digest` | `HANDOVER` | `handover` | `keystore_digest_hex` |

- **QR 来源 HMAC（256-bit，`pairing_secret`）**：v2 认证消息为 `b"WOOV2_QR_{ACTION}\0" || canonical_body_bytes`（即版本+action+所有业务字段的规范二进制编码，定长或长度前缀字段，天然无拼接歧义），HMAC 覆盖除末尾 `auth_tag` 外的全部字节。手机必须在验证 HMAC 通过后才展示/发放确认码，失败显示 `scanAuthFailed`。
- **紧凑加密增量 patch（`seal_vault_patch` / `open_vault_patch`）**：加密 65 B 二进制明文（`0x02` tag + `sk_seed` + `pub_seed` + v2 的 `r`），AAD 为 `woov-patch-v2|{salt}|{variant}|{index}|{created_at_unix}|{lock_args}`。恢复时用 `keygen` 重新推导并核对 `pk_root` 与 `lock_args`，并保留 `woov-patch-v1` JSON 旧 patch 只读解密兼容。旧版未确认库遗留的 JSON pending patch **保留原身份不重新封装**（手机可能已扫过旧 patch，重封装改哈希会被手机判为冲突），`open_vault_patch` 兼容解密，确认后再新建库即为紧凑二进制。
- **紧凑加密 burn tombstone（`seal_burn_tombstone` / `open_burn_tombstone`）**：明文仅 5 B（`0x02` + `signed_at_unix` u32），密文 21 B；其余公开字段（variant、index、`created_at_unix`、`lock_args`、`tx_hash`、`sighash_mode`、`broadcast_completed`）全部通过 AEAD **AAD**（`woov-burn-v2|...`）认证绑定——手机只能保存公开字段，篡改任何外层字段都会导致导入时 GCM tag 验证失败，无法伪造擦除指令。旧 `woov-burn-v1` JSON tombstone 保留只读兼容。

#### 2.2.3 `PAIR` 配对流程（统一「基座 `.woov` 文件 + 轻量 PAIR 码」）

1. 电脑生成轻量 `PAIR` 码（普通约 196 B，V10-M），同时提供「导出 `.woov` 文件」按钮，并在点击配对时将加密基座密文挂载到内置局域网 HTTPS 服务（仅当前未确认 PAIR 窗口内有效，`/guard-pair-base.json`）。
2. 手机打开 `MobileGuardApp` 网页后扫 `PAIR` 码（或粘贴 URI），优先点击「从电脑获取基础 .woov」通过局域网同源拉取基座文件；也可沿用旧方式用 AirDrop / 文件传输把 `.woov` 发到手机后手动「附加基础 `.woov`」。手机在本地计算 `computeKeystoreDigestHex` 与 QR 中的 `keystore_digest` 核对（同时核对 `kdfSaltB64`），两种获取方式共用同一套摘要验证逻辑，局域网传输被篡改也无法蒙混过关。
3. 摘要一致后手机持久化配对状态并展示 6 位 `PAIR` 码；电脑 `confirm_guard_pairing` 校验通过后激活保护。
4. 旧的无 `meta` 密钥库在 `unlock_keystore`、导入备份或 `read_or_seal_envelope(Some(meta))` 时补齐合法外层 `meta` 头；`.woov` 附加到手机时不会因内嵌分支产生 2,438 B 超容码。

#### 2.2.4 `HANDOVER` 版本号自动对齐

手机拒绝 `p.rev < phone.revision` 的**过期**交接请求（防旧备份回滚），同时保留安全上限窗口 `p.rev - phone.revision <= 10,000`（覆盖签名/改密码累积的版本漂移，防止伪造极大 `rev` 投毒锁死后续配对，且确保 `p.rev + 1` 在安全整数范围内）。窗口内手机显示「版本号自动对齐」提示并在确认后对齐为 `max(phone.rev, p.rev) + 1`。此外交接写入时会同时持久化 `previousBinding`（原主机 ID/配对密钥/版本快照），手机状态卡提供「撤回上次交接」一键恢复该快照对应的完整旧绑定（含匹配 revision，避免旧 PC 被判过期）。

#### 2.2.5 防复活链上核对兜底（P0 安全闭环）

即使修复了 BURN 二维码，用户仍可能点「暂不同步」（Skip）导致手机残留 PC 已花 Vault 的 patch（C 类情况），因此恢复链路增加**导入后链上已花费核对**兜底：

1. **首次写盘前即隔离（fail-closed）**：`UnlockedKeystore::import_encrypted_backup_with_meta` 在 `EncryptedEnvelope::open` 合并增量 patch 与 AEAD tombstone（B 类库在此已被 tombstone 擦除 `sk_seed` 并写入 `burn_record`）后、**第一次 `save_durable_with_meta` 落盘之前**就对所有仍持有 `sk_seed` 的条目设置 `chain_unverified = true` 并清空已验证脚本列表。即使进程在保存 `device.json` 前崩溃或写盘失败，磁盘上的 `keystore.enc` 也已经处于隔离状态，重新解锁依然不可签。
2. **离线禁签**：`chain_unverified == true` 的库在 `sign_once_and_burn` 和 `get_sign_approval_qr` / `sign_vault_tx` 中一律被拒绝，离线绝不静默放行可能复活的私钥签名。
3. **正向花费证据才擦除（防误伤）与脚本绑定放行**：前端联网用 `ckb.ts` `fetchVaultChainSafetyObservation`（查询 `findTransactionsByLock` 的 `cells.isInput` 与 `findCellsByLock`）采集带 `script_id`（`{network}|{code_hash}|{hash_type}`）的观察值，传入 `apply_chain_safety_observations`（纯逻辑函数 `evaluate_vault_chain_safety`）：
   - **擦除条件（唯一）**：`chain_checked == true` 且 `spend_tx_count > 0`（存在以该锁脚本为输入的链上交易）且 `first_spend_tx_hash` 为合法 32 字节哈希 → 擦除 `sk_seed`、写入带真实花费交易哈希的 `burn_record`（绝不写入 `0x0000...` 假哈希，绝不把 `broadcast_completed` 误标到未花库）；即使地址后来被重新打入新钱（`live_cell_count > 0`）也不会放行已花过一次的 WOTS 密钥。
   - **保持隔离不擦除（防 funding 读写竞态误杀）**：`chain_checked == false`（离线/RPC 失败）、`script_id` 为空（未绑定脚本）、`spend_tx_count > 0` 但哈希缺失/非法、或「0 live cells + 有历史交易但未捕获到 spend 输入」（可能正是两次独立 RPC 读取之间刚到账的 funding 交易）→ 一律保持隔离/不改动原状态，**既不擦除也不放行**。
   - **按精确 lock script 登记但不自动解除隔离**：已联网查询且未花费（`spend_tx_count == 0` 且有 live cells，或完全无历史 `history_tx_count == 0`）→ 仅将该 `script_id` 记入 `chain_verified_script_ids`，**保持 `chain_unverified = true` 不变**（链上无支出不能证明没有未广播签名，绝不自动放行）。
   - **原生本地库与恢复库显式隔离**：`VaultEntry.restored_from_backup` 只对导入备份恢复的私钥置 `true`（在首次写盘隔离时设置）。原生本地新建的库 `restored_from_backup == false`，永不进入隔离、永不写入脚本限制，`sign_vault_tx` / `get_sign_approval_qr` 的链上核对门对其直接放行。
   - **「签名后未广播」只能靠按库+按脚本显式确认解除隔离**：链上核对无法证明从未签过未广播交易，也不再用「当前配对状态」或「全局布尔值」绕过。已验证与已确认分开持久化：`chain_verified_script_ids`（在线核对登记）与 `chain_confirmed_script_ids`（用户显式确认记录）独立存储。唯一把脚本加入 `chain_confirmed_script_ids` 的路径是 Tauri 命令 `confirm_restored_vaults_chain_status(lockArgs, scriptId)`——它只把**已在 `chain_verified_script_ids` 中验证过该 `script_id`** 的指定 `lock_args` 加入确认列表并落盘（其它库、未在线核对的脚本、已烧毁库一律不动）。发送确认页对每个已在线核对但仍在隔离的恢复库显示风险说明与确认按钮。签名门 `sign_vault_tx` / `get_sign_approval_qr` 要求当前签名 `script_id` **同时**在 `chain_verified_script_ids` 和 `chain_confirmed_script_ids` 内——确认 A 不能放行同网络 B，确认脚本甲不能放行已验证但未确认的脚本乙，后续对脚本乙的在线核对也不会自动把乙加入确认列表。
4. 恢复导入后 App 会自动执行一次链上核对（解锁后、导入后、切换网络或手动刷新时），并向用户提示擦除/隔离/通过结果。

#### 2.2.6 手机端入口、安全上下文与存储健壮性

- **为什么不能直接用手机自带相机 App 扫 `woov://` 码**：业务二维码内容是 `woov://guard/...` 自定义 URI，iOS/Android 系统没有注册处理 `woov://` 的原生 App，自带相机扫了只显示文本，不会执行裁判逻辑也不会算 6 位码。必须在手机浏览器打开 **WOOV Mobile Guard 页面**（URL 加 `?mode=guard` 或 hash `#guard`），在页面内点击「打开摄像头扫码」/「拍照识别」/粘贴 URI。
- **内置局域网 HTTPS 服务（默认，无需用户自己部署）**：桌面端启动时自动启动 `src-tauri/src/lan_server.rs` 中的轻量 HTTPS 服务（`rcgen` 本地自签 ECDSA P-256 证书 + `rustls` `ring` provider，不依赖外部 openssl 进程），绑定 `0.0.0.0` 的固定优选端口 `17820–17829`（避开系统临时端口段，保证重启后 origin 尽量不变，手机 `localStorage` 得以保留；全占用时才回退临时端口）。服务只从编译期嵌入二进制的 `dist/`（`build.rs` 生成 `EMBEDDED_GUARD_ASSETS`）返回静态文件（仅 GET/HEAD，`Cache-Control: no-store`，`X-Content-Type-Options: nosniff`，`Cross-Origin-Resource-Policy: same-origin`、无 CORS 头，限制 16 KiB 请求头与 32 并发连接），不暴露任何密钥接口或 Tauri IPC。
- **局域网入口二维码**：设置页 Mobile Guard 卡片直接展示局域网入口二维码与可复制/可编辑的 `https://<局域网IP>:<端口>/?mode=guard` 地址（多网卡/VPN 时可点击候选 IP 切换或手动修改），各业务弹窗（PAIR/BACKUP/BURN/HANDOVER）内也有可展开的「局域网入口码」。用户用手机自带相机扫这个 `https://` 入口码即可直接跳转到手机网页端，再在网页内扫业务二维码。
- **为什么局域网也走自签 HTTPS 而非普通 `http://192.168.x.x`**：普通局域网 HTTP 不是安全上下文，浏览器会同时禁用摄像头 `getUserMedia`、WebCrypto `crypto.subtle` 和 Web Locks `navigator.locks`（本协议 fail-closed 要求无 Web Locks 绝不写入/发码）。自签 HTTPS 首次打开时手机浏览器会出现证书提示，用户点「高级 → 继续前往」（iOS Safari「显示详细信息 → 访问此网站」）后即进入完整安全上下文（已在桌面 Chrome 实测绕过自签提示后 `isSecureContext === true`、`crypto.subtle`/`navigator.locks`/`getUserMedia` 全部可用）。证书私钥持久化在 `~/.woov/guard-lan-key.pem`（`0600`），证书有效期 365 天（含当前局域网 IPv4 SAN，重启时重签以适应 DHCP IP 变化）。介意自签提示或需跨网络/异地使用时，仍可在「高级选项：使用外部 HTTPS 托管地址」把 `dist/` 放到任意公网 HTTPS 托管（GitHub Pages / Cloudflare Pages / Vercel 等）使用。
- **局域网基座 `.woov` 自动获取的安全门控**：`/guard-pair-base.json` 仅在桌面端执行 `begin_guard_pairing` 后、尚未 `confirm_guard_pairing` 成功（或锁定密钥库 / Lost Phone 重置）时返回内容，其余时刻返回 `404`。返回的是 `Argon2id + AES-256-GCM` 已加密信封（与手动导出的 `.woov` 完全一致），且手机必须本地核对 SHA-256 `keystore_digest` 与 `kdfSaltB64` 与 PAIR 二维码内字段一致才会采用；无 CORS 头阻止其他网站跨源读取。
- **手机 `localStorage` 与 origin 绑定提示**：浏览器存储按 `scheme://host:port` 隔离；若局域网 IP 因 DHCP 变化或端口回退改变，新地址下的页面会是全新存储，需要重新 `PAIR`（或用之前导出的 `.woov` 影子备份/裁判状态 JSON 恢复）。因此仍建议定期在手机上「保存 .woov 影子备份」和「导出裁判状态」。
- **手机 `localStorage` 配额防爆（5 MiB 硬顶）**：
  - `persistState` 使用不抛异常的 `tryPersistMobileGuardState`，捕获 `QuotaExceededError` 等写入错误：**写失败绝不更新内存状态、绝不展示 6 位确认码**，并显示常驻红色告警卡片与一键「导出裁判状态 JSON」「保存 .woov 影子备份」自救按钮。
  - **所有写入共用 Web Locks 跨标签互斥锁（缺锁即 fail-closed）**：`withMobileGuardStateLock`（`navigator.locks` 排他锁 `woov-mobile-guard-state-lock-v1`，与安全上下文 WebCrypto 同可用域）包裹所有 `MobileGuardApp` 状态写入与 `commitAtomic` 提交。当浏览器不提供 `navigator.locks` 时直接抛错并拒绝执行任何写入/发码回调；所有非空 6 位码展示路径（含重扫幂等自动重显）都在该锁内执行，无锁浏览器重扫已批准 QR 也只显示存储错误横幅而不显示确认码（UI 提示需支持 Web Locks 的现代浏览器或先用「导出裁判状态」自救）；锁内同步从 `localStorage` 重读最新状态 → mutator 冲突检查/合并 → `setItem` 落盘 → 更新 React 状态并计算 6 位码，全程互斥。保存 `.woov` 影子备份只更新 `unsavedChanges/lastSavedAtUnix` 保存标记，绝不覆盖另一标签页刚写入的 `approvedVaults`/patch；并监听 `storage` 事件实时同步其他标签页变更。已有真实双 Chrome 标签并发验收脚本 `pnpm verify:guard-tabs`。 **TOCTOU 绑定一致性**：`BACKUP`/`APPROVE`/`BURN` 的 HMAC 验签、`cur` 绑定检查、冲突检查、落盘和 6 位码计算全部在同一个 Web Lock 任务内完成并共用锁内同一个 `cur.pairingSecretHex`（锁内多次检查 `scanId` 有效性），并发重配对换盐换密钥要么发生在锁前使旧 HMAC 失败，要么在锁后由重配对清理旧盐 patches，绝不混盐；独立「附加基础 `.woov`」在锁内拒绝与当前 `kdfSaltB64` 不一致的文件（换盐必须走 PAIR 流程）。
  - 页面显示当前估算存储占用（`~X.XX / 5.00 MiB`），超过 **3.5 MiB** 提前预警引导导出；紧凑 v2 回执使 `publicBurnReceipts` 单条 JSON 从约 2.2–4.2 KB 降到 **< 1 KB**（实测整态在 WebKit 5 MiB 配额下：备份+批准稳态可容纳约 **5,600 库**，完整 BURN 同步后约 **4,150 库**，较旧实现 ~1,907 提升约 2.2 倍）。
  - PC 端 `mark_burn_synced_to_guard` 在确认已广播且手机已同步后清理 `prepared_tx_json`，减缓 PC `.woov` 长期增长。

---

### 2.3 原设计流程背景说明（流程语义不变，传输编码以上文 v2 为准）

#### 流程 A：首次配对（`PAIR`）
1. 电脑生成 `deviceId`、`deviceName` 与 `pairing_secret`，展示轻量 `woov://guard/pair?p=...` 二维码（含 `keystore_digest`、`revision`，不内嵌大信封）。
2. 手机扫码并附加经摘要核对的基座 `.woov` 文件，绑定 `activeDeviceId = deviceId`，计算 `domain = "PAIR"` 的 6 位确认码。
3. 用户在电脑输入 6 位码，电脑确认一致后激活 **Mobile Guard 保护模式**（已确认基座内已有库备份）。

#### 流程 B：新建保险库与自动影子备份（`BACKUP`）
1. 用户点击「新建一次性保险库」，电脑本地用 `OsRng` 生成独立随机密钥，构造待备份条目（加密二进制增量 patch，AES-GCM 密文 81 B，整张 BACKUP URI 284 B）。
2. **锁定态展示二维码**：在手机尚未确认备份收到前，**电脑暂不开放该 Vault 的收款地址复制与收款展示**（状态标记为 `PENDING_BACKUP`），屏幕上直接弹出该 Vault 的单张静态二维码（`deviceId`, `revision`, `lock_args`, `vault_entry_cipher_b64`, `content_hash`）。
3. 手机扫码：校验 `deviceId == activeDeviceId`，以 `lock_args` 为主键幂等写入本地加密影子备份库并更新 `revision`，在屏幕显示 `domain = "BACKUP"` 对应的 6 位确认码。
4. 用户在电脑敲入 6 位确认码并校验通过 → 电脑把该 Vault 标记为 `BACKED_UP` 并开放收款地址。
   - **效果**：只要用户能看到并复制该地址去收钱，手机端就**百分百已经落盘了它的加密备份**，彻底根治“新建打钱忘备份”。

#### 流程 C：签发审批与物理擦除（`APPROVE` + 烧毁同步）
1. 用户在电脑填好转账交易并发起 Sweep，电脑生成预签摘要 `sighash_digest`，展示审批二维码：`woov://guard/approve?...`（含 `deviceId`、`lock_args`、`variant`、`sighash_digest`、`sighash_mode`、`recipient_short`、`amount_shannons`、`fee_shannons`）。
2. 手机扫码核对两项硬条件：
   - ① `deviceId == activeDeviceId`（拦截非活跃旧电脑）；
   - ② 检查 `approvedVaults[lock_args]`（详见 §3.1 幂等规则：未批准过则放行；已批准过**不同** `sighash_digest` 则**直接红牌拦截**，提示双签危险）。
3. 手机界面展示清晰的交易要素供用户核对，用户点击「批准签发」，手机立刻持久化记录 `approvedVaults[lock_args] = sighash_digest`，并展示 `domain = "APPROVE"` 的 6 位确认码。
4. 用户在电脑输入 6 位确认码校验通过后，电脑按 §3.1 顺序执行：**WOTS 签名 → 完整已签交易落盘 → 物理擦除 `sk_seed` → 广播交易**。
5. （推荐收尾）签名广播后，电脑弹出轻量的**烧毁回执二维码**（含 `lock_args`、`tx_hash`、已擦除的 `burn_record`），手机顺手一扫即可把手机影子备份里对应的 `sk_seed_hex` 一并抹除并记入已归档记录（即使当时漏扫，也不影响防双签，因为 `approvedVaults` 已在步骤 3 永久锁死该 `lock_args`）。

#### 流程 D：换电脑 / 电脑损毁全量恢复（`HANDOVER`）
当历史 Vault 积累较多（例如 50 个 Vault ≈ 15 KB），全量 `.woov` 超过单张静态二维码舒适容量时：
1. 手机端点击 **「导出最新 .woov 备份」**，通过系统分享（AirDrop / 文件传输 / 邮件 / USB）把最新加密 `.woov` 发给新电脑；
2. 新电脑安装 WOOV 后在引导页点击「导入 `.woov`」并输入原密码解锁（或本地恢复）；
3. 新电脑生成新 `deviceId` 与 `pairing_secret` 展示「交接二维码」，手机扫码并确认切换主设备，展示 `HANDOVER` 6 位确认码；
4. 手机将 `activeDeviceId` 切换为新电脑（旧电脑自动失效），新电脑输码完成交接。

---

## 3. 五大边缘漏洞与防御补丁

### 漏洞 1：签发半途崩溃的「两阶段死锁」

- **风险**：手机在步骤 3 批准并锁定 `lock_args` 后，电脑在签名刚完成、正准备广播时断电或 RPC 超时。若电脑没保存已签交易而直接把密钥擦除，资金被锁死；若电脑没擦除密钥并尝试用新 `fee` 重签，手机因已锁定该 `lock_args` 会拒绝（若硬放行则构成 WOTS 双签）。
- **防御补丁**：
  1. **电脑严格四步写顺序**：
     ```text
     (1) Rust 签名得到 292B witness
      -> (2) 将完整已签 Transaction + witness 原子 fsync 写入 pending_broadcast 状态
      -> (3) 擦除内存与 keystore.enc 中的 sk_seed
      -> (4) 广播交易
     ```
     若步骤 4 因网络/RPC 失败，重启后只需按原封不动的已签交易重推广播，**绝不触发二次签名**。
  2. **手机按 `(lock_args -> approved_digest)` 幂等**：
     若电脑在步骤 1 前意外重启导致没拿到签名、用户重新发起**收款人/输入/手续费完全一致**的同一笔请求（`sighash_digest` 逐字节相等），手机检测到 `approvedVaults[lock_args] == incoming_digest` 时允许重新展示同一组 `APPROVE` 确认码；只要 `sighash_digest` 有一比特不同，立即红牌封死。

### 漏洞 2：纯通道切换对现实网络环境的兼容性

- **结论**：放弃容易在 VPN / 企业 Wi-Fi AP 隔离 / 跨网段下频繁失灵的局域网 HTTP 通道，直接把 **“单向静态 QR + 6 位 HMAC 确认码”** 作为日常唯一通道，仅在低频“换机全量恢复”时辅以系统级 `.woov` 文件传输。
- **效果**：100% 无视一切代理、防火墙与断网环境，桌面端无需监听任何本地网络端口。

### 漏洞 3：PWA / 手机浏览器存储被系统静默清理（iOS ITP）

- **风险**：iOS Safari 对普通网页有 7 天不访问清空 `IndexedDB` 的回收机制（ITP）；即便添加到主屏幕，手机空间紧张时缓存依然存在被系统清理风险。若手机扛“加密影子备份”责任，绝对不能单押浏览器缓存。
- **防御补丁**：
  1. **正式形态使用原生 App 沙盒**：复用本仓库已有的 Rust / Tauri v2 技术栈（`Tauri v2 Mobile`），把影子备份写入原生 App 持久化文件沙盒（受系统加密备份保护）；
  2. **若早期做轻量验证**：每次增量备份同步后，必须引导/触发一次系统「存储到文件 / iCloud Drive」导出 `.woov`，绝不依赖易失浏览器存储作为唯一副本。

### 漏洞 4：手机摔坏换新机时的「幽灵主库（Zombie PC）」误绑定

- **风险**：用户曾在旧电脑（停留在 Vault #2）和家里新电脑（已用到 Vault #8）都装过 WOOV。手机摔坏后，用户误在停留在 #2 的旧电脑上发起了“重置绑定新手机”，导致 #3~#8 被遗忘且旧电脑重新获得操作权。
- **防御补丁**：
  1. 解除旧手机并绑定新手机设为**显式的灾难恢复仪式**（藏于高级安全设置，日常签发界面**绝不提供**“跳过手机确认”按钮）；
  2. 在重置绑定流程中，强制先联网扫描 CKB 链上最新交易历史核对已花费 Vault，并在大屏醒目展示本机 **`deviceName`、`revision`、Vault 总数与最后创建时间**，要求用户二次勾选确认“这是我最后使用过的主力电脑”。

### 漏洞 5：新建回执丢失引起的「版本号漂移」与密文代际识别

- **风险**：手机扫完 `BACKUP` 二维码并已保存（`rev: 5 -> 6`），但在用户把 6 位确认码敲回电脑前误关窗口或手滑取消，导致电脑仍停在 `rev = 5`，下次被手机判定过期拦截。此外用户修改密钥库密码后，不同代际的 `.woov` 文件从外部难以肉眼分辨新旧。
- **防御补丁**：
  1. **内容幂等对齐**：手机以 `lock_args` 为主键保存 Vault。当电脑重试提交同一条 `(lock_args, content_hash)` 时，手机识别到它与本地 `rev = 6` 的内容哈希完全一致，不报错，直接返回对应 6 位 `BACKUP` 码让电脑自动对齐状态；
  2. **密文外层明文头**：在 `.woov` 加密信封（[`EncryptedEnvelope`](../apps/wots-vault/src-tauri/src/keystore.rs#L95-L102)）外层增加非敏感摘要字段（`revision`、`updatedAtUnix`、`lastDeviceName`、`vaultCount`），无需密码即可清晰识别哪份备份最新。

---

## 4. 故障与迁移场景对照表

| 场景 | 会不会丢币 | 恢复 / 处理方式 |
| :--- | :---: | :--- |
| **电脑摔坏 / 硬盘报废** | **不会** | 手机把最新 `.woov` 分享给新电脑 → 输原密码解锁 → 扫一次 `HANDOVER` 码完成主设备交接（5 分钟前刚建的库也完好无损） |
| **手机摔坏 / 丢失** | **不会** | 私钥一直在电脑本地主库；换新手机后在主力电脑核对 `deviceName / revision` 与链上历史后重新 `PAIR` 绑定，捡到旧手机的人没有密码无法解密密文 |
| **两台电脑误多开同时使用** | **不会双签** | 手机只认唯一 `activeDeviceId` 且对每个 `lock_args` 仅批准一次 `sighash_digest`，旧电脑请求直接被拒 |
| **电脑与手机同一天同时毁坏** | 极端唯一风险 | 建议用户定期或重要入金后把 `.woov` 密文（本身已是 `Argon2id + AES-256-GCM`）在 NAS / U 盘 / 加密云盘多留一份冷备，密码单独保管 |
