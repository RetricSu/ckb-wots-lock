# Mobile Guard 局域网接入（自签 HTTPS + 入口码）安全与产品评审

> - **评审基线**：commit `71130bc`（含 PR #4 `feat(woov): built-in LAN HTTPS server and entry QR for Mobile Guard distribution` 与 PR #6 评审报告）
> - **评审起因**：针对「现在和手机用局域网通信，一是 HTTPS（自签证书）问题，二是二维码备份同步是不是没意义了、直接走 HTTP 了？产品上会不会有问题」的专项核查
> - **核验方式**：只读源码审计与调用链核对（`lan_server.rs`、`lib.rs`、`build.rs`、`MobileGuardApp.tsx`、`GuardLanConnectBox.tsx`、`App.tsx`、`main.tsx`、`keystore.rs`、`guard.rs`），未修改生产代码与合约

---

## 0. 结论速览：直接回答三个问题

1. **“是不是直接走 HTTP 了？”——不是，业务同步根本没有走 HTTP，也没有改走局域网。**
   - 局域网服务只讲 TLS（`rustls`），明文 HTTP 连上来会在 TLS 握手阶段直接失败断开，**不存在降级成裸 HTTP 的代码路径**（`lan_server.rs:370,412`）。
   - 手机端 `MobileGuardApp.tsx` 全文**只有一次网络请求**：`fetch("/guard-pair-base.json")`（`MobileGuardApp.tsx:584`），且没有任何 `invoke`（调不动桌面 Tauri IPC）。`PAIR / BACKUP / APPROVE / BURN / HANDOVER` 的业务密文、burn tombstone、6 位确认码**仍然 100% 走“扫码 + 手输 6 位 HMAC 码”**。
   - 局域网唯一额外传的业务数据是 **PAIR 阶段的加密基座 `.woov` 文件**。它本身就是 `Argon2id（64 MiB, t=3）+ AES-256-GCM` 密文，且手机会在锁内重算 SHA-256 `keystore_digest` 并核对 `kdfSaltB64`，与 PAIR 二维码里的值逐字节比对通过才采用（`MobileGuardApp.tsx:648-656`）。所以**局域网传输篡改基座文件骗不过手机**。

2. **“二维码备份同步是不是没意义了？”——恰恰相反，二维码仍是整个方案里唯一可信的主通道，没有失去意义。**
   - 局域网 HTTPS 目前只替代了两个**周边搬运工**动作：① 不用 GitHub Pages / Vercel 托管就能把手机端网页发给手机；② 不用 AirDrop / 微信文件传输就能把加密基座 `.woov` 发给手机。
   - 真正决定“备份了什么、防双签锁没锁、准不准签这笔”的数据和授权，依然全部走二维码光学通道 + 6 位确认码，不经过 Wi-Fi。

3. **“产品上会有问题吗？”——会，而且真正的麻烦不在“没走 HTTP”，而在另外四件事：**
   - **(A) 自签 HTTPS 的真实风险不是“被看光”，而是“被换掉手机网页”**：自签证书只提供被动防窃听，不提供可信的服务器身份。用户被引导点击「高级 → 继续前往」后，同 Wi-Fi 中间人（ARP 欺骗/假热点）可以用另一张自签证书呈现**一模一样的警告**并替换掉手机端的 JS。被替换的网页能读到手机上的 `pairing_secret`、加密基座和全部增量私钥补丁并外传——配合仅 8 位起步的密码做离线爆破后，攻击者可在链上直接构造 WOTS 签名花币（**链上合约只认 WOTS 签名，根本不认识手机 6 位码**）。
   - **(B) 「纯二维码、断网可用、无需监听端口」的原设计承诺已经被架空**：手机必须先加载网页才能扫码发码，而局域网服务给所有响应加了 `Cache-Control: no-store`（`lan_server.rs:525`）且**没有 Service Worker**。这意味着手机每次冷启动或后台标签被系统回收重载时，**都必须实时连得上电脑的局域网**。一旦手机切 5G、公司 Wi-Fi 开 AP 隔离、电脑开 VPN TUN 或系统防火墙拦截入站连接，网页打不开，**连 6 位确认码都发不出来、影子备份也导不出来**。这正是当初 `mobile-guard.md` 选择纯二维码要避免的场景。
   - **(C) 基座文件在局域网的暴露窗口与文档不符，且有两个已证实的功能 Bug**：
     - 取消/关闭配对弹窗**不会**清除局域网基座，也**没有过期时间（TTL）**，固定路径 `/guard-pair-base.json` 无鉴权挂在 `0.0.0.0` 上，同局域网任何人都能直接下载加密 `.woov` 去做离线爆破，直到锁库、重启或确认配对成功才消失。
     - Lost Phone 重置后代码反而把基座清掉了（`lib.rs:833`），但生成的新二维码仍是要求基座的 PAIR 码，导致新手机点「从电脑获取基础 .woov」必得 **404**。
   - **(D) 手机 `localStorage` 跟着 `IP:端口` 走，网络一抖动就出现“手机丢了状态”的假象**：DHCP 换 IP、17820 被占回退到 17821、切换候选网卡 IP 都会产生一个全新的空存储页面。若用户被引导直接在新地址重新 PAIR，旧地址下的防双签账本 `approvedVaults` 不会自动迁移过来（`MobileGuardApp.tsx:678` 只保留当前 origin 的记录），给防双签留下空洞。

**一句话定性**：当前形态适合定位为 **Testnet/内测阶段的“免部署、免 AirDrop”分发便利工具**；但按现状宣传“桌面无需监听端口、纯二维码穿透一切网络、自签 HTTPS 数据不出局域网所以安全”是不准确且有风险的，不建议按此形态直接承载主网真实资产。

---

## 1. 事实核查：局域网通道到底传了什么、没传什么

| 通道 | 承载内容 | 保护机制 | 结论 |
| :--- | :--- | :--- | :--- |
| **局域网 TLS（`https://<LAN_IP>:17820`）静态资源** | `dist/` 里的 HTML/JS/CSS（公开前端代码，`build.rs` 编译期嵌入） | TLS 加密（自签 ECDSA P-256 证书）；`Cache-Control: no-store`、`nosniff`、无 CORS 头、仅 GET/HEAD、16 KiB 头上限、32 并发上限 | 纯公开代码，不含用户密钥；但 JS 真实性依赖自签证书（见 P1-L1） |
| **局域网 TLS `/guard-pair-base.json`** | 已加密的基座 `.woov` JSON 信封（`Argon2id m=65536,t=3,p=1` + `AES-256-GCM`） | 密文加密；手机端核对 PAIR 码内的 `keystore_digest` 与 `kdfSaltB64` | 完整性由摘要保证；**机密性只靠密码强度，且对局域网内任何访问者开放（见 P1-L2）** |
| **二维码（PC 屏幕 → 手机摄像头/相册）** | PAIR（含 `pairing_secret`、`keystore_digest`）、BACKUP（81B 加密私钥 patch）、APPROVE、BURN（加密 tombstone）、HANDOVER，HMAC-SHA256 防篡改 | `pairing_secret` HMAC 认证 + 业务字段 AEAD / digest 校验 | **唯一业务同步通道，未变** |
| **6 位数字确认码（手机屏幕 → 用户键盘 → PC）** | `HMAC(pairing_secret, domain\|deviceId\|subject\|digest)` 前 4 字节 mod 1,000,000 | PC 端 Rust `verify_guard_code6` 校验 | **唯一回执通道，未变** |
| **手机端 → 电脑 Tauri IPC / 签名接口** | **无** | `lan_server.rs` 没有任何 IPC 或签名路由；手机普通 Safari/Chrome 里也没有 `__TAURI_INTERNALS__` 桥 | 局域网设备**不能直接调用 Rust 签名或读取本机未加密私钥** |

补充说明：

- **入口二维码 ≠ 业务二维码**。系统自带相机扫 `woov://guard/...` 不会执行裁判逻辑（iOS/Android 没注册 `woov://`），所以 PR #4 增加了 `https://<LAN_IP>:<port>/?mode=guard` 入口码，作用只是让手机用相机打开网页，进网页后再扫业务码。这个出发点本身是合理的。
- **LAN 地址输入框可被改成 `http://`**：`GuardLanConnectBox.tsx:127` 对输入框内容直接 `setUrl(e.target.value.trim())` 并渲染成二维码，没有限制必须 `https://`。若用户手动把地址改成 `http://192.168.x.x:17820/...` 生成二维码，手机扫了会因为对 TLS 端口发明文 HTTP 而打不开（`ERR_SSL_PROTOCOL_ERROR`），**不会静默降级泄密**，但会制造“扫了入口码打不开”的困惑。
- **不区分模式时提供的是完整桌面钱包前端**：`main.tsx:8-20` 只在 URL 含 `?mode=guard` 或 `#guard` 时挂载 `MobileGuardApp`，否则挂载桌面钱包 `App`。局域网内任何设备访问 `https://<PC_IP>:17820/` 都会拿到完整钱包页面并看到桌面 UI（随后因无 Tauri 桥报错/不可用）。不泄露密钥，但属于不必要的暴露面。

---

## 2. 风险详述（按严重度排序）

### L-1（P1，安全边界）自签 HTTPS 只防窃听不防中间人换网页；重启换证书导致指纹无法固定

- **源码证据**：
  - 证书与密钥：`guard-lan-key.pem`（私钥持久化，`0600`），但 `build_server_config`（`lan_server.rs:216-248`）在**每次 App 启动时**调用 `CertificateParams::new(sans)`（rcgen 默认生成随机序列号）+ 按当天时间计算 `not_before` / `not_after`（`lan_server.rs:232-233`）重新自签。**结果是每次重启桌面 App，TLS 证书指纹都会变**，即便底层私钥没变。
  - UI 引导（`i18n.ts:1520-1524`）：明确教用户「证书风险属正常…点『高级 → 继续前往』（iPhone Safari：『显示详细信息 → 访问此网站』）」。验证脚本 `verify-lan-guard.mjs:192` 也是用 `Security.setIgnoreCertificateErrors` 绕过证书校验完成测试的——这证明了绕过自签后浏览器 API 可用，**但也恰好说明该通道对服务器身份零校验**。
- **攻击链（同 Wi-Fi 攻击者，无需控制电脑）**：
  1. 攻击者在局域网做 ARP 欺骗或架设同名热点，拦截 `https://192.168.x.x:17820`（端口固定优先 17820，极易预测），出示攻击者自己的自签证书。
  2. 用户看到与平时完全相同的证书警告，按习惯点「继续前往」。
  3. 攻击者返回篡改过的 `MobileGuardApp` JS。该 JS 在手机浏览器里运行，可读取并外传：
     - PAIR 二维码里的 `pairing_secret`（共享 HMAC 密钥）；
     - 局域网拉取或本地文件导入的加密基座 `.woov`、以及后续每次扫到的 `BACKUP` 加密私钥 patch（81 B 密文，密钥 `enc_key = Argon2id(passphrase, salt)`，`keystore.rs:72,1137,1465`）；
     - 或者直接篡改 `localStorage` 里的 `incrementalPatches`（破坏备份）和 `approvedVaults`（抹掉/回滚防双签记录）。
  4. **盗币闭环**：攻击者拿到加密基座 + 增量 patch 密文后离线字典爆破密码（最低长度仅 `MIN_PASSPHRASE_LEN = 8`，`keystore.rs:26`；Argon2id 64 MiB 只能减速不能阻止弱密码）→ 推出 `enc_key` → 解出未花费金库的 `sk_seed / pk_seed / r` → **绕过电脑和手机，直接在链上用 WOTS+C 私钥签名花掉 UTXO**。链上合约（`wots-c-lock`）只验证 WOTS 签名，不感知 Mobile Guard 的 `approvedVaults` 或 6 位码。
  5. **注意边界（不过度夸大）**：如果攻击者只窃取 `pairing_secret` 而没有污染 PC 端，仅靠 6 位码本身不能让一台**软件诚实**的 PC 去给攻击者指定的另一笔交易签名（PC 会核对 `messageDigestHex` 对应的 HMAC）。真正的直接盗币路径是上面第 4 步的「偷加密私钥备份 + 离线破密码」，以及篡改手机端备份/账本状态。
- **为什么纯二维码原本没有这个问题**：纯二维码 + 外部可信 HTTPS 固定域名（或原生 App）加载网页时，JS 来源由 CA 证书或系统签名保护，同 Wi-Fi 攻击者无法替换 JS；现在改成自签局域网 HTTPS，等于把“手机裁判程序本身”的信任根押给了用户每次手动点过的自签警告。

### L-2（P1，安全与实现一致性）加密基座 `/guard-pair-base.json` 暴露窗口无鉴权、无 TTL、关弹窗不清除

- **源码证据**：
  - `pair_base_json` 只是内存里的 `Mutex<Option<String>>`（`lan_server.rs:60,138-152`），没有时间戳、没有请求 token、没有客户端鉴权，路径是硬编码常量 `/guard-pair-base.json`（`lan_server.rs:38`），监听地址是 `0.0.0.0`（`Ipv4Addr::UNSPECIFIED`，`lan_server.rs:157,161`），即对电脑所有网络接口（包括公共 Wi-Fi）开放。
  - `set_pair_base` 只在 `begin_guard_pairing` 调用（`lib.rs:586`）。
  - `clear_pair_base` 全仓库只有三处调用：`lock_keystore`（`lib.rs:259`）、`confirm_guard_pairing`（`lib.rs:602`）、`reset_guard_for_lost_phone`（`lib.rs:833`）。
  - `App.tsx:875` 打开配对弹窗后，用户点关闭/取消弹窗**没有任何后端清理调用**。`docs/mobile-guard.md:130` 写的「仅在当前未确认 PAIR 窗口内有效」在“用户放弃配对”场景下不成立——窗口会一直开到锁库或重启桌面 App。
- **影响**：同局域网任何人写个循环请求 `curl -k https://<PC_IP>:17820/guard-pair-base.json`，就能在你发起配对时（或你取消配对后的数小时/数天里）无感知地拉走加密 `.woov` 做离线密码爆破。手机端的 SHA-256 摘要校验保护的是“手机不吃假文件”，**完全挡不住“别人把真密文拿走”**。此外固定优选端口 + 32 并发连接上限（`MAX_CONCURRENT_CONNS = 32`）也很容易被同网段攻击者用慢连接占满，让真手机打不开配对页（局域网 DoS）。

### L-3（P1，产品核心叙事）“离线/跨网络可用”被“必须先连局域网加载网页”架空，且文档自相矛盾

- **源码与文档冲突**：
  - `docs/mobile-guard.md:25` 仍写「无网络限制 / ✅（纯二维码穿透一切网络）」；`docs/mobile-guard.md:192` 仍写「放弃容易在 VPN / 企业 Wi-Fi AP 隔离 / 跨网段下频繁失灵的局域网 HTTP 通道…100% 无视一切代理、防火墙与断网环境，**桌面端无需监听任何本地网络端口**」。
  - 实际代码：`lib.rs:921` 在 App 启动时**无条件启动** `LanGuardServer` 并绑定 `0.0.0.0`（用户根本没开启 Mobile Guard 也会监听端口、生成证书、首次运行触发 macOS/Windows 防火墙入站授权弹窗）。
  - 手机端网页加载强依赖局域网：`lan_server.rs:525` 对所有响应返回 `Cache-Control: no-store`，`public/manifest.webmanifest` 虽声明了 `"display": "standalone"`，但全项目**没有注册任何 Service Worker**。禁止 HTTP 缓存 + 无 SW 离线缓存 = 每次新导航、冷启动、或手机系统杀掉后台标签后重载，都必须重新从 `https://<LAN_IP>:<port>` 下载 HTML/JS/CSS。
- **产品后果**：
  - 手机一切换到 5G、离开办公室 Wi-Fi、连上开启客户端隔离（AP Isolation）的企业/酒店 Wi-Fi、或电脑开着全局 VPN TUN 劫持了局域网路由时，**手机浏览器根本打不开 Mobile Guard 页面**。打不开页面就没法扫码、没法显示 6 位码、没法导出影子备份。原本“二维码穿透一切网络”的最大卖点，在实际使用路径里退化成“必须先处于同一可用局域网”。
  - 用户首次运行若拒绝了系统防火墙弹窗，后端 `LanGuardServer.running` 仍是 `true`、界面照样显示入口二维码（`lib.rs:921` 只检查 bind 是否成功），手机怎么扫都打不开，排障困难。

### L-4（P1，状态与防双签连续性）`localStorage` 随 IP/端口漂移；“未配对”假象与防双签账本断层

- **源码证据**：
  - 端口优选 `17820–17829`，全被占就回退系统随机临时端口（`lan_server.rs:155-163`）。比如用户同时开了两个 WOOV 实例、或 17820 被其他程序占用，端口就变了。
  - `detect_lan_ipv4_addrs` 把所有私网 `IPv4`（含 `10.0.0.0/8`）放在同一优先级 tier 0 并按地址字节升序排列（`lan_server.rs:253-262`），`primary_url` 直接取第一个候选（`lan_server.rs:120-121`）。如果企业 VPN 虚拟网卡分到 `10.x.x.x`，它会排在 Wi-Fi 的 `192.168.x.x` **前面**成为默认入口二维码地址，手机扫了根本连不上。
  - 手机 `localStorage` 按 `scheme://host:port` 隔离。IP 或端口一变，打开就是一个 `paired = false` 的全新空页面——但旧 origin 的备份和账本其实还在旧地址里，普通用户完全无法察觉。
- **次生风险（防双签空洞）**：`i18n.ts:1525` 提示用户「若局域网 IP 或端口变化导致网页存储不共享，可重新配对」。但看 `MobileGuardApp.tsx:657-685` 的 `handleConfirmPair`：
  - 若新配对的 `deviceId` 与旧的不同，代码直接 `setGuardState(cur); return;`（`MobileGuardApp.tsx:657-660`）——**不报错、不提示**，用户以为没反应；
  - 若同设备重新 PAIR 成功，`approvedVaults: cur.approvedVaults`（`MobileGuardApp.tsx:678`）只保留**当前新 origin** 里的记录（空 origin 就是 `{}`），**旧 origin 里已经批准过的 `lock_args -> digest` 账本不会自动合并**。此时手机对新地址里的 PC 看似“恢复配对”了，但防双签历史记录缺了一块（后续靠用户手动导入旧“裁判状态 JSON”才能补齐，而界面并未强制引导）。

### L-5（P2，明确的功能 Bug）Lost Phone 重置后 LAN 拉基座必 404；外部托管页面拉基座必 404

1. **Lost Phone 重置逻辑写反（`lib.rs:797-835`）**：
   - `reset_guard_for_lost_phone` 内部调用 `guard_st.reset_for_lost_phone(...)`（`guard.rs:1814-1831`），后者最后调用 `self.begin_pairing(...)`，生成的是一个 **PAIR** 二维码。
   - 手机端扫 PAIR 码后，`handleConfirmPair` 强制要求 `pairAttachedEnv` 且摘要匹配，否则报 `pairNeedBase`（`MobileGuardApp.tsx:639-642`）拒绝发码。
   - 但 `lib.rs:833` 紧接着调用了 `lan.clear_pair_base()`，把本该给新手机下载的基座清空了！结果新手机点「从电脑获取基础 .woov」必收到 404，只能退回手动 AirDrop/文件传输 `.woov`。正确做法应是 `lan.set_pair_base(build_pair_base_json(&env)?)`（与 `begin_guard_pairing` 一致），或者在该场景隐藏 LAN 拉取按钮。
2. **外部 HTTPS 托管模式下「从电脑获取基础 .woov」必失败**：
   - 设置页提供「高级选项：使用外部 HTTPS 托管地址（跨网络 / 异地访问）」（`App.tsx:3493`），适合不在同一局域网的场景。
   - 但手机端 `fetch("/guard-pair-base.json")`（`MobileGuardApp.tsx:584`）使用**以当前页面 origin 为基准的绝对路径**。当手机页面是从 `https://xxx.github.io/...` 加载时，这个请求会打到 `https://xxx.github.io/guard-pair-base.json` 并 404。跨网络场景下“从电脑获取”按钮名不副实，应改为可填写 PC 的 HTTPS 基座地址、或在外部 origin 下自动隐藏并提示手动传 `.woov` 文件。

---

## 3. 产品路线怎么选（建议）

先明确一个**反直觉但很重要的事实**：

> **“外部固定域名 + 正规 CA 证书的 HTTPS 托管”比“局域网 IP + 自签 HTTPS”更适合给手机分发 Mobile Guard 网页。**
>
> 很多人直觉觉得“局域网自签、数据不出内网更安全”。但拆开看：
> - 局域网自签 HTTPS 里，**过局域网的不是业务秘密（业务秘密全在二维码里），而是手机要运行的 JS 代码本身**。JS 代码是公开的，不怕别人看，**怕的是被别人换掉**。
> - 防 JS 被换掉，靠的是“服务器身份可信”。正规 CA 证书（如 Cloudflare Pages / GitHub Pages / Vercel）天然防局域网中间人换 JS，而手动点“继续前往”的自签证书防不住。
> - 固定域名还带来两个直接好处：**origin 永久固定**（DHCP 换 IP、换端口、重启电脑都不会让手机 `localStorage` “失忆”）；**手机在任何网络（5G、异地、AP 隔离 Wi-Fi）都能打开网页发码、查备份、导出备份**，不再被电脑局域网可用性卡脖子。
> - 再叠加 Service Worker 离线缓存静态资源后，固定域名网页还能做到**二次打开完全离线可用**。这与原设计“纯二维码穿透一切网络 + 无网络限制”的叙事完全吻合。

因此，局域网局域网直连真正不可替代的价值其实只剩一件事：**免 AirDrop 把加密基座 `.woov` 从电脑传到手机**。围绕这一点，建议按下面的优先级收敛：

### 立即止损（不改变现有架构也能做，性价比最高）

1. **修基座暴露面（对应 L-2 / L-5）**：
   - `pair_base_json` 改为 `{ json, expires_at_unix, token }`：设置 TTL（如 5 分钟）到期自动 404；
   - 端点路径改为带一次性随机 token 的 URL（如 `/guard-pair-base/<32字节随机token>.json`），token 写入 PAIR 二维码（或手机拉基座请求头需带 PAIR URI 内的秘密证明），让“只知道局域网 IP 但没扫 PAIR 码的人”无法直接下载；
   - `App.tsx` 关闭/取消配对弹窗时显式调用 `cancel_guard_pairing` 清理 `pending_pairing_secret` 与 `pair_base_json`（顺带收敛 `product-security-review.md` P0-3 里“配对挂起状态残留”的攻击面）；
   - 修 `reset_guard_for_lost_phone`：改为 `lan.set_pair_base(...)` 使其与新生成的 PAIR 码配套；
   - 外部托管 origin 下隐藏「从电脑获取」或改为填写完整的 PC 基座地址；`GuardLanConnectBox` 输入框强制/校验 `https://`。
2. **局域网服务改为按需启动，不再全局常驻（对应 L-3）**：
   - 默认不启动 `LanGuardServer`（未使用 Mobile Guard 的用户零端口监听，恢复“无需监听端口”承诺）；
   - 仅在用户点开「局域网打开手机 Guard」或展开入口二维码区域时启动，关闭配对流程/锁定后自动停止；
   - 绑定用户选定的局域网网卡 IP（而非 `0.0.0.0`），避免暴露到 VPN/公网接口；启动前检测端口连通性并提示系统防火墙授权。
3. **稳定证书 + 明示自签边界（对应 L-1）**：
   - 把自签证书 PEM 连同私钥一起持久化（而不是每次启动重签新证书），保证指纹稳定；
   - 在 PC 设置页展示证书 SHA-256 指纹供需要核对的用户核对；
   - UI 与文档把「数据不出局域网，安全」改为诚实表述：「自签 HTTPS 用于满足浏览器安全上下文要求并防止被动窃听，首次点继续无法防止主动中间人；重要场景建议使用固定域名 HTTPS 托管或原生 App」。
4. **防 Origin 漂移丢账本（对应 L-4）**：
   - 区分 VPN 虚拟网卡（过滤 `utun`/`tun`/`tap` 或优先匹配默认路由出口网卡 IP），避免把 `10.x` VPN 地址设为默认 `primary_url`；
   - 当手机处于 `paired` 状态或用户在新 origin 发起 PAIR 时，若检测到本地没有历史 `approvedVaults` 或检测到导入新 `.woov` 恢复，**强制引导先导入之前导出的「裁判状态 JSON」合并 `approvedVaults`**，不允许空防双签账本静默重配对；`handleConfirmPair` 中 `deviceId` 不匹配时给出明确错误提示而不是静默 `return`。

### 中期架构收敛（推荐）

- **首选产品形态**：**「固定域名 HTTPS（或 Tauri Mobile 原生 App）承载手机端程序 + 纯二维码承载全部业务与授权 + 可选局域网一次性加密基座传输」**。
  - 原生 App（`mobile-guard.md` 漏洞 3 原规划方向）是最干净的终点：不受自签证书警告影响、不受 `localStorage` origin 漂移影响、没有 iOS ITP 7 天清理风险、原生文件沙盒持久化备份、天然支持相机扫码。
  - 在此之前，「固定域名正规 HTTPS + Service Worker 离线缓存」是投入最小、最能立刻恢复“断网也能发码”承诺的过渡方案。
  - **不建议把“自签 HTTPS + Service Worker”当作离线化主方案**：浏览器对证书不受信的来源在注册 Service Worker 和抓取 SW 脚本时有更严格的安全限制（部分浏览器即使用户手动点了“继续前往”也会拒绝 SW 安装），需真机验证，确定性远低于正规 CA 域名或原生壳。

---

## 4. 文档同步清单

若确认采纳上述判断，`docs/mobile-guard.md` 需要同步修正以下过时/冲突表述（上述结论已同步至最新版 `docs/mobile-guard.md`）：

1. `mobile-guard.md:25`「✅（纯二维码穿透一切网络）」与 `mobile-guard.md:192`「100% 无视一切代理、防火墙与断网环境，桌面端无需监听任何本地网络端口」——当前网页由桌面 `0.0.0.0` 按需服务分发且无离线缓存，须以限定条件说明（原生 Tauri Mobile 沙盒不受此限制）。
2. `mobile-guard.md:130`「仅在当前未确认 PAIR 窗口内有效」——现已补齐 Token 鉴权、5 分钟 TTL 与关闭弹窗/锁库即刻卸载机制。

---

## 5. 整改状态摘要

| 编号 | 状态 | 落地内容 |
| :--- | :--- | :--- |
| **L-1** | 已缓解 | 自签证书与私钥一并持久化，并导出 SHA-256 指纹（`certFingerprintSha256` / `&fp=`）供原生移动端 TLS Pinning；诚实说明自签证书在浏览器首次点击继续时不防主动中间人 |
| **L-2** | 已修复 | `/guard-pair-base.json` 要求 `?token=<sha256>` 鉴权（未授权/错 token 返回 `403`）、5 分钟 TTL 自动失效、取消/关闭配对弹窗与锁库时立即卸载；`verify:lan` 自动化覆盖 |
| **L-3** | 已缓解 | `LanGuardServer` 改为按需启停（`start_guard_lan_server` / `stop_guard_lan_server`）；新增 **Tauri v2 Mobile** 原生配置（`tauri.ios.conf.json`，`gen/apple` Xcode 工程受 `.gitignore` 忽略、由 `cargo tauri ios init --ci --skip-targets-install` 生成）与 `mobile_sandbox.rs` 原生文件沙盒/单调防双签账本，消除原生移动端对浏览器 `localStorage` 与常驻 LAN 的存储依赖 |
| **L-4** | 已缓解 | 增加 VPN 虚拟网卡过滤（优先物理网卡与 `192.168.x.x`），并在外部/跨 PC 配对不匹配时给出明确错误引导 |
| **L-5** | 已修复 | 增加外部 origin 保护与 `https://` URL 校验；`reset_guard_for_lost_phone` 改为挂载对应加密基座并带 token 鉴权，不再必返 404 |
