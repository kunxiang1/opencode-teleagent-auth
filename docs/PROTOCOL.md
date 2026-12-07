# TeleAgent 协议笔记（插件自包含版）

这份文档是**这个仓库唯一的逆向知识来源**。插件不依赖任何其他仓库的文档；
上游协议变了，只改这里和对应的 `lib/` 模块。

内容是实际断点/抓包/试错得到的结论，不是从官方文档抄的。
没有官方文档——TeleAgent 桌面端不对外提供 API。

---

## 一、凭据：Electron safeStorage

`$APP_DATA/users/<scope>/app-auth/token.json`：

```json
{ "version": 1, "encryptedToken": "djEw...", "encrypted": true, "scheme": "safe_storage" }
```

以下是本插件已实现的 **macOS** 解密链路；不能直接用于 Windows / Linux：

```text
password = security find-generic-password -s "TeleAgent Safe Storage" -w
key      = PBKDF2-SHA1(password, "saltysalt", 1003 iters, 16 bytes)
plain    = AES-128-CBC(key, IV = 16 × 0x20).decrypt(base64(encryptedToken)[3:])
```

- 跳过前 3 个字节（`v10` 前缀，Electron safeStorage 的版本标记）
- IV 是 16 个 `0x20`（空格），不是随机 IV
- 明文 = `<tenant>:<JWT>`

JWT 声明里对插件有用的字段：

| 字段 | 用途 |
|---|---|
| `accountId` / `userId` | 账号 id |
| `accountName` | 显示名 |
| `tenant` | 租户 |
| `exp` | 过期时间（约 30 天） |

**没有 refresh token**，也没有续期接口。过期只能回桌面端重新登录。

实现：`lib/credential.mjs`。

### Windows（0.2.0 起）

TeleAgent 2.7.1 使用 Electron 43.1.0。该版本 Windows safeStorage 的 `v10` 布局是
`v10`（3 字节）+ nonce（12 字节）+ AES-256-GCM 密文 + tag（16 字节），无 AAD。
`$APP_DATA/Local State` 中的 `os_crypt.encrypted_key` 解 Base64 后是 `DPAPI` 前缀和
系统加密的 32 字节密钥；去掉前 5 字节，由同一 Windows 用户调用 `ProtectedData.Unprotect`。

插件通过 Windows PowerShell stdin 传入密文、stdout 返回 Base64 密钥；不把 token 或密钥放进
argv，不保留解密子进程异常里的 stdout/stderr，不缓存解密密钥。旧版原始 DPAPI 数据也可读取，
`v11` / `v20` 等未知版本明确失败。

依据：[Electron 43.1.0 OSCrypt 实现](https://github.com/electron/electron/blob/v43.1.0/patches/chromium/revert_oscrypt_remove_sync_backend.patch)。
实现：`lib/windows-crypto.mjs`。数据目录仍是用户主目录下 `.local/share/TeleAgent`；
安装目录与用户数据目录相互独立。

### 设备指纹

`$APP_DATA/app-auth/device-meta.json` → `{ deviceId, installId }`。
两个值都参与签名，缺任何一个上游都会拒。

---

## 二、上游聊天网关：两步 HMAC

- 地址：`https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions`
- 协议：OpenAI 兼容 chat completions（流式 SSE）

### 签名算法

逆向自 kernel 的 `einoprovider.(*GatewaySigner).Sign`（lldb 断在 `hmacHex` 入口，
抓到两次调用的真实参数）。

**第 1 步（绑定 installId）**

```text
key = JWT 第三段（token.split(".")[2]）
msg = "superagent-auth-v1/{token}/{installId}/{ts}/{nonce}"
k1  = hex(HMAC-SHA256(key, msg))
```

**第 2 步（请求签名）**

```text
key = k1（作为 64 字符十六进制文本，不是字节）
msg = "superagent-auth-v1\n{METHOD}\n{pathname}\n{ts}\n{nonce}\n{appVersion}\n{sha256hex(body)}"
sig = hex(HMAC-SHA256(key, msg))
```

三条容易踩的坑：

| 坑 | 现象 | 正确做法 |
|---|---|---|
| `pathname` 少前缀 | `40104 invalid signature` | 必须带 `/superCowork/sapi`（签名用完整路径） |
| 用空格分隔而非换行 | `40104` | 两处 `join` 都用 `\n`（实测空格 401、换行 200） |
| 复用 ts/nonce | 偶发 `40104` | 每个请求现生成；`ts` 是**秒**级 |

实现：`lib/sign.mjs` 的 `computeSignature()` / `buildAuthHeaders()`。

### 请求头

| Header | 值 |
|---|---|
| `Authorization` | `Bearer <网关 apiKey>` |
| `X-Token` | 解密出来的 JWT（含 `<tenant>:` 前缀） |
| `X-App-Version` | 桌面端版本，如 `2.7.1` |
| `X-Route-Target` | `ops-gateway` |
| `X-Superagent-Device-Id` | `deviceId` |
| `X-Superagent-Install-Id` | `installId` |
| `X-Superagent-Timestamp` | 秒级时间戳 |
| `X-Superagent-Nonce` | 每次随机 |
| `X-Superagent-Sign-Version` | `v1` |
| `X-Superagent-Signature` | 上面的 `sig` |
| `X-Teleai-Run-Unit-Type` | `agent_loop` |
| `X-Session-Id` / `X-Teleai-Root-Session-Id` | 同一个本地生成的 `ses_*` |
| `X-Message-Id` | 本地生成的 `msg_*` |

会话/消息 id 由**客户端生成**（协议里不是服务端下发），所以本地生成是协议正确的行为。

### 网关 apiKey 是必需的

实测：去掉 `Authorization`，上游直接回 `40105 您的请求疑似攻击请求`。
所以它不是可选的装饰——上游把它当成「请求来自官方客户端」的特征之一。

这个 key 是桌面端内置常量（`预置模型` 供应商的 `options.apiKey`）。
本插件**不硬编码**它，运行时四级解析（`lib/apikey.mjs`）：

1. 插件选项 `apiKey`（`magpie plugin options teleagent '{"apiKey":"…"}'`）
2. 环境变量 `TELEAGENT_API_KEY`
3. 账号配置 `~/.config/TeleAgent/users/<scope>/TeleAgent.jsonc` 的
   `provider.NewApi.options.apiKey`
4. 桌面端安装包 `app.asar` 里的 `dist-electron/main-runtime-*.js` 常量

第 4 步只读本地文件的字节（asar = 16 字节 pickle 头 + JSON 头 + 顺序文件体），
不解包、不写盘、不联网。

### 模型目录

**本仓库不再取写死的表**，运行时读客户端自己的两份文件（`lib/models.mjs` 的
`readClientModelTable()`）：

- `<data>/users/<scope>/model-catalog.json` → 分组、显示名、顺序、`creditMultiplier`、
  `isDefault`（这份是渲染层选择器的数据源，带版本哈希）
- `<config>/users/<scope>/TeleAgent.jsonc` 的 `provider.NewApi.models` → `limit.context/input/output`

两份都没有时回退内置表。3.1.1 的实际内容（2026-12-06 实测）：

| modelID | 名称 | 上下文 | 输出 | 倍率 | 图片 |
|---|---|---|---|---|---|
| `chat-pro` | 智能 | 1000000 | 65536 | x0.6 | ✅ 实测 |
| `chat-flagship` | 旗舰 | 1000000 | 65536 | x1.0 | ❌ 400/1210 |
| `chat-flash` | 极速 | 1000000 | 65536 | x0.2 | ✅ 实测 |
| `xing4.1-preview` | Xing4.1-Preview | 1024000（输入 896000） | 128000 | 限时免费 | 未实测 |
| `qwen4-max` | Qwen4-Max | 200000 | 65536 | x2.1 | 未实测 |
| `kimi-k3.1-pro-a` | Kimi K3.1 Pro | 200000 | 65536 | x4.3 | 未实测 |

- `chat-lite` / `chat-nano` 仍在账号配置里，但已从选择器目录下架（`chat-lite` 200 但内容无关、
  `chat-nano` 400 "not a multimodal model"）；
- `tele-safety-answer` 是内部模型，插件不暴露；
- **上限冲突**：`model-catalog.json` 里 pro/flagship/flash 写 400000，而 `TeleAgent.jsonc` 写
  1000000。以账号配置为准（桌面端自己发请求时用的是它），catalog 更像展示用的旧值。

图片能力是实测结论（同一张「蓝色三角形 + 文字 42」逐个试），
不是上游目录的声明——客户端自己的目录把 `chat-pro`/`chat-flash` 标成
`Input.Image:false`，与实测不符，以实测为准。

### 图片：三种 400 的文案不一样，别混为一谈（2026-12-03 复测）

2026-12-03 用同一账号、同一 `chat-pro` 做了 19 次直连：14 种合法图片形状（`image_url`
data URL、带 `detail`、多图、`stream`、`stream+tools`、95KB 真实 JPEG、system+20~26 个
工具 ≈300KB 的请求体、图片在历史/assistant/tool 消息里、带出事那次的
`x-teleagent-session`）**全部 200**，模型都能正确读出图片。另 5 次「错误内容块」对照
**全部 400**，文案还是分层的：

| 请求里的内容块 | 上游 400 文案 |
|---|---|
| Anthropic 形状 `{type:'image', source:{…}}`（没翻译就发） | `the content type of message with index[0] in the messages must be text or image_url or video_url` |
| `video_url` | `Invalid content type. video_url is only supported by certain models` |
| system 用内容块数组 | `content must string or array` |
| `image/heic` | `Invalid Argument` |
| **只认 text 的实例** | **`messages.content.type 参数非法，取值范围 ['text']`** |

最后一条就是 2026-11-30 的线上事故：同一会话前后纯文本全部 200，只有带图的两组请求
（`up_parts.images≈34KB`）在 18 秒里连续 8 次 400。它来自另一套校验器
（中文、只列 `text`），不是模型能力、不是 magpie 拼包（`chatImage` 发的就是标准
`image_url`）、也不是签名（那会是 `40104`）——是上游把这次请求接到了只认 text 的后端/实例。

2026-12-04 复现了同一条规律，这次按**对话**分得很清楚（同一账号、同一分钟）：

| 时刻 | 会话 | 结果 | 图片字节 |
|---|---|---|---|
| 09:53:27 / 28 | `8894fbc1`（老会话） | 400 ×4 | 39831 / 34887 |
| 09:54:12 | `28d92d56`（**新会话**） | **200** | 37668 |
| 09:54:44–47 | `0f543a37`（老会话） | 400 ×6 | 33700 / 34887 |

所以上游的粘性是**按对话**的：老对话被粘在只认 text 的实例上，每轮都 400；新对话落到
能看图的实例。插件对这类会话的兜底是「第一次 400 去掉非文本内容块重试一次 + 记住会话
30 分钟」，见 `lib/content.mjs` 的 `textOnly` 与 `index.mjs` 的 `imageFallbacks`。

插件因此按模型表在本地先拦（`lib/content.mjs`）：发给不支持图片的模型直接 400
（不发上游、不花积分），历史消息里的旧图降级成占位文字；上游仍然拒图时把 400 翻成
可读提示，并支持插件选项 `images: "drop"` 让图片整体退化成占位文字。

积分倍率（`x0.6` 这类）来自厂商选择器自己的写法。

实现：`lib/models.mjs`。

### 未知 model id 会静默回落

实测：请求 `model: "chat-flash"` 之外的任意字符串，上游**不报错**，
而是返回另一个厂商模型的回答。所以插件在本地对目录外的 id 直接 404，
不把这种请求放到上游。

---

## 三、门户服务（积分 / 签到）

**完全独立的另一个服务**，不是聊天网关：

- 基地址：`https://agent.teleai.com.cn/meter/super-agent/user/portal`
- 鉴权：cookie + 请求头，**不用签名**

| Header | 值 |
|---|---|
| `X-Token` | `operationToken`（`agent.teleai.com.cn` 域下的 cookie） |
| `userId` | 账号目录名 `v1_public_<userId>` 的尾段 |
| `Cookie` | `operToken=…; operationToken=…` |

### cookie 从哪来

桌面端按账号分区存 Chromium 的 cookie 库：

```text
$APP_DATA/Partitions/owner%3A<scope>/Cookies
```

这是 SQLite。已检查的 macOS 实例把值存在 `value` 列；Windows 可将值放在
`encrypted_value`，插件使用与 token 相同的本机密钥解密。Chromium schema 24+
在明文前放入 `SHA256(host_key)`，插件校验后才剥掉前 32 字节。
只接受 `agent.teleai.com.cn` 或 `.agent.teleai.com.cn` 的两个目标 cookie。

读取路径优先 `Network/Cookies`，再尝试旧版 `Cookies`；自动检测账号时先读当前账号分区，
之后才尝试主库，明确指定账号时始终不回退主库。数据库和 WAL 复制到私有临时目录后只读打开，
使用 Bun/Node 内置 SQLite，旧 Node 才回退 CLI。未知加密格式返回积分不可用，保留模型登录状态。

依据：[Electron 43.1.0 网络路径](https://github.com/electron/electron/blob/v43.1.0/shell/browser/net/network_context_service.cc)、
[Chromium cookie 域名哈希](https://chromium.googlesource.com/chromium/src/+/main/net/extras/sqlite/sqlite_persistent_cookie_store.cc)。

### 续期：`POST /cowork/auth/token-refresh`

与聊天签名**无关**的一个端点（2026-12-07 实测 + 与 `baijiu666/magpie-TeleAgent`
的公开实现对照）：

| 项 | 值 |
|---|---|
| 路径 | `/superCowork/sapi/cowork/auth/token-refresh`（`agent.teleai.com.cn`） |
| 方法 / body | `POST`，body 为**空字符串**（不是 `{}`） |
| 头 | `X-Token`、`X-Timestamp`、`X-Nonce`、`X-App-Version`、`X-OS-Type`、`X-SuperAgent-Device-Id` |
| 签名 | **不需要**两步 HMAC |
| 返回 | `data.{accessToken, expiresIn}`，`expiresIn = 604799`（7 天） |

**它绑活动会话**：只有该账号当前在桌面端登录着才有会话。账号被切走后再调会得到

```
401 {"code":40115,"message":"session not found"}
```

`40112`–`40116` 都是终止态，重试没有意义。实测续期后**旧 token 仍然可用**
（不会把桌面端顶掉），但新旧 token 的 `exp` 都按 7 天滚动。

实现：`lib/refresh.mjs`，接在 magpie 的 `auth.refresh` 钩子上（`refreshLead` 24 小时）。

### 桌面端运行时 cookie 库读不到（Windows，3.x 实测）

`Partitions/owner%3A<scope>/Network/Cookies` 被桌面端以**独占**方式打开，共享位为空：

```
[IO.File]::Open(Cookies, Open, Read, ReadWrite)  → "正由另一进程使用"
CreateFileW(GENERIC_READ, share=7|3|1|0)         → 全部 ERROR_SHARING_VIOLATION (32)
fs.copyFileSync / fs.readFileSync                → EBUSY
robocopy /B、esentutl /y                          → 同样 32
Restart Manager (RmGetList)                      → pid=<TeleAgent>
```

所以 `readPortalAuth()` 在桌面端开着时恒返回 `null`。**这不等于没登录**：
portal 与聊天同域，`X-Token` 接受登录 JWT。0.2.3 起 `safePortalAuth` 是
「cookie 优先 → 失败回退 `portalAuthFromToken(userId, JWT)`」，
凭据仍然每次现读现解密，不落盘。实测三个接口都 200（与上游 PR #5 一致）。

### 域名与分区名的两个 3.x 变化

- **域名**：3.x 可能把 cookie 写到父域，白名单按后缀 `*.teleai.com.cn` 判定
  （只认 `agent.teleai.com.cn` 会漏）；
- **分区名**：3.1.0 起 `current-owner.ownerDir` 可能是不透明值（`m5_xxx_<opaque>`），
  Chromium 分区仍是 `owner%3Av1_public_<userId>`。`partitionScopes()` 会用
  `current-owner.json` 的 `userId` 补一条候选，`userId` 请求头也取这个值。

### 用到的接口

| 路径 | 用途 |
|---|---|
| `GET /points/detail` | `data.pointsBalance`、`data.groups[].active[].effectiveEnd` |
| `GET /companyStore/v2/checkDayTask` | 当日签到状态、可领积分、连续天数、活动信息 |
| `GET /companyStore/checkTask?type=daily_login` | 执行签到 |
| `GET /companyStore/userCenter` | 套餐名、余额、并发上限 |

### 两条实测结论

1. **`no such table: cookies` 是正常空状态**，不是故障：库未初始化 / 快照不完整 /
   该分区从未登录都会这样。要静默返回 `null`，不能记成错误。
2. **封禁后 portal 仍然可用**：聊天网关 `40109` 时，余额能读、签到能领。
   所以「积分还能查」不能证明账号没问题。

实现：`lib/portal.mjs`。

---

## 四、账号与多账号

```text
$APP_DATA/
├── current-owner.json                     当前账号指针 {ownerDir, userId, generation}
├── app-auth/device-meta.json              deviceId / installId
├── users/<scope>/app-auth/token.json      加密凭据
└── Partitions/owner%3A<scope>/Cookies     该账号的 cookie
```

- `<scope>` 形如 `v1_public_<userId>`
- 桌面端同一时刻只有一个「当前账号」，但数据目录按账号隔离
- 切换账号要改 `current-owner.json`（这是桌面端自己的文件，插件**不动**它）
- 当前账号的判定：优先 `current-owner.json`，否则 `token.json` 最新的那个

---

## 五、账号安全：两次封号复盘

这一节不是免责声明，是设计约束的来源。

### 事实

2026-10-27，两个账号先后被封：

| 事件 | 现象 |
|---|---|
| 第一个账号 | 合成探测后被风控 |
| 第二个账号 | 与第一个相隔约 1 小时 45 分，同样被封 |
| 报错 | 聊天网关 `40109 current user is banned` |
| 关键 | **积分接口仍正常**（余额可读、签到可领） |

封的是模型调用通道，不是账号注销。

### 触发封禁的行为（自查结论）

| 行为 | 规模 |
|---|---|
| 5 个模型 × 图片 data URL 逐个试 | 约 13 次请求 |
| 50 / 150 / 300 / 600 KB 填充体各一次 | 4 次超大 body |
| 10 / 100 / 265 个合成工具（`tool_0`…`tool_264`）各一次 | 3 次 |
| 每次启动发一次真实聊天请求做自检 | 每次重启 +1 |

在风控眼里这是教科书式自动化探测：超大 body、无语义、工具名规律、
短时间在多个模型间跳、没有人类对话节奏。

### 因此这些是硬约束，不要为了性能调大

| 机制 | 值 | 位置 |
|---|---|---|
| 并发上限 | 3（= 桌面端 `userCenter.max_concurrent_tasks`，实测免费版 3） | `lib/guard.mjs` `maxConcurrent` |
| 每分钟上限 | 20 | `maxPerMinute` |
| 连续认证失败熔断 | 3 次 401/403 → 停 10 分钟 | `failureThreshold` / `cooldownMs` |
| 启动自检聊天请求 | **不发** | 全项目无此代码路径 |

以及这些明确不要做：

- 批量跑 `magpie provider test teleagent`（每个模型一次真实请求）
- 循环压测、脚本遍历模型或参数
- 发超大填充体测上限
- 批量注册合成工具名
- 用真实账号反复试签名变体（`40104` 刷屏本身就是异常流量）

内置限速只**降低**被标记的概率，不能保证账号安全。上游风控策略不公开、会变。

---

## 六、上游错误码

| 码 | 含义 | 处置 |
|---|---|---|
| `40104` | 签名无效 | 协议变了（或 pathname/分隔符错）→ 更新插件 |
| `40105` | 请求疑似攻击 | 网关 apiKey 没带上 |
| `40108` | token 无效 | 重新登录 |
| `40109` | 账号封禁 | 停手，换账号 |
| `40110` | 账号停用 | 联系客服或换账号 |
| `402` / `4029` | 积分不足 | 签到领积分 / 换低倍率模型 |
| `429` / `4290` | 频率过高 | 等一会儿 |
| `413` | 请求体过大 | 减工具/附件（**不是账号问题**） |
| `1210` | 内容类型不支持（如图片），或请求被接到只认 text 的实例 | 换 `chat-pro` / `chat-flash` 重试；持续出现用 `images: "drop"`（见「图片」小节） |

`40104` 与 `40108` 的区别很重要：前者说明 token 是好的、签名不对；
后者说明身份本身坏了。两者的处置完全不同，别混着重试。
