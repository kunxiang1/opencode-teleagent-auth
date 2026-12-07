# Changelog

本仓库与 npm 包同名，都是 `opencode-teleagent-auth`（magpie / OpenCode 的 TeleAgent 供应商插件）；
不依赖、也不包含 DeepSeek Harness 的插件。

## 未发布

兼容 TeleAgent 桌面端 3.x 的两个硬伤。两个问题都已在 Windows + 3.1.1 + magpie 0.1.5792 上复现并验证。

### 1. 积分 / 签到：cookie 读不到时回退登录 JWT

桌面端运行时 `Partitions/owner%3A<scope>/Network/Cookies` 被**独占**打开
（Windows 错误 32；`fs.copyFileSync` / `readFileSync` / `FileShare.ReadWrite` /
`robocopy /B` / `esentutl` 全部失败，Restart Manager 查到占用者就是 TeleAgent 进程），
所以 `readPortalAuth()` 恒返回 `null`，`usage` / `checkin` 报「缺少该账号的积分 cookie」——
**这是假报错**，凭据本身是好的。

- `lib/portal.mjs` 新增 `portalAuthFromToken(userId, token)`；
- `index.mjs` 的 `safePortalAuth` 变成「cookie 优先 → `null` 时回退登录 JWT」；
  凭据仍然每次现读现解密，不新增任何持久化；
- portal 与聊天同域，`X-Token` 本来就接受登录 JWT（与上游 PR #5 同一结论）。

实测（桌面端运行中）：`/points/detail` 200（余额 9067.92）、
`/companyStore/v2/checkDayTask` 200（今日已签、可领 100、「免费版」）。

### 2. 模型表：改为读桌面端自己的目录

原来 5 个模型硬编码在 `lib/models.mjs`，而 3.1.1 的选择器目录已经是 6 个
（新增 `xing4.1-preview` / `qwen4-max` / `kimi-k3.1-pro-a`，下架 `chat-lite` / `chat-nano`）。

- `readClientModelTable()` 读 `<data>/users/<scope>/model-catalog.json`（顺序、显示名、倍率）
  + `<config>/users/<scope>/TeleAgent.jsonc`（`provider.NewApi.models` 的 limits）；
- `loadModelTable()`：客户端目录优先，读不到回退内置 5 个，`config` 钩子的日志会说明用的哪份；
- 只露出账号配置里真实声明的模型（目录里有但配置里没有的不列，避免选到调不了的）；
- `tele-safety-answer` 这类内部模型不外露；
- 客户端没有倍率的模型（限时免费）不再显示成 `名字 · undefined`。

### 3. 顺带

- **loader 的模型白名单改用生效表**：原来 `index.mjs` 的 fetch 拿内置 `MODELS` 判未知 id，
  新模型即使出现在 `config` 里也会被判 404（`TeleAgent 没有模型 xing4.1-preview`）。
  现在用 `activeModels()`（`config` 没跑或当时没读到客户端文件时懒加载一次，30 秒内不重试）；
- **并发上限 2 → 3**：`userCenter.max_concurrent_tasks` 实测为 3（免费版），
  插件卡在 2 只是少用一个名额。`index.mjs` 的 `auth.maxConcurrency` 与
  `lib/guard.mjs` 的 `maxConcurrent` 同步改；每分钟 20 次与熔断不动；
- cookie 域名白名单放宽到 `*.teleai.com.cn`（3.x 可能写到父域，issue #7 / #10）；
- `ownerDir` 与 cookie 分区名不一致时，用 `current-owner.json` 的 `userId`
  补 `v1_public_<userId>` 分区（issue #8）；
- 新增 `test/compat.test.mjs` 9 条回归；`bun test test/` 286 pass / 1 skip / 0 fail。

### 4. 凭据缓存：切号 / 客户端退出后，旧账号仍能签到

桌面端**只保留当前账号**的凭据：切换账号时旧账号的
`users/<scope>/app-auth/token.json` 会被删掉，它自己的 cookie 分区里的
`operationToken` 也会被清空。于是 magpie 里存着的旧账号变成「永远读不到凭据」——
表现为「只能签到现在客户端登录的那个账号」。

- 新增 `lib/store.mjs`：在**凭据还读得到**的时候留一份
  `~/.local/share/magpie/teleagent/teleagent-credentials.json`（`TELEAGENT_DATA`
  自定义目录时跟着走，`TELEAGENT_CACHE` 可覆盖；Unix 0600、原子写）；
- **不落明文**：JWT 存的是整份 `token.json` 信封（Windows = DPAPI + AES-GCM，
  macOS = safeStorage），cookie 存的是 `encrypted_value` 原始密文 + `host_key`
  + `expires_utc`；解密仍然走原有代码路径；
- `readPortalAuth()` 在现读失败时回退缓存 cookie（`source: 'cache'`）；
  `diagnoseCredential()` 在 `token.json` 不存在时回退缓存信封，并在 `detail`
  里标注「使用缓存凭据」；
- `safePortalAuth` 升级为候选链：现读 cookie → 缓存 cookie → 登录 JWT，
  `usage` / `checkin` / `tools.points` 逐个尝试，任一成功即用（也就顺带修好了
  「cookie 还在但被上游拒绝」时不会换 JWT 重试的问题）；
- cookie 过期时间单独查（`COOKIE_EXPIRY_SQL`）：`expires_utc` 是超出 JS 安全整数
  的 64 位值，按文本取；老库/夹具没有这一列时按会话 cookie 处理。

实测：把某账号的 `token.json` 与 cookie 分区整个删掉（模拟切号）后，
`usage` 仍返回余额与套餐、`checkin` 返回 `done`、`tools.points` 正常。

> 注意：缓存从「装上这个版本」开始生效。**在此之前就已经被切走的账号**没有缓存，
> 需要在桌面端重新登录它一次，才会被记录下来。

### 5. 自动续期：接入 magpie 的 `auth.refresh`

token 实测只有 **7 天**（续期返回 `expiresIn 604799`），原来只能在桌面端重新登录。
现在接入 magpie 自己的 `auth.refresh` 钩子：

- 账号保存为 `{type:"oauth", access, refresh, expires, scope}`（magpie 才会排续期），
  老账号第一次读用量时由 `ensureRefreshable()` 自动升级，不用重新登录；
- `lib/refresh.mjs` 调 `POST /superCowork/sapi/cowork/auth/token-refresh`：
  **不走聊天签名**、body 是空字符串、只带设备头（与 `baijiu666/magpie-TeleAgent`
  的公开实现一致）；`refreshLead` 取 24 小时；
- 续期成功返回新 `access` + `expires`，magpie 保存后 loader / 用量 / 签到都用新的；
  实测续期后**旧 token 仍然可用**，不会把桌面端顶掉；
- `40112`–`40116`（含 `40115 session not found`）是**终止态**：服务端会话没了
  （账号被切走/退出），这时返回 `undefined` 而不是标记 expired——旧 token
  到期前仍然能用，缓存也还能顶到 7 天；
- 其它错误抛出，让 magpie 30 秒后重试。

边界：续期**绑活动会话**。当前登录的账号可以一直续下去；被切走的账号续不了
（实测 `401 40115`），只能靠缓存撑到 7 天。

### 6. 浏览器登录：给闲置账号单独建会话，让它也能自动续期

续期绑活动会话，而切号会 `logout` 旧账号。新增第三种登录方式解决这个：

- `lib/browser-login.mjs`：用**临时 profile** 起 Edge/Chrome
  （`--remote-debugging-port=0`），从 stderr 拿 CDP 地址，轮询
  `Storage.getCookies` 读 `teleai.com.cn` 域下的 `operationToken`；
  结束就关浏览器、删临时 profile。用户自己在那窗口里登录，插件**不碰密码**；
- 登录方式列表新增「浏览器登录（给该账号单独建会话）」，另有
  「手动粘贴 token」兜底（浏览器被安全软件拦时用）；
- 浏览器建立的是**独立会话**，不受桌面端切号/登出影响；

实测（2026-12-07）：浏览器登录 `user_28873857` 后

| 项 | 结果 |
|---|---|
| 拿到的 token | `exp` 2027-01-05（约 30 天） |
| 该会话调续期 | ✅ `expiresIn=604798`（7 天） |
| magpie `auth.refresh` | ✅ 自动续期，账号 `expires` 从过期滚到 +7 天 |
| 桌面端账号（无会话） | ❌ `40115 session not found`（预期） |

## 0.2.2 — 2026-12-04

修「老会话一直 400、新会话正常」：

- 上游按**对话**粘后端：老对话被粘在只认 text 的实例上，带图每轮 400
  （2026-12-04 09:53–09:54 的 `usage.jsonl`：同一分钟老会话 400 ×10、新会话 200）。
- 插件在第一次被拒时**去掉所有非文本内容块重试一次**，并把这段会话（`x-teleagent-session`）
  记 30 分钟；之后直接走纯文本，不再每轮先失败一轮。新会话不受影响，图片照常发。
- `lib/content.mjs` 新增 `textOnly` 模式（图片和 PDF/音频等附件都换成占位文字）；
- 去图重试从**已发出去的那份 body** 重建，思考档位（medium→high 等）保持已削过的值；
- 新增 5 条回归，含「同一会话第二次只发一次」「去图重试仍失败时不循环」
  「去图重试保留 high」。

## 0.2.1 — 2026-12-03

修一类发图片必然失败的 400：

```
API Error: 400 TeleAgent: messages.content.type 参数非法，取值范围 ['text']
(HTTP 400, 1210)
```

### 根因

上游对 `messages[].content` 只认 `text` / `image_url`（另有 `video_url`），而图片还是
**按模型**的：只有 `chat-pro` / `chat-flash` 声明支持，`chat-flagship` / `chat-lite` /
`chat-nano` 只认 text。宿主不看模型能力就发（OpenCode 附件按钮、Claude Code 经 magpie
网关），于是整轮 400，且错误信息既没说原因也没说该换哪个模型。

**2026-11-30 那次线上事故不是模型能力问题。** `usage.jsonl` 对得上：`chat-pro` +
`up_parts.images≈34KB`，18 秒内 8 次 400，同一会话前后的纯文本全 200；magpie 的
`chatImage` 发的就是标准 `image_url`。2026-12-03 用同一账号/模型/桌面端版本做了 19 次
直连复测：14 种合法图片形状（data URL、detail、多图、stream、stream+tools、95KB JPEG、
system+26 个工具 ≈330KB、历史/assistant/tool 消息、原会话头）**全部 200**；另 5 次错误
内容块对照**全部 400**，文案还各不相同（`must be text or image_url or video_url`、
`video_url is only supported…`、`content must string or array`、HEIC 的 `Invalid Argument`）。只有中文
「取值范围 ['text']」来自另一套校验器——即上游把那次请求接到了**只认 text 的实例/后端**，
不是拼包、不是签名（签名错会是 `40104`）。复盘表在 `docs/PROTOCOL.md`。

### 修法

和思考档位（0.1.2）同一个位置：`auth.loader` 的 `fetch`，发出去之前。规则在
`lib/content.mjs`：

- 图片归一成上游认的 `{type:'image_url', image_url:{url}}`，兼容 Anthropic
  `image.source.base64`、Responses `input_image`、AI SDK `file` 块等写法；
- **媒体类型说了算**：显式声明非图片媒体类型的块（如 Anthropic 的
  `{type:'document', source:{media_type:'application/pdf'}}`）按附件拦下/省略，
  不会被猜成 `image/png` 混过去；
- 当前这轮（最后一条 user）里有发不出去的图片 / 附件 → **本地 400**，不发上游、
  不消耗积分，错误信息直接点名该换 `chat-pro` / `chat-flash`；
- 历史消息里的图片 / 附件（例如在 `chat-pro` 里看过图后切到 `chat-flagship`）→
  换成占位文字，避免整段对话被一张旧图卡死；
- 上游仍然回带图片的 400（判定变了）时，保留原话并补一句可执行的下一步；
- 新增插件选项 `images: "drop"`：图片（当前这轮和历史）整体换成占位文字再发，
  用于上游把请求接到 text-only 实例的场合；默认 `pass`，不悄悄丢图；
- 纯文本请求**一个字节都不改**（不做 parse→stringify 往返，缓存不受影响）。

### 测试

新增 `test/content.test.mjs`（35 条）：文本请求不改字节、四种图片写法归一、
不支持视觉的模型本地 400（并断言一个请求都没发出）、历史降级、PDF / 无法识别的
图片块、loader 接线与「拦截发生在读凭据之前」。

## 0.2.0 — 2026-11-09

- 新增 Windows 支持：用同一系统用户的 DPAPI 解锁 `Local State` 密钥，再解密 Electron
  v10 AES-256-GCM token；保留旧 DPAPI 格式读取，明确拒绝未知加密版本。敏感值不进入命令行或日志。
- 新增跨平台安装资源发现，支持 `TELEAGENT_APP_PATH`，从 ASAR 读取版本与网关配置；
  修正 ASAR pickle 对齐偏移。数据路径改用系统主目录，不再依赖 `HOME` 环境变量。
- 积分读取优先使用 Bun / Node 内置 SQLite，不要求 Windows 预装 sqlite3；读取数据库及 WAL 副本，
  支持 Windows 加密 cookie 和 v24+ 域名哈希校验，并只读取 TeleAgent 域名的 cookie。

- 修复首次安装时未登录桌面端，之后登录并刷新仍读取 `users/__none__/app-auth/token.json`：
  提交时重新解析自动检测选项，并兼容旧版缓存的 `__none__`。明确选定的账号缺少凭据时仍报错，
  不自动借用其他账号。
- 修复 magpie 刷新积分时可能把模型账号标为「需要登录」：积分 cookie 与模型 JWT 是独立凭据，
  `auth.usage` 无论成功或失败都返回 `signIn: kept`，不再改变模型登录状态。
  已被旧版误标的账号，更新后需执行一次插件登录清除旧状态。
- 统一积分与聊天的数据目录解析；积分查询也遵守 `TELEAGENT_DATA`，保留账号分区隔离。
- 增加 macOS / Windows CI，Windows 上运行原生 DPAPI 解密、登录和加密 cookie 测试。
  Linux 支持尚未实现。
- 增加离线回归：缓存空选项后登录、旧占位符兼容、未登录提示、指定账号隔离、
  登录后积分刷新及签名请求、积分错误/成功不改变模型登录状态、自定义目录 cookie 读取。

## 0.1.2 — 2026-11-09

修一个**必然失败**的线上问题：经 magpie 网关（Claude Code / Codex 等 agent）调用时，
每一轮都被上游以 400 挡回：

```
API Error: 400 TeleAgent: 该模型始终思考，不支持关闭思考；请使用 low、high 或 max。
```

### 根因

上游只认 `low` / `high` / `max` 三档，且**拒绝任何"关闭思考"的写法**。而宿主
会按它自己对档位的通用理解往请求体里写 `reasoning_effort`：Claude Code 经 magpie
网关发一轮对话时，magpie 把 anthropic 请求翻成 chat/completions 并写入
`reasoning_effort: "medium"`（实测，magpie 的 `usage.jsonl` 里留有
`"effort":"medium","status":400,"err_type":"1210"`）。`medium` 不在上游的三档里，
于是整轮请求还没开始就被拒。

插件的 loader `fetch` 当时是**纯透传**，把宿主的档位原样发给了上游。

### 修复

- 新增 `lib/effort.mjs`：在请求真正发出**之前**把档位削成上游认的
  - `low` / `high` / `max`：原样保留（不改一个字节，避免破坏上游的提示词缓存）；
  - `minimal` / `medium` / `xhigh`：落到**最近**的合法档位（`medium`→`high`、
    `minimal`→`low`、`xhigh`→`high`），不擅自把用户要的强度降到底；
  - 关闭类写法（`off` / `none` / `disabled` / 空值）：**删掉整个字段**——
    上游没有"关闭"这个概念，删掉即"按模型默认思考"，是唯一合法的表达；
  - 其它形状的开关（`enable_thinking`、`thinking`）：同样删掉，带上只会 400；
  - 只碰思考相关的键，`messages` / `tools` / `temperature` 等一律不动；
  - 正文没有思考字段时**原样返回同一个字符串**，不做 parse→stringify 往返。
- `index.mjs` 的 loader `fetch` 接入这一层；`verbose` 打开时会打一行
  `思考档位：medium → high`，便于日后核对。
- `lib/models.mjs` 补一段说明：**插件没有声明档位的字段可用**——查 magpie 二进制
  确认 `provider.info()` 合并模型时 `capabilities` 只读 `reasoning`（布尔），
  档位来自 magpie 自己的 provider 配置（`Provider.ModelEfforts`），所以
  "声明能力让宿主别发错档位"这条路走不通，只能在发请求前削。

### 测试

`test/effort.test.mjs`（17 项）。其中 3 项是**真实链路**回归：临时 HOME + 伪造的
`security` 口令，走真实的 loader / 凭据 / 签名代码，只在最外层 fetch 打桩，
断言"发出去的 `medium` 已经是 `high`"、"`off` 已被删掉"。这三项在移除修复后
**确实会红**（已验证），不是永远绿的假测试。

### 代码审查跟进

magpie-community/plugins 的维护者在合并 registry 条目时提了三条，都已修：

- **域名白名单**（安全）：`createSignedFetch` 现在拒绝把签名发给
  `agent.teleai.com.cn` 以外的 origin。之前 `api` 配置被指向别处时，JWT 签名与
  设备指纹会一起送过去。比较 origin（协议 + 域名 + 端口），所以
  `agent.teleai.com.cn.evil.test` 与 `http://` 降级都被挡掉；错误信息只带域名，
  不带 path / query。
- **`x-magpie-sign-in` 语义**（真 bug）：`explainFailure` 的注释说 40109 用 `kept`，
  代码却发 `expired`。核对 magpie 源码后确认 `expired` 会把账号标成「登录失效、
  请重新登录」，而 40109 封的是模型调用通道（`magpie quota` 仍能读积分），
  重登解决不了封禁。现在 40105 与 40109 **都发 `kept`**；真正的凭据过期仍走
  `auth.loader` 抛的 `error.signIn = 'expired'`，不在这条路径上。
- **registry summary**：`package.json` 的 `magpie.summary` 补上 "Unofficial" 与
  "macOS only"，与 orcaterm / deepaicode 等条目的写法一致。

## 0.1.1 — 2026-11-09

只改文档与元数据，插件行为与 0.1.0 **完全一致**（代码零改动）。

### 变更

- **仓库改名为 `opencode-teleagent-auth`**，与 npm 包名统一（旧地址
  `anbulang/magpie-teleagent` 由 GitHub 自动跳转）。`package.json` 的
  `repository` / `homepage` / `bugs` 指向新地址。
  插件短名推导仍是 `teleagent`（`opencode-` 前缀 + `-auth` 后缀被剥掉），
  工具全名仍是 `teleagent_points`、MCP 短名仍是 `teleagent`，**升级不影响任何已有配置**。
- README 重写：参考 `dsh-connect-teleagent` 的排版（徽章 / 特性 / 模型 / 安装 / 使用 /
  原理 / 费用与风险 / 故障排查 / 隐私 / 开发 / 限制），从 950 行压到 460 行；
  顺手修掉拆分仓库时残留的错误路径（`magpie/lib/`、`cd magpie`、`magpie/scripts/`）。
- 新增 `assets/icon.svg`（registry 卡片图标，随包发布）。
- npm 关键词调整：去掉半改的旧名 `opencode-teleagent`。

## 0.1.0 — 2026-11-08

首个版本。把 TeleAgent 桌面端的接入能力做成 magpie / OpenCode v1 供应商插件。
协议推导、签名算法、凭据链路、portal 接口与封号复盘笔记都在 `docs/PROTOCOL.md`。

### 新增

- **供应商 `teleagent`**：`config` 钩子里用 `??=` 声明，5 个模型
  （`chat-pro` / `chat-flagship` / `chat-flash` / `chat-lite` / `chat-nano`），
  带上下文、输出上限、`reasoning`、`tool_call`、`modalities`、积分倍率 `rate`。
- **登录**：`auth.methods` 一个 `keyless` 的 api 方式 + 账号选择 `prompts`
  （getter，每次 login 重新枚举本机账号），`authorize` 只存 scope 不存 token。
- **请求**：`auth.loader` 返回按账号签名的 `fetch`，每个请求现读凭据、
  现签 `ts` / `nonce`，两步 HMAC（与 kernel 的 Go 实现一致）。
- **用量**：`auth.usage` 只读 portal，报积分余额（窗口式 `balance` + `runsOutAt`）与套餐名。
- **签到**：`auth.checkin` 先读状态再领，已领返回 `done`，不重复领取。
- **工具**：只读 `teleagent_points`（不花积分、不触发领取、不发模型请求）。
- **会话头**：`chat.headers` 补 `x-teleagent-session`。
- **防护**：并发 2 / 每分钟 20 次 / 连续 3 次 401·403 熔断 10 分钟，按账号隔离。
- **网关 apiKey 运行时解析**：配置 → `TELEAGENT_API_KEY` → `TeleAgent.jsonc` →
  `app.asar`（只读本地字节，不联网、不打包常量）。
- **本地模型白名单**：目录外的 model id 在插件内直接 404，不打到上游
  （实测上游对未知 id 会静默回落到别的模型）。

### 分发

- npm：`magpie plugin add opencode-teleagent-auth`（2026-11-08 发布 0.1.0）
- git：`magpie plugin add github:anbulang/opencode-teleagent-auth`
  （当时仓库名为 `magpie-teleagent`，旧地址仍可装，GitHub 会自动跳转）
- 仓库：https://github.com/anbulang/opencode-teleagent-auth

### 测试

146 项，5 个文件，全部离线：

| 文件 | 覆盖 |
|---|---|
| `test/sign.test.mjs` | 签名（独立实现对照、ts/nonce/body/pathname 敏感性）、头组装、模型目录、guard |
| `test/plugin.test.mjs` | hooks 形状、`config` 不覆盖用户配置、`rate` 补回、`chat.headers`、工具、登录方式、目录外模型拦截、loader 失败分支、401 翻译 |
| `test/credential.test.mjs` | safeStorage v10 加解密对称、JWT 解析、诊断全分支、账号枚举、钥匙串错误分类 |
| `test/apikey.test.mjs` | asar 解析（自造 asar）、只认 `new-api` 段、坏文件不抛、四级优先级 |
| `test/portal.test.mjs` | cookie 库读取、`no such table` 是空状态、指定 scope 不回落主库、积分/签到幂等、隐私（日志不含 token） |

```bash
bun test test/          # magpie 自带 bun
bash scripts/sandbox.sh # 隔离 HOME 手测（--real-home 才发真实请求）
```

### 与 DeepSeek Harness 版的关系

同样是接入 TeleAgent，但宿主、接口、安装方式完全不同，是两个独立仓库：

| 项 | DSH 版（另一仓库） | 本仓库 |
|---|---|---|
| 宿主 | DeepSeek Harness | magpie / OpenCode |
| 接入方式 | pi-ai provider + 本地 shim | OpenCode v1 插件 hooks |
| 登录交互 | 设置卡片 | `auth.methods` 按钮 + 下拉框 |
| 积分 | 卡片 + 胶囊 | `auth.usage` / `magpie quota` |
| 工具 | DSH 工具桥 | magpie 的 MCP 工具服务器 |
| 协议笔记 | 在它自己的 docs 里 | `docs/PROTOCOL.md` |

装一个即可，两者不需要同时存在。
