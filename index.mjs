/**
 * TeleAgent 的 magpie / OpenCode v1 供应商插件。
 *
 * 导出**只有**这一个插件函数（入口模块导出的每个函数都会被当成插件调用，
 * 所以辅助函数都放在 `lib/` 里）。
 *
 * ## 它做什么
 *
 *   1. 在 `config` 钩子里声明供应商 `teleagent` 与 5 个模型；
 *   2. `auth.methods` 提供「读取本机 TeleAgent 登录态」——不是填 API key，
 *      而是读出桌面端 `app-auth/token.json` 并解密（钥匙串 safeStorage）；
 *   3. `auth.loader` 为每个账号造一个 fetch：每个请求现签 ts/nonce，
 *      带上 JWT、设备指纹、网关 apiKey，发到 TeleAgent 自己的网关；
 *   4. `auth.usage` 报积分余额与套餐（`magpie quota` / `GET /v1/magpie/quotas`）；
 *   5. `auth.checkin` 按下每日签到（幂等，已领就短路）；
 *   6. `tool` 给 agent 一个只读的 `points`（对外是全名 `<插件短名>_points`）；
 *   7. `chat.headers` 补厂商的会话头。
 *   8. 发请求前削掉上游不认的东西：思考档位（low/high/max）与内容块——
 *      图片只有 `chat-pro` / `chat-flash` 真的支持，规则见 `lib/effort.mjs`、
 *      `lib/content.mjs`。
 *
 * ## 为什么不复用 kernel
 *
 * 桌面端自带一个 Go 内核（agent runtime），经它转发会丢掉 role 结构、
 * 多轮历史和工具调用链。插件直连上游（OpenAI 兼容），三件事都由 magpie 掌控。
 *
 * ## 安全边界（重要）
 *
 * 上游对自动化流量敏感：两个账号曾因合成探测被封。插件内置并发 3（与桌面端一致）/ 每分钟 20 次 /
 * 401·403 熔断 10 分钟，并且**不做**任何启动自检式的聊天请求。
 */
import { buildModels, loadModelTable, MODELS, TELEAI_BASE_URL, TELEAI_ORIGIN, visionOf } from './lib/models.mjs'
import {
  diagnoseCredential,
  listCredentialScopes,
  readDeviceMeta,
  parseClaims,
  REMEDIES,
  CredentialState,
} from './lib/credential.mjs'
import { createSignedFetch } from './lib/sign.mjs'
import { normalizeUpstreamBody } from './lib/effort.mjs'
import { normalizeContentBody } from './lib/content.mjs'
import { createGuard } from './lib/guard.mjs'
import { checkAppVersion } from './lib/installation.mjs'
import { refreshAccessToken } from './lib/refresh.mjs'
import { startBrowserLogin } from './lib/browser-login.mjs'
import { resolveApiKey } from './lib/apikey.mjs'
import {
  readPortalAuth,
  portalAuthFromToken,
  userIdFromScope,
  userIdFromOwner,
  fetchPoints,
  fetchDailyStatus,
  claimDaily,
  fetchUserCenter,
} from './lib/portal.mjs'

export const PROVIDER = 'teleagent'

/**
 * `config` 钩子算出来的模型表，`provider.models` 复用它补倍率。
 * 没走过 `config`（例如只调单个钩子的测试）时就是内置表。
 */
let modelTable = { models: MODELS, source: 'builtin' }
/** 上一次尝试读客户端目录的时间（内置表时每 30 秒最多重试一次） */
let modelTableCheckedAt = 0

/**
 * 当前生效的模型表。
 *
 * `config` 钩子会先算一份；没走到 `config`（或当时没读到客户端文件）时在这里补一次，
 * 免得 loader 的模型白名单永远停留在内置表。读不到就 30 秒内不再重试，避免每个请求都摸磁盘。
 */
function activeModels() {
  if (modelTable.source !== 'builtin') return modelTable.models
  if (Date.now() - modelTableCheckedAt < 30_000) return modelTable.models
  modelTableCheckedAt = Date.now()
  const loaded = loadModelTable()
  if (loaded.source === 'client') modelTable = loaded
  return modelTable.models
}

/**
 * 账号在 magpie 里的 key。
 *
 * 存的是**账号目录名**（`v1_public_<userId>`），不是 token：token 会过期、
 * 会被桌面端重新登录替换，复制进 `plugin-auth.json` 只会变旧，还多一处泄漏面。
 * 真正的 token 由 `auth.loader` 的 fetch 在每次请求前现读现解密。
 */
function keyForScope(scope) {
  return `${scope}`
}

/**
 * 把「浏览器登录 / 手动粘贴」拿到的 JWT 变成 magpie 的账号形态。
 *
 * 这类账号不在桌面端的数据目录里（没有 `token.json`），凭据由 magpie 保存的
 * `access` 提供；`refresh` 前缀标记来源，方便排查。
 */
function accountResultFromToken(token, source) {
  const claims = parseClaims(token)
  const userId = String(claims.userId ?? claims.accountId ?? '')
  if (!/^\d+$/.test(userId)) throw new Error('token 里没有 userId，可能不是 TeleAgent 的登录 token')
  const expiresAt = typeof claims.exp === 'number' ? claims.exp * 1000 : Date.now() + 6 * 86_400_000
  if (expiresAt < Date.now()) throw new Error('这个 token 已经过期了，请重新登录')
  const scope = `v1_public_${userId}`
  return {
    type: 'success',
    access: token,
    refresh: `${source}:${scope}`,
    expires: expiresAt,
    scope,
    accountId: String(claims.accountId ?? userId),
    metadata: {
      email: claims.accountName,
      accountName: claims.accountName ?? null,
      scope,
      expiresAt,
      daysLeft: Math.floor((expiresAt - Date.now()) / 86_400_000),
      source,
    },
  }
}

/** 从保存的账号里取出 scope（兼容旧的 `key` 与新的 `scope`） */
function scopeOf(auth) {
  for (const value of [auth?.scope, auth?.key]) {
    if (typeof value === 'string' && value.length > 0) return value
  }
  return ''
}

export default async function TeleAgentPlugin(input = {}) {
  const log = (level, message) => {
    try { input?.client?.app?.log?.({ body: { service: 'teleagent', level, message } }) } catch { /* 忽略 */ }
  }
  const verbose = () => {
    const opts = input?.magpie?.options ?? input?.magpie?.option ?? {}
    return opts.verbose === true || opts.debug === true
  }
  const say = (message) => { if (verbose()) log('info', message) }

  /** scope → guard，按账号隔离并发与熔断 */
  const guards = new Map()

  /** 已经尝试过「升级成可续期形态」的账号（一次就够） */
  const migrated = new Set()

  /**
   * 旧账号是 `{type:"api", key: scope}`，magpie 不会给它排续期。
   * 第一次读到可用凭据时顺手改成 oauth 形态（带 access/refresh/expires），
   * 之后就由 `auth.refresh` 接管。失败也不影响使用，只是不自动续期。
   */
  async function ensureRefreshable(auth, diagnosis) {
    if (!auth || auth.type === 'oauth') return
    const set = input?.client?.auth?.set
    if (typeof set !== 'function') return
    const scope = scopeOf(auth)
    if (!scope || !diagnosis?.ok || migrated.has(scope)) return
    migrated.add(scope)
    try {
      await set({
        path: { id: PROVIDER },
        body: {
          type: 'oauth',
          access: diagnosis.token,
          refresh: `desktop:${scope}`,
          expires: diagnosis.expiresAt ?? Date.now() + 6 * 24 * 3600 * 1000,
          scope,
          accountId: String(diagnosis.accountId ?? scope),
          metadata: {
            ...(auth.metadata ?? {}),
            scope,
            expiresAt: diagnosis.expiresAt ?? null,
            daysLeft: diagnosis.daysLeft ?? null,
          },
        },
      })
      say(`账号 ${scope} 已升级为可续期形态`)
    } catch (error) {
      say(`账号 ${scope} 升级失败（不影响使用）：${error?.message ?? error}`)
    }
  }

  /**
   * 会话级「上游拒收图片」记忆。
   *
   * 老会话每轮都 400、新会话正常，是因为上游按对话粘到了只认 text 的实例上
   * （见 `docs/PROTOCOL.md` 的图片小节）。记住这类会话一段时间，之后直接走
   * 纯文本，不再每轮先失败一次；新会话不受影响。
   */
  const imageFallbacks = new Map()
  const IMAGE_FALLBACK_TTL_MS = 30 * 60 * 1000
  const IMAGE_FALLBACK_LIMIT = 64

  /** 宿主给我们的会话头（`chat.headers` 写的那个），拿不到就返回空串 */
  function sessionOf(init) {
    try {
      return new Headers(init?.headers ?? {}).get('x-teleagent-session') ?? ''
    } catch {
      return ''
    }
  }

  function imageFallbackFor(session) {
    const until = imageFallbacks.get(session)
    if (until === undefined) return false
    if (until <= Date.now()) {
      imageFallbacks.delete(session)
      return false
    }
    return true
  }

  function rememberImageFallback(session) {
    if (imageFallbacks.size >= IMAGE_FALLBACK_LIMIT) {
      const oldest = imageFallbacks.keys().next().value
      if (oldest !== undefined) imageFallbacks.delete(oldest)
    }
    imageFallbacks.set(session, Date.now() + IMAGE_FALLBACK_TTL_MS)
  }

  function guardFor(scope) {
    const existing = guards.get(scope)
    if (existing) return existing
    const created = createGuard({
      onIdle: () => {
        // 空闲只是不再持有定时器；guard 本身很小，留着无妨
        say(`空闲：${scope}`)
      },
    })
    guards.set(scope, created)
    return created
  }

  /**
   * 读当前账号的可用凭据。
   *
   * 每次请求都读一遍（只 stat + 钥匙串解密，约 10ms），这样「在桌面端重新
   * 登录后不用重启 magpie」成立。
   */
  function readAuth(scope, accessToken) {
    const diagnosis = diagnoseCredential(undefined, scope ? { scope } : {})
    if (diagnosis.ok) return diagnosis

    // 调用方带来了 magpie 续期后的 access：桌面端那边可能已经没凭据了，
    // 但这个 token 仍然有效（续期只在有会话时成功，见 lib/refresh.mjs）。
    const access = typeof accessToken === 'string' ? accessToken.trim() : ''
    if (access !== '') {
      return { ok: true, token: access, scope: scope || '', fromAccess: true, claims: {}, detail: '使用 magpie 续期的 token' }
    }

    const error = new Error(`TeleAgent 凭据不可用：${diagnosis.detail}${diagnosis.remedy ? `；${diagnosis.remedy}` : ''}`)
    error.code = diagnosis.state
    // 登录类失败告诉 magpie「这个账号需要重新登录」，它会打标并停止往这里发请求
    if ([
      CredentialState.EXPIRED,
      CredentialState.TOKEN_FILE_MISSING,
      CredentialState.NOT_SIGNED_IN,
      CredentialState.KEYCHAIN_MISSING,
      CredentialState.KEYCHAIN_DENIED,
      CredentialState.DECRYPT_FAILED,
      CredentialState.TOKEN_MALFORMED,
    ].includes(diagnosis.state)) {
      error.signIn = 'expired'
    }
    throw error
  }

  return {
    // ------------------------------------------------------------ 供应商与模型
    config: async (cfg) => {
      cfg.provider ??= {}
      // 模型表按桌面端自己的目录生成（新增/下架模型时 magpie 自动跟上）；
      // 读不到客户端文件才回退到内置表。
      modelTable = loadModelTable()
      modelTableCheckedAt = Date.now()
      if (modelTable.source === 'builtin') {
        say('模型表：使用内置表（未读到桌面端模型目录）')
      } else {
        say(`模型表：来自桌面端目录，共 ${modelTable.models.length} 个模型`)
      }
      // 用 ??= ：不覆盖用户在 magpie 里对 teleagent 的配置
      cfg.provider[PROVIDER] ??= {
        name: 'TeleAgent',
        npm: '@ai-sdk/openai-compatible', // chat completions
        api: TELEAI_BASE_URL,
        models: buildModels(modelTable.models),
      }
      // 默认模型（magpie 会用它给新 agent 一个初始值）
      cfg.provider[PROVIDER].options ??= {}
    },

    // ---------------------------------------------------------------- 登录
    auth: {
      provider: PROVIDER,
      icon: 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMwMDVhY2MiLz48cGF0aCBkPSJNMjAgNDJWMjJsMjQgMjBWMjIiIHN0cm9rZT0iI2ZmZiIgc3Ryb2tlLXdpZHRoPSI1IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGZpbGw9Im5vbmUiLz48L3N2Zz4=',
      // 与桌面端一致：`userCenter.max_concurrent_tasks` 实测为 3（免费版）。
      // 上游按这个数排队，插件卡在 2 只是白白少用一个名额；每分钟 20 次与熔断保持不变。
      maxConcurrency: 3,
      // token TTL 实测 7 天（expiresIn 604799），按社区做法提前 24 小时续
      refreshLead: 24 * 60 * 60 * 1000,

      methods: [{
        type: 'api',
        // keyless：不需要用户输入任何东西，点一下就读本机登录态。
        // 需要 key 输入框时 magpie 会拦在 CLI 的 stdin 上，所以这里必须免输入。
        keyless: true,
        label: '读取本机 TeleAgent 登录态',
        placeholder: '本机已登录的账号',
        // getter 在宿主重新读取时更新账号列表；界面可能仍持有序列化后的旧选项，
        // 因此 authorize 也必须在提交时重新解析「自动检测」。
        get prompts() {
          const options = buildScopeOptions()
          return [{
            type: 'select',
            key: 'scope',
            message: '选择要接入的 TeleAgent 账号（本机所有已登录账号）',
            options,
          }]
        },
        /**
         * 登记一个账号。这里只保存 scope，不保存 token：
         * token 会过期、会被重新登录替换，复制进 plugin-auth.json 只会变旧。
         */
        async authorize(inputs) {
          const { error } = checkAppVersion()
          if (error) return { type: 'failed', error }

          const selected = typeof inputs?.scope === 'string' ? inputs.scope : ''
          // __none__ 来自旧版的空列表占位项，不能作为真实目录读取。
          const wanted = selected === '__none__' || selected === '__current__' ? '' : selected
          const diagnosis = diagnoseCredential(undefined, wanted ? { scope: wanted } : {})
          if (!diagnosis.ok) {
            return {
              type: 'failed',
              error: `${diagnosis.detail}${diagnosis.remedy ? `（${diagnosis.remedy}）` : ''}`.slice(0, 500),
            }
          }
          return {
            type: 'success',
            // 存成 oauth 形态：magpie 才会在 expires 之前调用 auth.refresh。
            // access 是当前这个账号的登录 JWT（与桌面端磁盘上那份同值）。
            access: diagnosis.token,
            refresh: `desktop:${diagnosis.scope}`,
            expires: diagnosis.expiresAt ?? Date.now() + 6 * 24 * 3600 * 1000,
            // 我们自己的账号标识（magpie 会把返回的额外字段一并保存）
            scope: keyForScope(diagnosis.scope),
            // accountName 用于 magpie 的账号显示（它依次看 accountId / metadata.email / email）；
            // expiresAt / scope 是我们自己的字段，随账号一起保存
            accountId: String(diagnosis.accountId ?? diagnosis.scope),
            metadata: {
              // magpie 依次用 accountId / metadata.email / email 给账号命名；
              // 但 api 方式的保存只留下 key + metadata（accountId 不落盘），
              // 所以把账号名放进 metadata.email，界面上才显示成名字而不是 `API key …2064`。
              email: typeof diagnosis.accountName === 'string' && diagnosis.accountName ? diagnosis.accountName : undefined,
              accountName: diagnosis.accountName ?? null,
              scope: diagnosis.scope,
              expiresAt: diagnosis.expiresAt ?? null,
              daysLeft: diagnosis.daysLeft ?? null,
            },
          }
        },
      }, {
        // 给某个账号单独建一个会话：桌面端切走时会把旧账号 logout，
        // 但一个独立的浏览器登录会话不受影响，之后就能靠 auth.refresh 续下去。
        type: 'api',
        keyless: true,
        label: '浏览器登录（给该账号单独建会话）',
        placeholder: '会在窗口里打开天翼登录页，登录完成后自动读取凭据',
        async authorize() {
          const { error } = checkAppVersion()
          if (error) return { type: 'failed', error }
          try {
            const result = await startBrowserLogin({ onProgress: (note) => say(note) })
            return accountResultFromToken(result.token, 'browser')
          } catch (error) {
            return {
              type: 'failed',
              error: `浏览器登录失败：${String(error?.message ?? error)}`.slice(0, 500),
            }
          }
        },
      }, {
        // 浏览器被安全软件挡住时的兜底：手动从 F12 里复制 token
        type: 'api',
        label: '手动粘贴 token（F12 → Cookies → operationToken）',
        prompts: [{
          type: 'password',
          key: 'token',
          message: '粘贴 operationToken / x-token 的值',
          placeholder: 'eyJ…',
        }],
        async authorize(inputs) {
          const raw = String(inputs?.token ?? '').trim()
          if (raw === '') return { type: 'failed', error: '没有粘贴 token' }
          try {
            return accountResultFromToken(raw, 'manual')
          } catch (error) {
            return { type: 'failed', error: String(error?.message ?? error).slice(0, 500) }
          }
        },
      }],

      /**
       * token 续期（magpie 自己的钩子，OpenCode 忽略）。
       *
       * 服务端的 `token-refresh` 绑**活动会话**：账号还是当前账号时能续，
       * 被切走之后返回 `40115 session not found`（终止态）。所以这里：
       *   - 成功：返回新 access 与 expires，magpie 保存并继续用；
       *   - 终止态：返回 undefined（旧 token 到期前仍然有效，别提前打 expired）；
       *   - 其它错误：抛出，magpie 30 秒后再试。
       *
       * 续出来的 token 只交给 magpie 保存，不写进我们自己的缓存（缓存存密文）。
       */
      async refresh(auth) {
        const scope = scopeOf(auth)
        const diagnosis = diagnoseCredential(undefined, scope ? { scope } : {})
        // 优先用 magpie 手里的 access：它可能是浏览器登录建的**独立会话**，
        // 和桌面端磁盘上那份不是同一条会话（用错了会 40115）。
        const accessUsable = (() => {
          const value = typeof auth?.access === 'string' ? auth.access.trim() : ''
          if (!value) return ''
          try {
            const claims = parseClaims(value)
            return typeof claims.exp === 'number' && claims.exp * 1000 > Date.now() ? value : ''
          } catch { return '' }
        })()
        const token = accessUsable || (diagnosis.ok ? diagnosis.token : '')
        if (!token) return undefined

        const meta = readDeviceMeta()
        const { version } = checkAppVersion()
        try {
          const next = await refreshAccessToken({
            token,
            deviceId: meta.deviceId,
            installId: meta.installId,
            appVersion: version,
          })
          return {
            access: next.access,
            refresh: auth?.refresh ?? `desktop:${scope}`,
            expires: Date.now() + next.expiresIn * 1000,
            ...(scope ? { scope } : {}),
          }
        } catch (error) {
          if (error?.terminal) {
            say(`续期终止：${error.message}`)
            return undefined
          }
          throw error
        }
      },

      /** 每个账号的请求：现签 + 现读 token */
      async loader(getAuth) {
        const auth = await getAuth()
        const scope = scopeOf(auth)
        let resolved
        let resolvedVersion
        return {
          baseURL: TELEAI_BASE_URL,
          // magpie 会按 @ai-sdk/openai-compatible 的规则发
          // `Authorization: Bearer <apiKey>`；我们把它删掉换成网关 apiKey，
          // 所以这里给一个明确但不是上游凭据的占位值。
          apiKey: `teleagent:${scope || 'default'}`,
          async fetch(fetchInput, init) {
            // 目录外的模型 id 直接 404，**在读凭据之前**就拦下：
            // magpie 允许 agent 传任意 model 字符串，上游对未知 id 会静默回落到
            // 默认模型（实测：请求 chat-flash，回的却是另一个厂商的模型）。
            const asked = modelOfBody(init?.body)
            // 白名单用**当前生效的模型表**（可能来自桌面端目录），不是内置表：
            // 3.x 新增的模型只有客户端目录里才有。
            const known = activeModels()
            if (asked && !known.some((m) => m.id === asked)) {
              return new Response(JSON.stringify({
                error: { message: `TeleAgent 没有模型 ${asked}（可用：${known.map((m) => m.id).join(' / ')}）`, type: 'invalid_request_error' },
              }), { status: 404, headers: { 'Content-Type': 'application/json' } })
            }

            // 这段会话之前被上游拒过图：直接走纯文本，不再每轮先失败一次
            const session = sessionOf(init)
            const textOnly = session.length > 0 && imageFallbackFor(session)

            // 内容块：上游只认 text（外加支持视觉的模型上的 image_url）。
            // 图片发给 chat-flagship / chat-lite / chat-nano 会被 400（1210）挡回，
            // PDF / 音频这类附件则哪个模型都不收；而宿主（OpenCode 的附件按钮、
            // Claude Code 经 magpie 网关）并不看模型能力就照发，所以在这里拦。
            // 规则见 lib/content.mjs：当前这轮报清楚的 400，历史里的降级成占位文字。
            const content = normalizeContentBody(init?.body, {
              model: asked,
              vision: visionOf(asked),
              images: textOnly ? 'textOnly' : imageModeOf(input),
            })
            if (content.error) {
              say(`内容块：${content.error.message}`)
              return jsonResponse(400, {
                error: { message: content.error.message, type: 'invalid_request_error' },
              })
            }
            if (content.changed) {
              say(`内容块：${content.images} 张图片归一为 image_url`
                + (content.omitted > 0 ? `，${content.omitted} 个图片/附件改为占位文字（未发上游）` : ''))
              init = { ...init, body: content.body }
            }

            // 思考档位：上游只认 low / high / max，且不接受"关闭思考"。
            // 宿主会按它自己的通用理解写 reasoning_effort（实测 Claude Code 经
            // magpie 网关会写 medium），medium 不在上游的三档里 → 整轮 400：
            //   「该模型始终思考，不支持关闭思考；请使用 low、high 或 max。」
            // 这里是所有请求的必经之路，也是插件能动的最后一处，所以在发出去
            // 之前把档位削成上游认的（规则见 lib/effort.mjs）。
            const effort = normalizeUpstreamBody(init?.body)
            if (effort.changed) {
              say(`思考档位：${effort.from || '<无>'} → ${effort.to ?? '<删除>（上游不接受关闭思考）'}`)
              init = { ...init, body: effort.body }
            }

            const installation = checkAppVersion()
            if (installation.error) {
              throw Object.assign(new Error(installation.error), { code: installation.code })
            }
            if (installation.fallback) say(installation.note)

            // 凭据每次现读：在桌面端重新登录后不用重启 magpie
            const diagnosis = readAuth(scope, auth?.access)
            const device = readDeviceMeta()
            const appVersion = installation.version
            if (resolvedVersion !== appVersion) {
              const opts = input?.magpie?.options ?? input?.magpie?.option ?? {}
              resolved = resolveApiKey({ explicit: typeof opts.apiKey === 'string' ? opts.apiKey : undefined })
              resolvedVersion = appVersion
              say(`loader：scope=${scope || '<default>'} apiKey=${resolved.source}`)
            }
            const signed = createSignedFetch({
              auth: {
                token: diagnosis.token,
                installId: device.installId ?? '',
                deviceId: device.deviceId ?? '',
                appVersion,
              },
              apiKey: resolved.key,
              // 熔断/并发按**账号**隔离：一个账号被封不该拖住另一个
              guard: guardFor(diagnosis.scope),
              log: verbose() ? say : undefined,
            })
            const send = async (nextInit) => {
              try {
                return await signed(fetchInput, nextInit)
              } catch (error) {
                // 熔断/网络问题：交给 magpie 的故障切换（换账号或换模型）
                if (error?.circuitOpen === true) {
                  const secs = Math.max(1, Math.ceil((error.retryAfterMs ?? 60_000) / 1000))
                  return new Response(JSON.stringify({
                    error: { message: `${error.message}（约 ${Math.ceil(secs / 60)} 分钟后自动恢复）`, type: 'upstream_unavailable' },
                  }), { status: 503, headers: { 'Content-Type': 'application/json', 'Retry-After': String(secs) } })
                }
                throw error
              }
            }

            let response = await send(init)

            // 上游把请求接到了只认 text 的实例上（老会话常见）：去掉所有非文本
            // 内容块重试一次，并记住这段会话。只此一次，不会循环重发。
            if (!textOnly && content.images > 0 && await isContentTypeRejection(response)) {
              // 从**已经发出去的那份 body**（思考档位等都已削过）去图重试，
              // 不能回头用原始 body：那会把 medium / 关闭思考之类原样带回去，重试还是 400
              const stripped = normalizeContentBody(init?.body, {
                model: asked,
                vision: visionOf(asked),
                images: 'textOnly',
              })
              if (stripped.changed && !stripped.error) {
                if (session.length > 0) rememberImageFallback(session)
                say(`上游拒收图片：去掉 ${content.images} 张图片/附件后重试一次`
                  + (session.length > 0 ? `（会话 ${session}）` : ''))
                const retry = await send({ ...init, body: stripped.body })
                if (Number(retry?.status ?? 0) < 400) return retry
                say(`去掉图片重试仍失败：${retry?.status ?? '无响应'}`)
                // 重试还是同一个「只认 text」的 400：报第一次的可读错误（和图片有关）
                if (!await isContentTypeRejection(retry)) {
                  // 其它错误（429 / 503 / 401…）：交给宿主，别把状态码和 Retry-After 丢掉
                  return explainFailure(retry, { images: 0 })
                }
              }
            }
            return explainFailure(response, { images: content.images })
          },
        }
      },

      /**
       * 用量只反映 portal 状态：cookie 与模型 JWT 是独立凭据。
       * 所有结果均保留模型登录状态，避免 tab 刷新因积分错误将账号标为过期，
       * 也避免一次成功的积分查询清除模型侧真正的登录失效标记。
       */
      async usage(getAuth) {
        const { error } = checkAppVersion()
        if (error) return { signIn: 'kept', error, windows: [] }

        const auth = await getAuth()
        const scope = scopeOf(auth)
        // 老账号（type: api）第一次读用量时升级成可续期形态，之后 magpie 才会排续期
        ensureRefreshable(auth, diagnoseCredential(undefined, scope ? { scope } : {})).catch(() => {})
        if (portalAuthCandidates(scope, auth?.access).length === 0) {
          return {
            plan: undefined,
            signIn: 'kept',
            error: portalMissingMessage(scope),
            windows: [],
          }
        }
        // cookie / 缓存 / 登录 JWT 逐个试，任一读得出余额就用
        let center = { ok: false }
        const points = await withPortalAuth(scope, auth?.access, async (portal) => {
          const [pointsResult, centerResult] = await Promise.all([
            fetchPoints(portal).catch((e) => ({ ok: false, error: String(e?.message ?? e) })),
            fetchUserCenter(portal).catch(() => ({ ok: false })),
          ])
          center = centerResult
          return pointsResult
        })
        if (!points?.ok) {
          return { signIn: 'kept', error: points?.error ?? '读取积分失败', windows: [] }
        }
        const windows = [{
          // balance：预付钱包式余额，没有 used/limit，不参与「用尽」判断
          name: '积分余额',
          balance: Number(points.balance ?? 0),
          unit: '积分',
          ...(points.expiresAt ? { runsOutAt: points.expiresAt } : {}),
        }]
        return {
          signIn: 'kept',
          plan: center.ok ? (center.planName ?? undefined) : undefined,
          // 顶层 balance 不再给：它和窗口里的 balance 是同一个数，
          // magpie 会把两者都画出来（实测重复显示两遍）
          windows,
        }
      },

      /** 每日签到（幂等；已领返回 done，不重复领取） */
      async checkin(getAuth) {
        const { error } = checkAppVersion()
        if (error) return { outcome: 'failed', message: error }

        const auth = await getAuth()
        const scope = scopeOf(auth)
        if (portalAuthCandidates(scope, auth?.access).length === 0) {
          return { outcome: 'failed', message: portalMissingMessage(scope) }
        }
        try {
          // 先读状态：今天已经签过就报 done（不是 failed），**不碰领取接口**
          const result = await withPortalAuth(scope, auth?.access, async (portal) => {
            const before = await fetchDailyStatus(portal)
            if (!before.ok) return { ok: false, outcome: 'failed', message: before.error ?? '读取签到状态失败' }
            if (before.claimedToday) return { ok: true, outcome: 'done', message: '今天已经签过了' }
            if (before.visible === false) return { ok: true, outcome: 'inactive', message: '当前没有签到活动' }

            const r = await claimDaily(portal)
            if (!r.ok) return { ok: false, outcome: 'failed', message: r.error ?? '签到失败' }
            // 领取接口 2xx 但复查仍是未签：如实报 failed，让 magpie 当天稍后再试
            if (!r.claimed) return { ok: false, outcome: 'failed', message: '领取接口返回成功，但复查仍显示未签到' }
            return { ok: true, outcome: 'claimed', credit: Number(r.points ?? 0), message: '签到成功' }
          })
          if (!result) return { outcome: 'failed', message: '拿不到积分凭据：在 TeleAgent 桌面端登录一次' }
          const { ok, ...rest } = result
          return rest
        } catch (error) {
          return { outcome: 'failed', message: String(error?.message ?? error) }
        }
      },
    },

    // ---------------------------------------------------- 每个账号的模型清单
    //
    // 本机每个账号的模型都一样（同一个上游目录），所以从 `MODELS` 里按 id 补回
    // 厂商自己的字段。**`rate` 必须在 models 钩子里重新给一遍**：`config` 钩子里的
    // `rate` 只会用来构建 OpenCode 的 Model（那一层没有 rate 字段），magpie 是
    // 从 models 钩子的返回值上读 `rate` / `free` / `rateWas` 的。
    provider: {
      id: PROVIDER,
      async models(provider) {
        const out = {}
        const table = activeModels()
        for (const [id, model] of Object.entries(provider.models)) {
          const known = table.find((m) => m.id === id)
          out[id] = known?.rate ? { ...model, rate: known.rate } : model
        }
        return out
      },
    },

    // -------------------------------------------------------------- 请求头
    'chat.headers': async (chatInput, output) => {
      if (chatInput?.model?.providerID !== PROVIDER) return
      const sessionId = typeof chatInput?.sessionID === 'string' ? chatInput.sessionID : ''
      if (!sessionId) return
      // 让上游看到「同一段对话」的会话头稳定（magpie 的 sessionID 在同一段对话里不变）
      const stable = sessionId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40)
      if (!stable) return
      output.headers['x-teleagent-session'] = stable
    },

    // ---------------------------------------------------------------- 工具
    tool: {
      // 工具名不要带 teleagent 前缀：magpie 会拼成 `<插件短名>_<工具名>` 并且用全名去重复
      points: {
        description: '查询本机登录的 TeleAgent 账号积分余额与每日签到状态。只读：不消耗积分、不触发领取、不发任何模型请求。',
        args: {
          type: 'object',
          properties: {},
          required: [],
        },
        async execute() {
          const { error } = checkAppVersion()
          if (error) return { ok: false, error }

          const scope = currentAccountScope()
          // 工具调用没有账号上下文，拿不到 magpie 续期后的 access
          if (portalAuthCandidates(scope, undefined).length === 0) {
            return { ok: false, error: portalMissingMessage(scope) }
          }
          let daily = { ok: false }
          let center = { ok: false }
          const points = await withPortalAuth(scope, undefined, async (portal) => {
            const [pointsResult, dailyResult, centerResult] = await Promise.all([
              fetchPoints(portal).catch((e) => ({ ok: false, error: String(e?.message ?? e) })),
              fetchDailyStatus(portal).catch((e) => ({ ok: false, error: String(e?.message ?? e) })),
              fetchUserCenter(portal).catch(() => ({ ok: false })),
            ])
            daily = dailyResult
            center = centerResult
            return pointsResult
          })
          if (!points?.ok) return { ok: false, error: points?.error ?? '读取积分失败' }
          return {
            ok: true,
            balance: points.balance ?? null,
            expiresAt: points.expiresAt ?? null,
            planName: center.ok ? (center.planName ?? null) : null,
            claimedToday: daily.ok ? daily.claimedToday : null,
            claimable: daily.ok ? daily.claimable : null,
            totalClaimDays: daily.ok ? daily.totalDays : null,
            totalClaimedPoints: daily.ok ? daily.totalPoints : null,
          }
        },
      },
    },
  }
}

// ------------------------------------------------------------------ 辅助

/**
 * 登录时的账号选项。
 *
 * 本机可能有多个账号目录（切换过账号），但只有**当前**账号是桌面端真正在用的；
 * 其余可能没有 cookie（积分读不到）。这里把它们都列出来，并标注剩余天数。
 */
function buildScopeOptions() {
  const { error } = checkAppVersion()
  if (error) return [{ label: error, value: '__current__' }]

  const scopes = listCredentialScopes()
  if (scopes.length === 0) {
    return [{ label: '自动检测当前账号（请先在 TeleAgent 桌面端登录）', value: '__current__' }]
  }
  return scopes.map((scope) => {
    const d = diagnoseCredential(undefined, { scope })
    if (!d.ok) {
      return { label: `${scope}（不可用：${REMEDIES[d.state] ? shortRemedy(d.state) : d.detail}）`, value: scope }
    }
    const who = d.accountName ?? d.accountId ?? scope
    const days = typeof d.daysLeft === 'number' ? `，剩余 ${d.daysLeft} 天` : ''
    return { label: `${who}${days}`, value: scope }
  })
}

function shortRemedy(state) {
  const text = REMEDIES[state] ?? ''
  return text.split('：')[0].split('，')[0].slice(0, 24)
}

/** 当前账号的 scope（工具调用没有账号上下文时用） */
function currentAccountScope() {
  const d = diagnoseCredential()
  return d.ok ? d.scope : ''
}

/**
 * portal 凭据候选（按优先级）：cookie → 缓存 cookie → 登录 JWT。
 *
 * 为什么是「链」而不是「择一」：桌面端运行期间 `Network/Cookies` 被独占
 * （issue #4 / #18），而切号后旧账号的 cookie 与 `token.json` 都会被清掉——
 * 两种来源都可能失效，且失效方式不同（读不到 / 读到但被上游拒绝），
 * 所以调用方逐个尝试，任一成功即用。
 *
 * @param {string} scope
 * @returns {Array<{userId: string, operationToken: string, operToken: string, source: string}>}
 */
function portalAuthCandidates(scope, accessToken) {
  const out = []
  const push = (auth) => {
    if (!auth?.operationToken) return
    // 同一份凭据不重复试（缓存与现读可能解析出同一串）
    if (out.some((item) => item.operationToken === auth.operationToken)) return
    out.push(auth)
  }

  // magpie 续期出来的 access 最新，优先用
  const access = typeof accessToken === 'string' ? accessToken.trim() : ''
  if (access !== '') {
    const userId = userIdFromScope(scope) || userIdFromOwner()
    push(portalAuthFromToken(userId, access))
  }

  try { push(readPortalAuth(undefined, scope || undefined)) } catch { /* 忽略，继续下一个来源 */ }

  try {
    const diagnosis = diagnoseCredential(undefined, scope ? { scope } : {})
    if (diagnosis.ok) {
      const userId = userIdFromScope(diagnosis.scope) || userIdFromOwner()
      push(portalAuthFromToken(userId, diagnosis.token))
    }
  } catch { /* 忽略 */ }

  return out
}

/**
 * 完全拿不到凭据时的报错（带上是哪种情况、该怎么办）。
 *
 * 「客户端切换账号会删掉旧账号的凭据」是最常见的原因，直接把这条说出来，
 * 比笼统的「请登录一次」有用得多。
 */
function portalMissingMessage(scope) {
  const diagnosis = diagnoseCredential(undefined, scope ? { scope } : {})
  if (!diagnosis.ok) {
    return `积分暂不可用：${diagnosis.detail}${diagnosis.remedy ? `；${diagnosis.remedy}` : ''}`
  }
  return '积分暂不可用：拿不到该账号的积分凭据，请在 TeleAgent 桌面端登录后重试'
}

/**
 * 依次用候选凭据调 portal，返回第一个成功的结果；全失败返回最后一个。
 * @param {string} scope
 * @param {(auth: object) => Promise<any>} call
 */
async function withPortalAuth(scope, accessToken, call) {
  const candidates = portalAuthCandidates(scope, accessToken)
  if (candidates.length === 0) return null
  let last = null
  for (const auth of candidates) {
    last = await call(auth)
    if (last?.ok) return last
  }
  return last
}

/**
 * 插件选项 `images`：`drop` 时图片换成文字占位（不发上游）。
 *
 * 上游对图片的支持并不稳定（2026-11-30 那次 chat-pro 也被拒，见 README「图片与附件」），
 * 所以留一个显式的退路：至少让这一轮问下去，而不是卡在 400 上。
 */
function imageModeOf(input) {
  const options = input?.magpie?.options ?? input?.magpie?.option ?? {}
  return options.images === 'drop' ? 'drop' : 'pass'
}

/** 从请求体里取 model（拿不到就返回空串；不解析失败就抛） */
function modelOfBody(body) {
  if (typeof body !== 'string' || body.length === 0) return ''
  try {
    const parsed = JSON.parse(body)
    return typeof parsed?.model === 'string' ? parsed.model : ''
  } catch {
    return ''
  }
}

/**
 * 把上游的「看起来成功但其实说不清」的响应翻译成 magpie 能处理的形状。
 *
 * 处理三类：
 *   - `40105 您的请求疑似攻击请求`：网关 apiKey 没带上（本机桌面端版本不受支持）
 *   - `40109 current user is banned`：账号被封，用 `X-Magpie-Sign-In: kept`
 *     明确告诉 magpie「不要把这个当登录失效去刷别的账号」，同时把原话透传。
 *   - 带图片的 400（`1210` / `messages.content.type 参数非法`）：本地已经按
 *     模型能力拦过一道（见 `lib/content.mjs`），真走到这里说明上游对某个视觉
 *     模型的判定和我们记录的不一样。保留原话，补一句能动手的下一步——裸的
 *     「content.type 参数非法」既没说清原因，也没说该怎么办。
 *
 * 前两个错误**都不是**登录失效，所以都报 `kept`：
 *   - `40105` 是本机桌面端版本不受支持，凭据是好的；
 *   - `40109` 封的是**模型调用通道**，桌面端登录态仍然有效（`magpie quota`
 *     照样能读到积分），报 `expired` 会让 magpie 提示「重新登录」，
 *     而重登解决不了封禁，只是把人往错误的方向带。
 *
 * 真正的凭据过期走 `auth.loader` 抛的 `error.signIn = 'expired'`，不在这条路径上。
 */
async function explainFailure(response, { images = 0 } = {}) {
  const status = Number(response?.status ?? 0)

  if (status === 400 && images > 0) {
    let text = ''
    try {
      text = await response.clone().text()
    } catch {
      return response
    }
    if (!/1210|content\.type|内容类型|multimodal/i.test(text)) return response
    let json = null
    try { json = JSON.parse(text) } catch { /* 不是 JSON 就只用正文 */ }
    const upstream = typeof json?.error?.message === 'string'
      ? json.error.message
      : (typeof json?.message === 'string' ? json.message : text.trim().slice(0, 500))
    return jsonResponse(400, {
      error: {
        message: `上游拒绝了这次带图片的请求（${upstream}）。`
          + 'TeleAgent 的聊天网关目前只接受 text 内容块：可以压缩或换一张图再试；'
          + '也可以给插件设置 `images: "drop"`，让图片退化成文字占位，至少这一轮能继续。',
        type: 'invalid_request_error',
      },
    })
  }

  if (status !== 401 && status !== 403) return response

  let text = ''
  try {
    text = await response.clone().text()
  } catch {
    return response
  }
  const banned = /40109|is banned|封禁|被封/i.test(text)
  const suspicious = /40105|疑似攻击/i.test(text)
  if (!banned && !suspicious) return response

  // Response 的 headers 是不可变的（fetch 回来的），要加 magpie 自己的头
  // 必须重建一个 Response。正文仍然原样（这里是错误体，很小）。
  const headers = new Headers(response.headers)
  // 两个都不是登录失效：保留登录态，让 magpie 不要把账号标成「需要重新登录」。
  headers.set('x-magpie-sign-in', 'kept')
  const body = status === 204 || status === 205 ? null : text
  return new Response(body, { status, statusText: response.statusText, headers })
}

/**
 * 上游「内容块类型不被接受」的那类 400。
 *
 * 不能只看状态码，也不能只看 `1210`：`1210` 也用于思考档位之类的参数错误
 * （见 `lib/effort.mjs`），拿它当「图片被拒」会把会话错误地降级成纯文本。
 * 这里要求正文里出现内容块相关字样，才认为值得去图重试。
 * 只读 `clone()`，不消耗原始响应。
 */
const CONTENT_PART_REJECTION = /messages?\.content\.type|content[- ]?type|内容类型|multimodal|image_url|input_image|video_url/i

async function isContentTypeRejection(response) {
  if (Number(response?.status ?? 0) !== 400) return false
  let text = ''
  try {
    text = await response.clone().text()
  } catch {
    return false
  }
  return CONTENT_PART_REJECTION.test(text)
}

/** 插件自己造的错误响应（统一 shape，host 会读 `error.message`） */
function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

export const _internal = {
  buildModels,
  MODELS,
  TELEAI_BASE_URL,
  TELEAI_ORIGIN,
  explainFailure,
  buildScopeOptions,
  modelOfBody,
  keyForScope,
  scopeOf,
  visionOf,
}
