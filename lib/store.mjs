/**
 * 账号凭据缓存（给「切号 / 客户端退出后仍能签到」用）。
 *
 * ## 为什么需要它
 *
 * TeleAgent 桌面端**只保留当前账号**的凭据：切换账号（或退出登录）时，
 * 旧账号的 `users/<scope>/app-auth/token.json` 会被删掉，它自己的
 * `Partitions/owner%3A<scope>/Network/Cookies` 里的 `operationToken` 也会被清空。
 * 而插件的 `auth.usage` / `auth.checkin` 是按账号跑的，magpie 里保存的旧账号
 * 于是变成「永远读不到凭据」——这正是
 * 「只能签到现在客户端登陆的账号」的原因。
 *
 * 桌面端在**登录着的时候**会把凭据写出来，所以只要在那一刻把它留一份，
 * 之后即使账号被切走也能继续签到（cookie 是 7 天有效的持久 cookie）。
 *
 * ## 不新增明文秘密
 *
 * 缓存的是**桌面端自己写出来的密文**，不是解出来的明文：
 *
 *   - JWT：整份 `token.json` 信封（Windows = DPAPI + AES-GCM，macOS = safeStorage），
 *     与客户端磁盘上那份逐字节相同；
 *   - cookie：`Cookies` 表里的 `encrypted_value` 原始密文 + host_key + 过期时间，
 *     （macOS 上 Chromium 本来就把值存明文，这里也就只能存明文，等同其原文件）。
 *
 * 解密仍然走 `credential.mjs` / `portal.mjs` 里现成的路径，本模块不碰明文。
 *
 * ## 位置与权限
 *
 * `~/.config/magpie/teleagent-credentials.json`（macOS：`~/Library/Application Support/magpie/`），
 * 可用 `TELEAGENT_CACHE` 覆盖。原子写入，Unix 下 0600。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const CACHE_FILE = 'teleagent-credentials.json'

/**
 * 缓存目录。
 *
 * 默认放在**数据根目录旁边**：`<data 的父目录>/magpie/teleagent`
 * （Windows/macOS 都是 `~/.local/share/magpie/teleagent`），
 * 这样 `TELEAGENT_DATA`（自定义数据目录、以及测试夹具）会自动一起搬走，
 * 不会把测试写进真实用户的 magpie 配置。
 *
 * 可用 `TELEAGENT_CACHE` 直接指定目录。
 *
 * @param {string} [home]
 * @returns {string}
 */
export function cacheDir(home = os.homedir()) {
  const override = process.env.TELEAGENT_CACHE
  if (typeof override === 'string' && override.trim() !== '') return override.trim()
  const dataEnv = process.env.TELEAGENT_DATA
  const dataRoot = typeof dataEnv === 'string' && dataEnv.trim() !== ''
    ? dataEnv.trim()
    : path.join(home, '.local', 'share', 'TeleAgent')
  return path.join(path.dirname(dataRoot), 'magpie', 'teleagent')
}

/** @returns {string} 缓存文件路径 */
export function cachePath(home = os.homedir()) {
  return path.join(cacheDir(home), CACHE_FILE)
}

function emptyStore() {
  return { version: 1, accounts: {} }
}

function readStore(home, platform) {
  try {
    const raw = fs.readFileSync(cachePath(home, platform), 'utf8')
    const json = JSON.parse(raw)
    if (!json || typeof json !== 'object' || !json.accounts || typeof json.accounts !== 'object') return emptyStore()
    return json
  } catch {
    return emptyStore()
  }
}

/** 原子写：先写同目录临时文件，再 rename，避免并发读到半个文件。 */
function writeStore(store, home, platform) {
  const dir = cacheDir(home, platform)
  const file = cachePath(home, platform)
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(tmp, JSON.stringify(store, null, 1), { mode: 0o600 })
  try { fs.renameSync(tmp, file) } catch {
    // Windows 上 rename 覆盖偶尔被占用：退回直接写
    fs.writeFileSync(file, JSON.stringify(store, null, 1), { mode: 0o600 })
    try { fs.rmSync(tmp, { force: true }) } catch { /* 忽略 */ }
  }
  try { fs.chmodSync(file, 0o600) } catch { /* Windows 上无所谓 */ }
}

/**
 * 读某个账号缓存里的 JWT 信封。
 *
 * @param {string} scope
 * @param {{home?: string, platform?: string}} [options]
 * @returns {{envelope: object, savedAt: string, accountName?: string}|null}
 */
export function getCachedToken(scope, { home = os.homedir(), platform = process.platform } = {}) {
  if (typeof scope !== 'string' || scope === '') return null
  const entry = readStore(home, platform).accounts[scope]
  const envelope = entry?.token?.envelope
  if (!envelope || typeof envelope.encryptedToken !== 'string' || envelope.encryptedToken === '') return null
  return { envelope, savedAt: entry.token.savedAt ?? '', accountName: entry.accountName }
}

/**
 * 记下某个账号的 JWT 信封（客户端原样密文）。
 *
 * 内容没变就不写盘（loader 每个请求都会走到这里）。注意比分的是**整条记录**
 * （含 accountName/claims），不能只比密文——否则同名账号换了显示名就更新不进去。
 */
export function putToken(scope, envelope, claims, { home = os.homedir(), platform = process.platform } = {}) {
  if (typeof scope !== 'string' || scope === '' || !envelope?.encryptedToken) return
  const store = readStore(home, platform)
  const previous = store.accounts[scope] ?? {}
  const next = {
    ...previous,
    accountName: claims?.accountName ?? previous.accountName,
    userId: claims?.userId ?? previous.userId,
    token: {
      envelope,
      savedAt: previous.token?.envelope?.encryptedToken === envelope.encryptedToken
        ? (previous.token?.savedAt ?? new Date().toISOString())
        : new Date().toISOString(),
      claims: claims ? { exp: claims.exp, accountName: claims.accountName, tenant: claims.tenant } : undefined,
    },
  }
  if (JSON.stringify(previous) === JSON.stringify(next)) return
  store.accounts[scope] = next
  writeStore(store, home, platform)
}

/**
 * 读某个账号缓存里的 portal cookie 行。
 *
 * 过期的行会被丢掉（Chromium 的 `expires_utc` 是「1601 年起的微秒」）。
 *
 * @returns {{rows: object[], expiresAt: number|null, savedAt: string}|null}
 */
export function getCachedCookies(scope, { home = os.homedir(), platform = process.platform, now = Date.now() } = {}) {
  if (typeof scope !== 'string' || scope === '') return null
  const entry = readStore(home, platform).accounts[scope]
  const rows = entry?.cookies?.rows
  if (!Array.isArray(rows) || rows.length === 0) return null
  const alive = rows.filter((row) => {
    const expiresAt = chromiumExpiry(row?.expires_text)
    return expiresAt === null || expiresAt > now
  })
  if (alive.length === 0) return null
  return { rows: alive, expiresAt: entry.cookies.expiresAt ?? null, savedAt: entry.cookies.savedAt ?? '' }
}

/** 记下某个账号的 cookie 行（原始密文 + 过期时间）。 */
export function putCookies(scope, rows, { home = os.homedir(), platform = process.platform } = {}) {
  if (typeof scope !== 'string' || scope === '' || !Array.isArray(rows) || rows.length === 0) return
  const store = readStore(home, platform)
  const existing = store.accounts[scope]?.cookies?.rows
  // 内容没变就别写盘
  if (existing && JSON.stringify(existing) === JSON.stringify(rows)) return
  const expires = rows
    .map((row) => chromiumExpiry(row?.expires_text))
    .filter((v) => typeof v === 'number')
  store.accounts[scope] = {
    ...store.accounts[scope],
    cookies: {
      rows,
      expiresAt: expires.length > 0 ? Math.min(...expires) : null,
      savedAt: new Date().toISOString(),
    },
  }
  writeStore(store, home, platform)
}

/**
 * Chromium `expires_utc`（1601-01-01 起的微秒，字符串形式）→ Unix 毫秒。
 * 0 / 空 / 非法值一律当「会话 cookie」，返回 null。
 */
export function chromiumExpiry(expiresText) {
  if (expiresText === undefined || expiresText === null) return null
  const micros = Number(String(expiresText).trim())
  if (!Number.isFinite(micros) || micros <= 0) return null
  return Math.round(micros / 1000) - 11644473600000
}

/** 缓存里有哪些账号（供诊断/工具展示，不含任何凭据） */
export function cacheSummary({ home = os.homedir(), platform = process.platform } = {}) {
  const store = readStore(home, platform)
  return Object.entries(store.accounts).map(([scope, entry]) => ({
    scope,
    accountName: entry?.accountName ?? null,
    hasToken: Boolean(entry?.token?.envelope?.encryptedToken),
    tokenSavedAt: entry?.token?.savedAt ?? null,
    hasCookies: Array.isArray(entry?.cookies?.rows) && entry.cookies.rows.length > 0,
    cookieSavedAt: entry?.cookies?.savedAt ?? null,
    cookieExpiresAt: entry?.cookies?.expiresAt ?? null,
  }))
}

/** 清掉某个账号的缓存（重新登录后强制刷新时用） */
export function forgetAccount(scope, { home = os.homedir(), platform = process.platform } = {}) {
  const store = readStore(home, platform)
  if (!store.accounts[scope]) return false
  delete store.accounts[scope]
  writeStore(store, home, platform)
  return true
}
