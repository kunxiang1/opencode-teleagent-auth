/**
 * TeleAgent 的 token 续期（`POST /superCowork/sapi/cowork/auth/token-refresh`）。
 *
 * ## 协议（2026-12-07 实测 + 两份社区实现对照）
 *
 *   - 这个端点**不走**聊天的两步 HMAC 签名：只带一组设备头；
 *   - body 是**空字符串**（不是 `{}`）；
 *   - 返回 `data.{accessToken, expiresIn}`，`expiresIn` 实测 604799（7 天）。
 *
 * 请求头照社区实现（`baijiu666/magpie-TeleAgent` 的 `refreshAccessToken`）：
 * `X-Token` / `X-Timestamp` / `X-Nonce` / `X-App-Version` / `X-OS-Type` /
 * `X-SuperAgent-Device-Id`。
 *
 * ## 错误语义（重要）
 *
 * `40112`–`40116` 是**终止态**：服务端已经没有这个账号的会话了。实测把账号
 * 切走一段时间后再续，返回 `401 {"code":40115,"message":"session not found"}`。
 * 这种情况不要重试、也不要把它当成「token 坏了」——旧 token 在过期前仍然好用，
 * 由调用方决定保留。
 */

export const REFRESH_PATH = '/cowork/auth/token-refresh'

import { TELEAI_ORIGIN, TELEAI_API_PREFIX } from './models.mjs'

/** 服务端明确表示「这个会话没了」的业务码：重试没有意义 */
export const TERMINAL_REFRESH_CODES = new Set([40112, 40113, 40114, 40115, 40116])

export class RefreshError extends Error {
  constructor(message, { code = 0, status = 0, terminal = false } = {}) {
    super(message)
    this.name = 'RefreshError'
    this.code = code
    this.status = status
    this.terminal = terminal
  }
}

/**
 * @param {{ token: string, deviceId?: string, installId?: string, appVersion?: string,
 *           origin?: string, prefix?: string, fetchImpl?: typeof fetch, timeoutMs?: number }} options
 * @returns {Promise<{access: string, expiresIn: number, absoluteExpiresAt: string|null}>}
 */
export async function refreshAccessToken({
  token,
  deviceId = '',
  installId = '',
  appVersion = '',
  origin = TELEAI_ORIGIN,
  prefix = TELEAI_API_PREFIX,
  fetchImpl = globalThis.fetch,
  timeoutMs = 10000,
}) {
  const value = typeof token === 'string' ? token.trim() : ''
  if (value === '') throw new RefreshError('没有可续期的 token', { terminal: true })
  if (typeof fetchImpl !== 'function') throw new RefreshError('当前环境没有可用的 fetch')

  const headers = {
    'Content-Type': 'application/json',
    'X-Token': value,
    'X-Timestamp': String(Math.floor(Date.now() / 1000)),
    'X-Nonce': crypto.randomUUID(),
    'X-App-Version': appVersion || '',
    'X-OS-Type': process.platform,
    'User-Agent': 'Mozilla/5.0 TeleAgent',
  }
  // installId 是聊天签名用的；续期端点社区实现只带 deviceId，这里有余量也带上
  if (deviceId) headers['X-SuperAgent-Device-Id'] = deviceId
  if (installId) headers['X-SuperAgent-Install-Id'] = installId

  const url = `${origin}${prefix}${REFRESH_PATH}`
  let response
  try {
    response = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: '',
      signal: typeof globalThis.AbortSignal?.timeout === 'function'
        ? globalThis.AbortSignal.timeout(timeoutMs)
        : undefined,
    })
  } catch (error) {
    throw new RefreshError(`续期请求失败：${String(error?.message ?? error)}`)
  }

  const text = typeof response?.text === 'function' ? await response.text() : ''
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* 非 JSON */ }

  const code = Number(json?.code ?? json?.responseCode ?? 0)
  const message = String(json?.message ?? json?.msg ?? text ?? '').slice(0, 200) || '续期失败'

  if (TERMINAL_REFRESH_CODES.has(code) || Number(response?.status) === 401) {
    throw new RefreshError(message, { code, status: Number(response?.status ?? 0), terminal: true })
  }
  if (Number(response?.status) === 404 || Number(response?.status) === 405) {
    throw new RefreshError(`续期端点不存在（HTTP ${response.status}）`, {
      code, status: Number(response.status), terminal: true,
    })
  }
  if (response?.ok === false) {
    throw new RefreshError(message, { code, status: Number(response?.status ?? 0) })
  }

  const data = json?.data && typeof json.data === 'object' ? json.data : json ?? {}
  const access = String(data?.accessToken ?? data?.access_token ?? data?.token ?? '').trim()
  const expiresIn = Number(data?.expiresIn ?? data?.expires_in ?? json?.expiresIn ?? json?.expires_in)
  if (!access || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new RefreshError('续期响应缺少 accessToken/expiresIn', { code, status: Number(response?.status ?? 0) })
  }
  return {
    access,
    expiresIn,
    absoluteExpiresAt: typeof data?.absoluteExpiresAt === 'string' ? data.absoluteExpiresAt : null,
  }
}