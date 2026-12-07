/**
 * 「浏览器登录」：给某个账号单独建一个会话，让它能自己续期。
 *
 * ## 为什么需要它
 *
 * TeleAgent 的续期端点绑**活动会话**。桌面端一次只能登录一个账号，切走时会把
 * 旧账号 `logout`（服务端吊销会话），于是被切走的账号无法续期（`40115 session not found`）。
 * 但会话不只有桌面端能建：在浏览器里登录一次，也会得到一个属于该账号的会话，
 * 之后插件拿着它就能续期。
 *
 * ## 做法（与社区 `goodtome/magpie-teleagent-login` 一致）
 *
 *   1. 用一个**临时 profile** 起 Chromium（Edge/Chrome），`--remote-debugging-port=0`；
 *   2. 从 stderr 的 `DevTools listening on ws://…` 拿到 CDP 地址；
 *   3. 每 1.5 秒 `Storage.getCookies`，找 `teleai.com.cn` 域下的 `operationToken`；
 *   4. 用户在那个窗口里登录完成后，把 token 交回去，然后关浏览器、删临时 profile。
 *
 * 临时 profile 不碰用户平时的浏览器（没有他们的登录态，也不会污染）。
 * 插件**不接触密码**：登录完全由用户在那个窗口里完成。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'

/** 登录页（桌面端也是跳到这里再转 SSO） */
export const LOGIN_URL = 'https://agent.teleai.com.cn/meter/teleagent-login/login'
/** 目标的会话 cookie 名（`operationToken` 的值就是登录 JWT 本身） */
export const TOKEN_COOKIE = 'operationToken'
export const OPER_COOKIE = 'operToken'

/**
 * 找一个可用的 Chromium 内核浏览器。
 * @param {{ platform?: string, env?: Record<string,string>, exists?: (p:string)=>boolean }} [options]
 * @returns {string|undefined}
 */
export function findChromium({ platform = process.platform, env = process.env, exists = fs.existsSync } = {}) {
  const candidates = []
  if (platform === 'win32') {
    const programFiles = env.ProgramFiles ?? 'C:\\Program Files'
    const programFilesX86 = env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)'
    const localAppData = env.LOCALAPPDATA ?? ''
    candidates.push(
      path.win32.join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.win32.join(programFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.win32.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.win32.join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.win32.join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.win32.join(programFiles, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
    )
  } else if (platform === 'darwin') {
    candidates.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    )
  } else {
    candidates.push('/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge')
  }
  for (const candidate of candidates) {
    try { if (exists(candidate)) return candidate } catch { /* 继续 */ }
  }
  return undefined
}

/** 从 `DevTools listening on ws://…` 里取 CDP websocket 地址 */
export function debugSocketFrom(line) {
  const match = /DevTools listening on (ws:\/\/\S+)/.exec(String(line ?? ''))
  return match ? match[1].trim() : ''
}

/** 在 cookie 列表里找目标会话 cookie（域必须是 teleai.com.cn） */
export function pickSessionCookies(cookies) {
  const out = {}
  for (const cookie of Array.isArray(cookies) ? cookies : []) {
    const name = String(cookie?.name ?? '')
    if (name !== TOKEN_COOKIE && name !== OPER_COOKIE) continue
    const domain = String(cookie?.domain ?? '')
    if (!(domain === 'teleai.com.cn' || domain.endsWith('.teleai.com.cn'))) continue
    const value = String(cookie?.value ?? '')
    if (value) out[name] = value
  }
  return out[TOKEN_COOKIE] ? out : null
}

/** 极简 CDP 客户端：一个 websocket、按 id 收发 */
function cdpClient(wsUrl) {
  const socket = new WebSocket(wsUrl)
  let nextId = 1
  const pending = new Map()
  const ready = new Promise((resolve, reject) => {
    socket.addEventListener('open', () => resolve(), { once: true })
    socket.addEventListener('error', () => reject(new Error('CDP 连接失败')), { once: true })
  })
  socket.addEventListener('message', (event) => {
    let msg
    try { msg = JSON.parse(event.data) } catch { return }
    const waiter = pending.get(msg.id)
    if (!waiter) return
    pending.delete(msg.id)
    if (msg.error) waiter.reject(new Error(msg.error.message ?? 'CDP 调用失败'))
    else waiter.resolve(msg.result)
  })
  return {
    ready,
    send(method, params = {}) {
      const id = nextId++
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject })
        socket.send(JSON.stringify({ id, method, params }))
        setTimeout(() => {
          if (pending.delete(id)) reject(new Error(`CDP ${method} 超时`))
        }, 10000).unref?.()
      })
    },
    close() {
      try { socket.close() } catch { /* 已关 */ }
    },
  }
}

/**
 * 打开登录窗口并等待用户登录完成。
 *
 * @param {{ exePath?: string, timeoutMs?: number, pollMs?: number,
 *           onProgress?: (note: string) => void, signal?: AbortSignal,
 *           spawnImpl?: typeof spawn, fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<{ token: string, cookies: Record<string,string>, browser: string, profileDir: string }>}
 */
export async function startBrowserLogin({
  exePath,
  timeoutMs = 5 * 60 * 1000,
  pollMs = 1500,
  onProgress = () => {},
  signal,
  spawnImpl = spawn,
} = {}) {
  const exe = exePath ?? findChromium()
  if (!exe) {
    throw Object.assign(new Error('未找到 Chrome / Edge 浏览器；可以改用「手动粘贴 token」'), { code: 'browser_missing' })
  }

  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teleagent-login-'))
  let child
  let cdp
  const cleanup = () => {
    try { cdp?.close() } catch { /* 忽略 */ }
    try { child?.kill() } catch { /* 已退 */ }
    try { fs.rmSync(profileDir, { recursive: true, force: true }) } catch { /* 占用中就算了 */ }
  }

  try {
    child = spawnImpl(exe, [
      `--user-data-dir=${profileDir}`,
      '--remote-debugging-port=0',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-features=Translate',
      '--window-size=520,760',
      LOGIN_URL,
    ], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: false })

    // CDP 地址写在 stderr 的 "DevTools listening on ws://…"
    const wsUrl = await new Promise((resolve, reject) => {
      let buffer = ''
      const timer = setTimeout(() => reject(new Error('浏览器没有打开调试端口（可能被安全软件拦截）')), 30000)
      const onData = (chunk) => {
        buffer += String(chunk)
        const found = debugSocketFrom(buffer)
        if (found) { clearTimeout(timer); resolve(found) }
      }
      child.stderr?.on('data', onData)
      child.on('exit', () => { clearTimeout(timer); reject(new Error('浏览器提前退出了')) })
    })

    onProgress('浏览器已打开，请在那个窗口里完成登录')
    cdp = cdpClient(wsUrl)
    await cdp.ready

    const deadline = Date.now() + timeoutMs
    for (;;) {
      if (signal?.aborted) throw new Error('登录已取消')
      if (Date.now() > deadline) throw new Error('等待登录超时')

      let cookies = []
      try {
        const result = await cdp.send('Storage.getCookies')
        cookies = result?.cookies ?? []
      } catch { /* 页面还没就绪，下一轮再试 */ }

      const picked = pickSessionCookies(cookies)
      if (picked) {
        onProgress('已拿到登录凭据')
        return { token: picked[TOKEN_COOKIE], cookies: picked, browser: path.basename(exe), profileDir }
      }
      await new Promise((r) => setTimeout(r, pollMs))
    }
  } finally {
    cleanup()
  }
}