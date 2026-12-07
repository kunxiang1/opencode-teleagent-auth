/**
 * 浏览器登录的纯函数测试：找浏览器、解析调试地址、筛会话 cookie。
 * 不起真实浏览器。
 */
import { describe, it, expect } from 'bun:test'
import { findChromium, debugSocketFrom, pickSessionCookies, TOKEN_COOKIE, OPER_COOKIE } from '../lib/browser-login.mjs'

describe('findChromium', () => {
  it('Windows 上按顺序找 Chrome / Edge / Brave', () => {
    const seen = []
    const exists = (p) => { seen.push(p); return p.includes('msedge.exe') }
    const found = findChromium({
      platform: 'win32',
      env: { ProgramFiles: 'C:\\PF', 'ProgramFiles(x86)': 'C:\\PF86', LOCALAPPDATA: 'C:\\LAD' },
      exists,
    })
    expect(found).toContain('msedge.exe')
    expect(seen[0]).toContain('chrome.exe')
  })

  it('什么都没装时返回 undefined（调用方给出手动粘贴的兜底）', () => {
    expect(findChromium({ platform: 'win32', env: {}, exists: () => false })).toBeUndefined()
  })
})

describe('debugSocketFrom', () => {
  it('从 DevTools 行里取出 ws 地址', () => {
    const line = 'DevTools listening on ws://127.0.0.1:52031/devtools/browser/abc-def'
    expect(debugSocketFrom(line)).toBe('ws://127.0.0.1:52031/devtools/browser/abc-def')
  })

  it('没有这一行时返回空串', () => {
    expect(debugSocketFrom('something else')).toBe('')
  })
})

describe('pickSessionCookies', () => {
  const cookie = (name, value, domain = '.teleai.com.cn') => ({ name, value, domain })

  it('取 teleai 域下的 operationToken / operToken', () => {
    const picked = pickSessionCookies([
      cookie(TOKEN_COOKIE, 'jwt-token'),
      cookie(OPER_COOKIE, 'oper-token'),
      cookie('cna', 'x', 'umini.shujupie.com'),
    ])
    expect(picked).toEqual({ [TOKEN_COOKIE]: 'jwt-token', [OPER_COOKIE]: 'oper-token' })
  })

  it('别的域名上的同名 cookie 不认（防止串号）', () => {
    expect(pickSessionCookies([cookie(TOKEN_COOKIE, 'jwt', 'evil.example.com')])).toBeNull()
  })

  it('只有 operToken 不算登录完成', () => {
    expect(pickSessionCookies([cookie(OPER_COOKIE, 'oper')])).toBeNull()
  })

  it('空值不算', () => {
    expect(pickSessionCookies([cookie(TOKEN_COOKIE, '')])).toBeNull()
  })
})