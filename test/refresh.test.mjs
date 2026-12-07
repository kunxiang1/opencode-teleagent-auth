/**
 * token 续期客户端的单元测试：请求形状、成功解析、终止态语义。
 * 全部用注入的 fetch，不发真实请求。
 */
import { describe, it, expect } from 'bun:test'
import { refreshAccessToken, RefreshError, REFRESH_PATH, TERMINAL_REFRESH_CODES } from '../lib/refresh.mjs'

function capture(response) {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url, init })
    return response
  }
  return { calls, fetchImpl }
}

const ok = (body, status = 200) => new Response(JSON.stringify(body), { status })

describe('refreshAccessToken', () => {
  it('按桌面端的形状发请求：空 body、不签名、只带设备头', async () => {
    const { calls, fetchImpl } = capture(ok({ code: 200, data: { accessToken: 'new-token', expiresIn: 604799 } }))
    const r = await refreshAccessToken({
      token: 'old-token', deviceId: 'dev123', installId: 'inst-uuid', appVersion: '3.1.1', fetchImpl,
    })
    expect(r.access).toBe('new-token')
    expect(r.expiresIn).toBe(604799)

    const { url, init } = calls[0]
    expect(url).toEndWith(REFRESH_PATH)
    expect(init.method).toBe('POST')
    expect(init.body).toBe('') // 桌面端是空字符串，不是 {}
    const h = new Headers(init.headers)
    expect(h.get('X-Token')).toBe('old-token')
    expect(h.get('X-SuperAgent-Device-Id')).toBe('dev123')
    expect(h.get('X-App-Version')).toBe('3.1.1')
    expect(h.get('X-Nonce')).toBeTruthy()
    expect(h.get('X-Timestamp')).toBeTruthy()
    // 续期端点不签名
    expect(h.get('X-Superagent-Signature')).toBeNull()
  })

  it('40115 session not found 是终止态（切号后会话已不在）', async () => {
    const { fetchImpl } = capture(new Response(JSON.stringify({ code: 40115, message: 'session not found' }), { status: 401 }))
    const err = await refreshAccessToken({ token: 't', fetchImpl }).catch((e) => e)
    expect(err).toBeInstanceOf(RefreshError)
    expect(err.terminal).toBe(true)
    expect(err.code).toBe(40115)
  })

  it('终止码集合覆盖桌面端的会话失效码', () => {
    for (const code of [40112, 40113, 40114, 40115, 40116]) expect(TERMINAL_REFRESH_CODES.has(code)).toBe(true)
    expect(TERMINAL_REFRESH_CODES.has(50005)).toBe(false)
  })

  it('404/405 当作终止（老服务端没有这个端点）', async () => {
    const { fetchImpl } = capture(new Response('not found', { status: 404 }))
    const err = await refreshAccessToken({ token: 't', fetchImpl }).catch((e) => e)
    expect(err.terminal).toBe(true)
  })

  it('5xx 不终止：可以稍后重试', async () => {
    const { fetchImpl } = capture(new Response('{"message":"busy"}', { status: 503 }))
    const err = await refreshAccessToken({ token: 't', fetchImpl }).catch((e) => e)
    expect(err.terminal).toBe(false)
  })

  it('响应缺 accessToken/expiresIn 时报错，不返回半截凭据', async () => {
    const { fetchImpl } = capture(ok({ code: 200, data: { accessToken: 'x' } }))
    const err = await refreshAccessToken({ token: 't', fetchImpl }).catch((e) => e)
    expect(err).toBeInstanceOf(RefreshError)
    expect(err.message).toContain('accessToken/expiresIn')
  })

  it('没有 token 时不发请求', async () => {
    const { calls, fetchImpl } = capture(ok({}))
    const err = await refreshAccessToken({ token: '', fetchImpl }).catch((e) => e)
    expect(err.terminal).toBe(true)
    expect(calls.length).toBe(0)
  })
})