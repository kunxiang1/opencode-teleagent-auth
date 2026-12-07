/**
 * 3.x 兼容补丁的回归测试：
 *   - 模型表来自桌面端目录（新增模型、下架模型、limits、倍率）
 *   - 读不到客户端文件时回退内置表
 *   - cookie 读不到时用登录 JWT 当 portal 凭据
 *   - ownerDir 与 cookie 分区名不一致时的分区候选
 */
import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  loadModelTable,
  readClientModelTable,
  stripJsonComments,
  MODELS,
} from '../lib/models.mjs'
import { portalAuthFromToken, partitionScopes, userIdFromOwner, readPortalAuth } from '../lib/portal.mjs'
import {
  cachePath,
  chromiumExpiry,
  getCachedCookies,
  getCachedToken,
  putCookies,
  putToken,
} from '../lib/store.mjs'

const SCOPE = 'v1_public_4242'

let home
let savedEnv

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'teleagent-compat-'))
  savedEnv = {
    TELEAGENT_CACHE: process.env.TELEAGENT_CACHE,
    TELEAGENT_DATA: process.env.TELEAGENT_DATA,
  }
  // 缓存默认落在真实用户目录，测试必须隔离
  process.env.TELEAGENT_CACHE = path.join(home, 'cache')
  process.env.TELEAGENT_DATA = path.join(home, '.local', 'share', 'TeleAgent')
})

afterEach(() => {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  fs.rmSync(home, { recursive: true, force: true })
})

function write(relative, content) {
  const file = path.join(home, relative)
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, content)
}

const CATALOG = {
  state: {
    catalog: {
      groups: [
        {
          key: 'preset',
          title: '预置模型',
          models: [
            { modelID: 'chat-pro', displayName: '智能', creditMultiplier: '0.6', limits: { context: 400000, output: 65536 }, isDefault: true },
            { modelID: 'chat-flash', displayName: '极速', creditMultiplier: '0.2', limits: { context: 400000, output: 65536 } },
          ],
        },
        {
          key: 'frontier',
          title: '尝鲜',
          models: [
            { modelID: 'xing4.1-preview', displayName: 'Xing4.1-Preview', limits: { context: 1024000, input: 896000, output: 128000 } },
            { modelID: 'kimi-k3.1-pro-a', displayName: 'Kimi K3.1 Pro', creditMultiplier: '4.3', limits: { context: 200000, output: 65536 } },
          ],
        },
      ],
    },
  },
}

function writeJsoncDeclaration(extra = {}) {
  const models = {
    'chat-pro': { id: 'chat-pro', name: '智能', limit: { context: 1000000, input: 1000000, output: 65536 } },
    'chat-flash': { id: 'chat-flash', name: '极速', limit: { context: 1000000, input: 1000000, output: 65536 } },
    'xing4.1-preview': { id: 'xing4.1-preview', limit: { context: 1024000, input: 896000, output: 128000 } },
    'kimi-k3.1-pro-a': { id: 'kimi-k3.1-pro-a', limit: { context: 200000, output: 65536 } },
    'tele-safety-answer': { id: 'tele-safety-answer', limit: { context: 100000, output: 16384 } },
    ...extra,
  }
  write(`.config/TeleAgent/users/${SCOPE}/TeleAgent.jsonc`, `{
    // 桌面端会写行注释
    "provider": {
      "NewApi": {
        "models": ${JSON.stringify(models, null, 2)}
      }
    }
  }`)
}

describe('客户端模型表', () => {
  it('目录优先：顺序、显示名、倍率、limits 都按客户端来', () => {
    write(`.local/share/TeleAgent/users/${SCOPE}/model-catalog.json`, JSON.stringify(CATALOG))
    write(`.local/share/TeleAgent/users/${SCOPE}/app-auth/token.json`, '{}')
    write('.local/share/TeleAgent/current-owner.json', JSON.stringify({ ownerDir: SCOPE, userId: '4242' }))
    writeJsoncDeclaration()

    const table = readClientModelTable({ home })
    expect(table.map((m) => m.id)).toEqual(['chat-pro', 'chat-flash', 'xing4.1-preview', 'kimi-k3.1-pro-a'])
    const pro = table[0]
    expect(pro.name).toBe('智能')
    expect(pro.rate).toBe('x0.6')
    // limits 以账号配置声明为准（客户端运行时用的那份）
    expect(pro.contextWindow).toBe(1000000)
    expect(pro.maxTokens).toBe(65536)
    const xing = table.find((m) => m.id === 'xing4.1-preview')
    expect(xing.rate).toBeUndefined() // 限时免费，没有倍率
    expect(xing.inputWindow).toBe(896000)
    expect(xing.maxTokens).toBe(128000)
    // 内部模型不外露
    expect(table.some((m) => m.id === 'tele-safety-answer')).toBe(false)
  })

  it('目录里没声明在账号配置里的模型不露出（调不了）', () => {
    write(`.local/share/TeleAgent/users/${SCOPE}/app-auth/token.json`, '{}')
    write('.local/share/TeleAgent/current-owner.json', JSON.stringify({ ownerDir: SCOPE }))
    const catalog = structuredClone(CATALOG)
    catalog.state.catalog.groups[1].models.push({ modelID: 'ghost-model', displayName: 'Ghost' })
    write(`.local/share/TeleAgent/users/${SCOPE}/model-catalog.json`, JSON.stringify(catalog))
    writeJsoncDeclaration()
    expect(readClientModelTable({ home }).some((m) => m.id === 'ghost-model')).toBe(false)
  })

  it('没有目录时用账号配置的声明', () => {
    write(`.local/share/TeleAgent/users/${SCOPE}/app-auth/token.json`, '{}')
    write('.local/share/TeleAgent/current-owner.json', JSON.stringify({ ownerDir: SCOPE }))
    writeJsoncDeclaration({ 'chat-lite': { id: 'chat-lite', name: '轻量', limit: { context: 100000, output: 16384 } } })
    const table = readClientModelTable({ home })
    expect(table.map((m) => m.id)).toContain('chat-lite')
    expect(table.some((m) => m.id === 'tele-safety-answer')).toBe(false)
  })

  it('什么都没有时回退内置表', () => {
    const table = loadModelTable({ home })
    expect(table.source).toBe('builtin')
    expect(table.models).toEqual(MODELS)
  })

  it('stripJsonComments 不破坏字符串里的 //', () => {
    const text = '{"url":"https://a//b","n":1,/* c */"m":[1,2,],}'
    expect(JSON.parse(stripJsonComments(text))).toEqual({ url: 'https://a//b', n: 1, m: [1, 2] })
  })
})

describe('portal 凭据回退', () => {
  it('登录 JWT 可以当 X-Token 用', () => {
    expect(portalAuthFromToken('42', 'tenant:jwt.value.sig')).toEqual({
      userId: '42',
      operationToken: 'tenant:jwt.value.sig',
      operToken: '',
      source: 'login-jwt',
    })
  })

  it('缺 userId 或 token 时返回 null（不造半截凭据）', () => {
    expect(portalAuthFromToken('', 'jwt')).toBeNull()
    expect(portalAuthFromToken('42', '')).toBeNull()
    expect(portalAuthFromToken('abc', 'jwt')).toBeNull()
  })
})

describe('cookie 分区名', () => {
  it('ownerDir 不透明时补上 v1_public_<userId> 分区', () => {
    write('.local/share/TeleAgent/current-owner.json', JSON.stringify({ ownerDir: 'm5_tpndtr_opaque', userId: '777' }))
    const scopes = partitionScopes(home, 'm5_tpndtr_opaque')
    expect(scopes).toEqual(['m5_tpndtr_opaque', 'v1_public_777'])
    expect(userIdFromOwner(path.join(home, '.local', 'share', 'TeleAgent'))).toBe('777')
  })

  it('正常 scope 不重复追加', () => {
    expect(partitionScopes(home, 'v1_public_777')).toEqual(['v1_public_777'])
  })
})

describe('凭据缓存', () => {
  const envelope = { version: 1, encryptedToken: 'djEwZml4dHVyZQ==', encrypted: true, scheme: 'safe_storage' }

  it('JWT 信封往返，并且不落明文（存的是客户端原样密文）', () => {
    putToken(SCOPE, envelope, { accountName: 'user_x', exp: 4102444800 })
    const cached = getCachedToken(SCOPE)
    expect(cached.envelope).toEqual(envelope)
    expect(cached.accountName).toBe('user_x')
    const raw = fs.readFileSync(cachePath(home), 'utf8')
    expect(raw).not.toContain('fixture-jwt') // 没有明文 token
    expect(raw).toContain('djEwZml4dHVyZQ==')
  })

  it('账号之间互不串（切号后各读各的）', () => {
    putToken(SCOPE, envelope, { accountName: 'a' })
    putToken('v1_public_9999', { ...envelope, encryptedToken: 'djEwb3RoZXI=' }, { accountName: 'b' })
    expect(getCachedToken(SCOPE).accountName).toBe('a')
    expect(getCachedToken('v1_public_9999').accountName).toBe('b')
    expect(getCachedToken('v1_public_0')).toBeNull()
  })

  it('cookie 行往返；过期行被丢掉', () => {
    const future = String((BigInt(Date.now() + 3600_000) + 11644473600000n) * 1000n)
    const past = String((BigInt(Date.now() - 3600_000) + 11644473600000n) * 1000n)
    putCookies(SCOPE, [{ name: 'operationToken', host_key: '.teleai.com.cn', value: 'tok', encrypted_hex: '', schema_version: 24, expires_text: future }])
    expect(getCachedCookies(SCOPE).rows.length).toBe(1)

    putCookies(SCOPE, [{ name: 'operationToken', host_key: '.teleai.com.cn', value: 'tok', encrypted_hex: '', schema_version: 24, expires_text: past }])
    expect(getCachedCookies(SCOPE)).toBeNull()
  })

  it('没有 cookie 库时 readPortalAuth 用缓存（source=cache）', () => {
    // 只剩 current-owner.json：token.json 与 Partitions 都被「切号」清掉了
    write(`.local/share/TeleAgent/current-owner.json`, JSON.stringify({ ownerDir: SCOPE, userId: '4242' }))
    putCookies(SCOPE, [{ name: 'operationToken', host_key: '.teleai.com.cn', value: 'cached-token', encrypted_hex: '', schema_version: 24 }])

    const auth = readPortalAuth(home, SCOPE)
    expect(auth.source).toBe('cache')
    expect(auth.operationToken).toBe('cached-token')
    expect(auth.userId).toBe('4242')
  })

  it('chromiumExpiry 处理超大整数与 0', () => {
    expect(chromiumExpiry('0')).toBeNull()
    expect(chromiumExpiry('')).toBeNull()
    // 64 位值超出 JS 安全整数，必须按文本/BigInt 处理
    const micros = 13451374315409269n
    expect(chromiumExpiry(String(micros))).toBe(Number(micros / 1000n) - 11644473600000)
  })
})
