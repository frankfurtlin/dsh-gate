import { test } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { cookiePair, login, rawPost, rawPostJson, setCookies, startGate, startUpstream } from './helpers.mjs'
import { loadStore } from '../lib/store.js'
import { appendFile, readFile } from 'node:fs/promises'
import path from 'node:path'
import { base32Encode, totpCode } from '../lib/totp.js'

async function setup(options = {}) {
  const upstream = await startUpstream()
  const gate = await startGate({ upstreamPort: upstream.port, ...options })
  return {
    upstream,
    gate,
    async close() {
      await gate.close()
      await upstream.close()
    },
  }
}

/** 保证生成的码不在当前 ±1 步有效窗口内。 */
function wrongTotpCode(secret, now = Date.now()) {
  // 多排除前后一步，避免测试恰好跨过 30 秒边界时误撞有效窗口。
  const valid = new Set([-2, -1, 0, 1, 2].map((offset) => totpCode(secret, now + offset * 30_000)))
  for (let value = 0; value < 100; value += 1) {
    const candidate = String(value).padStart(6, '0')
    if (!valid.has(candidate)) return candidate
  }
  throw new Error('无法生成窗口外的错误验证码')
}

/** 带 X-Forwarded-For 的登录表单 POST（用于测试独立 IP 的限速）。 */
async function loginWithIp(gate, password, ip) {
  const page = await fetch(`${gate.base}/__gate/login`, { headers: { 'x-forwarded-for': ip } })
  const csrfPair = cookiePair(setCookies(page), 'dsh_gate_csrf')
  if (csrfPair === undefined) throw new Error('登录页没有下发 CSRF Cookie')
  const csrf = csrfPair.slice('dsh_gate_csrf='.length)
  return rawPost(gate.port, '/__gate/login', {
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: csrfPair,
      'x-forwarded-for': ip,
    },
    body: new URLSearchParams({ csrf, password, next: '/' }).toString(),
  })
}

async function auditEvents(gate) {
  const text = await readFile(path.join(gate.dataDir, 'audit.jsonl'), 'utf8')
  return text
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line))
}

function wsHandshake(port, path, cookie) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      socket.write(
        `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
          'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n' +
          `${cookie ? `Cookie: ${cookie}\r\n` : ''}\r\n`,
      )
    })
    let buffer = ''
    let settled = false
    const result = {
      socket,
      head: '',
      /** 等待握手后收到的数据包含某段文本。 */
      waitFor(fragment, timeoutMs = 1500) {
        const started = Date.now()
        return new Promise((res, rej) => {
          const check = () => {
            if (buffer.includes(fragment)) return res(buffer)
            if (Date.now() - started > timeoutMs) return rej(new Error(`等待 ${fragment} 超时，已收到 ${JSON.stringify(buffer)}`))
            setTimeout(check, 10)
          }
          check()
        })
      },
    }
    socket.on('data', (chunk) => {
      buffer += chunk.toString('binary')
      if (settled) return
      const end = buffer.indexOf('\r\n\r\n')
      if (end === -1) return
      settled = true
      result.head = buffer.slice(0, end)
      buffer = buffer.slice(end + 4)
      resolve(result)
    })
    socket.on('error', reject)
  })
}

test('未登录访问文档请求跳转到登录页，API 请求返回 401', async () => {
  const { gate, close } = await setup()
  try {
    const page = await fetch(`${gate.base}/`, { redirect: 'manual', headers: { accept: 'text/html', 'sec-fetch-mode': 'navigate' } })
    assert.equal(page.status, 302)
    assert.equal(page.headers.get('location'), '/__gate/login?next=%2F')

    const api = await fetch(`${gate.base}/api/echo`)
    assert.equal(api.status, 401)
    assert.match(await api.text(), /authentication required/u)

    const loginPage = await fetch(`${gate.base}/__gate/login`)
    assert.equal(loginPage.status, 200)
    const html = await loginPage.text()
    assert.match(html, /name="csrf" value="[A-Za-z0-9_-]{20,}"/u)
    assert.match(html, /type="password"/u)
    assert.match(html, /DeepSeek Harness/u)
    const csrf = cookiePair(setCookies(loginPage), 'dsh_gate_csrf')
    assert.ok(csrf)
  } finally {
    await close()
  }
})

test('错误口令 401、正确口令 303 并放行到上游', async () => {
  const { gate, upstream, close } = await setup()
  try {
    const bad = await login(gate.base, 'wrong-password')
    assert.equal(bad.response.status, 401)
    assert.equal(cookiePair(bad.cookies, 'dsh_gateway_token'), undefined)
    assert.match(await bad.response.text(), /密码不正确|Incorrect password/u)

    const good = await login(gate.base, 'test-password-123')
    assert.equal(good.response.status, 303)
    assert.equal(good.response.headers.get('location'), '/')
    const session = cookiePair(good.cookies, 'dsh_gateway_token')
    assert.ok(session)
    const sessionCookie = good.cookies.find((cookie) => cookie.startsWith('dsh_gateway_token='))
    assert.match(sessionCookie, /HttpOnly/u)
    assert.match(sessionCookie, /SameSite=Lax/u)

    const index = await fetch(`${gate.base}/`, { headers: { cookie: session, accept: 'text/html' } })
    assert.equal(index.status, 200)
    assert.match(await index.text(), /INDEX/u)
    const last = upstream.state.requests.at(-1)
    assert.equal(last.host, `127.0.0.1:${gate.port}`)
    assert.match(last.cookie ?? '', /dsh-auth-test=valid/u)
    assert.doesNotMatch(last.cookie ?? '', /dsh_gateway_token/u)
  } finally {
    await close()
  }
})

test('POST 上传体流式转发，字节数不丢', async () => {
  const { gate, upstream, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const payload = Buffer.alloc(512 * 1024, 7)
    const upload = await fetch(`${gate.base}/upload`, {
      method: 'POST',
      headers: { cookie: session, 'content-type': 'application/octet-stream' },
      body: payload,
    })
    assert.equal(upload.status, 200)
    assert.deepEqual(await upload.json(), { bytes: payload.byteLength })
    assert.ok(upstream.state.bytes >= payload.byteLength)
  } finally {
    await close()
  }
})

test('SSE 分块响应不缓冲', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const sse = await fetch(`${gate.base}/sse`, { headers: { cookie: session } })
    assert.equal(sse.status, 200)
    assert.match(sse.headers.get('content-type') ?? '', /text\/event-stream/u)
    const text = await sse.text()
    assert.match(text, /data: one/u)
    assert.match(text, /data: two/u)
  } finally {
    await close()
  }
})

test('上游 Set-Cookie 里的 dsh-auth-* 不会漏给浏览器', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const leak = await fetch(`${gate.base}/cookie-leak`, { headers: { cookie: session } })
    const cookies = setCookies(leak)
    assert.equal(cookies.length, 1)
    assert.match(cookies[0], /^app=stays/u)
  } finally {
    await close()
  }
})

test('Origin: null 靠 CSRF 放行，跨站 Origin 与 Sec-Fetch-Site 拒绝', async () => {
  const { gate, close } = await setup()
  try {
    const page = await fetch(`${gate.base}/__gate/login`)
    const csrfPair = cookiePair(setCookies(page), 'dsh_gate_csrf')
    const csrf = csrfPair.slice('dsh_gate_csrf='.length)
    const form = new URLSearchParams({ csrf, password: 'test-password-123', next: '/' }).toString()
    const type = { 'content-type': 'application/x-www-form-urlencoded', cookie: csrfPair }

    const nullOrigin = await rawPost(gate.port, '/__gate/login', {
      headers: { ...type, origin: 'null' },
      body: form,
    })
    assert.equal(nullOrigin.status, 303)

    const crossOrigin = await rawPost(gate.port, '/__gate/login', {
      headers: { ...type, origin: 'https://evil.example' },
      body: form,
    })
    assert.equal(crossOrigin.status, 403)

    const crossSite = await rawPost(gate.port, '/__gate/login', {
      headers: { ...type, 'sec-fetch-site': 'cross-site' },
      body: form,
    })
    assert.equal(crossSite.status, 403)
  } finally {
    await close()
  }
})

test('dsh-pocket 网页登录协议（/gateway/login + dsh_csrf）可用', async () => {
  const { gate, close } = await setup()
  try {
    const page = await fetch(`${gate.base}/gateway/login`, { redirect: 'manual', headers: { accept: 'text/html' } })
    assert.equal(page.status, 200)
    const html = await page.text()
    const csrfCookie = cookiePair(setCookies(page), 'dsh_csrf')
    assert.ok(csrfCookie, '必须下发 dsh_csrf')
    const csrf = csrfCookie.slice('dsh_csrf='.length)
    assert.equal(RegExp('name="csrf" value="([^"]+)"').exec(html)?.[1], csrf, '隐藏域与 cookie 同值')

    const form = new URLSearchParams({ username: 'admin', password: 'test-password-123', csrf, next: '/' }).toString()
    const login = await rawPost(gate.port, '/gateway/login', {
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: csrfCookie },
      body: form,
    })
    assert.equal(login.status, 302)
    assert.equal(login.headers.location, '/')
    const session = cookiePair(
      (Array.isArray(login.headers['set-cookie']) ? login.headers['set-cookie'] : [login.headers['set-cookie']]).filter(Boolean),
      'dsh_gateway_token',
    )
    assert.ok(session)

    const index = await fetch(`${gate.base}/`, { headers: { cookie: session } })
    assert.equal(index.status, 200)

    const wrong = await rawPost(gate.port, '/gateway/login', {
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: csrfCookie },
      body: new URLSearchParams({ username: 'admin', password: 'nope', csrf, next: '/' }).toString(),
    })
    assert.equal(wrong.status, 401)
  } finally {
    await close()
  }
})

test('启用 TOTP 后必须同时提交密码和验证码', async () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'))
  const recovery = ['AAAAA-BBBBB', 'CCCCC-DDDDD']
  const { gate, close } = await setup({ totp: { secret, recoveryCodes: recovery } })
  try {
    const page = await fetch(`${gate.base}/__gate/login`)
    const html = await page.text()
    assert.match(html, /name="code"/u)

    const noCode = await login(gate.base, 'test-password-123')
    assert.equal(noCode.response.status, 401)
    assert.match(await noCode.response.text(), /验证码/u)

    const wrongCode = await login(gate.base, 'test-password-123', { code: '000000' })
    assert.equal(wrongCode.response.status, 401)

    const code = totpCode(secret, Date.now())
    const good = await login(gate.base, 'test-password-123', { code })
    assert.equal(good.response.status, 303)
    const session = cookiePair(good.cookies, 'dsh_gateway_token')
    assert.ok(session)

    // 恢复码只能用一次
    const byRecovery = await login(gate.base, 'test-password-123', { code: 'AAAAA-BBBBB' })
    assert.equal(byRecovery.response.status, 303)
    const reuse = await login(gate.base, 'test-password-123', { code: 'AAAAA-BBBBB' })
    assert.equal(reuse.response.status, 401)
  } finally {
    await close()
  }
})

test('TOTP 同一时间步不能重放，下一时间步可用', async () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'))
  const { gate, close } = await setup({ totp: { secret } })
  try {
    const now = Date.now()
    const code = totpCode(secret, now)
    const first = await login(gate.base, 'test-password-123', { code })
    assert.equal(first.response.status, 303)

    const replay = await login(gate.base, 'test-password-123', { code })
    assert.equal(replay.response.status, 401)
    assert.equal(cookiePair(replay.cookies, 'dsh_gateway_token'), undefined)

    const next = await login(gate.base, 'test-password-123', { code: totpCode(secret, now + 30_000) })
    assert.equal(next.response.status, 303)
  } finally {
    await close()
  }
})

test('TOTP 开启时口袋 App 兼容端点也要求验证码', async () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'))
  const { gate, close } = await setup({ totp: { secret } })
  try {
    const page = await fetch(`${gate.base}/gateway/login`, { headers: { accept: 'text/html' } })
    const csrfPair = cookiePair(setCookies(page), 'dsh_csrf')
    const csrf = csrfPair.slice('dsh_csrf='.length)
    const form = (extra = {}) =>
      new URLSearchParams({
        username: 'admin',
        password: 'test-password-123',
        csrf,
        next: '/',
        ...extra,
      }).toString()
    const headers = { 'content-type': 'application/x-www-form-urlencoded', cookie: csrfPair }
    const missing = await rawPost(gate.port, '/gateway/login', { headers, body: form() })
    assert.equal(missing.status, 401)
    const withCode = await rawPost(gate.port, '/gateway/login', {
      headers,
      body: form({ code: totpCode(secret, Date.now()) }),
    })
    assert.equal(withCode.status, 302)
  } finally {
    await close()
  }
})

test('会话页可查看设备并单独吊销', async () => {
  const { gate, close } = await setup()
  try {
    const a = await login(gate.base, 'test-password-123', { code: undefined })
    const b = await login(gate.base, 'test-password-123', { code: undefined })
    const cookieA = cookiePair(b.cookies, 'dsh_gateway_token')
    const cookieB = cookiePair(a.cookies, 'dsh_gateway_token')
    assert.ok(cookieA && cookieB)

    const page = await fetch(`${gate.base}/__gate/sessions`, { headers: { cookie: cookieA, accept: 'text/html' } })
    assert.equal(page.status, 200)
    const html = await page.text()
    assert.match(html, /会话与设备|Sessions & devices/u)
    const csrfPair = cookiePair(setCookies(page), 'dsh_gate_csrf')
    const csrf = csrfPair.slice('dsh_gate_csrf='.length)
    const sids = [...html.matchAll(/name="sid" value="([^"]+)"/gu)].map((match) => match[1])
    assert.equal(sids.length, 2)

    // 找出「当前设备」那一行，吊销另一台
    const blocks = html.split('<li>').slice(1)
    const currentBlock = blocks.find((block) => block.includes('当前设备') || block.includes('This device'))
    assert.ok(currentBlock, '页面应标记当前设备')
    const currentSid = /name="sid" value="([^"]+)"/u.exec(currentBlock)[1]
    const target = sids.find((sid) => sid !== currentSid)
    assert.ok(target)
    const revoke = await rawPost(gate.port, '/__gate/sessions/revoke', {
      headers: {
        cookie: `${cookieA}; ${csrfPair}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf, sid: target }).toString(),
    })
    assert.equal(revoke.status, 303)

    const getOne = async (cookie) =>
      (await fetch(`${gate.base}/`, { headers: { cookie, accept: 'text/html' }, redirect: 'manual' })).status
    assert.equal(await getOne(cookieA), 200, '当前设备不受影响')
    assert.equal(await getOne(cookieB), 302, '被吊销的设备应失效')
  } finally {
    await close()
  }
})

test('新设备登录触发 webhook，重复设备不再通知', async () => {
  const sent = []
  const { gate, close } = await setup({
    notify: { send: (payload) => sent.push(payload) },
    trustProxy: true,
  })
  try {
    const first = await login(gate.base, 'test-password-123')
    assert.equal(first.response.status, 303)
    const second = await login(gate.base, 'test-password-123')
    assert.equal(second.response.status, 303)
    await new Promise((resolve) => setTimeout(resolve, 50))
    assert.equal(sent.length, 1, '同一 IP+UA 第二次登录不再提醒')
    assert.equal(sent[0].event, 'login_success')
    assert.equal(sent[0].newDevice, true)
  } finally {
    await close()
  }
})

test('IP 允许列表之外一律 403', async () => {
  const { gate, close } = await setup({
    trustProxy: true,
    allowedIps: ['203.0.113.1'],
  })
  try {
    const denied = await fetch(`${gate.base}/__gate/login`, { headers: { accept: 'text/html' } })
    assert.equal(denied.status, 403)
    const allowed = await fetch(`${gate.base}/__gate/login`, {
      headers: { accept: 'text/html', 'x-forwarded-for': '203.0.113.1' },
    })
    assert.equal(allowed.status, 200)
  } finally {
    await close()
  }
})

test('审计页需要登录并可看到事件', async () => {
  const { gate, close } = await setup()
  try {
    const { response, cookies } = await login(gate.base, 'test-password-123')
    assert.equal(response.status, 303)
    const session = cookiePair(cookies, 'dsh_gateway_token')
    const page = await fetch(`${gate.base}/__gate/audit`, { headers: { cookie: session, accept: 'text/html' } })
    assert.equal(page.status, 200)
    const html = await page.text()
    assert.match(html, /审计日志|Audit log/u)
    assert.match(html, /login_success/u)

    const anonymous = await fetch(`${gate.base}/__gate/audit`, { redirect: 'manual', headers: { accept: 'text/html' } })
    assert.equal(anonymous.status, 302)
  } finally {
    await close()
  }
})

test('accessLog 落盘 JSONL', async () => {
  const { gate, close } = await setup({ accessLog: true })
  try {
    await fetch(`${gate.base}/__gate/health`)
    await new Promise((resolve) => setTimeout(resolve, 60))
    const text = await readFile(path.join(gate.dataDir, 'access.jsonl'), 'utf8')
    assert.match(text, /"path":"\/__gate\/health"/u)
    assert.match(text, /"status":200/u)
  } finally {
    await close()
  }
})

test('原生设置 API：退出所有设备', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    const payload = await read.json()
    const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
    const out = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie: `${session}; ${csrfPair}`,
      csrf: payload.csrf,
      body: { action: 'logout' },
    })
    assert.equal(out.status, 200)
    assert.equal((await out.json()).loggedOut, true)
    const after = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    assert.equal(after.status, 401)
  } finally {
    await close()
  }
})

test('原生设置 API：改密码', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    const payload = await read.json()
    const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
    const cookie = `${session}; ${csrfPair}`

    const wrong = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'change-password', current: 'bad', next: 'new-password-123' },
    })
    assert.equal(wrong.status, 401)

    const short = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'change-password', current: 'test-password-123', next: 'short' },
    })
    assert.equal(short.status, 400)

    const changed = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'change-password', current: 'test-password-123', next: 'new-password-123' },
    })
    assert.equal(changed.status, 200)
    assert.equal((await changed.json()).loggedOut, true)
    assert.equal((await login(gate.base, 'test-password-123')).response.status, 401)
    assert.equal((await login(gate.base, 'new-password-123')).response.status, 303)
  } finally {
    await close()
  }
})

test('原生设置 API：TOTP 绑定、验证码登录与关闭', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    const payload = await read.json()
    const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
    const cookie = `${session}; ${csrfPair}`

    const begin = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'totp-begin' },
    })
    assert.equal(begin.status, 200)
    const secret = (await begin.json()).secret
    assert.ok(typeof secret === 'string' && secret.length >= 16)

    const now = Date.now()
    const confirm = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'totp-confirm', code: totpCode(secret, now) },
    })
    assert.equal(confirm.status, 200)
    const confirmed = await confirm.json()
    assert.equal(confirmed.recovery.length, 10)

    assert.equal((await login(gate.base, 'test-password-123')).response.status, 401)
    // 确认用掉的时间步已被记录，登录必须用下一个时间步的码。
    const withCode = await login(gate.base, 'test-password-123', { code: totpCode(secret, now + 30_000) })
    assert.equal(withCode.response.status, 303)

    const session2 = cookiePair(setCookies(withCode.response), 'dsh_gateway_token')
    const read2 = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session2, accept: 'application/json' } })
    const payload2 = await read2.json()
    const csrfPair2 = cookiePair(setCookies(read2), 'dsh_gate_csrf')
    const disable = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie: `${session2}; ${csrfPair2}`,
      csrf: payload2.csrf,
      body: { action: 'totp-disable', code: confirmed.recovery[0] },
    })
    assert.equal(disable.status, 200)
    assert.equal((await login(gate.base, 'test-password-123')).response.status, 303)
  } finally {
    await close()
  }
})

test('未登录不能看会话页', async () => {
  const { gate, close } = await setup()
  try {
    const res = await fetch(`${gate.base}/__gate/sessions`, { redirect: 'manual', headers: { accept: 'text/html' } })
    assert.equal(res.status, 302)
    assert.equal(res.headers.get('location'), '/__gate/login')
  } finally {
    await close()
  }
})

test('未认证访问 /__gate/logout 不会吊销任何会话', async () => {
  const { gate, close } = await setup()
  try {
    const before = (await loadStore(gate.dataDir)).sessionEpoch ?? 0
    const res = await fetch(`${gate.base}/__gate/logout`, { redirect: 'manual', headers: { accept: 'text/html' } })
    assert.equal(res.status, 302)
    const after = (await loadStore(gate.dataDir)).sessionEpoch ?? 0
    assert.equal(after, before)

    const post = await rawPost(gate.port, '/__gate/logout', { body: '' })
    assert.equal(post.status, 302)
    assert.equal((await loadStore(gate.dataDir)).sessionEpoch ?? 0, before)
  } finally {
    await close()
  }
})

test('退出确认页与 CSRF 保护的登出', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const before = (await loadStore(gate.dataDir)).sessionEpoch ?? 0

    const confirm = await fetch(`${gate.base}/__gate/logout`, {
      headers: { cookie: session, accept: 'text/html' },
      redirect: 'manual',
    })
    assert.equal(confirm.status, 200)
    assert.match(await confirm.text(), /退出所有设备|Sign out everywhere/u)
    assert.equal((await loadStore(gate.dataDir)).sessionEpoch ?? 0, before)

    const noCsrf = await rawPost(gate.port, '/__gate/logout', {
      headers: { cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: 'csrf=nope',
    })
    assert.equal(noCsrf.status, 403)
    assert.equal((await loadStore(gate.dataDir)).sessionEpoch ?? 0, before)

    const csrfPair = cookiePair(setCookies(confirm), 'dsh_gate_csrf')
    const csrf = csrfPair.slice('dsh_gate_csrf='.length)
    const ok = await rawPost(gate.port, '/__gate/logout', {
      headers: { cookie: `${session}; ${csrfPair}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf }).toString(),
    })
    assert.equal(ok.status, 303)
    assert.equal((await loadStore(gate.dataDir)).sessionEpoch ?? 0, before + 1)
    const after = await fetch(`${gate.base}/`, { headers: { cookie: session, accept: 'text/html' }, redirect: 'manual' })
    assert.equal(after.status, 302)
  } finally {
    await close()
  }
})

test('health 只对回环直连返回详情', async () => {
  const { gate, close } = await setup()
  try {
    const local = await fetch(`${gate.base}/__gate/health`)
    const detail = await local.json()
    assert.equal(detail.ok, true)
    assert.equal(detail.configured, true)
    assert.match(detail.upstream, /^http:\/\/127\.0\.0\.1:\d+$/u)
    assert.equal(detail.dshCookie.ok, true)
    assert.equal(detail.sessionIdleDays, 7)

    const proxied = await fetch(`${gate.base}/__gate/health`, { headers: { 'x-forwarded-for': '203.0.113.9' } })
    assert.deepEqual(await proxied.json(), { ok: true })
  } finally {
    await close()
  }
})

test('health 在 trustProxy 下缺少可信 XFF 时按 fail-safe 只回 ok', async () => {
  const { gate, close } = await setup({ trustProxy: true })
  try {
    const noXff = await fetch(`${gate.base}/__gate/health`)
    assert.deepEqual(await noXff.json(), { ok: true })

    const publicXff = await fetch(`${gate.base}/__gate/health`, {
      headers: { 'x-forwarded-for': '203.0.113.9' },
    })
    assert.deepEqual(await publicXff.json(), { ok: true })

    const mixedXff = await fetch(`${gate.base}/__gate/health`, {
      headers: { 'x-forwarded-for': '127.0.0.1, 203.0.113.9' },
    })
    assert.deepEqual(await mixedXff.json(), { ok: true })

    const loopbackXff = await fetch(`${gate.base}/__gate/health`, {
      headers: { 'x-forwarded-for': '127.0.0.1' },
    })
    const detail = await loopbackXff.json()
    assert.equal(detail.ok, true)
    assert.equal(detail.configured, true)
    assert.match(detail.upstream, /^http:\/\/127\.0\.0\.1:\d+$/u)
  } finally {
    await close()
  }
})

test('登录成功清理该 IP 的失败计数并保留审计', async () => {
  const { gate, close } = await setup({ maxFailures: 3, globalMaxFailures: 50, trustProxy: true })
  const ip = '203.0.113.20'
  try {
    assert.equal((await loginWithIp(gate, 'wrong-password', ip)).status, 401)
    assert.equal((await loginWithIp(gate, 'wrong-password', ip)).status, 401)
    assert.equal((await loginWithIp(gate, 'test-password-123', ip)).status, 303)

    assert.equal((await loginWithIp(gate, 'wrong-password', ip)).status, 401)
    assert.equal((await loginWithIp(gate, 'wrong-password', ip)).status, 401)
    assert.equal((await loginWithIp(gate, 'test-password-123', ip)).status, 303)

    const events = await auditEvents(gate)
    assert.ok(events.some((entry) => entry.event === 'login_success'))
    assert.ok(events.some((entry) => entry.event === 'login_failure'))
  } finally {
    await close()
  }
})

test('登录成功清理全局失败计数，避免历史失败锁死新登录', async () => {
  const { gate, close } = await setup({ maxFailures: 50, globalMaxFailures: 3, trustProxy: true })
  const firstIp = '203.0.113.30'
  const secondIp = '203.0.113.31'
  try {
    assert.equal((await loginWithIp(gate, 'wrong-password', firstIp)).status, 401)
    assert.equal((await loginWithIp(gate, 'wrong-password', firstIp)).status, 401)
    assert.equal((await loginWithIp(gate, 'test-password-123', firstIp)).status, 303)

    assert.equal((await loginWithIp(gate, 'wrong-password', secondIp)).status, 401)
    assert.equal((await loginWithIp(gate, 'wrong-password', secondIp)).status, 401)
    assert.equal((await loginWithIp(gate, 'test-password-123', secondIp)).status, 303)
  } finally {
    await close()
  }
})

test('TOTP 确认与关闭失败都会触发设置限速', async () => {
  {
    const { gate, close } = await setup()
    try {
      const { response } = await login(gate.base, 'test-password-123')
      const session = cookiePair(setCookies(response), 'dsh_gateway_token')
      const read = await fetch(`${gate.base}/__gate/api/settings`, {
        headers: { cookie: session, accept: 'application/json' },
      })
      const payload = await read.json()
      const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
      const cookie = `${session}; ${csrfPair}`

      const begin = await rawPostJson(gate.port, '/__gate/api/settings', {
        cookie,
        csrf: payload.csrf,
        body: { action: 'totp-begin' },
      })
      const secret = (await begin.json()).secret
      let last
      for (let index = 0; index < 8; index += 1) {
        last = await rawPostJson(gate.port, '/__gate/api/settings', {
          cookie,
          csrf: payload.csrf,
          body: { action: 'totp-confirm', code: wrongTotpCode(secret) },
        })
        if (last.status === 429) break
        assert.equal(last.status, 400)
      }
      assert.equal(last.status, 429)
      assert.equal((await last.json()).error, 'rate_limited')

      const blocked = await rawPostJson(gate.port, '/__gate/api/settings', {
        cookie,
        csrf: payload.csrf,
        body: { action: 'totp-confirm', code: totpCode(secret, Date.now()) },
      })
      assert.equal(blocked.status, 429)

      const events = await auditEvents(gate)
      assert.ok(events.some((entry) => entry.event === 'totp_confirm_failed' && entry.throttled === true))
    } finally {
      await close()
    }
  }

  {
    const secret = base32Encode(Buffer.from('12345678901234567890'))
    const { gate, close } = await setup({ totp: { secret } })
    try {
      const { response } = await login(gate.base, 'test-password-123', { code: totpCode(secret, Date.now()) })
      assert.equal(response.status, 303)
      const session = cookiePair(setCookies(response), 'dsh_gateway_token')
      const read = await fetch(`${gate.base}/__gate/api/settings`, {
        headers: { cookie: session, accept: 'application/json' },
      })
      const payload = await read.json()
      const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
      const cookie = `${session}; ${csrfPair}`

      let last
      for (let index = 0; index < 8; index += 1) {
        last = await rawPostJson(gate.port, '/__gate/api/settings', {
          cookie,
          csrf: payload.csrf,
          body: { action: 'totp-disable', code: wrongTotpCode(secret) },
        })
        if (last.status === 429) break
        assert.equal(last.status, 400)
      }
      assert.equal(last.status, 429)
      assert.equal((await last.json()).error, 'rate_limited')

      const blocked = await rawPostJson(gate.port, '/__gate/api/settings', {
        cookie,
        csrf: payload.csrf,
        body: { action: 'totp-disable', code: totpCode(secret, Date.now()) },
      })
      assert.equal(blocked.status, 429)

      const events = await auditEvents(gate)
      assert.ok(events.some((entry) => entry.event === 'totp_disable_failed' && entry.throttled === true))
    } finally {
      await close()
    }
  }
})

test('跨 IP 全局失败达到上限后，新 IP 也被锁', async () => {
  const { gate, close } = await setup({ maxFailures: 5, globalMaxFailures: 3, trustProxy: true })
  try {
    for (const ip of ['203.0.113.1', '203.0.113.2', '203.0.113.3']) {
      const page = await fetch(`${gate.base}/__gate/login`)
      const csrfPair = cookiePair(setCookies(page), 'dsh_gate_csrf')
      const csrf = csrfPair.slice('dsh_gate_csrf='.length)
      const res = await rawPost(gate.port, '/__gate/login', {
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: csrfPair,
          'x-forwarded-for': ip,
        },
        body: new URLSearchParams({ csrf, password: 'wrong', next: '/' }).toString(),
      })
      assert.equal(res.status, 401)
    }
    const fresh = await login(gate.base, 'test-password-123')
    assert.equal(fresh.response.status, 429)
    assert.ok(Number(fresh.response.headers.get('retry-after')) >= 1)
  } finally {
    await close()
  }
})

test('请求体超过网关上限返回 413', async () => {
  const { gate, close } = await setup({ maxRequestBodyBytes: 64 * 1024 })
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const huge = Buffer.alloc(256 * 1024, 1)
    const upload = await fetch(`${gate.base}/upload`, {
      method: 'POST',
      headers: { cookie: session, 'content-type': 'application/octet-stream' },
      body: huge,
    })
    assert.equal(upload.status, 413)
  } finally {
    await close()
  }
})


test('连续失败触发锁定，锁定期内正确口令也拒绝', async () => {
  const { gate, close } = await setup({ maxFailures: 2 })
  try {
    const first = await login(gate.base, 'nope')
    assert.equal(first.response.status, 401)
    const second = await login(gate.base, 'nope')
    assert.equal(second.response.status, 401)
    const third = await login(gate.base, 'test-password-123')
    assert.equal(third.response.status, 429)
    assert.equal(cookiePair(third.cookies, 'dsh_gateway_token'), undefined)
    assert.match(await third.response.text(), /尝试次数过多|Too many attempts/u)
  } finally {
    await close()
  }
})

test('WebSocket 未登录 401，登录后升级并透传数据', async () => {
  const { gate, close } = await setup()
  try {
    const rejected = await wsHandshake(gate.port, '/ws', undefined)
    assert.match(rejected.head, /^HTTP\/1\.1 401/u)
    rejected.socket.destroy()

    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const accepted = await wsHandshake(gate.port, '/ws', session)
    assert.match(accepted.head, /^HTTP\/1\.1 101/u)
    accepted.socket.write('ping')
    await accepted.waitFor('ping')
    accepted.socket.destroy()
  } finally {
    await close()
  }
})

test('WebSocket 升级也受 IP 白名单限制', async () => {
  const { gate, close } = await setup({ allowedIps: ['203.0.113.9'] })
  try {
    const denied = await wsHandshake(gate.port, '/ws', undefined)
    assert.match(denied.head, /^HTTP\/1\.1 403/u)
    denied.socket.destroy()
  } finally {
    await close()
  }
})

test('退出登录会断开已建立的 WebSocket', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const accepted = await wsHandshake(gate.port, '/ws', session)
    assert.match(accepted.head, /^HTTP\/1\.1 101/u)

    const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    const payload = await read.json()
    const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
    const out = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie: `${session}; ${csrfPair}`,
      csrf: payload.csrf,
      body: { action: 'logout' },
    })
    assert.equal(out.status, 200)

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('WebSocket 没有在退出后被关闭')), 1500)
      accepted.socket.once('close', () => {
        clearTimeout(timer)
        resolve()
      })
    })
  } finally {
    await close()
  }
})

test('设置写操作连续失败会触发限速', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    let last
    let csrf = ''
    let csrfPair = ''
    for (let index = 0; index < 8; index += 1) {
      const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
      const payload = await read.json()
      csrf = payload.csrf
      csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
      last = await rawPostJson(gate.port, '/__gate/api/settings', {
        cookie: `${session}; ${csrfPair}`,
        csrf,
        body: { action: 'change-password', current: 'wrong-password', next: 'new-password-123' },
      })
      if (last.status === 429) break
      assert.equal(last.status, 401)
    }
    assert.equal(last.status, 429)
    const body = await last.json()
    assert.equal(body.error, 'rate_limited')
    assert.ok(body.retryAfterSeconds > 0)
  } finally {
    await close()
  }
})

test('高级配置可保存，非法上游被拒绝', async () => {
  const { gate, close } = await setup()
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const read = await fetch(`${gate.base}/__gate/api/settings`, { headers: { cookie: session, accept: 'application/json' } })
    const payload = await read.json()
    const csrfPair = cookiePair(setCookies(read), 'dsh_gate_csrf')
    const cookie = `${session}; ${csrfPair}`

    const saved = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: {
        action: 'save-settings',
        section: 'advanced',
        values: {
          upstream: payload.config.upstream,
          requestTimeoutMinutes: 20,
          maxRequestBodyBytes: 1048576,
          trustProxy: true,
          verbose: false,
        },
      },
    })
    assert.equal(saved.status, 200)
    const stored = JSON.parse(await readFile(path.join(gate.dataDir, 'config.json'), 'utf8'))
    assert.equal(stored.requestTimeoutMinutes, 20)
    assert.equal(stored.maxRequestBodyBytes, 1048576)
    assert.equal(stored.trustProxy, true)

    const bad = await rawPostJson(gate.port, '/__gate/api/settings', {
      cookie,
      csrf: payload.csrf,
      body: { action: 'save-settings', section: 'advanced', values: { upstream: 'http://8.8.8.8:3080' } },
    })
    assert.equal(bad.status, 400)
  } finally {
    await close()
  }
})

test('审计页支持事件与关键词筛选', async () => {
  const { gate, close } = await setup()
  try {
    const now = new Date().toISOString()
    await appendFile(
      path.join(gate.dataDir, 'audit.jsonl'),
      `${JSON.stringify({ ts: now, event: 'beta_event', ip: '203.0.113.1', note: 'needle' })}\n` +
        `${JSON.stringify({ ts: now, event: 'alpha_event', ip: '203.0.113.2', note: 'other' })}\n`,
    )
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')

    const filtered = await fetch(`${gate.base}/__gate/audit?event=beta_event`, {
      headers: { cookie: session, accept: 'text/html' },
    })
    const html = await filtered.text()
    assert.match(html, /<td class="e"><code>beta_event/u)
    assert.doesNotMatch(html, /<td class="e"><code>alpha_event/u)

    const searched = await fetch(`${gate.base}/__gate/audit?q=needle`, {
      headers: { cookie: session, accept: 'text/html' },
    })
    const searchHtml = await searched.text()
    assert.match(searchHtml, /<td class="e"><code>beta_event/u)
    assert.doesNotMatch(searchHtml, /<td class="e"><code>alpha_event/u)
  } finally {
    await close()
  }
})

test('访问日志页：关闭时提示，开启后可查看', async () => {
  {
    const { close, gate } = await setup()
    try {
      const { response } = await login(gate.base, 'test-password-123')
      const session = cookiePair(setCookies(response), 'dsh_gateway_token')
      const page = await fetch(`${gate.base}/__gate/access`, { headers: { cookie: session, accept: 'text/html' } })
      assert.match(await page.text(), /访问日志未开启/u)
    } finally {
      await close()
    }
  }

  {
    const { close, gate } = await setup({ accessLog: true })
    try {
      const { response } = await login(gate.base, 'test-password-123')
      const session = cookiePair(setCookies(response), 'dsh_gateway_token')
      const page = await fetch(`${gate.base}/__gate/access`, { headers: { cookie: session, accept: 'text/html' } })
      const html = await page.text()
      assert.match(html, /__gate\/login/u)
    } finally {
      await close()
    }
  }
})

test('上游 401 时重新交换 Cookie 并重试一次', async () => {
  let minted = 0
  const { gate, upstream, close } = await setup({
    mint: async () => {
      minted += 1
      return 'dsh-auth-test=valid'
    },
  })
  try {
    const { response } = await login(gate.base, 'test-password-123')
    const session = cookiePair(setCookies(response), 'dsh_gateway_token')
    const retry = await fetch(`${gate.base}/retry`, { headers: { cookie: session } })
    assert.equal(retry.status, 200)
    assert.equal(await retry.text(), 'RETRY-OK')
    assert.equal(upstream.state.retryHits, 2)
    assert.equal(minted, 2)
  } finally {
    await close()
  }
})

test('健康检查字段与旧登录地址', async () => {
  const { gate, close } = await setup()
  try {
    const health = await fetch(`${gate.base}/__gate/health`)
    const body = await health.json()
    assert.equal(body.ok, true)
    assert.equal(body.configured, true)
    assert.match(body.upstream, /^http:\/\/127\.0\.0\.1:\d+$/u)
    assert.equal(body.version, 1)

    const legacy = await fetch(`${gate.base}/gateway/login`, { redirect: 'manual' })
    assert.equal(legacy.status, 200)
    assert.match(await legacy.text(), /type="password"/u)
  } finally {
    await close()
  }
})
