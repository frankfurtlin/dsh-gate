/**
 * 集成测试辅助：假上游 DSH + 真门禁服务。
 */
import http from 'node:http'
import { mkdtemp, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { createAuthCore } from '../lib/auth-core.js'
import { createAudit, readAuditTail } from '../lib/audit.js'
import { createAccessLog } from '../lib/access-log.js'
import { RateLimiter } from '../lib/ratelimit.js'
import { createProxy } from '../lib/proxy.js'
import { createGateServer } from '../lib/server.js'
import { createStore, hashPassword, loadStore, writeStore } from '../lib/store.js'
import { createHash } from 'node:crypto'

export const TEST_COOKIE = 'dsh-auth-test=valid'

/** @param {import('node:http').IncomingMessage} req */
function authed(req) {
  const header = req.headers.cookie ?? ''
  return header.split(';').some((segment) => segment.trim() === TEST_COOKIE)
}

export async function startUpstream() {
  const state = {
    /** @type {Array<{ method: string, url: string, host?: string, cookie?: string }>} */
    requests: [],
    retryHits: 0,
    bytes: 0,
  }
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      state.requests.push({
        method: req.method ?? '',
        url: req.url ?? '',
        host: req.headers.host,
        cookie: req.headers.cookie,
      })
      const body = Buffer.concat(chunks)
      state.bytes += body.byteLength
      const url = new URL(req.url ?? '/', 'http://upstream.invalid')

      if (req.method === 'GET' && url.pathname === '/retry') {
        state.retryHits += 1
        if (state.retryHits === 1) {
          res.writeHead(401, { 'content-type': 'text/plain' })
          res.end('stale cookie\n')
          return
        }
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('RETRY-OK')
        return
      }

      if (!authed(req)) {
        res.writeHead(401, { 'content-type': 'text/plain' })
        res.end('dsh web authentication required\n')
        return
      }

      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end('<!doctype html><title>DSH</title><p id="index">INDEX</p>')
        return
      }
      if (req.method === 'GET' && url.pathname === '/api/echo') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, host: req.headers.host }))
        return
      }
      if (req.method === 'POST' && url.pathname === '/upload') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ bytes: body.byteLength }))
        return
      }
      if (req.method === 'GET' && url.pathname === '/sse') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' })
        res.write('data: one\n\n')
        setTimeout(() => {
          res.write('data: two\n\n')
          res.end()
        }, 15)
        return
      }
      if (req.method === 'GET' && url.pathname === '/cookie-leak') {
        res.writeHead(200, {
          'content-type': 'text/plain',
          'set-cookie': ['dsh-auth-should-not-leak=1; Path=/', 'app=stays; Path=/'],
        })
        res.end('ok')
        return
      }
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found\n')
    })
  })

  const upgradedSockets = new Set()
  server.on('upgrade', (req, socket) => {
    upgradedSockets.add(socket)
    socket.once('close', () => upgradedSockets.delete(socket))
    if (!authed(req)) {
      socket.write('HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
      socket.end()
      return
    }
    if ((req.url ?? '') !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
      socket.end()
      return
    }
    const accept = req.headers['sec-websocket-accept'] ?? 'unused'
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.on('data', (chunk) => socket.write(chunk))
    socket.on('error', () => socket.destroy())
  })

  const port = await listen(server, 0)
  return {
    port,
    state,
    close: () => {
      for (const socket of upgradedSockets) socket.destroy()
      upgradedSockets.clear()
      return close(server)
    },
  }
}

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => resolve(server.address().port))
  })
}

function close(server) {
  return new Promise((resolve) => {
    server.close(() => resolve())
    server.closeAllConnections?.()
  })
}

/**
 * @param {{ upstreamPort: number, password?: string, maxFailures?: number, mint?: (authority: string) => Promise<string> }} options
 */
export async function startGate({
  upstreamPort,
  password = 'test-password-123',
  maxFailures = 5,
  sessionIdleDays = 7,
  globalMaxFailures = 20,
  globalWindowMinutes = 15,
  globalLockMinutes = 15,
  maxRequestBodyBytes = 300 * 1024 * 1024,
  requestTimeoutMinutes = 30,
  trustProxy = false,
  totp,
  probe = () => ({ ok: true, at: 1_800_000_000_000 }),
  notify,
  accessLog = false,
  allowedIps = [],
  allowedIpPrefixes = [],
  mint,
} = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'dsh-gate-test-'))
  const record = await hashPassword(password)
  await createStore(dataDir, { username: 'admin', password: record })
  if (totp !== undefined) {
    const store = await loadStore(dataDir)
    const recovery = (totp.recoveryCodes ?? []).map((code) =>
      createHash('sha256').update(code.toUpperCase().replace(/[^A-Z0-9]/gu, '')).digest('hex'),
    )
    await writeStore(dataDir, {
      ...store,
      totp: { enabled: true, secret: totp.secret, digits: 6, period: 30, recovery },
      updatedAt: new Date().toISOString(),
    })
  }
  const cfg = {
    host: '127.0.0.1',
    port: 0,
    upstream: `http://127.0.0.1:${upstreamPort}`,
    upstreamHostname: '127.0.0.1',
    upstreamPort,
    upstreamProtocol: 'http:',
    dataDir,
    sessionDays: 30,
    sessionIdleDays,
    maxFailures,
    failureWindowMinutes: 15,
    lockMinutes: 15,
    upstreamTimeoutMs: 5000,
    globalMaxFailures,
    globalWindowMinutes,
    globalLockMinutes,
    maxRequestBodyBytes,
    requestTimeoutMinutes,
    trustProxy,
    notifyWebhook: undefined,
    notifyNewDeviceOnly: true,
    allowedIps,
    allowedIpPrefixes,
    accessLog,
    verbose: false,
  }
  const core = createAuthCore({ dataDir, log: () => {}, sessionDays: 30, idleDays: sessionIdleDays })
  await core.load()
  const limiter = new RateLimiter({ maxFailures, windowMs: 900_000, lockMs: 900_000 })
  const globalLimiter = new RateLimiter({
    maxFailures: globalMaxFailures,
    windowMs: globalWindowMinutes * 60_000,
    lockMs: globalLockMinutes * 60_000,
  })
  const audit = createAudit({ dataDir, log: () => {} })
  const access = accessLog ? createAccessLog({ dataDir, log: () => {} }) : undefined
  const proxy = createProxy({
    cfg,
    mint: mint ?? (async () => TEST_COOKIE),
    invalidate: () => {},
    log: () => {},
  })
  const gate = createGateServer({
    cfg,
    core,
    limiter,
    globalLimiter,
    audit,
    proxy,
    log: () => {},
    probe,
    notify: notify ?? { send: () => {} },
    access,
    readAudit: (limit = 1000) => readAuditTail(dataDir, limit),
  })
  const address = await gate.listen(0)
  return {
    base: `http://127.0.0.1:${address.port}`,
    port: address.port,
    dataDir,
    async close() {
      await gate.close()
      proxy.close()
      await audit.close()
      await access?.close()
      await rm(dataDir, { recursive: true, force: true })
    },
  }
}

/** @param {Response} response */
export function setCookies(response) {
  return typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
}

/** @param {string[]} cookies @param {string} name */
export function cookiePair(cookies, name) {
  const found = cookies.find((cookie) => cookie.startsWith(`${name}=`))
  return found === undefined ? undefined : found.split(';')[0]
}

/**
 * 走完登录表单：先取 CSRF，再 POST。
 * @param {string} base
 * @param {string} password
 */
export async function login(base, password, { code } = {}) {
  const page = await fetch(`${base}/__gate/login`, { redirect: 'manual' })
  const pageCookies = setCookies(page)
  const csrfPair = cookiePair(pageCookies, 'dsh_gate_csrf')
  if (csrfPair === undefined) throw new Error('登录页没有下发 CSRF Cookie')
  const csrf = csrfPair.slice('dsh_gate_csrf='.length)
  const response = await fetch(`${base}/__gate/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: csrfPair,
    },
    body: new URLSearchParams({ csrf, password, ...(code === undefined ? {} : { code }), next: '/' }).toString(),
  })
  return { response, cookies: setCookies(response) }
}

/** 用原始 http 请求 POST 表单，允许设置 Origin / Sec-Fetch-Site 等 fetch 禁止的头。 */
export function rawPost(port, path, { headers = {}, body = '' } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: '127.0.0.1', port, path, method: 'POST', headers: { 'content-length': Buffer.byteLength(body), ...headers } },
      (response) => {
        const chunks = []
        response.on('data', (chunk) => chunks.push(chunk))
        response.on('end', () =>
          resolve({ status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(chunks).toString('utf8') }),
        )
      },
    )
    request.on('error', reject)
    request.end(body)
  })
}

export { listen, close }


/** POST JSON 到门实例，返回 Response（带 session/csrf 头）。 */
export async function rawPostJson(port, path, { cookie, csrf, body }) {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: {
      cookie,
      'content-type': 'application/json',
      'x-dsh-gate-csrf': csrf,
    },
    body: JSON.stringify(body),
  })
  return response
}
