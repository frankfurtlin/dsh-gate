/**
 * 门禁 HTTP 服务：登录页、会话校验、反代与 WebSocket 升级。
 *
 * 路径约定：
 *   GET  /__gate/login     登录页
 *   POST /__gate/login     校验口令 → 下发会话 Cookie → 303 回 next
 *   GET/POST /__gate/logout 清会话
 *   GET  /__gate/health    健康检查（不含任何秘密）
 *   *    /gateway/login    兼容 dsh-passwords 的旧登录地址
 *   *    其它             需要会话，再反代给本机 DSH
 */
import http from 'node:http'
import {
  CSRF_COOKIE,
  SESSION_COOKIE,
  issueSession,
  parseCookies,
  randomToken,
  sanitizeNext,
  serializeCookie,
  safeEqual,
  verifySession,
} from './session.js'
import { createHash } from 'node:crypto'
import { RateLimiter, clientIp, normalizeIp } from './ratelimit.js'
import { otpauthUrl } from './totp.js'
import { readJsonlTail } from './audit.js'
import { VERSION } from './version.js'
import { EDITABLE_KEYS, parseSettingsForm, saveSettings } from './config-file.js'
import {
  contentSecurityPolicy,
  pickLocale,
  renderLoginPage,
  renderLogoutErrorPage,
  renderLogoutPage,
  renderNoticePage,
  renderAccessPage,
  renderAuditPage,
  renderSessionsPage,
  renderUnauthorizedText,
} from './login-page.js'

export const LOGIN_PATH = '/__gate/login'
export const LOGOUT_PATH = '/__gate/logout'
export const HEALTH_PATH = '/__gate/health'
export const LEGACY_LOGIN_PATH = '/gateway/login'
export const SESSIONS_PATH = '/__gate/sessions'
export const SESSIONS_REVOKE_PATH = '/__gate/sessions/revoke'
export const AUDIT_PATH = '/__gate/audit'
export const ACCESS_PATH = '/__gate/access'
export const API_SETTINGS_PATH = '/__gate/api/settings'
const MAX_BODY_BYTES = 16 * 1024

/**
 * @param {{
 *   cfg: import('./config.js').GateConfig,
 *   core: ReturnType<typeof import('./auth-core.js').createAuthCore>,
 *   limiter: import('./ratelimit.js').RateLimiter,
 *   globalLimiter: import('./ratelimit.js').RateLimiter,
 *   audit: ReturnType<typeof import('./audit.js').createAudit>,
 *   proxy: { forward: Function, upgrade: Function },
 *   log: (message: string) => void,
 * }} options
 */
export function createGateServer({ cfg, core, limiter, globalLimiter, settingsLimiter: providedSettingsLimiter, audit, proxy, log, probe, notify, access, readAudit }) {
  const nudge = notify ?? { send: () => {} }
  const metrics = { requests: 0, status4xx: 0, status5xx: 0 }
  // 已登录会话里的敏感写操作（改密码）单独限速，避免会话被拿走后退化成无限试密码。
  const settingsLimiter =
    providedSettingsLimiter ??
    new RateLimiter({ maxFailures: 8, windowMs: 15 * 60_000, lockMs: 15 * 60_000 })

  /** @param {string} ip @param {unknown} ua */
  function clientHash(ip, ua) {
    return createHash('sha256').update(`${ip}|${String(ua ?? '')}`).digest('hex').slice(0, 20)
  }

  function ipAllowed(ip) {
    if (cfg.allowedIps.length === 0 && cfg.allowedIpPrefixes.length === 0) return true
    if (cfg.allowedIps.includes(ip)) return true
    return cfg.allowedIpPrefixes.some((prefix) => ip.startsWith(prefix))
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((error) => {
      log(`[dsh-gate] 请求处理异常：${error instanceof Error ? error.stack ?? error.message : String(error)}`)
      if (!res.headersSent) sendText(res, 500, 'dsh-gate: internal error\n')
      else res.destroy()
    })
  })
  /** @type {Map<import('node:stream').Duplex, string>} socket → sid：吊销/过期时按会话断流。 */
  const upgraded = new Map()
  server.on('upgrade', (req, socket, head) => {
    socket.once('close', () => upgraded.delete(socket))
    handleUpgrade(req, socket, head).catch((error) => {
      log(`[dsh-gate] 升级处理异常：${error instanceof Error ? error.message : String(error)}`)
      socket.destroy()
    })
  })

  /** 关闭全部升级连接，或只关闭某个 sid 的连接。 */
  function closeUpgraded(sid) {
    for (const [socket, socketSid] of upgraded) {
      if (sid === undefined || socketSid === sid) {
        upgraded.delete(socket)
        socket.destroy()
      }
    }
  }

  let lastEpoch = core.epoch()
  /** 其它进程（CLI 改密/开 TOTP）推进 epoch 后，下一次请求就断开所有旧流。 */
  function noteEpoch() {
    const epoch = core.epoch()
    if (epoch !== lastEpoch) {
      lastEpoch = epoch
      closeUpgraded()
    }
  }

  /** 定期清掉空闲/吊销/过期的 WS，避免会话失效但流还活着。 */
  const wsSweep = setInterval(() => {
    for (const [socket, sid] of upgraded) {
      if (!core.sessionUsable(sid)) {
        upgraded.delete(socket)
        socket.destroy()
      }
    }
  }, 60_000)
  wsSweep.unref?.()
  // 长任务（会话流、终端）不设固定请求超时；上传由 DSH 自己限。
  server.requestTimeout = cfg.requestTimeoutMinutes * 60_000
  server.headersTimeout = 30_000
  server.keepAliveTimeout = 65_000

  /** @param {string} rawUrl */
  function parseRequest(rawUrl) {
    try {
      return new URL(rawUrl ?? '/', 'http://dsh-gate.invalid')
    } catch {
      return new URL('/', 'http://dsh-gate.invalid')
    }
  }

  /** @param {string} ip */
  function isLoopbackIp(ip) {
    return ip === '::1' || ip.startsWith('127.')
  }

  /** @param {string} raw */
  function xffAllLoopback(raw) {
    return raw.split(',').every((part) => isLoopbackIp(normalizeIp(part)))
  }

  /**
   * 只有回环 socket 且来源（XFF，若存在）全为回环的请求才算本机探测。
   * 信任反代（trustProxy）时，缺少可信 XFF 可能是 Caddy 配置错误，按 fail-safe 不返回详情，
   * 避免公网请求被当成回环直连拿到内部拓扑。
   */
  function isLocalProbe(req) {
    if (!isLoopbackIp(normalizeIp(req.socket?.remoteAddress))) return false
    const raw = req.headers['x-forwarded-for']
    const hasXff = typeof raw === 'string' && raw.trim() !== ''
    if (cfg.trustProxy) return hasXff && xffAllLoopback(raw)
    return hasXff ? xffAllLoopback(raw) : true
  }

  /** @param {import('node:http').IncomingMessage} req */
  function secureCookie(req) {
    return String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https'
  }

  /**
   * @param {import('node:http').ServerResponse} res
   * @param {number} status
   * @param {string} html
   * @param {{ secure?: boolean, cookies?: string[], extraHeaders?: Record<string, string> }} [options]
   */
  function sendHtml(res, status, html, options = {}) {
    const headOnly = options.headOnly === true
    const headers = {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': contentSecurityPolicy(),
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'cross-origin-opener-policy': 'same-origin',
      ...options.extraHeaders,
    }
    if (options.cookies !== undefined) headers['set-cookie'] = options.cookies
    res.writeHead(status, headers)
    res.end(headOnly ? undefined : html)
  }

  /** @param {import('node:http').ServerResponse} res @param {number} status @param {string} text @param {Record<string,string>} [headers] */
  function sendText(res, status, text, headers = {}) {
    const headOnly = headers.headOnly === true
    const clean = { ...headers }
    delete clean.headOnly
    res.writeHead(status, {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      ...clean,
    })
    res.end(headOnly ? undefined : text)
  }

  /** @param {import('node:http').ServerResponse} res @param {number} status @param {unknown} value */
  function sendJson(res, status, value) {
    const body = JSON.stringify(value)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-length': Buffer.byteLength(body),
    })
    res.end(body)
  }

  /** @param {import('node:http').IncomingMessage} req @param {number} limit */
  function readJson(req, limit = 64 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = []
      let size = 0
      req.on('data', (chunk) => {
        size += chunk.length
        if (size > limit) {
          reject(new Error('payload too large'))
          req.destroy()
          return
        }
        chunks.push(chunk)
      })
      req.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        } catch (error) {
          reject(error)
        }
      })
      req.on('error', reject)
    })
  }

  /** @param {import('node:http').ServerResponse} res @param {string} location @param {string[]} [cookies] */
  function redirect(res, location, cookies, status = 303) {
    const headers = { location, 'cache-control': 'no-store' }
    if (cookies !== undefined && cookies.length > 0) headers['set-cookie'] = cookies
    res.writeHead(status, headers)
    res.end()
  }

  /** @param {import('node:http').IncomingMessage} req */
  function localeOf(req) {
    // 显式 ?lang=zh|en 优先（登录页右上角语言切换），否则跟随 Accept-Language。
    try {
      const lang = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('lang')
      if (lang === 'zh' || lang === 'en') return lang
    } catch {
      /* 非法 URL 退回浏览器语言 */
    }
    return pickLocale(req.headers['accept-language'])
  }

  /** @param {import('node:http').IncomingMessage} req */
  function sessionOf(req) {
    const secret = core.sessionSecret()
    if (secret === undefined) return undefined
    const token = parseCookies(req.headers.cookie).get(SESSION_COOKIE)
    const payload = verifySession(secret, token, Date.now(), core.epoch())
    if (payload === undefined) return undefined
    if (!core.sessionUsable(payload.sid)) return undefined
    return payload
  }

  /** @param {import('node:http').IncomingMessage} req */
  function wantsHtml(req) {
    const accept = String(req.headers.accept ?? '')
    if (!accept.includes('text/html')) return false
    // 浏览器导航为 navigate；部分客户端（undici / 预取）标成 cors，
    // 只要它明确要 HTML，就按文档请求处理，避免把登录页塞进 XHR。
    const mode = String(req.headers['sec-fetch-mode'] ?? '')
    return mode === '' || mode === 'navigate' || mode === 'cors'
  }

  /** @param {import('node:http').IncomingMessage} req */
  function sessionCookieValue(req, issued) {
    return serializeCookie(SESSION_COOKIE, issued.token, {
      maxAgeSeconds: Math.floor((issued.expiresAt - Date.now()) / 1000),
      expires: new Date(issued.expiresAt),
      secure: secureCookie(req),
      sameSite: 'Lax',
    })
  }

  /** @param {import('node:http').IncomingMessage} req */
  function clearedSessionCookie(req) {
    return serializeCookie(SESSION_COOKIE, '', { maxAgeSeconds: 0, secure: secureCookie(req), sameSite: 'Lax' })
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {{ sid: string, iat?: number }} session
   */
  function issueFor(req, session) {
    const secret = core.sessionSecret()
    if (secret === undefined) throw new Error('会话密钥不可用')
    return issueSession(secret, {
      absoluteDays: cfg.sessionDays,
      idleDays: cfg.sessionIdleDays,
      epoch: core.epoch(),
      sid: session.sid,
      iat: session.iat,
    })
  }

  /**
   * 登录页（含 CSRF Cookie）。
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {{ error?: string, retrySeconds?: number, next?: string, status?: number }} options
   */
  function sendLoginPage(req, res, options = {}) {
    const headOnly = options.headOnly === true
    const legacyCsrf = options.legacyCsrf === true
    const state = core.status()
    if (!state.configured) {
      sendHtml(
        res,
        503,
        renderNoticePage({ locale: localeOf(req), kind: 'notConfigured', detail: state.error, dataDir: cfg.dataDir }),
        { headOnly: req.method === 'HEAD' },
      )
      return
    }
    const csrf = randomToken(32)
    const next = sanitizeNext(options.next)
    const cookie = serializeCookie(CSRF_COOKIE, csrf, {
      maxAgeSeconds: 3600,
      secure: secureCookie(req),
      sameSite: 'Lax',
    })
    const cookies = [cookie]
    if (legacyCsrf) {
      // dsh-pocket 的「网页登录」只认 dsh_csrf 这个名字，值保持一致即可。
      cookies.push(
        serializeCookie('dsh_csrf', csrf, { maxAgeSeconds: 3600, secure: secureCookie(req), sameSite: 'Lax' }),
      )
    }
    const extraHeaders = {}
    if (options.retrySeconds !== undefined) extraHeaders['retry-after'] = String(Math.max(1, Math.floor(options.retrySeconds)))
    sendHtml(
      res,
      options.status ?? 200,
      renderLoginPage({
        locale: localeOf(req),
        csrf,
        next,
        error: options.error,
        retrySeconds: options.retrySeconds,
        days: cfg.sessionDays,
        host: req.headers.host ?? 'localhost',
        totp: core.totpRequired(),
      }),
      { cookies, headOnly, extraHeaders },
    )
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @returns {Promise<URLSearchParams>}
   */
  function readForm(req) {
    return new Promise((resolve, reject) => {
      const chunks = []
      let size = 0
      req.on('data', (chunk) => {
        size += chunk.length
        if (size > MAX_BODY_BYTES) {
          reject(new Error('body too large'))
          req.destroy()
          return
        }
        chunks.push(chunk)
      })
      req.on('end', () => {
        try {
          resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8')))
        } catch (error) {
          reject(error)
        }
      })
      req.on('error', reject)
    })
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {'page'|'legacy'} mode page = 浏览器表单；legacy = dsh-pocket 的 /gateway/login 协议
   */
  async function handleLoginPost(req, res, mode = 'page') {
    const contentType = String(req.headers['content-type'] ?? '')
    if (!contentType.toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      sendLoginPage(req, res, { error: 'bad_request', status: 400 })
      return
    }
    // 同源校验。注意 `Referrer-Policy: no-referrer` 下 Chrome 会发 `Origin: null`，
    // 这种写法不携带来源信息，不能当成跨站；真正的防伪靠 CSRF 双提交。
    const origin = req.headers.origin
    if (typeof origin === 'string' && origin !== '' && origin !== 'null') {
      let originHost
      try {
        originHost = new URL(origin).host
      } catch {
        originHost = undefined
      }
      if (originHost !== req.headers.host) {
        sendLoginPage(req, res, { error: 'bad_request', status: 403, legacyCsrf: mode === 'legacy' })
        return
      }
    }
    // 现代浏览器会带 Sec-Fetch-Site；有值时必须同源（direct 导航为 none）。
    const fetchSite = req.headers['sec-fetch-site']
    if (typeof fetchSite === 'string' && fetchSite !== '' && fetchSite !== 'same-origin' && fetchSite !== 'none') {
      sendLoginPage(req, res, { error: 'bad_request', status: 403 })
      return
    }
    let form
    try {
      form = await readForm(req)
    } catch {
      sendLoginPage(req, res, { error: 'bad_request', status: 413 })
      return
    }
    const cookies = parseCookies(req.headers.cookie)
    const csrfCookie = cookies.get(mode === 'legacy' ? 'dsh_csrf' : CSRF_COOKIE) ?? cookies.get(CSRF_COOKIE) ?? cookies.get('dsh_csrf')
    const csrfField = form.get('csrf')
    if (typeof csrfCookie !== 'string' || typeof csrfField !== 'string' || !safeEqual(csrfCookie, csrfField)) {
      sendLoginPage(req, res, {
        error: 'bad_csrf',
        status: mode === 'legacy' ? 403 : 400,
        legacyCsrf: mode === 'legacy',
      })
      return
    }
    const next = sanitizeNext(form.get('next') ?? undefined)
    const ip = clientIp(req, cfg.trustProxy)
    const state = limiter.check(ip)
    const global = globalLimiter.check('global')
    const lockedFor = Math.max(state.locked ? state.retryAfterSeconds : 0, global.locked ? global.retryAfterSeconds : 0)
    if (lockedFor > 0) {
      if (global.locked) {
        nudge.send({ event: 'locked', ip, scope: 'global', retryAfterSeconds: lockedFor, at: new Date().toISOString() })
      }
      audit.record('login_throttled', {
        ip,
        retryAfterSeconds: lockedFor,
        scope: global.locked ? 'global' : 'ip',
      })
      sendLoginPage(req, res, {
        error: 'throttled',
        retrySeconds: lockedFor,
        next,
        status: 429,
        legacyCsrf: mode === 'legacy',
      })
      return
    }
    const password = form.get('password')
    if (typeof password !== 'string' || password === '') {
      sendLoginPage(req, res, { error: 'bad_request', next, status: 400, legacyCsrf: mode === 'legacy' })
      return
    }
    const registerFailure = (stage) => {
      const failure = limiter.fail(ip)
      const globalFailure = globalLimiter.fail('global')
      audit.record('login_failure', {
        ip,
        userAgent: req.headers['user-agent'],
        stage,
        throttled: failure.locked,
        globalThrottled: globalFailure.locked,
        ...(failure.locked ? { retryAfterSeconds: failure.retryAfterSeconds } : {}),
        ...(globalFailure.locked ? { globalRetryAfterSeconds: globalFailure.retryAfterSeconds } : {}),
      })
      // 达到上限的这一次仍回「密码不正确」；锁定从下一次尝试开始生效（429）。
      sendLoginPage(req, res, {
        error: core.totpRequired() ? 'wrong_otp' : 'wrong',
        next,
        status: 401,
        legacyCsrf: mode === 'legacy',
      })
    }
    let result
    try {
      result = await core.verify(password)
    } catch (error) {
      log(`[dsh-gate] 口令校验异常：${error instanceof Error ? error.message : String(error)}`)
      sendLoginPage(req, res, { error: 'internal', next, status: 500, legacyCsrf: mode === 'legacy' })
      return
    }
    if (!result.ok) {
      registerFailure('password')
      return
    }
    let secondFactor = 'none'
    if (core.totpRequired()) {
      const code = form.get('code') ?? form.get('totp') ?? ''
      let second
      try {
        second = await core.verifySecondFactor(code)
      } catch (error) {
        log(`[dsh-gate] 验证码校验异常：${error instanceof Error ? error.message : String(error)}`)
        sendLoginPage(req, res, { error: 'internal', next, status: 500, legacyCsrf: mode === 'legacy' })
        return
      }
      if (!second.ok) {
        registerFailure('totp')
        return
      }
      secondFactor = second.usedRecovery === true ? 'recovery' : 'totp'
    }
    limiter.succeed(ip)
    // 成功登录说明不是猜口令：清掉该 IP 与全局失败计数，避免历史失败把全员锁在 429。
    globalLimiter.succeed('global')
    const newDevice = core.markKnownClient(clientHash(ip, req.headers['user-agent']))
    if (newDevice || cfg.notifyNewDeviceOnly === false) {
      nudge.send({
        event: 'login_success',
        ip,
        userAgent: String(req.headers['user-agent'] ?? '').slice(0, 200),
        newDevice,
        secondFactor,
        at: new Date().toISOString(),
      })
    }
    const created = core.createSession({ ua: req.headers['user-agent'], ip })
    // 登录时落一次盘，DSH/插件重启后会话仍然有效。
    await core.flushSessions()
    const issued = issueFor(req, { sid: created.sid, iat: created.iat })
    audit.record('login_success', {
      ip,
      userAgent: req.headers['user-agent'],
      expiresAt: issued.expiresAt,
      sid: created.sid.slice(0, 8),
      secondFactor,
      ...(mode === 'legacy' ? { client: 'pocket-legacy' } : {}),
    })
    redirect(res, next ?? '/', [sessionCookieValue(req, issued)], mode === 'legacy' ? 302 : 303)
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async function handleRequest(req, res) {
    await core.refresh().catch(() => {})
    noteEpoch()
    const url = parseRequest(req.url)
    const pathname = url.pathname
    const method = req.method ?? 'GET'
    const startedAt = Date.now()
    const ip = clientIp(req, cfg.trustProxy)
    metrics.requests += 1
    res.once('finish', () => {
      if (res.statusCode >= 400 && res.statusCode < 500) metrics.status4xx += 1
      if (res.statusCode >= 500) metrics.status5xx += 1
      access?.record({
        ts: new Date().toISOString(),
        method,
        path: pathname,
        status: res.statusCode,
        ms: Date.now() - startedAt,
        ip,
      })
    })

    if (!ipAllowed(ip)) {
      sendText(res, 403, 'dsh-gate: ip not allowed\n')
      access?.record({ ts: new Date().toISOString(), method, path: pathname, status: 403, ms: Date.now() - startedAt, ip, denied: 'ip-allowlist' })
      return
    }

    if (pathname === HEALTH_PATH) {
      // 公网经 Caddy 一定带 X-Forwarded-For；只对回环直连返回详情，避免泄露内部拓扑。
      const local = isLocalProbe(req)
      const body = local
        ? {
            ok: true,
            configured: core.status().configured,
            upstream: cfg.upstream,
            version: 1,
            sessions: core.sessionCount(),
            sessionIdleDays: cfg.sessionIdleDays,
            sessionDays: cfg.sessionDays,
            dshCookie: typeof probe === 'function' ? probe() : undefined,
            metrics: { ...metrics },
          }
        : { ok: true }
      sendText(res, 200, `${JSON.stringify(body)}\n`, { 'content-type': 'application/json; charset=utf-8' })
      return
    }

    if (pathname === LEGACY_LOGIN_PATH) {
      if (method === 'GET' || method === 'HEAD') {
        if (sessionOf(req) !== undefined) {
          redirect(res, sanitizeNext(url.searchParams.get('next') ?? undefined) ?? '/', undefined, 302)
          return
        }
        // dsh-pocket 的网页登录会直接 GET 这个地址拿 CSRF，所以这里返回登录页本身，
        // 同时下发它认识的 dsh_csrf Cookie（浏览器表单仍然 POST 到 /__gate/login）。
        sendLoginPage(req, res, {
          next: url.searchParams.get('next') ?? undefined,
          headOnly: method === 'HEAD',
          legacyCsrf: true,
        })
        return
      }
      if (method === 'POST') {
        await handleLoginPost(req, res, 'legacy')
        return
      }
      sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD, POST' })
      return
    }

    if (pathname === LOGIN_PATH) {
      if (method === 'GET' || method === 'HEAD') {
        const session = sessionOf(req)
        if (session !== undefined) {
          redirect(res, sanitizeNext(url.searchParams.get('next') ?? undefined) ?? '/')
          return
        }
        sendLoginPage(req, res, { next: url.searchParams.get('next') ?? undefined, headOnly: method === 'HEAD' })
        return
      }
      if (method === 'POST') {
        await handleLoginPost(req, res)
        return
      }
      sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD, POST' })
      return
    }

    if (pathname === LOGOUT_PATH) {
      if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
        sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD, POST' })
        return
      }
      // GET 只出确认页，不吊销；避免任何人用一条链接/图片把所有人的会话踢掉。
      if (method === 'GET' || method === 'HEAD') {
        if (sessionOf(req) === undefined) {
          redirect(res, LOGIN_PATH, undefined, 302)
          return
        }
        const csrf = randomToken(32)
        const cookie = serializeCookie(CSRF_COOKIE, csrf, {
          maxAgeSeconds: 600,
          secure: secureCookie(req),
          sameSite: 'Lax',
        })
        sendHtml(
          res,
          200,
          renderLogoutPage({ locale: localeOf(req), csrf, host: req.headers.host ?? 'localhost' }),
          { cookies: [cookie], headOnly: method === 'HEAD' },
        )
        return
      }
      // POST：必须带有效会话 + CSRF 双提交，才真正吊销全部会话。
      if (sessionOf(req) === undefined) {
        redirect(res, LOGIN_PATH, [clearedSessionCookie(req)], 302)
        return
      }
      let form
      try {
        form = await readForm(req)
      } catch {
        sendHtml(res, 413, renderLogoutErrorPage({ locale: localeOf(req) }))
        return
      }
      const csrfCookie = parseCookies(req.headers.cookie).get(CSRF_COOKIE)
      const csrfField = form.get('csrf')
      if (typeof csrfCookie !== 'string' || typeof csrfField !== 'string' || !safeEqual(csrfCookie, csrfField)) {
        sendHtml(res, 403, renderLogoutErrorPage({ locale: localeOf(req) }))
        return
      }
      const ip = clientIp(req, cfg.trustProxy)
      try {
        await core.revokeAll()
      } catch (error) {
        log(`[dsh-gate] 退出登录时吊销会话失败：${error instanceof Error ? error.message : String(error)}`)
      }
      closeUpgraded()
      audit.record('logout', { ip })
      redirect(res, LOGIN_PATH, [clearedSessionCookie(req)])
      return
    }

    if (pathname === SESSIONS_PATH) {
      if (method !== 'GET' && method !== 'HEAD') {
        sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD' })
        return
      }
      const session = sessionOf(req)
      if (session === undefined) {
        redirect(res, LOGIN_PATH, undefined, 302)
        return
      }
      const csrf = randomToken(32)
      const cookie = serializeCookie(CSRF_COOKIE, csrf, {
        maxAgeSeconds: 600,
        secure: secureCookie(req),
        sameSite: 'Lax',
      })
      sendHtml(
        res,
        200,
        renderSessionsPage({
          locale: localeOf(req),
          sessions: core.listSessions(),
          currentSid: session.sid,
          csrf,
          idleDays: cfg.sessionIdleDays,
          absoluteDays: cfg.sessionDays,
          host: req.headers.host ?? 'localhost',
        }),
        { cookies: [cookie], headOnly: method === 'HEAD' },
      )
      return
    }

    if (pathname === API_SETTINGS_PATH) {
      const session = sessionOf(req)
      if (session === undefined) {
        sendJson(res, 401, { ok: false, error: 'unauthorized' })
        return
      }
      if (method === 'GET' || method === 'HEAD') {
        const csrf = randomToken(32)
        const cookie = serializeCookie(CSRF_COOKIE, csrf, {
          maxAgeSeconds: 3600,
          secure: secureCookie(req),
          sameSite: 'Lax',
        })
        const config = {}
        for (const key of EDITABLE_KEYS) config[key] = cfg[key]
        const pending = core.pendingTotp()
        res.setHeader('set-cookie', cookie)
        sendJson(res, 200, {
          ok: true,
          config,
          status: {
            username: core.status().username,
            sessions: core.sessionCount(),
            totp: core.totpRequired(),
            version: VERSION,
          },
          pendingTotp:
            pending === undefined
              ? null
              : {
                  secret: pending.secret,
                  uri: otpauthUrl({
                    secret: pending.secret,
                    issuer: pending.issuer,
                    account: core.status().username,
                  }),
                },
          csrf,
        })
        return
      }
      if (method !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'method not allowed' })
        return
      }
      const csrfCookie = parseCookies(req.headers.cookie).get(CSRF_COOKIE)
      const csrfHeader = req.headers['x-dsh-gate-csrf']
      if (
        typeof csrfCookie !== 'string' ||
        typeof csrfHeader !== 'string' ||
        !safeEqual(csrfCookie, csrfHeader)
      ) {
        sendJson(res, 403, { ok: false, error: 'invalid csrf token' })
        return
      }
      let payload
      try {
        payload = await readJson(req)
      } catch {
        sendJson(res, 400, { ok: false, error: 'invalid json' })
        return
      }
      if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
        sendJson(res, 400, { ok: false, error: 'invalid payload' })
        return
      }
      const ip = clientIp(req, cfg.trustProxy)
      const action = typeof payload.action === 'string' ? payload.action : 'save-settings'

      if (action === 'save-settings') {
        const section = typeof payload.section === 'string' ? payload.section : undefined
        const values = payload.values !== null && typeof payload.values === 'object' ? payload.values : {}
        const { patch, errors } = parseSettingsForm(values, section)
        if (Object.keys(errors).length > 0) {
          sendJson(res, 400, { ok: false, error: 'invalid fields', fields: errors })
          return
        }
        try {
          await saveSettings({ dataDir: cfg.dataDir, patch })
          audit.record('settings_saved', { ip, keys: Object.keys(patch), via: 'native' })
          sendJson(res, 200, { ok: true, requiresReload: true })
        } catch (error) {
          sendJson(res, 400, { ok: false, error: error instanceof Error ? error.message : String(error) })
        }
        return
      }

      if (action === 'change-password') {
        const current = typeof payload.current === 'string' ? payload.current : ''
        const next = typeof payload.next === 'string' ? payload.next : ''
        const gate = settingsLimiter.check(ip)
        if (gate.locked) {
          sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: gate.retryAfterSeconds })
          return
        }
        if (next.length < 8) {
          sendJson(res, 400, { ok: false, error: 'password_too_short' })
          return
        }
        const verified = await core.verify(current)
        if (!verified.ok) {
          const failed = settingsLimiter.fail(ip)
          if (failed.locked) {
            sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: failed.retryAfterSeconds })
          } else {
            sendJson(res, 401, { ok: false, error: 'wrong_password' })
          }
          return
        }
        settingsLimiter.succeed(ip)
        await core.changePassword(next)
        closeUpgraded()
        audit.record('password_changed', { ip, via: 'native' })
        sendJson(res, 200, { ok: true, loggedOut: true })
        return
      }

      if (action === 'logout') {
        await core.revokeAll()
        closeUpgraded()
        audit.record('logout_all', { ip, via: 'native' })
        sendJson(res, 200, { ok: true, loggedOut: true })
        return
      }

      if (action === 'totp-begin') {
        const started = await core.beginTotp('DSH')
        audit.record('totp_setup_started', { ip, via: 'native' })
        sendJson(res, 200, {
          ok: true,
          secret: started.secret,
          uri: started.uri,
        })
        return
      }

      if (action === 'totp-confirm') {
        const gate = settingsLimiter.check(ip)
        if (gate.locked) {
          sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: gate.retryAfterSeconds })
          return
        }
        const result = await core.confirmTotp(typeof payload.code === 'string' ? payload.code : '')
        if (!result.ok) {
          if (result.expired !== true) {
            const failed = settingsLimiter.fail(ip)
            audit.record('totp_confirm_failed', {
              ip,
              via: 'native',
              throttled: failed.locked,
              ...(failed.locked ? { retryAfterSeconds: failed.retryAfterSeconds } : {}),
            })
            if (failed.locked) {
              sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: failed.retryAfterSeconds })
              return
            }
          }
          sendJson(res, 400, { ok: false, error: result.expired === true ? 'expired' : 'wrong_code' })
          return
        }
        settingsLimiter.succeed(ip)
        closeUpgraded()
        audit.record('totp_enabled', { ip, via: 'native' })
        sendJson(res, 200, { ok: true, recovery: result.recovery, loggedOut: true })
        return
      }

      if (action === 'totp-cancel') {
        await core.cancelTotp()
        sendJson(res, 200, { ok: true })
        return
      }

      if (action === 'totp-disable') {
        const gate = settingsLimiter.check(ip)
        if (gate.locked) {
          sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: gate.retryAfterSeconds })
          return
        }
        const result = await core.disableTotp(typeof payload.code === 'string' ? payload.code : '')
        if (!result.ok) {
          const failed = settingsLimiter.fail(ip)
          audit.record('totp_disable_failed', {
            ip,
            via: 'native',
            throttled: failed.locked,
            ...(failed.locked ? { retryAfterSeconds: failed.retryAfterSeconds } : {}),
          })
          if (failed.locked) {
            sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSeconds: failed.retryAfterSeconds })
            return
          }
          sendJson(res, 400, { ok: false, error: 'wrong_code' })
          return
        }
        settingsLimiter.succeed(ip)
        closeUpgraded()
        audit.record('totp_disabled', { ip, via: 'native' })
        sendJson(res, 200, { ok: true, loggedOut: true })
        return
      }

      sendJson(res, 400, { ok: false, error: 'unknown action' })
      return
    }

    if (pathname === AUDIT_PATH) {
      if (method !== 'GET' && method !== 'HEAD') {
        sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD' })
        return
      }
      const session = sessionOf(req)
      if (session === undefined) {
        redirect(res, LOGIN_PATH, undefined, 302)
        return
      }
      let all = []
      try {
        all = typeof readAudit === 'function' ? await readAudit(1000) : []
      } catch (error) {
        log(`[dsh-gate] 读取审计日志失败：${error instanceof Error ? error.message : String(error)}`)
      }
      const params = parseRequest(req.url).searchParams
      const event = params.get('event') ?? ''
      const q = (params.get('q') ?? '').trim().toLowerCase()
      const events = [...new Set(all.map((entry) => String(entry.event ?? '')).filter((name) => name !== ''))].sort()
      const filtered = all.filter((entry) => {
        if (event !== '' && entry.event !== event) return false
        if (q === '') return true
        return JSON.stringify(entry).toLowerCase().includes(q)
      })
      const pageSize = 50
      const pages = Math.max(1, Math.ceil(filtered.length / pageSize))
      const requested = Number.parseInt(params.get('page') ?? '1', 10)
      const page = Math.min(pages, Math.max(1, Number.isInteger(requested) ? requested : 1))
      sendHtml(
        res,
        200,
        renderAuditPage({
          locale: localeOf(req),
          entries: filtered.slice((page - 1) * pageSize, page * pageSize),
          total: filtered.length,
          page,
          pages,
          events,
          event,
          q: params.get('q') ?? '',
          host: req.headers.host ?? 'localhost',
        }),
        { headOnly: method === 'HEAD' },
      )
      return
    }

    if (pathname === ACCESS_PATH) {
      if (method !== 'GET' && method !== 'HEAD') {
        sendText(res, 405, 'method not allowed\n', { allow: 'GET, HEAD' })
        return
      }
      if (sessionOf(req) === undefined) {
        redirect(res, LOGIN_PATH, undefined, 302)
        return
      }
      const enabled = access !== undefined
      const all = enabled ? readJsonlTail(cfg.dataDir, 'access.jsonl', 2000) : []
      const params = parseRequest(req.url).searchParams
      const q = (params.get('q') ?? '').trim().toLowerCase()
      const filtered = q === '' ? all : all.filter((entry) => JSON.stringify(entry).toLowerCase().includes(q))
      const pageSize = 100
      const pages = Math.max(1, Math.ceil(filtered.length / pageSize))
      const requested = Number.parseInt(params.get('page') ?? '1', 10)
      const page = Math.min(pages, Math.max(1, Number.isInteger(requested) ? requested : 1))
      sendHtml(
        res,
        200,
        renderAccessPage({
          locale: localeOf(req),
          entries: filtered.slice((page - 1) * pageSize, page * pageSize),
          total: filtered.length,
          page,
          pages,
          q: params.get('q') ?? '',
          enabled,
        }),
        { headOnly: method === 'HEAD' },
      )
      return
    }

    if (pathname === SESSIONS_REVOKE_PATH) {
      if (method !== 'POST') {
        sendText(res, 405, 'method not allowed\n', { allow: 'POST' })
        return
      }
      const session = sessionOf(req)
      if (session === undefined) {
        redirect(res, LOGIN_PATH, [clearedSessionCookie(req)], 302)
        return
      }
      let form
      try {
        form = await readForm(req)
      } catch {
        sendText(res, 413, 'dsh-gate: form too large\n')
        return
      }
      const csrfCookie = parseCookies(req.headers.cookie).get(CSRF_COOKIE)
      const csrfField = form.get('csrf')
      if (typeof csrfCookie !== 'string' || typeof csrfField !== 'string' || !safeEqual(csrfCookie, csrfField)) {
        sendText(res, 403, 'dsh-gate: invalid csrf token\n')
        return
      }
      const sid = form.get('sid')
      if (typeof sid !== 'string' || sid === '') {
        sendText(res, 400, 'dsh-gate: missing sid\n')
        return
      }
      const revoked = await core.revokeSession(sid)
      closeUpgraded(sid)
      audit.record('session_revoked', {
        ip: clientIp(req, cfg.trustProxy),
        sid: sid.slice(0, 8),
        self: sid === session.sid,
        found: revoked,
      })
      if (sid === session.sid) {
        redirect(res, LOGIN_PATH, [clearedSessionCookie(req)], 302)
      } else {
        redirect(res, SESSIONS_PATH, undefined, 303)
      }
      return
    }

    const state = core.status()
    if (!state.configured) {
      if (wantsHtml(req)) {
        sendHtml(res, 503, renderNoticePage({ locale: localeOf(req), kind: 'notConfigured', dataDir: cfg.dataDir }), { headOnly: req.method === 'HEAD' })
      } else {
        sendText(res, 503, 'dsh-gate: not configured\n')
      }
      return
    }

    const session = sessionOf(req)
    if (session === undefined) {
      if (wantsHtml(req)) {
        const next = method === 'GET' ? encodeURIComponent(pathname + url.search) : undefined
        redirect(res, next === undefined ? LOGIN_PATH : `${LOGIN_PATH}?next=${next}`, undefined, 302)
      } else {
        sendText(res, 401, renderUnauthorizedText())
      }
      return
    }

    // 每个已认证请求都刷新 lastSeen；剩余寿命不足空闲期一半时续期（iat 不变，绝对寿命不延长）。
    core.touchSession(session.sid)
    const now = Date.now()
    const refreshThreshold = Math.min((cfg.sessionIdleDays * 86400_000) / 2, (cfg.sessionDays * 86400_000) / 4)
    if (session.expiresAt - now < refreshThreshold) {
      try {
        const issued = issueFor(req, { sid: session.sid, iat: session.issuedAt })
        if (issued.expiresAt > session.expiresAt + 60_000) res.setHeader('set-cookie', sessionCookieValue(req, issued))
      } catch {
        /* 续期失败不阻塞本次请求 */
      }
    }

    proxy.forward(req, res).catch((error) => {
      log(`[dsh-gate] 反代异常：${error instanceof Error ? error.message : String(error)}`)
      if (!res.headersSent) sendText(res, 502, 'dsh-gate: proxy failure\n')
      else res.destroy()
    })
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:stream').Duplex} socket
   * @param {Buffer} head
   */
  async function handleUpgrade(req, socket, head) {
    await core.refresh().catch(() => {})
    noteEpoch()
    const url = parseRequest(req.url)
    if (url.pathname.startsWith('/__gate/') || url.pathname === LEGACY_LOGIN_PATH) {
      socket.destroy()
      return
    }
    const ip = clientIp(req, cfg.trustProxy)
    if (!ipAllowed(ip)) {
      socket.write('HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
      socket.end()
      return
    }
    const session = sessionOf(req)
    if (session === undefined) {
      socket.write('HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
      socket.end()
      return
    }
    upgraded.set(socket, session.sid)
    try {
      await proxy.upgrade(req, socket, head)
    } catch (error) {
      upgraded.delete(socket)
      socket.destroy()
      throw error
    }
  }

  return {
    server,
    /** @param {number} [port] */
    listen(port = cfg.port) {
      return new Promise((resolve, reject) => {
        const onError = (error) => {
          server.off('listening', onListening)
          reject(error)
        }
        const onListening = () => {
          server.off('error', onError)
          resolve(server.address())
        }
        server.once('error', onError)
        server.once('listening', onListening)
        server.listen(port, cfg.host)
      })
    },
    close() {
      clearInterval(wsSweep)
      for (const socket of upgraded.keys()) socket.destroy()
      upgraded.clear()
      return new Promise((resolve) => {
        server.close(() => resolve())
        server.closeAllConnections?.()
      })
    },
    mintAuthority(req) {
      return String(req.headers.host ?? '')
    },
  }
}
