/**
 * 反向代理：把公网请求转给本机 DSH Web（默认 127.0.0.1:3080），
 * 并在服务端注入换好的 `dsh-auth-*` Cookie。
 *
 * 只做搬运，不做缓冲：请求体、响应体、SSE、WebSocket 全部流式透传，
 * 否则大文件上传、会话流和终端会卡。
 */
import http from 'node:http'
import https from 'node:https'
import { Transform } from 'node:stream'
import { SESSION_COOKIE, CSRF_COOKIE } from './session.js'

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

const DROP_RESPONSE_COOKIES = [/^dsh-auth-/iu, new RegExp(`^${SESSION_COOKIE}=`, 'iu'), new RegExp(`^${CSRF_COOKIE}=`, 'iu')]

/** @param {string | undefined} cookie @param {string | undefined} injected */
function rebuildCookie(cookie, injected) {
  const parts = []
  if (typeof cookie === 'string') {
    for (const segment of cookie.split(';')) {
      const trimmed = segment.trim()
      if (trimmed === '') continue
      const at = trimmed.indexOf('=')
      const name = at === -1 ? trimmed : trimmed.slice(0, at)
      if (name === SESSION_COOKIE || name === CSRF_COOKIE) continue
      if (name.startsWith('dsh-auth-')) continue
      parts.push(trimmed)
    }
  }
  if (injected !== undefined && injected !== '') parts.push(injected)
  return parts.join('; ')
}

/** @param {import('node:http').IncomingMessage} req @param {string} injected */
function requestHeaders(req, injected) {
  /** @type {Record<string, string | string[]>} */
  const headers = {}
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) continue
    if (HOP_BY_HOP.has(name)) continue
    if (name === 'host' || name === 'cookie') continue
    headers[name] = value
  }
  headers.host = req.headers.host ?? ''
  const cookie = rebuildCookie(req.headers.cookie, injected)
  if (cookie !== '') headers.cookie = cookie
  const forwardedFor = headers['x-forwarded-for']
  if (forwardedFor === undefined) {
    const remote = req.socket.remoteAddress
    if (remote !== undefined) headers['x-forwarded-for'] = remote
  }
  if (headers['x-forwarded-proto'] === undefined) headers['x-forwarded-proto'] = 'http'
  return headers
}

/** @param {import('node:http').IncomingHttpHeaders} headers */
function responseHeaders(headers) {
  /** @type {Record<string, string | string[]>} */
  const out = {}
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) continue
    if (HOP_BY_HOP.has(name)) continue
    if (name === 'set-cookie') continue
    out[name] = value
  }
  const setCookie = headers['set-cookie']
  if (setCookie !== undefined) {
    const list = (Array.isArray(setCookie) ? setCookie : [setCookie]).filter((cookie) => !isInternalCookie(cookie))
    if (list.length > 0) out['set-cookie'] = list
  }
  return out
}

/** @param {string} cookie */
function isInternalCookie(cookie) {
  return DROP_RESPONSE_COOKIES.some((pattern) => pattern.test(cookie.trim()))
}

/**
 * @param {{ cfg: import('./config.js').GateConfig, mint: (authority: string) => Promise<string>, invalidate: (authority: string) => void, log: (message: string) => void }} options
 */
export function createProxy({ cfg, mint, invalidate, log }) {
  const transport = cfg.upstreamProtocol === 'https:' ? https : http
  const Agent = transport === https ? https.Agent : http.Agent
  // 2026-12-03：keep-alive 池原来没有空闲上限，插件热重载留下的旧 Agent 会各自囤一批
  // 到 3080 的空闲连接（实测 66 条 stale）。maxFreeSockets 只影响「空闲」socket，
  // 不碰在途请求/流，所以 SSE 与长回合不会被误杀。
  const agent = new Agent({ keepAlive: true, maxSockets: 256, maxFreeSockets: 4, scheduling: 'lifo' })

  /**
   * 一次上游往返。resolve 'retry' 表示上游 401 且当前请求可以安全重放。
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {{ method: string, path: string, headers: Record<string, string | string[]>, body: boolean }} plan
   * @returns {Promise<'done' | 'retry'>}
   */
  function sendOnce(req, res, { method, path, headers, body }) {
    return new Promise((resolve, reject) => {
      const maxBody = cfg.maxRequestBodyBytes
      // SSE/流式响应会长期占用连接：不走 keep-alive 池，否则长连接会把池占满，
      // 后续普通请求（包括登录后的首页）只能无限排队，表现为「登录不进去」。
      const streaming = String(headers.accept ?? '').includes('text/event-stream')
      const request = transport.request(
        {
          hostname: cfg.upstreamHostname,
          port: cfg.upstreamPort,
          method,
          path,
          headers,
          agent: streaming ? false : agent,
        },
        (response) => {
          const status = response.statusCode ?? 502
          if (status === 401 && !res.headersSent && !body) {
            response.resume()
            resolve('retry')
            return
          }
          request.setTimeout(0)
          const headersOut = responseHeaders(response.headers)
          if (response.statusMessage) res.writeHead(status, response.statusMessage, headersOut)
          else res.writeHead(status, headersOut)
          response.pipe(res)
          response.on('error', () => res.destroy())
          resolve('done')
        },
      )
      request.on('error', reject)
      request.setTimeout(cfg.upstreamTimeoutMs, () => request.destroy(new Error('上游响应超时')))
      if (!body) {
        request.end()
        return
      }
      // 流式转发的同时计数：超过上限直接 413，不把无限慢的大请求喂给上游。
      let total = 0
      const limiter = new Transform({
        transform(chunk, _encoding, callback) {
          total += chunk.length
          if (total > maxBody) {
            const error = new Error('request body too large')
            error.code = 'BODY_TOO_LARGE'
            callback(error)
            return
          }
          callback(null, chunk)
        },
      })
      limiter.on('error', (error) => {
        request.destroy()
        req.unpipe(limiter)
        req.resume()
        if (error.code === 'BODY_TOO_LARGE' && !res.headersSent) {
          res.writeHead(413, {
            'content-type': 'text/plain; charset=utf-8',
            'cache-control': 'no-store',
            connection: 'close',
          })
          res.end('dsh-gate: request body too large\n')
        } else if (!res.headersSent) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' })
          res.end('dsh-gate: request aborted\n')
        } else {
          res.destroy()
        }
        resolve('done')
      })
      req.pipe(limiter).pipe(request)
    })
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async function forward(req, res) {
    const authority = String(req.headers.host ?? '')
    const method = req.method ?? 'GET'
    const path = req.url ?? '/'
    const body = method !== 'GET' && method !== 'HEAD'
    try {
      let cookie = await mint(authority)
      for (let attempt = 0; attempt < 2; attempt += 1) {
        if (res.destroyed) return
        try {
          const outcome = await sendOnce(req, res, {
            method,
            path,
            headers: requestHeaders(req, cookie),
            body,
          })
          if (outcome === 'done') return
          // 401：Cookie 失效（DSH 重启或 authority 变化），换新再试一次。
          invalidate(authority)
          cookie = await mint(authority)
        } catch (error) {
          if (res.destroyed) return
          if (res.headersSent) {
            res.destroy()
            return
          }
          log(`[dsh-gate] 上游请求失败：${method} ${path} — ${error instanceof Error ? error.message : String(error)}`)
          writeFailure(res, 502)
          return
        }
      }
      if (!res.headersSent) writeFailure(res, 502)
    } catch (error) {
      if (res.destroyed) return
      log(`[dsh-gate] 无法取得 DSH Cookie：${error instanceof Error ? error.message : String(error)}`)
      writeFailure(res, 503)
    }
  }

  /**
   * 转发 WebSocket / 其它 HTTP Upgrade。
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:stream').Duplex} socket
   * @param {Buffer} head
   */
  async function upgrade(req, socket, head) {
    const authority = String(req.headers.host ?? '')
    const path = req.url ?? '/'
    let cookie
    try {
      cookie = await mint(authority)
    } catch (error) {
      log(`[dsh-gate] WebSocket 鉴权准备失败：${error instanceof Error ? error.message : String(error)}`)
      rawResponse(socket, 503, 'dsh-gate: upstream cookie unavailable\n')
      return
    }
    const headers = requestHeaders(req, cookie)
    headers.connection = 'Upgrade'
    headers.upgrade = req.headers.upgrade ?? 'websocket'
    openUpstream(socket, req.method ?? 'GET', path, headers, head)
  }

  function openUpstream(socket, method, path, headers, head) {
    const request = transport.request({
      hostname: cfg.upstreamHostname,
      port: cfg.upstreamPort,
      method,
      path,
      headers,
      agent: false,
    })
    request.setTimeout(cfg.upstreamTimeoutMs, () => request.destroy(new Error('上游握手超时')))
    request.on('upgrade', (response, upstreamSocket, upstreamHead) => {
      request.setTimeout(0)
      upstreamSocket.setNoDelay(true)
      upstreamSocket.setTimeout(0)
      const lines = [`HTTP/1.1 ${response.statusCode} ${response.statusMessage ?? 'Switching Protocols'}`]
      for (const [name, value] of Object.entries(response.headers)) {
        for (const item of Array.isArray(value) ? value : [value]) {
          if (item !== undefined) lines.push(`${name}: ${item}`)
        }
      }
      socket.setNoDelay(true)
      socket.write(`${lines.join('\r\n')}\r\n\r\n`)
      if (head.length > 0) upstreamSocket.write(head)
      if (upstreamHead.length > 0) socket.write(upstreamHead)
      socket.resume()
      upstreamSocket.resume()
      socket.pipe(upstreamSocket)
      upstreamSocket.pipe(socket)
      const destroyBoth = () => {
        upstreamSocket.destroy()
        socket.destroy()
      }
      socket.on('error', destroyBoth)
      upstreamSocket.on('error', destroyBoth)
      socket.on('close', () => upstreamSocket.destroy())
      upstreamSocket.on('close', () => socket.destroy())
    })
    request.on('response', (response) => {
      // 上游拒绝升级：把普通响应原样还给客户端再收尾。
      const lines = [`HTTP/1.1 ${response.statusCode} ${response.statusMessage ?? 'Error'}`]
      for (const [name, value] of Object.entries(responseHeaders(response.headers))) {
        for (const item of Array.isArray(value) ? value : [value]) lines.push(`${name}: ${item}`)
      }
      socket.write(`${lines.join('\r\n')}\r\n\r\n`)
      response.pipe(socket)
      response.on('end', () => socket.end())
    })
    request.on('error', (error) => {
      log(`[dsh-gate] WebSocket 上游失败：${error instanceof Error ? error.message : String(error)}`)
      rawResponse(socket, 502, 'dsh-gate: upstream unavailable\n')
    })
    request.end()
  }

  function close() {
    agent.destroy()
  }

  return { forward, upgrade, close }
}

/** @param {import('node:http').ServerResponse | undefined} res @param {number} status */
function writeFailure(res, status) {
  if (res === undefined || res.destroyed) return
  if (res.headersSent) {
    res.destroy()
    return
  }
  const body = status === 503 ? 'dsh-gate: upstream cookie unavailable\n' : 'dsh-gate: upstream unavailable\n'
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'retry-after': status === 503 ? '5' : '10',
  })
  res.end(body)
}

/** @param {import('node:stream').Duplex} socket @param {number} status @param {string} body */
function rawResponse(socket, status, body) {
  const reason = status === 503 ? 'Service Unavailable' : status === 502 ? 'Bad Gateway' : 'Error'
  const payload = Buffer.from(body, 'utf8')
  socket.write(
    `HTTP/1.1 ${status} ${reason}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ${payload.byteLength}\r\nconnection: close\r\n\r\n`,
  )
  socket.end(payload)
}
