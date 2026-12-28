/**
 * DSH 浏览器 Cookie 的服务端交换。
 *
 * 新版本 DSH 用「启动 token → 30 天 authority 绑定 Cookie」保护 Web 入口。
 * token 由两种方式之一暴露：DSH <=0.3 走 `ctx.connection.authenticatedUrl()`；
 * DSH 0.4+ 移除了该方法，改为从 `webserver/entry-url` 事件收集 entry URL 取 token。
 * 本模块拿 token 向本机上游做一次回环请求，把 Host 伪装成公网 authority，换回
 * `dsh-auth-*` Cookie 后缓存在宿主进程里，浏览器永远看不到 token，也不需要改 DSH 本体。
 */
import http from 'node:http'
import https from 'node:https'

const COOKIE_PREFIX = 'dsh-auth-'
const MIN_REMAINING_MS = 60 * 60 * 1000

/**
 * @param {{ cfg: import('./config.js').GateConfig, getConnection: () => any, getEntryUrl?: (baseUrl: string) => string | undefined, log: (msg: string) => void }} options
 */
export function createDshCookieMinter({ cfg, getConnection, getEntryUrl, log }) {
  /** @type {Map<string, { cookie: string, expiresAt: number }>} */
  const cache = new Map()
  /** @type {Map<string, Promise<string>>} */
  const inflight = new Map()
  const agent =
    cfg.upstreamProtocol === 'https:'
      ? new https.Agent({ keepAlive: true, maxSockets: 8 })
      : new http.Agent({ keepAlive: true, maxSockets: 8 })
  const transport = cfg.upstreamProtocol === 'https:' ? https : http

  /**
   * @param {string} authority 浏览器请求的 Host
   * @returns {Promise<string>} `dsh-auth-xxx=...`
   */
  async function mint(authority) {
    const cached = cache.get(authority)
    if (cached !== undefined && cached.expiresAt - Date.now() > MIN_REMAINING_MS) return cached.cookie
    let pending = inflight.get(authority)
    if (pending === undefined) {
      pending = exchange(authority)
        .then((result) => {
          cache.set(authority, result)
          return result.cookie
        })
        .finally(() => inflight.delete(authority))
      inflight.set(authority, pending)
    }
    try {
      return await pending
    } catch (error) {
      // 有旧 Cookie 就先顶着，让上游 401 触发一次重试；没有就如实报错。
      if (cached !== undefined && cached.expiresAt > Date.now()) {
        log(`[dsh-gate] DSH cookie 交换失败，沿用旧 Cookie：${error instanceof Error ? error.message : String(error)}`)
        return cached.cookie
      }
      throw error
    }
  }

  /** @param {string} authority */
  async function exchange(authority) {
    const connection = getConnection()
    const baseUrl = `${cfg.upstream}/`
    let urlString
    if (connection !== undefined && typeof connection.authenticatedUrl === 'function') {
      urlString = connection.authenticatedUrl(baseUrl)
    } else if (typeof getEntryUrl === 'function') {
      urlString = getEntryUrl(baseUrl)
    }
    if (typeof urlString !== 'string' || urlString === '') {
      throw new Error('connection 服务不可用，无法交换 DSH Cookie')
    }
    if (authority === '' || /[\r\n]/u.test(authority) || !/^[A-Za-z0-9.\-:[\]]+$/u.test(authority)) {
      throw new Error(`非法 Host：${JSON.stringify(authority)}`)
    }
    let target
    try {
      target = new URL(urlString)
    } catch (error) {
      throw new Error(`生成启动 URL 失败：${error instanceof Error ? error.message : String(error)}`)
    }
    const token = target.searchParams.get('token')
    if (typeof token !== 'string' || token === '') throw new Error('启动 URL 里没有 token')
    const path = `${target.pathname}?token=${encodeURIComponent(token)}`
    const response = await requestHeaders(transport, agent, {
      hostname: cfg.upstreamHostname,
      port: cfg.upstreamPort,
      method: 'GET',
      path,
      headers: {
        host: authority,
        accept: 'text/html',
        'user-agent': 'dsh-gate/0.1 (cookie exchange)',
        connection: 'close',
      },
      timeout: cfg.upstreamTimeoutMs,
      agent,
    })
    if (response.statusCode < 300 || response.statusCode >= 400) {
      throw new Error(`token 交换被拒绝：HTTP ${response.statusCode}`)
    }
    const cookies = response.headers['set-cookie']
    const list = Array.isArray(cookies) ? cookies : typeof cookies === 'string' ? [cookies] : []
    for (const raw of list) {
      const pair = raw.split(';')[0]?.trim() ?? ''
      const at = pair.indexOf('=')
      if (at <= 0) continue
      const name = pair.slice(0, at)
      if (!name.startsWith(COOKIE_PREFIX)) continue
      const maxAge = /(?:^|;)\s*max-age=(\d+)/iu.exec(raw)
      const seconds = maxAge ? Number(maxAge[1]) : 3600
      return {
        cookie: pair,
        expiresAt: Date.now() + Math.max(60, seconds) * 1000,
      }
    }
    throw new Error('token 交换未返回 dsh-auth-* Cookie')
  }

  function invalidate(authority) {
    cache.delete(authority)
  }

  function close() {
    agent.destroy()
  }

  return { mint, invalidate, close }
}

/**
 * 只要响应头、不要响应体的一次 HTTP 请求。
 * @param {typeof http | typeof https} transport
 * @param {http.Agent | https.Agent} agent
 * @param {http.RequestOptions} options
 * @returns {Promise<{ statusCode: number, headers: http.IncomingHttpHeaders }>}
 */
function requestHeaders(transport, agent, options) {
  return new Promise((resolve, reject) => {
    const request = transport.request({ ...options, agent }, (response) => {
      const { statusCode, headers } = response
      response.resume()
      response.on('end', () => resolve({ statusCode: statusCode ?? 0, headers }))
      response.on('error', reject)
    })
    request.on('timeout', () => request.destroy(new Error('上游响应超时')))
    request.on('error', reject)
    request.end()
  })
}
