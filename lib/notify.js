/**
 * 登录/锁定通知：POST 一个不含秘密的小 JSON 到 webhook（飞书/钉钉/自建都行）。
 * 失败只记日志，绝不影响登录。
 */
import http from 'node:http'
import https from 'node:https'

const MAX_BODY = 16 * 1024

/**
 * @param {{ url?: string, log: (message: string) => void, timeoutMs?: number }} options
 */
export function createNotifier({ url, log, timeoutMs = 5000 }) {
  if (typeof url !== 'string' || url === '') return { send: () => {} }
  let target
  try {
    target = new URL(url)
  } catch {
    log(`[dsh-gate] notifyWebhook 不是合法 URL，已忽略：${url}`)
    return { send: () => {} }
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    log('[dsh-gate] notifyWebhook 只支持 http/https，已忽略')
    return { send: () => {} }
  }
  const transport = target.protocol === 'https:' ? https : http
  const agent = new (target.protocol === 'https:' ? https.Agent : http.Agent)({ keepAlive: true, maxSockets: 2 })

  /** @param {Record<string, unknown>} payload */
  function send(payload) {
    let body
    try {
      body = Buffer.from(JSON.stringify(payload), 'utf8')
    } catch {
      return
    }
    if (body.byteLength > MAX_BODY) return
    const request = transport.request(
      {
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        method: 'POST',
        path: `${target.pathname}${target.search}`,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'content-length': body.byteLength,
          'user-agent': 'dsh-gate/0.1 (notify)',
        },
        agent,
      },
      (response) => {
        response.resume()
        if (response.statusCode >= 400) {
          log(`[dsh-gate] notifyWebhook HTTP ${response.statusCode}`)
        }
      },
    )
    request.setTimeout(timeoutMs, () => request.destroy(new Error('notify timeout')))
    request.on('error', (error) => log(`[dsh-gate] notifyWebhook 失败：${error.message}`))
    request.end(body)
  }

  function close() {
    agent.destroy()
  }

  return { send, close }
}
