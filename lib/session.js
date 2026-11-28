/**
 * 会话与表单相关的小工具，全部是纯函数，方便单测。
 *
 * 会话 cookie 名固定为 `dsh_gateway_token`：dsh-pocket-bridge 用这个名字做
 * 手机端会话核验（它对网关 `GET /` 回环探测），改名会连带手机桥一起坏。
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

export const SESSION_COOKIE = 'dsh_gateway_token'
export const CSRF_COOKIE = 'dsh_gate_csrf'
export const SESSION_VERSION = 1

export function base64url(buffer) {
  return Buffer.from(buffer).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

export function fromBase64url(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/u.test(value) || value.length % 4 === 1) return undefined
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const decoded = Buffer.from(value.replaceAll('-', '+').replaceAll('_', '/') + padding, 'base64')
  return base64url(decoded) === value ? decoded : undefined
}

export function randomToken(bytes = 32) {
  return base64url(randomBytes(bytes))
}

export function safeEqual(left, right) {
  const a = Buffer.from(String(left), 'utf8')
  const b = Buffer.from(String(right), 'utf8')
  return a.byteLength === b.byteLength && timingSafeEqual(a, b)
}

/** 解析 Cookie 头；同名取第一个，值原样返回（不做 URL 解码）。 */
export function parseCookies(header) {
  /** @type {Map<string, string>} */
  const cookies = new Map()
  if (typeof header !== 'string' || header === '') return cookies
  for (const segment of header.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1) continue
    const name = segment.slice(0, at).trim()
    if (name === '' || cookies.has(name)) continue
    cookies.set(name, segment.slice(at + 1).trim())
  }
  return cookies
}

/**
 * @param {string} name
 * @param {string} value
 * @param {{ maxAgeSeconds?: number, secure?: boolean, httpOnly?: boolean, sameSite?: 'Lax'|'Strict'|'None', expires?: Date }} options
 */
export function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${value}`, 'Path=/']
  if (options.maxAgeSeconds !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`)
  if (options.expires !== undefined) parts.push(`Expires=${options.expires.toUTCString()}`)
  if (options.httpOnly !== false) parts.push('HttpOnly')
  parts.push(`SameSite=${options.sameSite ?? 'Lax'}`)
  if (options.secure) parts.push('Secure')
  return parts.join('; ')
}

function signature(secret, body) {
  return createHmac('sha256', secret).update(body).digest()
}

/**
 * 签发会话 token：`v1.<payload>.<hmac>`。
 * exp = min(签发时刻 + absoluteDays, 本次续期时刻 + idleDays)，iat 在续期时保持不变。
 * @param {string} secret
 * @param {{ absoluteDays: number, idleDays: number, epoch?: number, sid: string, iat?: number, now?: number }} options
 */
export function issueSession(secret, { absoluteDays, idleDays, epoch = 0, sid, iat, now = Date.now() }) {
  if (typeof sid !== 'string' || sid === '') throw new Error('issueSession: sid is required')
  const issuedAt = iat ?? now
  const absolute = issuedAt + absoluteDays * 86400_000
  const idle = now + idleDays * 86400_000
  const expiresAt = Math.min(absolute, idle)
  const payload = base64url(
    Buffer.from(
      JSON.stringify({ v: SESSION_VERSION, iat: issuedAt, exp: expiresAt, e: epoch, sid, n: randomToken(12) }),
      'utf8',
    ),
  )
  const body = `v1.${payload}`
  return { token: `${body}.${base64url(signature(secret, body))}`, issuedAt, expiresAt }
}

/**
 * 校验会话 token；任何格式/签名/时间问题一律返回 undefined。
 * @param {string} secret
 * @param {string | undefined} token
 * @param {number} now
 */
export function verifySession(secret, token, now = Date.now(), epoch = 0) {
  if (typeof token !== 'string' || token === '') return undefined
  const parts = token.split('.')
  if (parts.length !== 3 || parts[0] !== 'v1') return undefined
  const [, payload, encodedSignature] = parts
  const body = `v1.${payload}`
  const actual = fromBase64url(encodedSignature)
  const expected = signature(secret, body)
  if (actual === undefined || actual.byteLength !== expected.byteLength) return undefined
  if (!timingSafeEqual(actual, expected)) return undefined
  const raw = fromBase64url(payload)
  if (raw === undefined) return undefined
  let parsed
  try {
    parsed = JSON.parse(raw.toString('utf8'))
  } catch {
    return undefined
  }
  if (typeof parsed !== 'object' || parsed === null) return undefined
  const { v, iat, exp, n, e, sid } = parsed
  if (v !== SESSION_VERSION) return undefined
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)) return undefined
  if (iat > now + 60_000 || exp <= now || exp <= iat) return undefined
  if (typeof n !== 'string' || n === '') return undefined
  if (typeof sid !== 'string' || sid === '') return undefined
  if (e !== epoch) return undefined
  if (exp - iat <= 0) return undefined
  return { issuedAt: iat, expiresAt: exp, nonce: n, epoch: e, sid }
}

/**
 * 只允许站内相对路径，防 open redirect。
 * @param {unknown} value
 * @returns {string | undefined}
 */
export function sanitizeNext(value) {
  if (typeof value !== 'string' || value === '') return undefined
  if (value.length > 2048) return undefined
  if (!value.startsWith('/') || value.startsWith('//')) return undefined
  if (value.includes('\\') || /[\u0000-\u001f\u007f]/u.test(value)) return undefined
  return value
}
