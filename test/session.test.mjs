import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  base64url,
  fromBase64url,
  issueSession,
  parseCookies,
  safeEqual,
  sanitizeNext,
  serializeCookie,
  verifySession,
} from '../lib/session.js'

const secret = 'a'.repeat(43)

test('会话 token 往返与空闲过期', () => {
  const now = 1_800_000_000_000
  const issued = issueSession(secret, { absoluteDays: 30, idleDays: 7, sid: 'sid-1', now })
  assert.equal(issued.expiresAt, now + 7 * 86400_000)
  const parsed = verifySession(secret, issued.token, now + 1000, 0)
  assert.ok(parsed)
  assert.equal(parsed.expiresAt, issued.expiresAt)
  assert.equal(parsed.sid, 'sid-1')
  assert.notEqual(parsed.nonce, '')
})

test('续期不延长绝对上限', () => {
  const now = 1_800_000_000_000
  const issued = issueSession(secret, { absoluteDays: 1, idleDays: 30, sid: 'sid-2', iat: now, now: now + 12 * 3600_000 })
  assert.equal(issued.expiresAt, now + 86400_000)
})

test('会话 token 篡改/换密钥/过期都拒绝', () => {
  const now = 1_800_000_000_000
  const { token } = issueSession(secret, { absoluteDays: 1, idleDays: 1, sid: 'sid-3', now, epoch: 3 })
  const parts = token.split('.')
  assert.equal(verifySession(secret, token, now + 1000, 0), undefined, 'epoch 不匹配应拒绝')
  assert.ok(verifySession(secret, token, now + 1000, 3))
  assert.equal(verifySession(secret, token, now + 1000, 4), undefined, 'epoch 变更后旧 token 失效')
  assert.equal(verifySession(secret, `${parts[0]}.${parts[1]}.${parts[2]}x`, now + 1000, 3), undefined)
  assert.equal(verifySession('b'.repeat(43), token, now + 1000, 3), undefined)
  assert.equal(verifySession(secret, token, now + 2 * 86400_000, 3), undefined)
  assert.equal(verifySession(secret, '', now), undefined)
  assert.equal(verifySession(secret, undefined, now), undefined)
  assert.equal(verifySession(secret, 'v1.@@@.@@@', now), undefined)
})

test('base64url 编解码', () => {
  const raw = Buffer.from('hello-世界', 'utf8')
  const encoded = base64url(raw)
  assert.match(encoded, /^[A-Za-z0-9_-]+$/u)
  assert.deepEqual(fromBase64url(encoded), raw)
  assert.equal(fromBase64url('@@@'), undefined)
  assert.equal(fromBase64url('a'), undefined)
  assert.equal(fromBase64url('aGVsbG8='), undefined, '带 padding 的写法不接受')
})

test('safeEqual 只对等长同值返回真', () => {
  assert.equal(safeEqual('abc', 'abc'), true)
  assert.equal(safeEqual('abc', 'abd'), false)
  assert.equal(safeEqual('abc', 'abcd'), false)
})

test('Cookie 解析与序列化', () => {
  const cookies = parseCookies('a=1; dsh_gateway_token=xyz; c=')
  assert.equal(cookies.get('a'), '1')
  assert.equal(cookies.get('dsh_gateway_token'), 'xyz')
  assert.equal(cookies.get('c'), '')
  assert.equal(parseCookies(undefined).size, 0)

  const header = serializeCookie('dsh_gateway_token', 'v', {
    maxAgeSeconds: 3600,
    secure: true,
    sameSite: 'Lax',
    expires: new Date('2026-01-01T00:00:00Z'),
  })
  assert.match(header, /^dsh_gateway_token=v; Path=\//u)
  assert.match(header, /Max-Age=3600/u)
  assert.match(header, /HttpOnly/u)
  assert.match(header, /SameSite=Lax/u)
  assert.match(header, /Secure/u)
  const cleared = serializeCookie('x', '', { maxAgeSeconds: 0 })
  assert.match(cleared, /Max-Age=0/u)
})

test('next 只允许站内路径', () => {
  assert.equal(sanitizeNext('/a/b?c=1'), '/a/b?c=1')
  assert.equal(sanitizeNext('//evil.example'), undefined)
  assert.equal(sanitizeNext('https://evil.example'), undefined)
  assert.equal(sanitizeNext('/a\r\nSet-Cookie: x'), undefined)
  assert.equal(sanitizeNext('/a\\b'), undefined)
  assert.equal(sanitizeNext(''), undefined)
  assert.equal(sanitizeNext(undefined), undefined)
  assert.equal(sanitizeNext(`/${'x'.repeat(3000)}`), undefined)
})
