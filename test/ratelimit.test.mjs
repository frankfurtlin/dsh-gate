import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RateLimiter, clientIp, normalizeIp } from '../lib/ratelimit.js'

function limiter(options = {}) {
  let now = 1_000_000
  const instance = new RateLimiter({
    maxFailures: 3,
    windowMs: 60_000,
    lockMs: 300_000,
    now: () => now,
    ...options,
  })
  return {
    instance,
    advance(ms) {
      now += ms
    },
    at() {
      return now
    },
  }
}

test('失败达上限后锁定，锁定期内成功也不放行', () => {
  const { instance, advance } = limiter()
  assert.deepEqual(instance.check('1.2.3.4'), { locked: false, retryAfterSeconds: 0, remaining: 3 })
  instance.fail('1.2.3.4')
  instance.fail('1.2.3.4')
  assert.equal(instance.check('1.2.3.4').remaining, 1)
  const third = instance.fail('1.2.3.4')
  assert.equal(third.locked, true)
  assert.equal(instance.check('1.2.3.4').locked, true)
  instance.succeed('1.2.3.4')
  assert.equal(instance.check('1.2.3.4').locked, true, '锁定期内的 succeed 不应解锁')
  advance(300_001)
  assert.equal(instance.check('1.2.3.4').locked, false)
})

test('窗口过后失败计数清零', () => {
  const { instance, advance } = limiter()
  instance.fail('5.6.7.8')
  instance.fail('5.6.7.8')
  advance(60_001)
  assert.equal(instance.check('5.6.7.8').remaining, 3)
})

test('不同 IP 互不影响', () => {
  const { instance } = limiter()
  instance.fail('1.1.1.1')
  instance.fail('1.1.1.1')
  instance.fail('1.1.1.1')
  assert.equal(instance.check('1.1.1.1').locked, true)
  assert.equal(instance.check('2.2.2.2').locked, false)
})

test('prune 清掉过期记录', () => {
  const { instance, advance } = limiter()
  instance.fail('9.9.9.9')
  advance(600_000)
  instance.prune()
  assert.equal(instance.entries.size, 0)
})

test('clientIp 识别 IPv4/IPv6 并回退 socket', () => {
  assert.equal(normalizeIp('::ffff:203.0.113.7'), '203.0.113.7')
  assert.equal(normalizeIp('::1'), '::1')
  assert.equal(normalizeIp('2606:4700::1111'), '2606:4700::1111')
  assert.equal(normalizeIp('not-an-ip'), 'unknown')
  assert.equal(normalizeIp('999.1.1.1'), 'unknown')

  const req = { headers: { 'x-forwarded-for': '203.0.113.7, 10.0.0.1' }, socket: { remoteAddress: '127.0.0.1' } }
  assert.equal(clientIp(req, true), '203.0.113.7')
  assert.equal(clientIp(req, false), '127.0.0.1')
  const spoofed = { headers: { 'x-forwarded-for': 'garbage' }, socket: { remoteAddress: '::ffff:10.1.2.3' } }
  assert.equal(clientIp(spoofed, true), '10.1.2.3')
})


test('限速状态可序列化并在重启后恢复', () => {
  const now = 1_000_000
  const first = new RateLimiter({ maxFailures: 3, windowMs: 60_000, lockMs: 120_000, now: () => now })
  first.fail('1.2.3.4')
  first.fail('1.2.3.4')
  first.fail('1.2.3.4')
  const dump = first.toJSON()

  const second = new RateLimiter({ maxFailures: 3, windowMs: 60_000, lockMs: 120_000, now: () => now })
  second.restore(dump)
  const checked = second.check('1.2.3.4')
  assert.equal(checked.locked, true)
  assert.ok(checked.retryAfterSeconds > 0)
})
