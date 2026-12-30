import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  base32Decode,
  base32Encode,
  generateRecoveryCodes,
  generateTotpSecret,
  otpauthUrl,
  totpCode,
  verifyTotp,
  verifyTotpStep,
} from '../lib/totp.js'

const rfcSecret = base32Encode(Buffer.from('12345678901234567890'))

test('RFC 6238 SHA-1 测试向量', () => {
  const vectors = [
    [59_000, '94287082'],
    [1_111_111_109_000, '07081804'],
    [1_111_111_111_000, '14050471'],
    [1_234_567_890_000, '89005924'],
    [2_000_000_000_000, '69279037'],
    [20_000_000_000_000, '65353130'],
  ]
  for (const [time, expected] of vectors) {
    assert.equal(totpCode(rfcSecret, time, { digits: 8 }), expected)
  }
})

test('窗口内接受，窗口外拒绝', () => {
  const now = 1_800_000_000_000
  const code = totpCode(rfcSecret, now)
  assert.equal(verifyTotp(rfcSecret, code, { now }), true)
  assert.equal(verifyTotp(rfcSecret, code, { now: now + 30_000 }), true)
  assert.equal(verifyTotp(rfcSecret, code, { now: now + 31_000 }), true)
  assert.equal(verifyTotp(rfcSecret, code, { now: now + 61_000 }), false)
  assert.equal(verifyTotp(rfcSecret, code, { now: now, window: 0 }), true)
  assert.equal(verifyTotp(rfcSecret, '000000', { now }), false)
  assert.equal(verifyTotp(rfcSecret, 'not-a-code', { now }), false)
})

test('verifyTotpStep 返回命中的时间步，窗口外/非法码返回 undefined', () => {
  const now = 1_800_000_000_000
  const step = Math.floor(now / 1000 / 30)
  assert.equal(verifyTotpStep(rfcSecret, totpCode(rfcSecret, now), { now }), step)
  assert.equal(verifyTotpStep(rfcSecret, totpCode(rfcSecret, now + 30_000), { now }), step + 1)
  assert.equal(verifyTotpStep(rfcSecret, totpCode(rfcSecret, now - 30_000), { now }), step - 1)
  assert.equal(verifyTotpStep(rfcSecret, totpCode(rfcSecret, now + 61_000), { now }), undefined)
  assert.equal(verifyTotpStep(rfcSecret, 'not-a-code', { now }), undefined)
})

test('Base32 往返与非法字符', () => {
  const raw = Buffer.from('hello-totp-世界', 'utf8')
  assert.deepEqual(base32Decode(base32Encode(raw)), raw)
  assert.throws(() => base32Decode('0189'), /invalid base32/u)
})

test('密钥与恢复码格式', () => {
  const secret = generateTotpSecret()
  assert.match(secret, /^[A-Z2-7]+$/u)
  assert.deepEqual(base32Decode(secret).byteLength, 20)
  const codes = generateRecoveryCodes(10)
  assert.equal(codes.length, 10)
  assert.equal(new Set(codes).size, 10)
  for (const code of codes) assert.match(code, /^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/u)
  const url = otpauthUrl({ secret, issuer: 'DSH', account: 'admin' })
  assert.match(url, /^otpauth:\/\/totp\/DSH%3Aadmin\?/u)
  assert.match(url, /secret=/u)
})
