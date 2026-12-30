/**
 * TOTP（RFC 6238，SHA-1 / 6 位 / 30 秒）与 Base32，无第三方依赖。
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

/** @param {Buffer} buffer */
export function base32Encode(buffer) {
  let bits = 0
  let value = 0
  let output = ''
  for (const byte of buffer) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) output += ALPHABET[(value << (5 - bits)) & 31]
  return output
}

/** @param {string} input */
export function base32Decode(input) {
  const clean = String(input).toUpperCase().replaceAll('=', '').replace(/[\s-]/gu, '')
  let bits = 0
  let value = 0
  const output = []
  for (const char of clean) {
    const index = ALPHABET.indexOf(char)
    if (index === -1) throw new Error(`invalid base32 character: ${char}`)
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(output)
}

/** @param {number} [bytes] */
export function generateTotpSecret(bytes = 20) {
  return base32Encode(randomBytes(bytes))
}

/**
 * @param {string} secret base32
 * @param {number} timeMs
 * @param {{ digits?: number, period?: number }} [options]
 */
export function totpCode(secret, timeMs, { digits = 6, period = 30 } = {}) {
  const counter = Math.floor(timeMs / 1000 / period)
  const buffer = Buffer.alloc(8)
  buffer.writeUInt32BE(Math.floor(counter / 2 ** 32), 0)
  buffer.writeUInt32BE(counter % 2 ** 32, 4)
  const digest = createHmac('sha1', base32Decode(secret)).update(buffer).digest()
  const offset = digest[digest.byteLength - 1] & 0x0f
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)
  return String(binary % 10 ** digits).padStart(digits, '0')
}

/**
 * @param {string} secret
 * @param {string} code
 * @param {{ now?: number, window?: number, digits?: number, period?: number }} [options]
 * @returns {number | undefined} 命中的时间步（自 epoch 起的 period 数）；不匹配返回 undefined
 */
export function verifyTotpStep(secret, code, { now = Date.now(), window = 1, digits = 6, period = 30 } = {}) {
  const normalized = String(code).replace(/\s/gu, '')
  if (!new RegExp(`^\\d{${digits}}$`, 'u').test(normalized)) return undefined
  for (let offset = -window; offset <= window; offset += 1) {
    const timeMs = now + offset * period * 1000
    const candidate = totpCode(secret, timeMs, { digits, period })
    if (timingSafeEqual(Buffer.from(candidate), Buffer.from(normalized))) {
      return Math.floor(timeMs / 1000 / period)
    }
  }
  return undefined
}

/**
 * @param {string} secret
 * @param {string} code
 * @param {{ now?: number, window?: number, digits?: number, period?: number }} [options]
 */
export function verifyTotp(secret, code, options = {}) {
  return verifyTotpStep(secret, code, options) !== undefined
}

/**
 * @param {{ secret: string, issuer: string, account: string, digits?: number, period?: number }} options
 */
export function otpauthUrl({ secret, issuer, account, digits = 6, period = 30 }) {
  const label = encodeURIComponent(`${issuer}:${account}`)
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(period),
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

/** 生成恢复码（不含易混淆字符），返回明文与待存 hash 列表。 */
export function generateRecoveryCodes(count = 10) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const codes = []
  for (let index = 0; index < count; index += 1) {
    const bytes = randomBytes(10)
    let code = ''
    for (let at = 0; at < 10; at += 1) code += alphabet[bytes[at] % alphabet.length]
    codes.push(`${code.slice(0, 5)}-${code.slice(5)}`)
  }
  return codes
}
