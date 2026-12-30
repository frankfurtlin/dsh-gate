/**
 * 口令与会话密钥的持久化。
 *
 * 文件形如 `~/.dsh/dsh-gate/gate.json`（0600）：
 *   { version, username, password: { algo, ... }, sessionSecret, updatedAt }
 *
 * 支持两种口令记录：
 *   - scrypt（新建/迁移后）：{ algo:'scrypt', N, r, p, salt, hash }
 *   - bcrypt（从 dsh-passwords 的 platform.db 导入，首次成功登录后自动升级为 scrypt）
 */
import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto'
import { mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { promisify } from 'node:util'
import { base64url, fromBase64url, randomToken } from './session.js'
import bcrypt from './vendor/bcryptjs/index.js'

const scrypt = promisify(scryptCallback)

export const STORE_VERSION = 2
const ACCEPTED_VERSIONS = new Set([1, 2])
export const STORE_FILE = 'gate.json'
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 }
const SCRYPT_MAXMEM = 64 * 1024 * 1024

/** 读取时不跟随符号链接之外的路径语义：只认 dataDir 下的固定文件名。 */
export function storePath(dataDir) {
  return path.join(dataDir, STORE_FILE)
}

async function ensureDir(dataDir) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 })
}

/** @param {unknown} value */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * @param {unknown} raw
 * @returns {{ version: 1, username: string, password: Record<string, unknown>, sessionSecret: string, updatedAt?: string }}
 */
function validateStore(raw) {
  if (!isRecord(raw)) throw new Error('dsh-gate: gate.json 不是 JSON 对象')
  if (!ACCEPTED_VERSIONS.has(raw.version)) throw new Error(`dsh-gate: gate.json version 不支持（${String(raw.version)}）`)
  if (typeof raw.username !== 'string' || raw.username === '') throw new Error('dsh-gate: gate.json 缺少 username')
  if (!isRecord(raw.password)) throw new Error('dsh-gate: gate.json 缺少 password')
  if (raw.password.algo !== 'scrypt' && raw.password.algo !== 'bcrypt') {
    throw new Error('dsh-gate: gate.json password.algo 只支持 scrypt / bcrypt')
  }
  if (typeof raw.sessionSecret !== 'string' || raw.sessionSecret.length < 32) {
    throw new Error('dsh-gate: gate.json 缺少有效的 sessionSecret')
  }
  if (raw.sessionEpoch !== undefined && (!Number.isSafeInteger(raw.sessionEpoch) || raw.sessionEpoch < 0)) {
    throw new Error('dsh-gate: gate.json sessionEpoch 必须是自然数')
  }
  if (raw.sessions !== undefined && !isRecord(raw.sessions)) {
    throw new Error('dsh-gate: gate.json sessions 必须是对象')
  }
  if (raw.knownClients !== undefined && (!Array.isArray(raw.knownClients) || raw.knownClients.some((item) => typeof item !== 'string'))) {
    throw new Error('dsh-gate: gate.json knownClients 必须是字符串数组')
  }
  if (raw.totp !== undefined) {
    if (!isRecord(raw.totp)) throw new Error('dsh-gate: gate.json totp 必须是对象')
    const { enabled, secret, digits, period, recovery } = raw.totp
    if (typeof enabled !== 'boolean') throw new Error('dsh-gate: gate.json totp.enabled 必须是布尔值')
    if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw new Error('dsh-gate: gate.json totp.digits 必须是 6..8')
    if (!Number.isInteger(period) || period < 10 || period > 120) throw new Error('dsh-gate: gate.json totp.period 必须是 10..120')
    if (enabled && (typeof secret !== 'string' || secret.length < 16)) {
      throw new Error('dsh-gate: gate.json totp.secret 缺失')
    }
    if (recovery !== undefined && (!Array.isArray(recovery) || recovery.some((item) => typeof item !== 'string'))) {
      throw new Error('dsh-gate: gate.json totp.recovery 必须是字符串数组')
    }
    if (
      raw.totp.lastUsedStep !== undefined &&
      (!Number.isSafeInteger(raw.totp.lastUsedStep) || raw.totp.lastUsedStep < 0)
    ) {
      throw new Error('dsh-gate: gate.json totp.lastUsedStep 必须是非负整数')
    }
  }
  return /** @type {any} */ (raw)
}

/**
 * 读取口令库；文件不存在返回 undefined。
 * @param {string} dataDir
 */
export async function loadStore(dataDir) {
  const file = storePath(dataDir)
  let text
  try {
    text = await readFile(file, 'utf8')
  } catch (error) {
    if (error && error.code === 'ENOENT') return undefined
    throw new Error(`dsh-gate: 读取 ${file} 失败：${error instanceof Error ? error.message : String(error)}`)
  }
  let raw
  try {
    raw = JSON.parse(text)
  } catch {
    throw new Error(`dsh-gate: ${file} 不是合法 JSON`)
  }
  return validateStore(raw)
}

/** @param {string} dataDir @param {{ username: string, password: Record<string, unknown>, sessionSecret?: string }} input */
export async function createStore(dataDir, input) {
  const store = {
    version: STORE_VERSION,
    username: input.username,
    password: input.password,
    sessionSecret: input.sessionSecret ?? randomToken(32),
    sessionEpoch: 0,
    sessions: {},
    knownClients: [],
    updatedAt: new Date().toISOString(),
  }
  await writeStore(dataDir, store)
  return store
}

/**
 * 原子写入（临时文件 + rename），并保证 0600。
 * @param {string} dataDir
 * @param {any} store
 */
export async function writeStore(dataDir, store) {
  await ensureDir(dataDir)
  const target = storePath(dataDir)
  const temp = `${target}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  const body = `${JSON.stringify(store, null, 2)}\n`
  await writeFile(temp, body, { mode: 0o600 })
  await rename(temp, target)
  try {
    await rm(`${temp}`, { force: true })
  } catch {
    /* ignore */
  }
  return target
}

/** @param {string} dataDir */
export async function fileMode(dataDir) {
  try {
    const info = await stat(storePath(dataDir))
    return info.mode & 0o777
  } catch {
    return undefined
  }
}

/**
 * 生成 scrypt 口令记录（不写盘）。
 * @param {string} password
 */
export async function hashPassword(password) {
  const salt = randomBytes(16)
  const derived = /** @type {Buffer} */ (await scrypt(password, salt, SCRYPT.keylen, { ...SCRYPT, maxmem: SCRYPT_MAXMEM }))
  return {
    algo: 'scrypt',
    N: SCRYPT.N,
    r: SCRYPT.r,
    p: SCRYPT.p,
    keylen: SCRYPT.keylen,
    salt: base64url(salt),
    hash: base64url(derived),
  }
}

/**
 * @param {string} password
 * @param {any} record
 */
export async function verifyScrypt(password, record) {
  const salt = typeof record.salt === 'string' ? fromBase64url(record.salt) : undefined
  const expected = typeof record.hash === 'string' ? fromBase64url(record.hash) : undefined
  if (salt === undefined || expected === undefined || salt.byteLength === 0 || expected.byteLength === 0) return false
  const N = Number(record.N)
  const r = Number(record.r)
  const p = Number(record.p)
  const keylen = expected.byteLength
  if (
    !Number.isInteger(N) ||
    !Number.isInteger(r) ||
    !Number.isInteger(p) ||
    N < 2 ||
    N > 2 ** 20 ||
    (N & (N - 1)) !== 0 ||
    r < 1 ||
    r > 64 ||
    p < 1 ||
    p > 16 ||
    keylen < 16 ||
    keylen > 128
  ) {
    return false
  }
  const derived = /** @type {Buffer} */ (await scrypt(password, salt, keylen, { N, r, p, maxmem: SCRYPT_MAXMEM }))
  return derived.byteLength === expected.byteLength && timingSafeEqual(derived, expected)
}

/**
 * @param {string} password
 * @param {string} hash
 */
export async function verifyBcrypt(password, hash) {
  return Boolean(await bcrypt.compare(password, hash))
}

/**
 * 校验口令；bcrypt 通过时顺带返回可写回的 scrypt 记录，实现透明升级。
 * @param {any} store
 * @param {string} password
 * @returns {Promise<{ ok: boolean, upgraded?: any }>}
 */
export async function verifyPassword(store, password) {
  const record = store.password
  if (record.algo === 'scrypt') {
    return { ok: await verifyScrypt(password, record) }
  }
  if (record.algo === 'bcrypt') {
    if (typeof record.hash !== 'string') return { ok: false }
    const ok = await verifyBcrypt(password, record.hash)
    if (!ok) return { ok: false }
    return { ok: true, upgraded: await hashPassword(password) }
  }
  return { ok: false }
}

/** 从 dsh-passwords 的 users 表读 admin 的 bcrypt hash（只读，不改库）。 */
export async function readBcryptHashFromPlatformDb(dbPath, { role = 'admin' } = {}) {
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    const row = db.prepare(`SELECT password_hash FROM users WHERE role = ? ORDER BY id LIMIT 1`).get(role)
    if (!row || typeof row.password_hash !== 'string') return undefined
    return row.password_hash
  } finally {
    db.close()
  }
}

export { scrypt as _scrypt }
