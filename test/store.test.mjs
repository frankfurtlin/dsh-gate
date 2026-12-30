import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, stat, writeFile, mkdir } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createAuthCore } from '../lib/auth-core.js'
import { totpCode } from '../lib/totp.js'
import {
  createStore,
  fileMode,
  hashPassword,
  loadStore,
  readBcryptHashFromPlatformDb,
  storePath,
  verifyPassword,
  verifyScrypt,
  writeStore,
} from '../lib/store.js'
import bcrypt from '../lib/vendor/bcryptjs/index.js'

async function tempDir() {
  return mkdtemp(path.join(os.tmpdir(), 'dsh-gate-store-'))
}

test('scrypt 口令往返与错误口令', async () => {
  const record = await hashPassword('correct horse battery staple')
  assert.equal(record.algo, 'scrypt')
  assert.equal(record.N, 16384)
  assert.equal(await verifyScrypt('correct horse battery staple', record), true)
  assert.equal(await verifyScrypt('wrong', record), false)
  assert.equal(await verifyScrypt('x', { ...record, hash: '' }), false)
  assert.equal(await verifyScrypt('x', { ...record, N: -1 }), false)
})

test('口令库落盘 0600 且可读回', async () => {
  const dir = await tempDir()
  try {
    const record = await hashPassword('another-password')
    const store = await createStore(dir, { username: 'admin', password: record })
    assert.equal(store.version, 2)
    assert.equal(await fileMode(dir), 0o600)
    const loaded = await loadStore(dir)
    assert.equal(loaded.username, 'admin')
    assert.equal(loaded.sessionSecret, store.sessionSecret)
    assert.equal(await verifyScrypt('another-password', loaded.password), true)
    const raw = await readFile(storePath(dir), 'utf8')
    assert.ok(!raw.includes('another-password'), '口令不能明文落盘')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('损坏的口令库不会静默通过', async () => {
  const dir = await tempDir()
  try {
    await mkdir(dir, { recursive: true })
    await writeFile(storePath(dir), '{"version":99}')
    await assert.rejects(() => loadStore(dir), /version/u)
    await writeFile(storePath(dir), '{"version":2}')
    await assert.rejects(() => loadStore(dir), /username/u)
    await writeFile(storePath(dir), 'not json')
    await assert.rejects(() => loadStore(dir), /合法 JSON/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('bcrypt 记录验证成功并返回 scrypt 升级记录', async () => {
  const bcryptHash = await bcrypt.hash('migrated-password', 10)
  const store = { username: 'admin', password: { algo: 'bcrypt', hash: bcryptHash }, sessionSecret: 'x'.repeat(43) }
  const bad = await verifyPassword(store, 'nope')
  assert.equal(bad.ok, false)
  const good = await verifyPassword(store, 'migrated-password')
  assert.equal(good.ok, true)
  assert.equal(good.upgraded.algo, 'scrypt')
  assert.equal(await verifyScrypt('migrated-password', good.upgraded), true)
})

test('auth-core 在成功登录后把 bcrypt 升级写盘', async () => {
  const dir = await tempDir()
  try {
    const bcryptHash = await bcrypt.hash('legacy-secret', 10)
    await createStore(dir, { username: 'admin', password: { algo: 'bcrypt', hash: bcryptHash } })
    const core = createAuthCore({ dataDir: dir, log: () => {}, sessionDays: 30, idleDays: 7 })
    await core.load()
    assert.equal(core.status().configured, true)
    assert.equal((await core.verify('bad')).ok, false)
    assert.equal((await core.verify('legacy-secret')).ok, true)
    // 等待写盘完成（verify 内部 await 已包含）
    const loaded = await loadStore(dir)
    assert.equal(loaded.password.algo, 'scrypt')
    assert.equal(await verifyScrypt('legacy-secret', loaded.password), true)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('从 dsh-passwords 的 SQLite 只读导入 admin hash', async () => {
  const dir = await tempDir()
  const dbPath = path.join(dir, 'platform.db')
  try {
    const db = new DatabaseSync(dbPath)
    db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL)')
    const hash = await bcrypt.hash('from-db', 10)
    db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run('v1:encrypted', hash, 'admin')
    db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run('v1:other', hash, 'user')
    db.close()

    const read = await readBcryptHashFromPlatformDb(dbPath)
    assert.equal(read, hash)
    const missing = await readBcryptHashFromPlatformDb(dbPath, { role: 'nobody' })
    assert.equal(missing, undefined)

    const target = path.join(dir, 'data')
    await createStore(target, { username: 'admin', password: { algo: 'bcrypt', hash: read } })
    const loaded = await loadStore(target)
    assert.equal(loaded.password.algo, 'bcrypt')
    assert.equal((await stat(storePath(target))).mode & 0o777, 0o600)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('re-import 保留 sessionSecret', async () => {
  const dir = await tempDir()
  try {
    const first = await createStore(dir, { username: 'admin', password: { algo: 'bcrypt', hash: '$2b$10$abcdefghijklmnopqrstuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu' } })
    const second = await writeStore(dir, {
      ...(await loadStore(dir)),
      password: { algo: 'bcrypt', hash: '$2b$10$another' },
      updatedAt: new Date().toISOString(),
    })
    const loaded = await loadStore(dir)
    assert.equal(loaded.sessionSecret, first.sessionSecret)
    assert.equal(second, storePath(dir))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('TOTP 已用时间步落盘，重载后仍拒绝同一码重放', async () => {
  const dir = await tempDir()
  try {
    await createStore(dir, { username: 'admin', password: await hashPassword('replay-test-password') })
    const core = createAuthCore({ dataDir: dir, log: () => {}, sessionDays: 30, idleDays: 7 })
    await core.load()
    const started = await core.beginTotp('DSH')
    const now = Date.now()
    const code = totpCode(started.secret, now)
    assert.equal((await core.confirmTotp(code)).ok, true)
    assert.equal(typeof (await loadStore(dir)).totp.lastUsedStep, 'number')

    const reloaded = createAuthCore({ dataDir: dir, log: () => {}, sessionDays: 30, idleDays: 7 })
    await reloaded.load()
    assert.equal((await reloaded.verifySecondFactor(code)).ok, false, '重启后同一时间步仍应拒绝')
    assert.equal((await reloaded.verifySecondFactor(totpCode(started.secret, now + 30_000))).ok, true)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
