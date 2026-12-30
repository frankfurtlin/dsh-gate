import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { loadStore } from '../lib/store.js'
import { totpCode } from '../lib/totp.js'
import bcrypt from '../lib/vendor/bcryptjs/index.js'

const plugin = path.resolve(import.meta.dirname, '..')
const node = process.execPath

function run(script, args, env = {}) {
  return execFileSync(node, [path.join(plugin, 'scripts', script), ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  })
}

async function temp() {
  return mkdtemp(path.join(os.tmpdir(), 'dsh-gate-cli-'))
}

test('set-password 写审计，config 读写覆盖文件', async () => {
  const dir = await temp()
  try {
    run('set-password.mjs', ['--data-dir', dir], { DSH_GATE_PASSWORD: 'cli-password-123' })
    const audit = await readFile(path.join(dir, 'audit.jsonl'), 'utf8')
    assert.match(audit, /"event":"password_changed"/u)

    run('config.mjs', ['set', 'port', '3099', '--data-dir', dir])
    const get = JSON.parse(run('config.mjs', ['get', 'port', '--data-dir', dir]).trim())
    assert.equal(get, 3099)
    const mode = (await stat(path.join(dir, 'config.json'))).mode & 0o777
    assert.equal(mode, 0o600)

    assert.throws(() => run('config.mjs', ['set', 'dataDir', '/tmp/x', '--data-dir', dir]), /dataDir/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('setup-totp 启用后可关闭', async () => {
  const dir = await temp()
  try {
    run('set-password.mjs', ['--data-dir', dir], { DSH_GATE_PASSWORD: 'cli-password-123' })
    const output = run('setup-totp.mjs', ['--data-dir', dir, '--yes'])
    assert.match(output, /恢复码/u)
    let store = await loadStore(dir)
    assert.equal(store.totp.enabled, true)
    assert.equal(store.totp.recovery.length, 10)
    const epoch = store.sessionEpoch
    assert.ok(epoch >= 1)

    run('setup-totp.mjs', ['--data-dir', dir, '--disable'])
    store = await loadStore(dir)
    assert.equal(store.totp.enabled, false)
    assert.equal(store.sessionEpoch, epoch + 1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('setup-totp 交互确认后记录已用时间步', async () => {
  const dir = await temp()
  try {
    run('set-password.mjs', ['--data-dir', dir], { DSH_GATE_PASSWORD: 'cli-password-123' })
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    const code = totpCode(secret, Date.now())
    const output = execFileSync(node, [path.join(plugin, 'scripts', 'setup-totp.mjs'), '--data-dir', dir, '--secret', secret], {
      encoding: 'utf8',
      input: `${code}\n`,
    })
    assert.match(output, /TOTP 已启用/u)
    const store = await loadStore(dir)
    assert.equal(store.totp.enabled, true)
    assert.equal(Number.isSafeInteger(store.totp.lastUsedStep), true)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('backup 生成 0600 tar.gz 并包含 gate.json', async () => {
  const dir = await temp()
  const out = path.join(dir, 'backups')
  try {
    run('set-password.mjs', ['--data-dir', dir], { DSH_GATE_PASSWORD: 'cli-password-123' })
    const output = run('backup.mjs', ['--data-dir', dir, '--out', out, '--keep', '2'])
    assert.match(output, /OK/u)
    const files = (await import('node:fs/promises')).readdir(out)
    const names = await files
    assert.equal(names.length, 1)
    const archive = path.join(out, names[0])
    assert.equal((await stat(archive)).mode & 0o777, 0o600)
    const listing = execFileSync('tar', ['tzf', archive], { encoding: 'utf8' })
    assert.match(listing, /gate\.json/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('import-bcrypt 覆盖 scrypt 需要 --force --yes', async () => {
  const dir = await temp()
  try {
    run('set-password.mjs', ['--data-dir', dir], { DSH_GATE_PASSWORD: 'cli-password-123' })
    const db = path.join(dir, 'platform.db')
    const { DatabaseSync } = await import('node:sqlite')
    const sqlite = new DatabaseSync(db)
    sqlite.exec('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL)')
    const hash = await bcrypt.hash('legacy', 10)
    sqlite.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run('x', hash, 'admin')
    sqlite.close()

    assert.throws(() => run('import-bcrypt.mjs', ['--data-dir', dir, '--db', db]), /--force/u)
    assert.throws(() => run('import-bcrypt.mjs', ['--data-dir', dir, '--db', db, '--force']), /--yes/u)
    const output = run('import-bcrypt.mjs', ['--data-dir', dir, '--db', db, '--force', '--yes'])
    assert.match(output, /algo=bcrypt/u)
    const store = await loadStore(dir)
    assert.equal(store.password.algo, 'bcrypt')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
