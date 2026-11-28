import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { createAuthCore } from '../lib/auth-core.js'
import { createStore, hashPassword, loadStore } from '../lib/store.js'

const DAY = 86400_000

async function coreAt(options = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'dsh-gate-core-'))
  const password = await hashPassword('pw')
  await createStore(dir, { username: 'admin', password })
  const core = createAuthCore({ dataDir: dir, log: () => {}, sessionDays: 30, idleDays: 7, ...options })
  await core.load()
  return { dir, core, cleanup: () => rm(dir, { recursive: true, force: true }) }
}

test('会话登记：空闲超时与绝对寿命', async () => {
  const { core, cleanup } = await coreAt()
  try {
    const now = 1_800_000_000_000
    const { sid } = core.createSession({ ua: 'agent-a', ip: '1.2.3.4', now })
    assert.equal(core.sessionUsable(sid, now + 1000), true)
    assert.equal(core.sessionUsable(sid, now + 7 * DAY + 1), false, '空闲 7 天后失效')
  } finally {
    await cleanup()
  }
})

test('绝对寿命不因续期延长', async () => {
  const { core, cleanup } = await coreAt()
  try {
    const now = 1_800_000_000_000
    const { sid } = core.createSession({ ua: 'a', ip: '1.1.1.1', now })
    core.touchSession(sid, now + 20 * DAY)
    assert.equal(core.sessionUsable(sid, now + 20 * DAY), true)
    assert.equal(core.sessionUsable(sid, now + 30 * DAY + 1), false, '绝对 30 天后失效')
  } finally {
    await cleanup()
  }
})

test('单设备吊销与全端吊销', async () => {
  const { dir, core, cleanup } = await coreAt()
  try {
    const now = Date.now()
    const a = core.createSession({ ua: 'agent-a', ip: '1.1.1.1', now })
    const b = core.createSession({ ua: 'agent-b', ip: '2.2.2.2', now })
    assert.equal(core.sessionCount(), 2)
    assert.equal(core.listSessions()[0].ua.length > 0, true)

    assert.equal(await core.revokeSession(a.sid), true)
    assert.equal(core.sessionUsable(a.sid), false)
    assert.equal(core.sessionUsable(b.sid), true)

    const before = core.epoch()
    await core.revokeAll()
    assert.equal(core.epoch(), before + 1)
    assert.equal(core.sessionUsable(b.sid), false)
    assert.equal(core.sessionCount(), 0)
    const stored = await loadStore(dir)
    assert.equal(stored.sessionEpoch, before + 1)
  } finally {
    await cleanup()
  }
})

test('lastSeen 延迟落盘由 flushSessions 完成', async () => {
  const { dir, core, cleanup } = await coreAt()
  try {
    const { sid } = core.createSession({ ua: 'a', ip: '1.1.1.1' })
    core.touchSession(sid, Date.now() + 1000)
    await core.flushSessions()
    const stored = await loadStore(dir)
    assert.equal(Object.keys(stored.sessions).length, 1)
    assert.equal(stored.sessions[sid].ua, 'a')
  } finally {
    await cleanup()
  }
})

test('v1 口令库迁移到 v2 并吊销旧 token', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'dsh-gate-core-'))
  try {
    const password = await hashPassword('pw')
    const store = await createStore(dir, { username: 'admin', password })
    const { writeStore } = await import('../lib/store.js')
    await writeStore(dir, { ...store, version: 1, sessions: undefined, sessionEpoch: 4 })
    const core = createAuthCore({ dataDir: dir, log: () => {}, sessionDays: 30, idleDays: 7 })
    await core.load()
    const migrated = await loadStore(dir)
    assert.equal(migrated.version, 2)
    assert.equal(migrated.sessionEpoch, 5)
    assert.deepEqual(migrated.sessions, {})
    assert.equal(core.epoch(), 5)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
