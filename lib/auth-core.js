/**
 * 认证与会话状态。
 *
 * 会话不再是无状态 token：gate.json 里维护一份 sid 登记表，
 *   - 空闲超过 idleDays 失效；
 *   - 绝对寿命 sessionDays（续期不延长 iat）；
 *   - 可以单独吊销某台设备，或 epoch++ 全端吊销（登出/改密）。
 */
import { createHash, timingSafeEqual } from 'node:crypto'
import { stat } from 'node:fs/promises'
import { STORE_VERSION, hashPassword, loadStore, storePath, verifyPassword, writeStore } from './store.js'
import { generateRecoveryCodes, generateTotpSecret, otpauthUrl, verifyTotpStep } from './totp.js'
import { randomToken } from './session.js'


const DAY = 86400_000

/**
 * @param {{ dataDir: string, log: (message: string) => void, sessionDays: number, idleDays: number }} options
 */
export function createAuthCore({ dataDir, log, sessionDays, idleDays }) {
  /** @type {any} */
  let store
  /** @type {string | undefined} */
  let loadError
  /** @type {number | undefined} */
  let storeMtime
  let lastCheck = 0
  let sessionsDirty = false

  const idleMs = idleDays * DAY
  const absoluteMs = sessionDays * DAY

  async function persist() {
    if (store === undefined) return
    store = { ...store, updatedAt: new Date().toISOString() }
    await writeStore(dataDir, store)
    storeMtime = await stat(storePath(dataDir)).then((info) => info.mtimeMs).catch(() => storeMtime)
    sessionsDirty = false
  }

  async function load() {
    try {
      store = await loadStore(dataDir)
      if (store !== undefined && (store.version < STORE_VERSION || store.sessions === undefined)) {
        // v1 → v2：清掉没有 sid 的旧 token，补上会话表。
        store = {
          ...store,
          version: STORE_VERSION,
          sessions: store.sessions ?? {},
          sessionEpoch: (store.sessionEpoch ?? 0) + 1,
        }
        await persist()
        log('[dsh-gate] 口令库已迁移到 v2（会话登记表），旧会话已全部失效')
      }
      storeMtime = await stat(storePath(dataDir)).then((info) => info.mtimeMs).catch(() => undefined)
      loadError = undefined
    } catch (error) {
      store = undefined
      loadError = error instanceof Error ? error.message : String(error)
      log(`[dsh-gate] 口令库加载失败：${loadError}`)
    }
    return store
  }

  /**
   * 口令库被外部脚本改过（set-password / import-bcrypt / setup-totp）时热加载。
   * 最多每 2 秒 stat 一次；本进程自己写盘会更新 storeMtime，不会触发无谓重载。
   */
  async function refresh() {
    if (Date.now() - lastCheck < 2000) return
    lastCheck = Date.now()
    let info
    try {
      info = await stat(storePath(dataDir))
    } catch {
      if (store !== undefined) {
        store = undefined
        storeMtime = undefined
      }
      return
    }
    if (storeMtime !== undefined && info.mtimeMs === storeMtime) return
    await load()
  }

  function status() {
    return { configured: store !== undefined, username: store?.username, error: loadError }
  }

  function sessionSecret() {
    return store?.sessionSecret
  }

  function epoch() {
    return store?.sessionEpoch ?? 0
  }

  function totpRequired() {
    return store?.totp?.enabled === true
  }

  function recoveryHash(code) {
    return createHash('sha256').update(String(code).toUpperCase().replace(/[^A-Z0-9]/gu, '')).digest('hex')
  }

  /**
   * @param {string} code
   * @returns {Promise<{ ok: boolean, usedRecovery?: boolean }>}
   */
  async function verifySecondFactor(code) {
    if (!totpRequired()) return { ok: true }
    const normalized = String(code ?? '').trim()
    const totp = store.totp
    if (new RegExp(`^\\d{${totp.digits}}$`, 'u').test(normalized)) {
      const step = verifyTotpStep(totp.secret, normalized, { digits: totp.digits, period: totp.period })
      if (step === undefined) return { ok: false }
      const lastUsed = Number.isSafeInteger(totp.lastUsedStep) ? totp.lastUsedStep : -1
      if (step <= lastUsed) return { ok: false, replayed: true }
      // 记录已用时间步并落盘：同一码在 ±1 步窗口内、甚至重启后都不能再次登录。
      store = { ...store, totp: { ...totp, lastUsedStep: step } }
      await persist()
      return { ok: true }
    }
    const hash = recoveryHash(normalized)
    const list = Array.isArray(totp.recovery) ? totp.recovery : []
    const index = list.findIndex((item) => {
      const left = Buffer.from(item, 'utf8')
      const right = Buffer.from(hash, 'utf8')
      return left.byteLength === right.byteLength && timingSafeEqual(left, right)
    })
    if (index === -1) return { ok: false }
    store = { ...store, totp: { ...totp, recovery: list.filter((_, at) => at !== index) } }
    await persist()
    log('[dsh-gate] 已使用一枚 TOTP 恢复码')
    return { ok: true, usedRecovery: true }
  }

  function sessionMap() {
    if (store === undefined) return undefined
    if (store.sessions === undefined || typeof store.sessions !== 'object') store.sessions = {}
    return store.sessions
  }

  /**
   * 新建一台设备的会话记录。
   * @param {{ ua?: unknown, ip?: string, now?: number }} input
   */
  function createSession({ ua, ip, now = Date.now() }) {
    const sessions = sessionMap()
    if (sessions === undefined) throw new Error('口令库未配置')
    const sid = randomToken(18)
    sessions[sid] = {
      ua: String(ua ?? '').slice(0, 200),
      ip: String(ip ?? ''),
      createdAt: now,
      lastSeen: now,
      expiresAt: now + absoluteMs,
      revoked: false,
    }
    pruneSessions(now)
    sessionsDirty = true
    return { sid, iat: now, id: sid }
  }

  /** 校验登记表里的会话是否仍然有效（空闲/绝对寿命/吊销）。 */
  function sessionUsable(sid, now = Date.now()) {
    const sessions = sessionMap()
    if (sessions === undefined || typeof sid !== 'string') return false
    const record = sessions[sid]
    if (record === undefined) return false
    if (record.revoked === true) return false
    if (!Number.isFinite(record.expiresAt) || record.expiresAt <= now) {
      delete sessions[sid]
      sessionsDirty = true
      return false
    }
    if (!Number.isFinite(record.lastSeen) || now - record.lastSeen > idleMs) {
      delete sessions[sid]
      sessionsDirty = true
      return false
    }
    return true
  }

  function touchSession(sid, now = Date.now()) {
    const sessions = sessionMap()
    const record = sessions?.[sid]
    if (record === undefined) return
    record.lastSeen = now
    sessionsDirty = true
  }

  function pruneSessions(now = Date.now()) {
    const sessions = sessionMap()
    if (sessions === undefined) return
    for (const [sid, record] of Object.entries(sessions)) {
      if (
        record === null ||
        typeof record !== 'object' ||
        record.revoked === true ||
        !Number.isFinite(record.expiresAt) ||
        record.expiresAt <= now ||
        !Number.isFinite(record.lastSeen) ||
        now - record.lastSeen > idleMs
      ) {
        delete sessions[sid]
        sessionsDirty = true
      }
    }
  }

  /** 有效会话列表（不含 revoked/过期），按最近活跃排序。 */
  function listSessions(now = Date.now()) {
    const sessions = sessionMap()
    if (sessions === undefined) return []
    pruneSessions(now)
    return Object.entries(sessions)
      .map(([sid, record]) => ({
        sid,
        ua: String(record.ua ?? ''),
        ip: String(record.ip ?? ''),
        createdAt: Number(record.createdAt ?? 0),
        lastSeen: Number(record.lastSeen ?? 0),
        expiresAt: Number(record.expiresAt ?? 0),
      }))
      .sort((left, right) => right.lastSeen - left.lastSeen)
  }

  function sessionCount(now = Date.now()) {
    return listSessions(now).length
  }

  /** @param {string} sid */
  async function revokeSession(sid) {
    const sessions = sessionMap()
    if (sessions === undefined) return false
    if (sessions[sid] === undefined) return false
    sessions[sid] = { ...sessions[sid], revoked: true }
    await persist()
    return true
  }

  /** 全端吊销：epoch++ 让未登记 token 也失效，同时清空登记表。 */
  async function revokeAll() {
    if (store === undefined) return
    store = {
      ...store,
      sessionEpoch: (store.sessionEpoch ?? 0) + 1,
      sessions: {},
    }
    await persist()
  }

  /** 定期把 lastSeen 落盘（每 30 秒一次，避免每个请求写文件）。 */
  async function flushSessions() {
    if (!sessionsDirty) return
    try {
      await persist()
    } catch (error) {
      log(`[dsh-gate] 会话表写盘失败：${error instanceof Error ? error.message : String(error)}`)
    }
  }

  /**
   * @param {string} password
   */
  async function verify(password) {
    if (store === undefined) throw new Error('口令库未配置')
    const result = await verifyPassword(store, password)
    if (result.ok && result.upgraded !== undefined) {
      try {
        store = { ...store, password: result.upgraded }
        await persist()
        log('[dsh-gate] bcrypt 口令已验证，已自动升级为 scrypt')
      } catch (error) {
        log(`[dsh-gate] scrypt 升级写盘失败：${error instanceof Error ? error.message : String(error)}`)
      }
    }
    return result
  }

  /**
   * 记录见过的客户端（IP+UA 的 hash）；返回是否为首次见到。
   * @param {string} hash
   */
  function markKnownClient(hash) {
    if (store === undefined || typeof hash !== 'string' || hash === '') return false
    const list = Array.isArray(store.knownClients) ? store.knownClients : []
    if (list.includes(hash)) return false
    store = { ...store, knownClients: [...list, hash].slice(-200) }
    return true
  }

  /** 修改口令：写入 scrypt 并吊销全部会话。 */
  async function changePassword(nextPassword) {
    if (store === undefined) throw new Error('口令库未配置')
    const record = await hashPassword(nextPassword)
    store = {
      ...store,
      password: record,
      sessionEpoch: (store.sessionEpoch ?? 0) + 1,
      sessions: {},
    }
    await persist()
  }

  function pendingTotp() {
    return store?.totpPending
  }

  /** 生成待确认的 TOTP 密钥（不启用），供设置页展示二维码/密钥。 */
  async function beginTotp(issuer) {
    if (store === undefined) throw new Error('口令库未配置')
    const secret = generateTotpSecret()
    store = {
      ...store,
      totpPending: {
        secret,
        issuer: typeof issuer === 'string' && issuer !== '' ? issuer : 'DSH',
        createdAt: Date.now(),
      },
    }
    await persist()
    return {
      secret,
      uri: otpauthUrl({ secret, issuer: store.totpPending.issuer, account: store.username }),
    }
  }

  async function cancelTotp() {
    if (store === undefined) return
    const next = { ...store }
    delete next.totpPending
    store = next
    await persist()
  }

  /** 确认待绑定的 TOTP；成功返回一次性恢复码明文。 */
  async function confirmTotp(code) {
    const pending = store?.totpPending
    if (pending === undefined) throw new Error('没有待确认的 TOTP 绑定')
    const step = verifyTotpStep(pending.secret, code)
    if (step === undefined) return { ok: false }
    if (Date.now() - pending.createdAt > 10 * 60_000) {
      await cancelTotp()
      return { ok: false, expired: true }
    }
    const recoveryClear = generateRecoveryCodes(10)
    const recovery = recoveryClear.map((item) => recoveryHash(item))
    const next = { ...store }
    delete next.totpPending
    store = {
      ...next,
      totp: {
        enabled: true,
        secret: pending.secret,
        digits: 6,
        period: 30,
        recovery,
        lastUsedStep: step,
        createdAt: new Date().toISOString(),
      },
      sessionEpoch: (store.sessionEpoch ?? 0) + 1,
      sessions: {},
    }
    await persist()
    log('[dsh-gate] TOTP 已通过设置页启用')
    return { ok: true, recovery: recoveryClear }
  }

  /** 关闭 TOTP（要求当前动态码或恢复码）。 */
  async function disableTotp(code) {
    if (store?.totp?.enabled !== true) return { ok: true }
    const second = await verifySecondFactor(code)
    if (!second.ok) return { ok: false }
    store = {
      ...store,
      totp: { enabled: false, digits: 6, period: 30, recovery: [] },
      sessionEpoch: (store.sessionEpoch ?? 0) + 1,
      sessions: {},
    }
    await persist()
    log('[dsh-gate] TOTP 已通过设置页关闭')
    return { ok: true }
  }

  function stats() {
    return {
      sessions: sessionCount(),
      idleDays,
      absoluteDays: sessionDays,
    }
  }

  return {
    load,
    refresh,
    status,
    sessionSecret,
    epoch,
    totpRequired,
    verifySecondFactor,
    createSession,
    sessionUsable,
    touchSession,
    listSessions,
    revokeSession,
    revokeAll,
    flushSessions,
    sessionCount,
    changePassword,
    pendingTotp,
    beginTotp,
    cancelTotp,
    confirmTotp,
    disableTotp,
    markKnownClient,
    stats,
    verify,
  }
}
