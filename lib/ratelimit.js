/**
 * 登录失败限速：内存态，按客户端 IP 计数。
 *
 * 语义取「失败 N 次锁 M 分钟」而不是 token bucket：密码门是低频操作，
 * 简单可预测，重启即清零（攻击者拿不到重启时机）。
 */
export class RateLimiter {
  /**
   * @param {{ maxFailures: number, windowMs: number, lockMs: number, now?: () => number }} options
   */
  constructor({ maxFailures, windowMs, lockMs, now = Date.now }) {
    this.maxFailures = maxFailures
    this.windowMs = windowMs
    this.lockMs = lockMs
    this.now = now
    /** @type {Map<string, { failures: number, firstAt: number, lockedUntil: number }>} */
    this.entries = new Map()
  }

  #entry(ip) {
    let entry = this.entries.get(ip)
    if (entry === undefined) {
      entry = { failures: 0, firstAt: 0, lockedUntil: 0 }
      this.entries.set(ip, entry)
    }
    return entry
  }

  /**
   * @param {string} ip
   * @returns {{ locked: boolean, retryAfterSeconds: number, remaining: number }}
   */
  check(ip) {
    const entry = this.#entry(ip)
    const now = this.now()
    if (entry.lockedUntil > now) {
      return {
        locked: true,
        retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000),
        remaining: 0,
      }
    }
    // 窗口过期：从零开始算。
    if (entry.firstAt > 0 && now - entry.firstAt > this.windowMs) {
      entry.failures = 0
      entry.firstAt = 0
      entry.lockedUntil = 0
    }
    return { locked: false, retryAfterSeconds: 0, remaining: Math.max(0, this.maxFailures - entry.failures) }
  }

  /**
   * 记一次失败；返回本次之后是否进入锁定。
   * @param {string} ip
   */
  fail(ip) {
    const entry = this.#entry(ip)
    const now = this.now()
    if (entry.lockedUntil > now) return { locked: true, retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000) }
    if (entry.firstAt === 0 || now - entry.firstAt > this.windowMs) {
      entry.firstAt = now
      entry.failures = 0
    }
    entry.failures += 1
    if (entry.failures >= this.maxFailures) {
      entry.lockedUntil = now + this.lockMs
      return { locked: true, retryAfterSeconds: Math.ceil(this.lockMs / 1000) }
    }
    return { locked: false, retryAfterSeconds: 0 }
  }

  /** @param {string} ip */
  succeed(ip) {
    const entry = this.entries.get(ip)
    if (entry === undefined) return
    // 锁定期内不接受成功（服务端也不会走到这里），但即使走到也不解锁。
    if (entry.lockedUntil > this.now()) {
      entry.failures = 0
      entry.firstAt = 0
      return
    }
    this.entries.delete(ip)
  }

  /** 序列化为可落盘的数组（只保留还有意义的记录）。 */
  toJSON() {
    this.prune()
    return [...this.entries].map(([key, entry]) => ({ key, ...entry }))
  }

  /** 从落盘数据恢复；损坏/过期条目直接丢弃。 */
  restore(list) {
    if (!Array.isArray(list)) return
    const now = this.now()
    for (const item of list) {
      if (item === null || typeof item !== 'object') continue
      const { key } = item
      if (typeof key !== 'string' || key === '') continue
      const failures = Number(item.failures)
      const firstAt = Number(item.firstAt)
      const lockedUntil = Number(item.lockedUntil)
      if (!Number.isInteger(failures) || !Number.isFinite(firstAt) || !Number.isFinite(lockedUntil)) continue
      if (lockedUntil <= now && (firstAt === 0 || now - firstAt > this.windowMs)) continue
      this.entries.set(key, {
        failures: Math.max(0, failures),
        firstAt: Math.max(0, firstAt),
        lockedUntil: Math.max(0, lockedUntil),
      })
    }
  }

  /** 丢开过期的锁与窗口记录，避免长期运行时 Map 增长。 */
  prune() {
    const now = this.now()
    for (const [ip, entry] of this.entries) {
      const windowExpired = entry.firstAt === 0 || now - entry.firstAt > this.windowMs
      if (entry.lockedUntil <= now && windowExpired) this.entries.delete(ip)
    }
  }
}

/**
 * 取客户端 IP：默认信任 `X-Forwarded-For` 第一段（Caddy 会覆盖写），
 * 校验成 IPv4/IPv6 形态，失败则退回 socket 地址。
 * @param {import('node:http').IncomingMessage} req
 * @param {boolean} trustProxy
 */
export function clientIp(req, trustProxy = true) {
  const socketAddress = req.socket?.remoteAddress ?? 'unknown'
  if (!trustProxy) return normalizeIp(socketAddress)
  const header = req.headers['x-forwarded-for']
  const raw = Array.isArray(header) ? header[0] : header
  if (typeof raw === 'string' && raw !== '') {
    const first = raw.split(',')[0].trim()
    const normalized = normalizeIp(first)
    if (normalized !== 'unknown') return normalized
  }
  return normalizeIp(socketAddress)
}

/** @param {string | undefined} value */
export function normalizeIp(value) {
  if (typeof value !== 'string' || value === '') return 'unknown'
  let ip = value.trim()
  if (ip.startsWith('::ffff:')) ip = ip.slice(7)
  if (ip === '::1') return '::1'
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u.exec(ip)
  if (ipv4) {
    const parts = ipv4.slice(1).map(Number)
    if (parts.every((part) => part >= 0 && part <= 255)) return parts.join('.')
    return 'unknown'
  }
  if (/^[0-9a-fA-F:]{2,45}$/u.test(ip) && ip.includes(':')) return ip.toLowerCase()
  return 'unknown'
}
