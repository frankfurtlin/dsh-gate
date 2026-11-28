/**
 * dsh-gate 配置归一化。
 *
 * 插件 Config 不在 schema 里声明，避免把「校验失败」变成 DSH 加载失败；
 * apply() 里一次性校验并给出可读错误，宁可起得来但返回 503 说明页，
 * 也不要把宿主拖下水。
 */
import { homedir } from 'node:os'
import path from 'node:path'

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost', '[::1]'])

/** @typedef {ReturnType<typeof normalizeConfig>} GateConfig */

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function fail(field, message) {
  throw new Error(`dsh-gate: config.${field} ${message}`)
}

function integer(value, field, { min, max, fallback }) {
  if (value === undefined || value === null) return fallback
  if (!Number.isInteger(value) || value < min || value > max) {
    fail(field, `必须是 ${min} 到 ${max} 之间的整数`)
  }
  return value
}

function expandHome(value) {
  if (value === '~') return homedir()
  if (value.startsWith('~/')) return path.join(homedir(), value.slice(2))
  return value
}

/**
 * @param {unknown} raw
 * @returns {GateConfig}
 */
export function normalizeConfig(raw) {
  const input = isObject(raw) ? raw : {}

  const host = input.host ?? '127.0.0.1'
  if (typeof host !== 'string' || host.trim() === '') fail('host', '必须是非空字符串')
  if (host === '0.0.0.0' || host === '::') fail('host', '不允许绑定通配地址，请用 127.0.0.1 并由 Caddy 反代')

  const port = integer(input.port, 'port', { min: 1, max: 65535, fallback: 3083 })

  const upstreamRaw = input.upstream ?? 'http://127.0.0.1:3080'
  if (typeof upstreamRaw !== 'string') fail('upstream', '必须是 URL 字符串')
  let upstream
  try {
    upstream = new URL(upstreamRaw)
  } catch {
    fail('upstream', `不是合法 URL: ${JSON.stringify(upstreamRaw)}`)
  }
  if (upstream.protocol !== 'http:' && upstream.protocol !== 'https:') {
    fail('upstream', '只支持 http:// 或 https://')
  }
  if (!LOOPBACK_HOSTS.has(upstream.hostname)) {
    fail('upstream', `必须指向本机回环地址（收到 ${upstream.hostname}）`)
  }

  const dshHome = process.env.DSH_HOME || path.join(homedir(), '.dsh')
  const dataDirRaw = input.dataDir ?? path.join(dshHome, 'dsh-gate')
  if (typeof dataDirRaw !== 'string' || dataDirRaw.trim() === '') fail('dataDir', '必须是非空路径')
  const dataDir = path.resolve(expandHome(dataDirRaw))

  const sessionDays = integer(input.sessionDays, 'sessionDays', { min: 1, max: 365, fallback: 30 })
  const maxFailures = integer(input.maxFailures, 'maxFailures', { min: 1, max: 100, fallback: 5 })
  const failureWindowMinutes = integer(input.failureWindowMinutes, 'failureWindowMinutes', {
    min: 1,
    max: 1440,
    fallback: 15,
  })
  const lockMinutes = integer(input.lockMinutes, 'lockMinutes', { min: 1, max: 1440, fallback: 15 })
  const upstreamTimeoutMs = integer(input.upstreamTimeoutMs, 'upstreamTimeoutMs', {
    min: 1000,
    max: 120000,
    fallback: 10000,
  })
  const sessionIdleDays = integer(input.sessionIdleDays, 'sessionIdleDays', {
    min: 1,
    max: sessionDays,
    fallback: Math.min(7, sessionDays),
  })
  if (sessionIdleDays > sessionDays) fail('sessionIdleDays', '不能大于 sessionDays（绝对寿命）')
  const globalMaxFailures = integer(input.globalMaxFailures, 'globalMaxFailures', { min: 1, max: 1000, fallback: 20 })
  const globalWindowMinutes = integer(input.globalWindowMinutes, 'globalWindowMinutes', {
    min: 1,
    max: 1440,
    fallback: 15,
  })
  const globalLockMinutes = integer(input.globalLockMinutes, 'globalLockMinutes', { min: 1, max: 1440, fallback: 15 })
  const requestTimeoutMinutes = integer(input.requestTimeoutMinutes, 'requestTimeoutMinutes', {
    min: 1,
    max: 1440,
    fallback: 30,
  })
  const maxRequestBodyBytes = integer(input.maxRequestBodyBytes, 'maxRequestBodyBytes', {
    min: 1024 * 1024,
    max: 2 * 1024 * 1024 * 1024,
    fallback: 300 * 1024 * 1024,
  })

  if (input.trustProxy !== undefined && typeof input.trustProxy !== 'boolean') {
    fail('trustProxy', '必须是布尔值')
  }
  if (input.notifyNewDeviceOnly !== undefined && typeof input.notifyNewDeviceOnly !== 'boolean') {
    fail('notifyNewDeviceOnly', '必须是布尔值')
  }
  if (input.accessLog !== undefined && typeof input.accessLog !== 'boolean') {
    fail('accessLog', '必须是布尔值')
  }
  const rawWebhook = input.notifyWebhook
  const notifyWebhook = typeof rawWebhook === 'string' && rawWebhook.trim() === '' ? undefined : rawWebhook
  if (notifyWebhook !== undefined && typeof notifyWebhook !== 'string') {
    fail('notifyWebhook', '必须是 URL 字符串或省略')
  }
  if (notifyWebhook !== undefined) {
    try {
      const parsed = new URL(notifyWebhook)
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') fail('notifyWebhook', '只支持 http/https')
    } catch (error) {
      if (error instanceof Error && error.message.includes('config.notifyWebhook')) throw error
      fail('notifyWebhook', '不是合法 URL')
    }
  }
  const allowedIps = input.allowedIps ?? []
  const allowedIpPrefixes = input.allowedIpPrefixes ?? []
  if (!Array.isArray(allowedIps) || allowedIps.some((item) => typeof item !== 'string' || item === '')) {
    fail('allowedIps', '必须是字符串数组')
  }
  if (!Array.isArray(allowedIpPrefixes) || allowedIpPrefixes.some((item) => typeof item !== 'string' || item === '')) {
    fail('allowedIpPrefixes', '必须是字符串数组')
  }
  if (input.verbose !== undefined && typeof input.verbose !== 'boolean') {
    fail('verbose', '必须是布尔值')
  }

  return {
    host,
    port,
    upstream: upstream.origin,
    upstreamHostname: upstream.hostname,
    upstreamPort: Number(upstream.port || (upstream.protocol === 'https:' ? 443 : 80)),
    upstreamProtocol: upstream.protocol,
    dataDir,
    sessionDays,
    sessionIdleDays,
    maxFailures,
    failureWindowMinutes,
    lockMinutes,
    upstreamTimeoutMs,
    globalMaxFailures,
    globalWindowMinutes,
    globalLockMinutes,
    requestTimeoutMinutes,
    maxRequestBodyBytes,
    notifyWebhook: typeof notifyWebhook === 'string' ? notifyWebhook : undefined,
    notifyNewDeviceOnly: input.notifyNewDeviceOnly ?? true,
    allowedIps,
    allowedIpPrefixes,
    accessLog: input.accessLog ?? false,
    trustProxy: input.trustProxy ?? true,
    verbose: input.verbose ?? false,
  }
}

/** 默认配置（不含用户覆盖），设置页校验时作为基线。 */
export const DEFAULTS = Object.freeze(normalizeConfig({}))
