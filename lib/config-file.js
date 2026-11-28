/**
 * 数据目录 config.json 的读写与校验（设置页与 scripts/config.mjs 共用）。
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { DEFAULTS, normalizeConfig } from './config.js'

export function configFilePath(dataDir) {
  return path.join(dataDir, 'config.json')
}

/** @param {string} dataDir */
export async function readConfigOverlay(dataDir) {
  try {
    const parsed = JSON.parse(await readFile(configFilePath(dataDir), 'utf8'))
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('config.json 不是 JSON 对象')
    }
    return parsed
  } catch (error) {
    if (error && error.code === 'ENOENT') return {}
    throw error
  }
}

/** @param {string} dataDir @param {Record<string, unknown>} overlay */
export async function writeConfigOverlay(dataDir, overlay) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 })
  const target = configFilePath(dataDir)
  const temp = `${target}.${process.pid}.tmp`
  await writeFile(temp, `${JSON.stringify(overlay, null, 2)}\n`, { mode: 0o600 })
  await rename(temp, target)
}

/** 设置页可编辑的字段白名单。 */
export const EDITABLE_KEYS = [
  'sessionDays',
  'sessionIdleDays',
  'maxFailures',
  'failureWindowMinutes',
  'lockMinutes',
  'globalMaxFailures',
  'globalWindowMinutes',
  'globalLockMinutes',
  'notifyWebhook',
  'notifyNewDeviceOnly',
  'allowedIps',
  'allowedIpPrefixes',
  'accessLog',
  'upstream',
  'requestTimeoutMinutes',
  'maxRequestBodyBytes',
  'trustProxy',
  'verbose',
]

const SECTION_KEYS = {
  session: [
    'sessionDays',
    'sessionIdleDays',
    'maxFailures',
    'failureWindowMinutes',
    'lockMinutes',
    'globalMaxFailures',
    'globalWindowMinutes',
    'globalLockMinutes',
  ],
  notify: ['notifyWebhook', 'notifyNewDeviceOnly', 'allowedIps', 'allowedIpPrefixes', 'accessLog'],
  advanced: ['upstream', 'requestTimeoutMinutes', 'maxRequestBodyBytes', 'trustProxy', 'verbose'],
}

/**
 * 把表单字符串解析成配置补丁；无法解析的字段返回错误。
 * section 用于区分「登录与会话」和「通知与访问」两张表单，避免缺省字段互相覆盖。
 * @param {Record<string, string | undefined>} form
 * @param {string | undefined} section
 */
export function parseSettingsForm(form, section) {
  /** @type {Record<string, unknown>} */
  const patch = {}
  const errors = {}
  const wants = (key) => section === undefined || section === '' || SECTION_KEYS[section]?.includes(key) === true
  const int = (key, min, max) => {
    if (!wants(key)) return
    const raw = form[key]
    if (raw === undefined || String(raw).trim() === '') return
    const value = Number(raw)
    if (!Number.isInteger(value) || value < min || value > max) {
      errors[key] = `需要 ${min}..${max} 的整数`
      return
    }
    patch[key] = value
  }
  const flag = (key) => {
    if (!wants(key)) return
    const raw = form[key]
    patch[key] = raw === true || raw === 'on' || raw === 'true' || raw === '1'
  }
  const list = (key) => {
    if (!wants(key)) return
    const raw = form[key]
    if (raw === undefined) return
    patch[key] = String(raw)
      .split(/[\n,]+/u)
      .map((item) => item.trim())
      .filter((item) => item !== '')
  }
  int('sessionDays', 1, 365)
  int('sessionIdleDays', 1, 365)
  int('maxFailures', 1, 100)
  int('failureWindowMinutes', 1, 1440)
  int('lockMinutes', 1, 1440)
  int('globalMaxFailures', 1, 1000)
  int('globalWindowMinutes', 1, 1440)
  int('globalLockMinutes', 1, 1440)
  int('requestTimeoutMinutes', 1, 1440)
  int('maxRequestBodyBytes', 1024 * 1024, 2 * 1024 * 1024 * 1024)
  if (wants('upstream') && form.upstream !== undefined) patch.upstream = String(form.upstream).trim()
  if (wants('notifyWebhook') && form.notifyWebhook !== undefined) patch.notifyWebhook = form.notifyWebhook.trim()
  flag('notifyNewDeviceOnly')
  flag('accessLog')
  flag('trustProxy')
  flag('verbose')
  list('allowedIps')
  list('allowedIpPrefixes')
  return { patch, errors }
}

/**
 * 校验并落盘配置补丁（保留 config.json 里其它未知键）。
 * 基线用默认值：设置页每次都会提交全部可编辑字段，所以 idle<=absolute 的跨字段约束仍然可靠。
 * @param {{ dataDir: string, patch: Record<string, unknown> }} input
 */
export async function saveSettings({ dataDir, patch }) {
  const existing = await readConfigOverlay(dataDir)
  const next = { ...existing, ...patch }
  normalizeConfig({ ...DEFAULTS, ...next })
  await writeConfigOverlay(dataDir, next)
  return next
}
