/**
 * 审计日志：JSONL 追加写，按大小轮转；写失败只记一条宿主日志，不影响登录。
 */
import { appendFileSync, existsSync, readFileSync, renameSync, statSync } from 'node:fs'
import { mkdirSync } from 'node:fs'
import path from 'node:path'

const MAX_BYTES = 5 * 1024 * 1024
const KEEP = 3

/**
 * @param {{ dataDir: string, log?: (message: string) => void }} options
 */
export function createAudit({ dataDir, log = () => {} }) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const file = path.join(dataDir, 'audit.jsonl')
  let written = existsSync(file) ? safeSize(file) : 0

  function safeSize(target) {
    try {
      return statSync(target).size
    } catch {
      return 0
    }
  }

  function rotate() {
    for (let index = KEEP - 1; index >= 1; index -= 1) {
      const from = `${file}.${index}`
      if (existsSync(from)) {
        try {
          renameSync(from, `${file}.${index + 1}`)
        } catch {
          /* ignore */
        }
      }
    }
    if (existsSync(file)) {
      try {
        renameSync(file, `${file}.1`)
      } catch {
        /* ignore */
      }
    }
    written = 0
  }

  /**
   * 审计量很小，用同步追加保证「写入即可读」——审计页与 CLI 都能立刻看到。
   * @param {string} event
   * @param {Record<string, unknown>} fields
   */
  function record(event, fields) {
    const entry = { ts: new Date().toISOString(), event, ...fields }
    let line
    try {
      line = `${JSON.stringify(entry)}\n`
    } catch {
      return
    }
    if (written > MAX_BYTES) rotate()
    try {
      appendFileSync(file, line, { mode: 0o600 })
      written += Buffer.byteLength(line)
    } catch (error) {
      log(`[dsh-gate] audit 写入失败：${error instanceof Error ? error.message : String(error)}`)
    }
  }

  function close() {
    return Promise.resolve()
  }

  return { record, close, file }
}

/**
 * 读取 JSONL 文件最后 N 条（审计/访问日志共用）。
 * @param {string} dataDir
 * @param {string} fileName
 * @param {number} limit
 */
export function readJsonlTail(dataDir, fileName, limit = 100) {
  const file = path.join(dataDir, fileName)
  if (!existsSync(file)) return []
  let text
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    return []
  }
  const lines = text.split('\n').filter((line) => line.trim() !== '')
  const tail = lines.slice(-Math.max(1, Math.min(limit, 2000)))
  const entries = []
  for (const line of tail) {
    try {
      const parsed = JSON.parse(line)
      if (parsed !== null && typeof parsed === 'object') entries.push(parsed)
    } catch {
      /* 跳过损坏行 */
    }
  }
  return entries.reverse()
}

/** 读取最后 N 条审计事件（用于 /__gate/audit 页面）。 */
export function readAuditTail(dataDir, limit = 100) {
  return readJsonlTail(dataDir, 'audit.jsonl', limit)
}
