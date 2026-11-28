/**
 * 访问日志（可选，accessLog: true 时启用）：逐请求 JSONL，5 MB 轮转。
 */
import { createWriteStream, existsSync, mkdirSync, renameSync, statSync } from 'node:fs'
import path from 'node:path'

const MAX_BYTES = 5 * 1024 * 1024
const KEEP = 2

/** @param {{ dataDir: string, log?: (message: string) => void }} options */
export function createAccessLog({ dataDir, log = () => {} }) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const file = path.join(dataDir, 'access.jsonl')
  let stream
  let written = 0

  function open() {
    if (existsSync(file)) {
      try {
        written = statSync(file).size
      } catch {
        written = 0
      }
    }
    stream = createWriteStream(file, { flags: 'a', mode: 0o600 })
    stream.on('error', (error) => {
      log(`[dsh-gate] access log 写入失败：${error instanceof Error ? error.message : String(error)}`)
      stream = undefined
    })
  }

  function rotate() {
    try {
      stream?.end()
    } catch {
      /* ignore */
    }
    for (let index = KEEP - 1; index >= 1; index -= 1) {
      const from = `${file}.${index}`
      if (existsSync(from)) renameSync(from, `${file}.${index + 1}`)
    }
    if (existsSync(file)) renameSync(file, `${file}.1`)
    written = 0
    open()
  }

  open()

  /** @param {Record<string, unknown>} entry */
  function record(entry) {
    let line
    try {
      line = `${JSON.stringify(entry)}\n`
    } catch {
      return
    }
    if (written > MAX_BYTES) rotate()
    if (stream === undefined) open()
    written += Buffer.byteLength(line)
    try {
      stream?.write(line)
    } catch (error) {
      log(`[dsh-gate] access log 写入失败：${error instanceof Error ? error.message : String(error)}`)
    }
  }

  function close() {
    return new Promise((resolve) => {
      if (stream === undefined) return resolve()
      stream.end(() => resolve())
    })
  }

  return { record, close, file }
}
