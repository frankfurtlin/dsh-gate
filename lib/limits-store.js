/**
 * 登录/设置限速计数的落盘：重启后保留锁定期，避免“重启即清零”被滥用。
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import path from 'node:path'

const FILE = 'limits.json'

/** @param {string} dataDir */
export async function loadLimits(dataDir) {
  try {
    const raw = JSON.parse(await readFile(path.join(dataDir, FILE), 'utf8'))
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return {}
    return raw
  } catch {
    return {}
  }
}

/**
 * @param {string} dataDir
 * @param {{ login: unknown[], global: unknown[], settings: unknown[] }} state
 */
export async function saveLimits(dataDir, state) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 })
  const file = path.join(dataDir, FILE)
  const temp = `${file}.${process.pid}.tmp`
  const body = JSON.stringify({ version: 1, ...state })
  await writeFile(temp, `${body}\n`, { mode: 0o600 })
  await rename(temp, file)
}
