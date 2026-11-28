#!/usr/bin/env node
/**
 * 设置/重设访问密码（scrypt）。保留已有的 sessionSecret 与用户名。
 *
 * 用法：
 *   node scripts/set-password.mjs                  # 交互输入两次
 *   DSH_GATE_PASSWORD='...' node scripts/set-password.mjs
 *   echo '...' | node scripts/set-password.mjs
 *   node scripts/set-password.mjs --data-dir /path/to/data --username admin
 */
import { parseArgs } from 'node:util'
import { appendFile, mkdir } from 'node:fs/promises'
import path from 'node:path'
import { loadStore, createStore, writeStore, hashPassword } from '../lib/store.js'
import { readPassword, resolveDataDir } from './common.mjs'

const { values } = parseArgs({
  options: {
    'data-dir': { type: 'string' },
    username: { type: 'string', default: 'admin' },
    'min-length': { type: 'string', default: '8' },
  },
  allowPositionals: false,
})

const dataDir = resolveDataDir(values['data-dir'])
const minLength = Number(values['min-length'])
if (!Number.isInteger(minLength) || minLength < 6 || minLength > 128) {
  console.error('--min-length 必须是 6..128 的整数')
  process.exit(2)
}

let password = process.env.DSH_GATE_PASSWORD
if (password === undefined) {
  const interactive = process.stdin.isTTY === true
  password = await readPassword('新的访问密码：')
  if (interactive) {
    const again = await readPassword('再输入一次确认：')
    if (password !== again) {
      console.error('两次输入不一致，未修改。')
      process.exit(1)
    }
  }
}
if (password.length < minLength) {
  console.error(`口令至少 ${minLength} 位。`)
  process.exit(1)
}
if (password.length < 12) {
  console.error('提示：口令长度不足 12 位，建议换更长的一组。')
}

const existing = await loadStore(dataDir)
const passwordRecord = await hashPassword(password)
let store
if (existing === undefined) {
  store = await createStore(dataDir, { username: values.username, password: passwordRecord })
} else {
  store = {
    ...existing,
    username: existing.username || values.username,
    password: passwordRecord,
    // 改口令即吊销所有已签发会话，避免旧会话在改密后继续可用。
    sessionEpoch: (existing.sessionEpoch ?? 0) + 1,
    updatedAt: new Date().toISOString(),
  }
  await writeStore(dataDir, store)
}
try {
  await mkdir(dataDir, { recursive: true, mode: 0o700 })
  await appendFile(
    path.join(dataDir, 'audit.jsonl'),
    `${JSON.stringify({ ts: new Date().toISOString(), event: 'password_changed', user: store.username })}\n`,
    { mode: 0o600 },
  )
} catch {
  /* 审计失败不影响口令修改 */
}

console.log(`OK  ${dataDir}/gate.json`)
console.log(`    user=${store.username}  algo=scrypt  N=${passwordRecord.N}  updated=${store.updatedAt}`)
console.log('    已吊销全部旧会话；所有浏览器需要重新登录。')
