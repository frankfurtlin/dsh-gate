#!/usr/bin/env node
/**
 * 从 dsh-passwords 的 SQLite 库导入 admin 的 bcrypt 口令记录（只读库，不改动它）。
 * 插件首次用该口令登录成功后会自动升级为 scrypt。
 *
 * 用法：
 *   node scripts/import-bcrypt.mjs
 *   node scripts/import-bcrypt.mjs --db /root/.dsh/dsh-passwords/data/platform.db --data-dir /root/.dsh/dsh-gate
 */
import { existsSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { loadStore, readBcryptHashFromPlatformDb, writeStore, createStore } from '../lib/store.js'
import { resolveDataDir } from './common.mjs'

const { values } = parseArgs({
  options: {
    db: { type: 'string', default: '/root/.dsh/dsh-passwords/data/platform.db' },
    'data-dir': { type: 'string' },
    username: { type: 'string', default: 'admin' },
    role: { type: 'string', default: 'admin' },
    force: { type: 'boolean', default: false },
    yes: { type: 'boolean', default: false },
  },
  allowPositionals: false,
})

const dataDir = resolveDataDir(values['data-dir'])
if (!existsSync(values.db)) {
  console.error(`找不到口令库：${values.db}`)
  process.exit(2)
}

const hash = await readBcryptHashFromPlatformDb(values.db, { role: values.role })
if (hash === undefined) {
  console.error(`库里没有 role=${values.role} 的用户，或口令字段为空。`)
  process.exit(1)
}
if (!/^\$2[abxy]\$\d{2}\$[A-Za-z0-9./]{53}$/u.test(hash)) {
  console.error('库里的口令不是标准 bcrypt hash，拒绝导入。')
  process.exit(1)
}

const existing = await loadStore(dataDir)
if (existing !== undefined && existing.password?.algo === 'scrypt') {
  if (!values.force) {
    console.error('目标已有 scrypt 口令；如确认要覆盖，请加 --force --yes（会把口令退回 bcrypt 记录，属于降级）。')
    process.exit(1)
  }
  if (!values.yes) {
    console.error('--force 会覆盖现有 scrypt 口令并退回 bcrypt；请同时加 --yes 确认。')
    process.exit(1)
  }
  console.warn('警告：正在用 bcrypt 覆盖现有 scrypt 口令（降级）。')
}

let store
if (existing === undefined) {
  store = await createStore(dataDir, {
    username: values.username,
    password: { algo: 'bcrypt', hash },
  })
} else {
  store = {
    ...existing,
    username: existing.username || values.username,
    password: { algo: 'bcrypt', hash },
    updatedAt: new Date().toISOString(),
  }
  await writeStore(dataDir, store)
}

console.log(`OK  ${dataDir}/gate.json`)
console.log(`    user=${store.username}  algo=bcrypt（首次登录成功后自动升级为 scrypt）`)
console.log(`    来源：${values.db}（只读）`)
