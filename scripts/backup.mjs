#!/usr/bin/env node
/**
 * 备份 dsh-gate 的口令库与日志（gate.json / audit.jsonl* / access.jsonl*）。
 *
 *   node scripts/backup.mjs                 # 默认写到 /root/backups/dsh-gate
 *   node scripts/backup.mjs --keep 20
 */
import { spawnSync } from 'node:child_process'
import { chmod, mkdir, readdir, stat, unlink } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { resolveDataDir } from './common.mjs'

const { values } = parseArgs({
  options: {
    'data-dir': { type: 'string' },
    out: { type: 'string', default: '/root/backups/dsh-gate' },
    keep: { type: 'string', default: '10' },
  },
  allowPositionals: false,
})

const dataDir = resolveDataDir(values['data-dir'])
const outDir = path.resolve(values.out)
const keep = Number(values.keep)
if (!Number.isInteger(keep) || keep < 1 || keep > 365) {
  console.error('--keep 必须是 1..365 的整数')
  process.exit(2)
}

const required = path.join(dataDir, 'gate.json')
if (!existsSync(required)) {
  console.error(`没有口令库：${required}`)
  process.exit(1)
}

await mkdir(outDir, { recursive: true, mode: 0o700 })
const stamp = new Date().toISOString().replace(/[-:]/gu, '').replace(/\..*$/u, '').replace('T', '-')
const target = path.join(outDir, `dsh-gate-${stamp}.tar.gz`)

const files = (await readdir(dataDir)).filter((name) => /^(gate\.json|audit\.jsonl(\.\d+)?|access\.jsonl(\.\d+)?)$/u.test(name))
if (!files.includes('gate.json')) {
  console.error('gate.json 不在待备份文件里')
  process.exit(1)
}

const result = spawnSync('tar', ['czf', target, '-C', dataDir, ...files], { encoding: 'utf8' })
if (result.status !== 0) {
  console.error(`tar 失败：${result.stderr || result.status}`)
  process.exit(1)
}
await chmod(target, 0o600)
const size = (await stat(target)).size
console.log(`OK  ${target}（${(size / 1024).toFixed(1)} KiB，${files.length} 个文件）`)

const archives = (await readdir(outDir))
  .filter((name) => /^dsh-gate-\d{8}-\d{6}\.tar\.gz$/u.test(name))
  .sort()
  .reverse()
for (const stale of archives.slice(keep)) {
  await unlink(path.join(outDir, stale))
  console.log(`删除旧备份 ${stale}`)
}
