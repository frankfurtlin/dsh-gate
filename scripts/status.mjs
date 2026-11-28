#!/usr/bin/env node
/**
 * 查看访问网关的口令库状态（不输出任何 hash/密钥）。
 *
 *   node scripts/status.mjs [--data-dir DIR] [--json]
 */
import { parseArgs } from 'node:util'
import { loadStore, fileMode, storePath } from '../lib/store.js'
import { resolveDataDir } from './common.mjs'

const { values } = parseArgs({
  options: {
    'data-dir': { type: 'string' },
    json: { type: 'boolean', default: false },
  },
  allowPositionals: false,
})

const dataDir = resolveDataDir(values['data-dir'])
const file = storePath(dataDir)
let store
try {
  store = await loadStore(dataDir)
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(1)
}
const mode = await fileMode(dataDir)

const status = {
  dataDir,
  file,
  exists: store !== undefined,
  username: store?.username,
  algo: store?.password?.algo,
  rounds: store?.password?.algo === 'scrypt' ? store.password.N : undefined,
  mode: mode === undefined ? undefined : `0${mode.toString(8)}`,
  updatedAt: store?.updatedAt,
}

if (values.json) {
  console.log(JSON.stringify(status, null, 2))
} else if (!status.exists) {
  console.log(`未配置：${file} 不存在`)
  console.log('设置口令：node scripts/set-password.mjs；导入旧口令：node scripts/import-bcrypt.mjs')
  process.exitCode = 1
} else {
  console.log(`配置文件  ${file}`)
  console.log(`权限      ${status.mode}`)
  console.log(`用户      ${status.username}`)
  console.log(`口令算法  ${status.algo}${status.rounds ? `（N=${status.rounds}）` : ''}`)
  console.log(`更新时间  ${status.updatedAt ?? '未知'}`)
  if (status.algo === 'bcrypt') console.log('提示：下一次成功登录后会透明升级为 scrypt。')
}
