#!/usr/bin/env node
/**
 * 读写数据目录下的 config.json（覆盖 bundle 里的静态配置）。
 * 改完需要重载 dsh-gate 插件或重启 DSH 才生效。
 *
 *   node scripts/config.mjs list
 *   node scripts/config.mjs get port
 *   node scripts/config.mjs set port 3084
 *   node scripts/config.mjs unset port
 */
import path from 'node:path'
import { parseArgs } from 'node:util'
import { normalizeConfig } from '../lib/config.js'
import { configFilePath, readConfigOverlay, writeConfigOverlay } from '../lib/config-file.js'
import { resolveDataDir } from './common.mjs'

const { values, positionals } = parseArgs({
  options: {
    'data-dir': { type: 'string' },
  },
  allowPositionals: true,
})

const dataDir = resolveDataDir(values['data-dir'])
const file = configFilePath(dataDir)
const action = positionals[0] ?? 'list'
if (!['list', 'get', 'set', 'unset'].includes(action)) {
  console.error('用法：config.mjs [list|get <key>|set <key> <value>|unset <key>] [--data-dir DIR]')
  process.exit(2)
}

function parseValue(raw) {
  try {
    return JSON.parse(raw)
  } catch {
    return raw
  }
}

const overlay = await readConfigOverlay(dataDir)

if (action === 'list') {
  console.log(file)
  console.log(JSON.stringify(overlay, null, 2))
} else if (action === 'get') {
  const key = positionals[1]
  if (key === undefined) {
    console.error('get 需要 key')
    process.exit(2)
  }
  console.log(JSON.stringify(overlay[key] ?? null))
} else if (action === 'unset') {
  const key = positionals[1]
  if (key === undefined) {
    console.error('unset 需要 key')
    process.exit(2)
  }
  delete overlay[key]
  await writeConfigOverlay(dataDir, overlay)
  console.log(`已移除 ${key}`)
} else if (action === 'set') {
  const key = positionals[1]
  const raw = positionals[2]
  if (key === undefined || raw === undefined) {
    console.error('set 需要 key 与 value')
    process.exit(2)
  }
  if (key === 'dataDir') {
    console.error('dataDir 不能通过 config.json 修改（它决定这个文件放在哪）')
    process.exit(2)
  }
  const next = { ...overlay, [key]: parseValue(raw) }
  try {
    normalizeConfig(next)
  } catch (error) {
    console.error(`配置无效：${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  }
  await writeConfigOverlay(dataDir, next)
  console.log(`已写入 ${file}：${key} = ${JSON.stringify(next[key])}`)
  console.log('重载 dsh-gate 插件或重启 DSH 后生效。')
}
