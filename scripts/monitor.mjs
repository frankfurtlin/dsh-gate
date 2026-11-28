#!/usr/bin/env node
/**
 * 外部健康探测：访问网关的公开 /__gate/health。
 * 只在状态翻转时发 webhook，避免每 5 分钟刷屏；状态存 dataDir/monitor-state.json。
 *
 *   node scripts/monitor.mjs
 *   node scripts/monitor.mjs --url https://dsh.example.com/__gate/health --webhook https://...
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'

const { values } = parseArgs({
  options: {
    url: { type: 'string', default: process.env.DSH_GATE_HEALTH_URL ?? 'https://dsh.frankfurtlin.top/__gate/health' },
    webhook: { type: 'string', default: process.env.DSH_GATE_ALERT_WEBHOOK ?? '' },
    'data-dir': { type: 'string', default: process.env.DSH_GATE_DATA_DIR ?? '/root/.dsh/dsh-gate' },
    timeout: { type: 'string', default: '8000' },
  },
})

const dataDir = values['data-dir']
const stateFile = path.join(dataDir, 'monitor-state.json')
const timeoutMs = Math.max(1000, Number(values.timeout) || 8000)

async function readState() {
  try {
    const parsed = JSON.parse(await readFile(stateFile, 'utf8'))
    if (parsed !== null && typeof parsed === 'object') return parsed
  } catch {
    /* first run */
  }
  return { ok: null, since: 0 }
}

async function writeState(state) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 })
  await writeFile(stateFile, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 })
}

async function notify(text) {
  if (values.webhook === '') return
  try {
    await fetch(values.webhook, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ source: 'dsh-gate', text, at: new Date().toISOString() }),
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (error) {
    console.error(`[dsh-gate monitor] webhook failed: ${error instanceof Error ? error.message : String(error)}`)
  }
}

const previous = await readState()
let ok = false
let detail = ''
try {
  const response = await fetch(values.url, {
    headers: { accept: 'application/json', 'user-agent': 'dsh-gate-monitor/1' },
    signal: AbortSignal.timeout(timeoutMs),
  })
  const type = response.headers.get('content-type') ?? ''
  const body = type.includes('application/json') ? await response.json().catch(() => null) : null
  ok = response.ok && body !== null && body.ok === true
  detail = `HTTP ${response.status}${ok ? '' : ` ${type}`}`
} catch (error) {
  detail = error instanceof Error ? error.message : String(error)
}

if (ok) {
  if (previous.ok === false) {
    await notify(`dsh-gate 已恢复：${values.url}`)
    console.log('[dsh-gate monitor] recovered')
  } else {
    console.log('[dsh-gate monitor] ok')
  }
  if (previous.ok !== true) await writeState({ ok: true, since: Date.now(), detail })
} else {
  console.error(`[dsh-gate monitor] DOWN: ${detail}`)
  if (previous.ok !== false) {
    await notify(`dsh-gate 不可达（${values.url}）：${detail}`)
    await writeState({ ok: false, since: Date.now(), detail })
  }
  process.exitCode = 1
}
