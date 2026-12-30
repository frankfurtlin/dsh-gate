#!/usr/bin/env node
/**
 * 配置/关闭 TOTP 二次验证，并生成一次性恢复码。
 *
 *   node scripts/setup-totp.mjs                  # 生成密钥，确认 6 位码后启用
 *   node scripts/setup-totp.mjs --yes            # 跳过确认（脚本/无人值守）
 *   node scripts/setup-totp.mjs --secret BASE32  # 用已有密钥
 *   node scripts/setup-totp.mjs --disable        # 关闭二次验证
 *
 * 启用/关闭都会递增 sessionEpoch，吊销所有已登录会话，强制重新登录。
 * 密钥和恢复码只在本次输出里出现一次，gate.json 里只存恢复码的 SHA-256。
 */
import { createHash } from 'node:crypto'
import { appendFile, mkdir } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { loadStore, writeStore } from '../lib/store.js'
import { generateRecoveryCodes, generateTotpSecret, otpauthUrl, verifyTotpStep } from '../lib/totp.js'
import { readPassword, resolveDataDir } from './common.mjs'

const { values } = parseArgs({
  options: {
    'data-dir': { type: 'string' },
    issuer: { type: 'string', default: 'DSH' },
    account: { type: 'string' },
    secret: { type: 'string' },
    disable: { type: 'boolean', default: false },
    yes: { type: 'boolean', default: false },
  },
  allowPositionals: false,
})

const dataDir = resolveDataDir(values['data-dir'])
const store = await loadStore(dataDir)
if (store === undefined) {
  console.error(`口令库不存在：${path.join(dataDir, 'gate.json')}；请先运行 scripts/set-password.mjs`)
  process.exit(2)
}

async function audit(event, fields) {
  try {
    await mkdir(dataDir, { recursive: true, mode: 0o700 })
    await appendFile(path.join(dataDir, 'audit.jsonl'), `${JSON.stringify({ ts: new Date().toISOString(), event, ...fields })}\n`, {
      mode: 0o600,
    })
  } catch {
    /* 审计失败不阻塞配置 */
  }
}

if (values.disable) {
  if (store.totp?.enabled !== true) {
    console.log('当前没有启用 TOTP，无需操作。')
    process.exit(0)
  }
  const next = { ...store, totp: { ...store.totp, enabled: false }, sessionEpoch: (store.sessionEpoch ?? 0) + 1, updatedAt: new Date().toISOString() }
  await writeStore(dataDir, next)
  await audit('totp_disabled', {})
  console.log('TOTP 已关闭；所有会话已吊销，需要用密码重新登录。')
  process.exit(0)
}

const secret = (values.secret ?? generateTotpSecret()).toUpperCase()
try {
  if (!/^[A-Z2-7]+=*$/u.test(secret) || secret.length < 16) throw new Error('不是合法的 Base32 密钥')
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(2)
}
const account = values.account ?? store.username
const uri = otpauthUrl({ secret, issuer: values.issuer, account })

console.log('把下面这串密钥加到你的验证器（1Password / Google Authenticator / Aegis 等）：')
console.log(`  secret : ${secret}`)
console.log(`  uri    : ${uri}`)
let verifiedStep
if (!values.yes) {
  const code = await readPassword('输入验证器当前显示的 6 位码以确认：')
  const step = verifyTotpStep(secret, code)
  if (step === undefined) {
    console.error('验证码不正确，未启用。')
    process.exit(1)
  }
  verifiedStep = step
}

const recoveryClear = generateRecoveryCodes(10)
const recovery = recoveryClear.map((item) =>
  createHash('sha256').update(item.toUpperCase().replace(/[^A-Z0-9]/gu, '')).digest('hex'),
)
const next = {
  ...store,
  totp: {
    enabled: true,
    secret,
    digits: 6,
    period: 30,
    recovery,
    ...(verifiedStep === undefined ? {} : { lastUsedStep: verifiedStep }),
    createdAt: new Date().toISOString(),
  },
  sessionEpoch: (store.sessionEpoch ?? 0) + 1,
  updatedAt: new Date().toISOString(),
}
await writeStore(dataDir, next)
await audit('totp_enabled', { issuer: values.issuer })

console.log('')
console.log('TOTP 已启用。恢复码（每枚只能用一次，请立刻抄走，之后不再显示）：')
for (const code of recoveryClear) console.log(`  ${code}`)
console.log('')
console.log('所有旧会话已吊销；下次登录需要「密码 + 验证码」。')
console.log('手机 App 的「网页登录」需要在密码旁同时提交验证码（字段 code），客户端未升级前会登录失败。')
