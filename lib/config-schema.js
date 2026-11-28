/**
 * 插件 Config schema：让 DSH「插件 → 配置」页能直接编辑本插件的运行参数。
 *
 * 解析顺序：
 *   1. 直接 import（依赖被提升到可解析位置时）；
 *   2. 从当前 dsh 进程的入口（process.argv[1]）反推安装目录，加载它自带的
 *      @deepseek-ai/schemastery —— 版本与宿主一致，不把 schema 库复制进插件。
 * 两者都失败时返回 undefined：插件照常以 bundle 配置运行，只是没有配置页。
 */
import { existsSync, realpathSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

async function loadSchemaLibrary() {
  try {
    const mod = await import('@deepseek-ai/schemastery')
    if (typeof mod.default?.object === 'function') return mod.default
  } catch {
    /* 继续找宿主安装目录 */
  }
  const anchors = [process.argv[1], process.env.DSH_BIN, process.env.npm_execpath].filter(
    (value) => typeof value === 'string' && value !== '',
  )
  for (const anchor of anchors) {
    try {
      const real = realpathSync(anchor)
      const base = path.dirname(real)
      const candidates = [
        path.join(base, '..', 'node_modules', '@deepseek-ai', 'schemastery', 'lib', 'index.mjs'),
        path.join(base, 'node_modules', '@deepseek-ai', 'schemastery', 'lib', 'index.mjs'),
      ]
      for (const file of candidates) {
        if (!existsSync(file)) continue
        const mod = await import(pathToFileURL(file).href)
        if (typeof mod.default?.object === 'function') return mod.default
      }
    } catch {
      /* 换下一个锚点 */
    }
  }
  return undefined
}

/** @returns {Promise<any>} schemastery schema，或 undefined */
export async function loadGateConfigSchema() {
  const z = await loadSchemaLibrary()
  if (z === undefined) return undefined
  return z.object({
    host: z
      .string()
      .default('127.0.0.1')
      .pattern(/^(127\.0\.0\.1|::1|localhost)$/u)
      .description('监听地址，只允许回环；公网入口由 Caddy 反代'),
    port: z
      .natural()
      .min(1)
      .max(65535)
      .default(3083)
      .description('监听端口；修改后插件会重启，Caddy 的 upstream 需同步'),
    upstream: z.string().default('http://127.0.0.1:3080').description('DSH Web 的本机地址'),
    sessionDays: z.natural().min(1).max(365).default(30).description('会话绝对寿命（天），续期不延长'),
    sessionIdleDays: z.natural().min(1).max(365).default(7).description('空闲多少天后会话失效'),
    maxFailures: z.natural().min(1).max(100).default(5).description('单个 IP 在窗口内的失败上限'),
    failureWindowMinutes: z.natural().min(1).max(1440).default(15).description('单 IP 失败计数窗口（分钟）'),
    lockMinutes: z.natural().min(1).max(1440).default(15).description('单 IP 锁定时长（分钟）'),
    globalMaxFailures: z.natural().min(1).max(1000).default(20).description('跨 IP 总失败上限（防分布式猜口令）'),
    globalWindowMinutes: z.natural().min(1).max(1440).default(15).description('全局失败计数窗口（分钟）'),
    globalLockMinutes: z.natural().min(1).max(1440).default(15).description('全局锁定时长（分钟）'),
    upstreamTimeoutMs: z.natural().min(1000).max(120000).default(10000).description('上游连接/首包超时（毫秒）'),
    requestTimeoutMinutes: z.natural().min(1).max(1440).default(30).description('单个请求的总超时（分钟）'),
    maxRequestBodyBytes: z
      .natural()
      .min(1024 * 1024)
      .max(2 * 1024 * 1024 * 1024)
      .default(300 * 1024 * 1024)
      .description('请求体上限（字节）'),
    trustProxy: z.boolean().default(true).description('信任 Caddy 的 X-Forwarded-For / X-Forwarded-Proto'),
    notifyWebhook: z.string().default('').description('登录/锁定通知 webhook（留空关闭）'),
    notifyNewDeviceOnly: z.boolean().default(true).description('只在首次见到该 IP+UA 时通知'),
    allowedIps: z.array(z.string()).default([]).description('来源 IP 白名单（留空不限制）'),
    allowedIpPrefixes: z.array(z.string()).default([]).description('来源 IP 前缀白名单，如 10.0.'),
    accessLog: z.boolean().default(false).description('写 access.jsonl 逐请求访问日志'),
    verbose: z.boolean().default(false).description('调试日志'),
  })
}
