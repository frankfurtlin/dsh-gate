/**
 * dsh-gate —— DSH Web 的访问网关（单用户密码门）。
 *
 * 设计要点：
 *  - 不改 DSH 本体：启动 token 在 DSH ≤0.3 走公开 Service
 *    `connection.authenticatedUrl()`；DSH 0.4+ 改为从 `webserver/entry-url`
 *    事件收集带 token 的入口 URL。拿到后回环交换成 `dsh-auth-*` Cookie，
 *    浏览器只见本插件会话。
 *  - 只监听回环地址，由 Caddy 在 443 终止 TLS；Host 原样转发。
 *  - 会话 Cookie 名保持 `dsh_gateway_token`，dsh-pocket-bridge 的手机端
 *    核验协议（拿着该 Cookie 回环 GET /）无需修改。
 *  - 任何启动/运行异常都只降级本插件（503 说明页），不冒泡影响宿主。
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { createAuthCore } from './auth-core.js'
import { loadGateConfigSchema } from './config-schema.js'
import { createAccessLog } from './access-log.js'
import { createAudit, readAuditTail } from './audit.js'
import { normalizeConfig } from './config.js'
import { createDshCookieMinter } from './dsh-cookie.js'
import { createNotifier } from './notify.js'
import { RateLimiter } from './ratelimit.js'
import { loadLimits, saveLimits } from './limits-store.js'
import { VERSION } from './version.js'
import { createProxy } from './proxy.js'
import { createGateServer } from './server.js'

export const name = 'dsh-gate'
export const inject = ['webServer', 'connection']
/** DSH「插件 → 配置」页使用的 schema；解析不到时降级为无配置页。 */
export const Config = await loadGateConfigSchema()

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {unknown} rawConfig
 */
export function apply(ctx, rawConfig) {
  const log = (message) => {
    try {
      ctx.logger?.info?.(message)
    } catch {
      console.log(message)
    }
  }
  let cfg
  try {
    cfg = normalizeConfig(rawConfig)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    try {
      ctx.logger?.error?.(`[dsh-gate] 配置无效，插件未启动：${message}`)
    } catch {
      console.error(`[dsh-gate] 配置无效，插件未启动：${message}`)
    }
    return
  }

  // 可选的数据目录覆盖文件：~/.dsh/dsh-gate/config.json，改完重载插件或重启 DSH 生效。
  try {
    const overlayText = readFileSync(path.join(cfg.dataDir, 'config.json'), 'utf8')
    const overlay = JSON.parse(overlayText)
    if (overlay !== null && typeof overlay === 'object' && !Array.isArray(overlay)) {
      cfg = normalizeConfig({ ...(rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}), ...overlay })
      log(`[dsh-gate] 已叠加 ${path.join(cfg.dataDir, 'config.json')}`)
    }
  } catch (error) {
    if (error && error.code !== 'ENOENT') {
      log(`[dsh-gate] config.json 无效，已忽略：${error instanceof Error ? error.message : String(error)}`)
    }
  }

  const core = createAuthCore({
    dataDir: cfg.dataDir,
    log,
    sessionDays: cfg.sessionDays,
    idleDays: cfg.sessionIdleDays,
  })
  const audit = createAudit({ dataDir: cfg.dataDir, log })
  const notifier = createNotifier({ url: cfg.notifyWebhook, log })
  const access = cfg.accessLog ? createAccessLog({ dataDir: cfg.dataDir, log }) : undefined
  const limiter = new RateLimiter({
    maxFailures: cfg.maxFailures,
    windowMs: cfg.failureWindowMinutes * 60_000,
    lockMs: cfg.lockMinutes * 60_000,
  })
  // 跨 IP 总闸：单密码实例被分布式换 IP 猜时，按 IP 限速挡不住。
  const globalLimiter = new RateLimiter({
    maxFailures: cfg.globalMaxFailures,
    windowMs: cfg.globalWindowMinutes * 60_000,
    lockMs: cfg.globalLockMinutes * 60_000,
  })
  // 已登录后的敏感写操作（改密码）单独计数，跟登录分开。
  const settingsLimiter = new RateLimiter({ maxFailures: 8, windowMs: 15 * 60_000, lockMs: 15 * 60_000 })
  /**
   * DSH 0.4+ 的启动 URL（带 token）只在 `webserver/entry-url` 事件里广播一次。
   * 先被动收集；若调用时还没收到，再按需 emit 一次兜底。
   */
  let capturedEntryUrl
  let onEntryCaptured
  const captureEntryUrl = (entries) => {
    if (!Array.isArray(entries)) return
    const hit = entries.find(
      (entry) => entry && typeof entry.url === 'string' && /[?&]token=/u.test(entry.url),
    )
    if (hit !== undefined && typeof hit.url === 'string' && capturedEntryUrl !== hit.url) {
      capturedEntryUrl = hit.url
      onEntryCaptured?.()
    }
  }
  try {
    ctx.on('webserver/entry-url', (baseUrl, entries) => {
      // 其他监听器（host-authentication-token）可能在本监听器之后才 push，延后一拍收集。
      queueMicrotask(() => captureEntryUrl(entries))
    })
  } catch {}
  const minter = createDshCookieMinter({
    cfg,
    getConnection: () => ctx.get('connection', false),
    // DSH 0.4+ 移除了 connection.authenticatedUrl()：从 webserver/entry-url 事件取。
    getEntryUrl: (baseUrl) => {
      if (capturedEntryUrl !== undefined) return capturedEntryUrl
      try {
        const entries = []
        ctx.emit(ctx.webServer, 'webserver/entry-url', baseUrl, entries)
        captureEntryUrl(entries)
      } catch {}
      return capturedEntryUrl
    },
    log,
  })
  const proxy = createProxy({
    cfg,
    mint: (authority) => minter.mint(authority),
    invalidate: (authority) => minter.invalidate(authority),
    log,
  })
  /** DSH 启动 token → Cookie 交换的兼容性自检结果。 */
  const dshProbe = { ok: undefined, at: 0, error: undefined }
  const probeAuthority = `127.0.0.1:${cfg.upstreamPort}`
  async function runDshProbe() {
    try {
      minter.invalidate(probeAuthority)
      await minter.mint(probeAuthority)
      if (dshProbe.ok === false) log('[dsh-gate] DSH Cookie 交换已恢复正常')
      dshProbe.ok = true
      dshProbe.error = undefined
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      if (dshProbe.ok !== false) {
        log(`[dsh-gate] ⚠ DSH Cookie 交换自检失败（DSH 升级可能改了 token/cookie 语义）：${message}`)
      }
      dshProbe.ok = false
      dshProbe.error = message.slice(0, 300)
    }
    dshProbe.at = Date.now()
  }
  // 启动时 probe 可能早于 web-app 广播 token；收到 entry URL 后补测一次。
  onEntryCaptured = () => {
    if (dshProbe.ok === false) runDshProbe().catch(() => {})
  }
  const configSchemaLoaded = Config !== undefined
  const gate = createGateServer({
    cfg,
    core,
    limiter,
    globalLimiter,
    settingsLimiter,
    audit,
    proxy,
    log,
    probe: () => ({ ...dshProbe, configSchema: configSchemaLoaded, version: VERSION }),
    notify: notifier,
    access,
    readAudit: (limit = 1000) => readAuditTail(cfg.dataDir, limit),
  })

  /** @type {NodeJS.Timeout[]} */
  const probeTimers = []
  ctx.effect(() => {
    const prune = setInterval(() => {
      limiter.prune()
      globalLimiter.prune()
      settingsLimiter.prune()
    }, 5 * 60_000)
    prune.unref?.()
    const flush = setInterval(() => {
      core.flushSessions().catch(() => {})
    }, 30_000)
    flush.unref?.()
    let limitsDirty = ''
    const saveLimitsNow = async () => {
      const state = {
        login: limiter.toJSON(),
        global: globalLimiter.toJSON(),
        settings: settingsLimiter.toJSON(),
      }
      const serialized = JSON.stringify(state)
      if (serialized === limitsDirty) return
      limitsDirty = serialized
      await saveLimits(cfg.dataDir, state)
    }
    const saveLimitsTimer = setInterval(() => {
      saveLimitsNow().catch(() => {})
    }, 30_000)
    saveLimitsTimer.unref?.()
    let stopped = false
    const bootstrap = core
      .load()
      .then(() => loadLimits(cfg.dataDir))
      .then((limits) => {
        limiter.restore(limits.login)
        globalLimiter.restore(limits.global)
        settingsLimiter.restore(limits.settings)
      })
      .then(() => gate.listen())
      .then((address) => {
        if (stopped) return
        const state = core.status()
        const shown = address !== null && typeof address === 'object' ? `${address.address}:${address.port}` : String(address)
        log(
          `[dsh-gate] 监听 http://${shown} → ${cfg.upstream}；口令${state.configured ? '已配置' : '未配置（503 说明页）'}；数据目录 ${cfg.dataDir}`,
        )
        runDshProbe().catch(() => {})
        const probeTimer = setInterval(() => {
          runDshProbe().catch(() => {})
        }, 10 * 60_000)
        probeTimer.unref?.()
        probeTimers.push(probeTimer)
      })
      .catch((error) => {
        log(`[dsh-gate] 启动失败：${error instanceof Error ? error.message : String(error)}`)
      })
    return async () => {
      stopped = true
      clearInterval(prune)
      clearInterval(flush)
      clearInterval(saveLimitsTimer)
      for (const timer of probeTimers) clearInterval(timer)
      await saveLimitsNow().catch(() => {})
      await core.flushSessions().catch(() => {})
      try {
        await bootstrap
      } catch {
        /* 启动失败无需再处理 */
      }
      await gate.close()
      proxy.close()
      minter.close()
      await audit.close()
      await access?.close()
      notifier.close?.()
      log('[dsh-gate] 已停止监听')
    }
  }, 'dsh-gate: access gate listener')
}

export { normalizeConfig }
