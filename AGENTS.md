# AGENTS.md

dsh-gate 是 DSH Web 的单用户访问网关插件：口令（可选 TOTP）门禁、HMAC 会话、限速/审计，以及把已认证请求反代到本机 `dsh web`。当前 0.3.0；代码事实以 `lib/` 与测试为准。

## 布局

- `lib/index.js` — 插件入口：配置合并、DSH 启动 token 获取、服务与定时器启停。
- `lib/server.js` — 门禁路由与策略：登录/登出/会话/审计/访问日志/设置 API、会话校验、WS 升级校验。
- `lib/auth-core.js`、`lib/store.js` — 口令/TOTP/会话登记与吊销；`gate.json` 原子读写。
- `lib/session.js` — 会话与 CSRF Cookie 名、HMAC token、`next` 清洗等纯函数；`lib/totp.js` — 无依赖 TOTP。
- `lib/proxy.js` — 流式反代、WebSocket 透传、Cookie 注入/过滤、请求体上限、401 重试。
- `lib/dsh-cookie.js` — 启动 token 与 `dsh-auth-*` Cookie 的回环交换和缓存。
- `lib/ratelimit.js`、`lib/limits-store.js` — 单 IP/全局/设置限速；`lib/audit.js`、`lib/access-log.js` — JSONL 日志。
- `lib/login-page.js` — 无脚本 HTML 页面与 CSP；`client.js` — DSH 原生设置「访问网关」面板。
- `lib/config.js`、`lib/config-file.js`、`lib/config-schema.js` — 配置校验、`config.json` 覆盖、设置 schema。
- `scripts/` — 改密、TOTP、状态、配置、备份、健康探测 CLI；`deploy/systemd/` — 备份/探测定时器。
- `test/` — `node:test` 集成与单元测试（假上游在 `test/helpers.mjs`）。

## 命令

无 npm 依赖，不需要 install。CI 使用 Node 24；本机在 Node 26.15.1 下已验证。

```bash
npm run check        # 按 package.json 清单做语法检查
npm test             # node --test test/*.test.mjs
```

单文件测试：`node --test test/gate.test.mjs`。真实浏览器/DSH/Caddy 手工验证与证据要求见 `docs/verify.md`。

## 硬规则

- 不改 DSH 本体；启动 token 只能在宿主进程内用于回环交换，启动 token 与 `dsh-auth-*` Cookie 不得出现在浏览器、日志或审计中。
- DSH 兼容路径要保留两条：DSH ≤0.3 的 `connection.authenticatedUrl()` 与 0.4+ 的 `webserver/entry-url` 事件（未广播时 emit 兜底）；拿不到就报错，不得伪装已登录。
- 会话 Cookie 名 `dsh_gateway_token`、CSRF Cookie `dsh_gate_csrf`、`/gateway/login` + `dsh_csrf` 是 dsh-pocket-bridge/App 的兼容协议；改名或改状态码/字段语义会破坏手机端。
- 只监听回环（`127.0.0.1`/`::1`/`localhost`），上游也必须是回环；TLS 由前置 Caddy 终止，不要让 3083 直接暴露公网。
- 登录 POST 必须保留 CSRF 双提交、Origin/Sec-Fetch-Site 校验、单 IP + 全局失败限速；登录成功清理该 IP/全局失败计数，限速计数要落盘（`limits.json`）。
- 每个受保护请求和 WS 升级都先过会话登记（签名、epoch、sid、空闲/绝对寿命）；改密、TOTP 绑定/关闭、退出、单设备吊销后旧会话与已建立 WS 必须失效。
- TOTP 已用时间步落盘（`totp.lastUsedStep`）拒绝重放；TOTP 确认/关闭失败与改密共用设置限速（8 次/15 分钟）。
- 反代不要整体缓冲请求/响应（上传、SSE、WS 要流式）；回给浏览器前过滤上游 `dsh-auth-*` 与网关自己的 Cookie。
- `/__gate/health` 公网只回 `{"ok":true}`，详情只能给回环直连（`trustProxy: true` 时必须带显式全回环 XFF，缺 XFF 按 fail-safe 只回 ok）；日志/审计/访问日志不记口令、token、Cookie。
- `gate.json`、`config.json`、日志保持 0600，目录 0700；凭据与密钥不能进仓库或文档。
- 单用户假设：一个口令对应一份 DSH 权限，没有多用户/角色/每用户隔离；不要为此加半成品。
- 新配置字段要同时改 `lib/config.js`、`lib/config-schema.js`；可经设置页编辑的还要改 `lib/config-file.js` 与 `client.js` 字段表。`config.json` 改动需重载插件生效（改密/TOTP/退出立即生效）。
- 行为、命令或入口变化时同步 README、本文件和 docs；评审/验证按 `docs/verify.md`。

## 先读

- 术语：GLOSSARY.md
- 产品：docs/PRODUCT.md
- 设计：docs/DESIGN.md（更细的流程与配置说明：docs/DETAIL.md）
- 安全：SECURITY.md、docs/security/threat-model.md
- 验证：docs/verify.md
