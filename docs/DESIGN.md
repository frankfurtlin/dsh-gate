# DESIGN

## 架构与模块边界

请求链：

```
浏览器 / 手机 App → Caddy（TLS，HTTPS）→ dsh-gate（127.0.0.1:3083，HTTP）→ dsh web（127.0.0.1:3080）
                                                  └─ 进程内启动 token → dsh-auth-* Cookie（回环交换）
```

- `lib/index.js`：插件入口。合并 bundle 配置与 `config.json`，创建 auth core、限速器、审计/访问/通知、proxy 与 server，管理探测定时器和生命周期；只在这里接 DSH 服务（`connection.authenticatedUrl` / `webserver/entry-url`）。
- `lib/server.js`：全部路由与门禁决策。`/__gate/*` 自处理；未认证的文档请求跳登录、API/XHR 401；已认证请求才交 `proxy.forward`；WS 升级同规则；`/gateway/login` 兼容 App。
- `lib/proxy.js`：只负责传输，不判断登录态。请求/响应流式透传，SSE 不走 keep-alive Agent，请求体超限 413，上游 401 重试一次，WebSocket 双向 pipe。
- `lib/dsh-cookie.js`：按请求 `Host`（authority）缓存 `dsh-auth-*`，只在进程内交换；DSH token/cookie 语义变化集中在这一层与 `index.js` 的取 token 接线。
- `lib/auth-core.js` + `lib/store.js`：凭据、TOTP、会话登记、epoch、已知设备的唯一真相源；`gate.json` 原子读写。
- `lib/session.js`：token/cookie/`next` 纯函数；`lib/totp.js`：无依赖 TOTP、base32、恢复码。
- `lib/ratelimit.js` + `lib/limits-store.js`：单 IP / 全局 / 设置失败计数；`lib/audit.js`、`lib/access-log.js`：JSONL 追加与轮转。
- `lib/login-page.js`：纯 HTML 页面（CSP 禁脚本）；`client.js`：DSH 原生设置面板，经 `/__gate/api/settings` 读写。
- `lib/config*.js`：归一化、覆盖文件、schema 与可编辑字段白名单；`scripts/*`：CLI；`deploy/systemd/*`：备份/探测部署样例。

边界规则：认证判断只在 `server.js`；`proxy.js` 不判断会话；上游 Cookie 只在 `dsh-cookie.js`/`proxy.js` 流转；磁盘凭据只经 `auth-core.js`/`store.js`；配置读写只走 `config-file.js`。

## 必须保持的不变量

- 未认证不反代：除登录/登出/`/gateway/login`/健康检查等自处理路由外，HTTP 与 WS 都必须先有有效会话（签名、epoch、`gate.json` 登记表中的 sid、空闲/绝对寿命）。
- 内部秘密不出进程边界：启动 token 与 `dsh-auth-*` 不写日志/审计/响应；`dsh_gateway_token`/`dsh_gate_csrf` 只用于给浏览器的 `Set-Cookie` 与请求校验，不写日志/审计；上游给浏览器的 `Set-Cookie` 过滤内部 Cookie；浏览器带来的内部/上游 Cookie 先剥掉再注入。
- 状态修改要 CSRF：登录/登出/吊销表单用 Cookie + 表单双提交；设置 API 用 Cookie + `X-DSH-Gate-CSRF`；登录 POST 还校验 Origin（`null` 放行、依赖 CSRF）与 Sec-Fetch-Site；GET 登出只显示确认页。
- 吊销语义：单设备吊销写 `revoked` 并关闭该 sid 的 WS；退出/改密/TOTP 变更递增 `sessionEpoch` 并清空会话表；API 路径立即关闭全部 WS；已有 WS 还要在 epoch 变化时关闭。
- 会话寿命：`exp = min(iat + sessionDays, now + sessionIdleDays)`，续期不改 `iat`；登记表同样校验 `expiresAt`/`lastSeen`；`sessionIdleDays <= sessionDays`。
- 网络边界：监听地址与上游必须回环；拒绝 `0.0.0.0`/`::`；上游只支持 http/https 且必须回环。健康检查详情只对回环直连返回：`trustProxy: false` 时看 socket 且拒绝非回环 XFF，`trustProxy: true` 时要求显式且全为回环的 XFF（缺 XFF 按 fail-safe 只回 ok）。
- 反代透明：Host 原样转发（DSH Cookie 绑定 authority）；不缓冲流；上游 `dsh-auth-*` 只注入一份；自有路由不走反代。
- 持久化：`gate.json`、`config.json`、限速/日志/监控状态为 0600（目录 0700）；写文件用临时文件 + rename；审计/webhook 失败不影响登录。
- 单一版本来源：`lib/version.js` 从 `package.json` 读版本，health/设置面板共用。
- DSH 兼容：DSH ≤0.3 优先 `connection.authenticatedUrl(baseUrl)`；0.4+ 从 `webserver/entry-url` 事件收集含 `token=` 的 URL，未收到时主动 emit 兜底；两者都不可用必须报错（health 的 `dshCookie`），不能伪装成功。

## 关键取舍

- 不修改 DSH 本体，做“启动 token → 浏览器 Cookie”的服务端交换：DSH 升级不用打补丁；代价是依赖 DSH 内部 token/cookie 语义，需要健康自检暴露断点。
- 浏览器只拿网关 HMAC 会话，不拿 DSH Cookie：缩小泄漏面并支持吊销；代价是每请求多一次上游 Cookie 注入和可能的 401 重试。
- 会话 token（无状态 HMAC）+ `gate.json` 登记表：可校验篡改/过期/epoch，也可列设备/单独吊销；代价是 `lastSeen` 需定期落盘（30 秒）。
- 只监听回环、TLS 交给 Caddy：实现简单、证书与 HSTS 外置；代价是部署必须保证 Caddy 覆盖 `X-Forwarded-*`，且 3083/3080 不得对外可达。`trustProxy` 默认 true 正是这个假设。
- 单用户 + 单口令：所有已认证会话等价，拥有 DSH 与网关设置的全部权限；退出即全端；代价是不能安全共享给多人或做角色区分。
- 限速用“失败 N 次锁 M 分钟”而非令牌桶：行为可预测，分单 IP/全局/设置三档（设置档覆盖改密与 TOTP 确认/关闭）；登录成功清理该 IP/全局失败计数，代价是粒度粗、全局闸仍可能在短时间被故意打满（见威胁模型）。
- 少量 JSON/JSONL 而非数据库：部署零依赖、可用 CLI 改和备份；代价是单进程、写放大、不支持多副本。
- 原生设置集成：通过 DSH `settings.section` slot 与 JSON API 完成；配置类修改写 `config.json` 后需重载插件，改密/TOTP/退出立即生效。
- 上游 401 自动重换 Cookie 重试一次：DSH 重启或 authority 变化能自愈；只对无请求体的 GET/HEAD 重试，有 body 的请求不重放。

## 数据流 / 状态归属

- 登录：`POST /__gate/login`（表单）→ CSRF/Origin/限速检查 → `core.verify`（scrypt；bcrypt 成功后升级并写回）→ 可选 TOTP（命中时间步落盘，重放拒绝）→ `createSession`（写 `gate.json`）→ `issueSession`（HMAC Cookie）→ 303。`/gateway/login` 复用同一流程，仅 Cookie/状态码兼容。
- 请求：`server.js` 校验 IP 白名单 → 路由 → 受保护路径 `sessionOf`/`sessionUsable` → `touchSession`（最多 30 秒落盘）→ 必要时续期 Cookie → `proxy.forward`。`proxy` 取/缓存 `dsh-auth-*` 注入后转发，401 时失效缓存重试。
- 认证状态（`$DSH_HOME/dsh-gate`，默认 `~/.dsh/dsh-gate`）：`gate.json` = 口令记录、TOTP（种子/恢复码散列/已用时间步）、`sessionSecret`、`sessionEpoch`、会话表、`knownClients`；`limits.json` = 三档限速状态（每 30 秒落盘、停止时再存）；`audit.jsonl`（5 MB 轮转留 3 份）、`access.jsonl`（5 MB 轮转留 2 份，仅 `accessLog:true`）、`monitor-state.json`；`config.json` = 设置覆盖层，仅插件启动时读取。CLI 改 `gate.json` 后，插件在下一次请求（2 秒 stat 节流）热加载。`server.js` 的 settingsLimiter 用于改密与 TOTP 确认/关闭失败，固定 8 次/15 分钟，不来自配置。
- 运行态：`dsh-cookie` 的 authority → Cookie 缓存与 inflight 请求、`server` 的 socket → sid 映射、HTTP 计数、限速器内存表、DSH 探针结果；进程重启丢失，会话本身依靠 `gate.json` 保留。
- 配置：bundle YAML + `config.json` 覆盖 → `normalizeConfig` 校验；host/port 不在设置 UI 可编辑，只能改 bundle/`config.json`/CLI 并重载；`dataDir` 不能通过 `config.mjs set` 修改（它决定文件位置）。

## 相关文档

- 更细的流程/配置/兼容说明：`docs/DETAIL.md`（其中「未做」段已过时）
- 安全策略与报告：`SECURITY.md`
- 威胁模型：`docs/security/threat-model.md`
- 验证：`docs/verify.md`
