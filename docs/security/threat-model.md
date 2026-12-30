# Threat Model

本文件描述当前实现的安全环境与假设；安全策略与报告方式见 `SECURITY.md`。

## 资产

- DSH Web 及其全部工作区、会话、工具/终端能力（单用户，全权）。
- DSH 启动 token、上游 `dsh-auth-*` Cookie、会话签名 `sessionSecret`、口令散列（scrypt/bcrypt）、TOTP 种子与恢复码散列、`sessionEpoch`/会话表。
- `gate.json`、`config.json`、`audit.jsonl`/`access.jsonl`、`limits.json`/`monitor-state.json` 与备份归档（备份内含 `gate.json`）。
- 网关可用性与配置（upstream、trustProxy、白名单、webhook）。

## 入口与不可信输入

- 经 Caddy 的任意 HTTP(S) 路径/方法/查询串、请求头（Host/Cookie/Origin/Sec-Fetch-*/X-Forwarded-*/UA）、表单/JSON、上传流、WebSocket 升级。
- 登录/管理页与 API 的字段（口令、TOTP/恢复码、csrf、next、section/values/action、sid、筛选/分页参数）全部不可信；`next` 只接受站内路径。
- `/__gate/login`、`/gateway/login`（App 兼容）及其 Cookie/CSRF；`dsh_csrf`、`dsh_gate_csrf`、`dsh_gateway_token` 均可被客户端伪造/篡改。
- 本机进程可直连 127.0.0.1:3083 并伪造 `X-Forwarded-*`；同机其他用户/容器是否可达取决于部署。
- 运维输入：`config.json`、CLI 参数、环境变量（`DSH_GATE_PASSWORD`、`DSH_GATE_DATA_DIR`、`DSH_HOME`）、导入的 `platform.db`、TOTP secret。
- 上游 DSH 响应/头/Cookie/401、通知 webhook 响应、健康探测目标。

## 信任边界

1. 公网客户端 ↔ Caddy：TLS 终止、证书、HSTS、`X-Forwarded-*` 生成/覆盖在 Caddy；客户端头不可信。
2. Caddy ↔ dsh-gate（回环 HTTP）：`trustProxy: true` 时信任 XFF 第一段为客户端 IP、第一段 XFP 决定 `Secure`；Caddy 必须覆盖客户端带来的值，且不得有绕过 Caddy 的入口。
3. dsh-gate ↔ dsh web（回环 http/https）：网关用启动 token 取 `dsh-auth-*` 并注入；上游 Cookie/头按规则过滤后回传；DSH 认证语义由 DSH 负责。
4. 插件 ↔ 宿主 DSH：经 `webServer`/`connection` 和 `webserver/entry-url` 获取启动 URL/token；token 不离开进程；插件异常不应冒泡拖垮宿主（配置无效则不启动，未配置/上游失败给说明页或 502/503）。
5. 进程 ↔ 文件系统/备份：`gate.json`、目录、备份靠 0600/0700 与 OS 账户隔离；能读这些文件即可伪造会话或获取 TOTP 种子。
6. 单用户授权边界：有效会话 = 全部 DSH + 全部网关设置权限；没有第二层授权。

## 认证 / 授权假设

- 登录凭据是单口令（scrypt，N=16384；旧 bcrypt 在成功登录后自动升级）+ 可选 TOTP（SHA-1/6 位/30 秒、±1 步；成功使用后把命中时间步写入 `gate.json`，同一或更早时间步拒绝重放，重启后仍生效）；`/gateway/login` 的用户名字段被忽略。
- 会话 Cookie `dsh_gateway_token`：`HttpOnly; SameSite=Lax`，HTTPS 头下才加 `Secure`；HMAC-SHA256 签名，payload 含 `iat/exp/epoch/sid/nonce`。服务端另外要求 sid 在 `gate.json` 会话表中未吊销、未过绝对寿命、未空闲超时，且 epoch 匹配。令牌不绑定 IP/UA/Host（登记表记录 IP/UA 仅用于展示/通知）。
- CSRF：登录/退出/吊销用 Cookie+表单双提交；设置 API 用 `x-dsh-gate-csrf` 头+Cookie；登录还校验 Origin（非空且非 `null` 时 host 必须等于请求 Host）和 `Sec-Fetch-Site`（仅 `same-origin`/`none`）。`Origin: null` 被接受，安全依赖 CSRF；GET 登出只显示确认页。
- 授权：只要会话有效，可访问 DSH 所有路径及 `/__gate/api/settings` 的改密、TOTP、退出、保存配置动作，以及会话/审计/访问日志页。改密与 TOTP 确认/关闭失败共用设置档限速（8 次/15 分钟）。`allowedIps`/`allowedIpPrefixes` 非空时对 HTTP 与 WS 先做来源校验（空 = 不限）。
- 上游认证：假设 DSH 按启动 token 签发且按 authority 校验 `dsh-auth-*`；插件只做回环交换/注入。取 token 的两条路径都失败时，健康检查 `dshCookie` 报错，不伪造成功。
- 代理头：`clientIp()` 信任 `X-Forwarded-For` 第一段；`secureCookie()` 只看 `X-Forwarded-Proto` 第一段；默认 `trustProxy: true`。这些假设只在 Caddy 前置且唯一入口时成立。

## 特权操作与高风险组件

- `lib/server.js`：门禁、限速、会话/吊销、设置 API、health 详情开关；错一处可能绕过门。
- `lib/dsh-cookie.js`：发启动 token、回环交换、缓存 `dsh-auth-*`；token 泄漏或 authority 缓存错配会冒用上游会话。
- `lib/proxy.js`：注入 Cookie、过滤 Set-Cookie、转发路径/头、WS pipe；影响会话隔离和可用性。
- `lib/auth-core.js`/`store.js`/`session.js`/`totp.js`：口令、TOTP、签名、epoch、恢复码；密码学/时间/一次性逻辑错误直接扩大攻击面。
- `scripts/*`：可改口令/TOTP/配置、吊销会话；`backup.mjs` 产出含全部秘密的 0600 tar.gz；`monitor.mjs`/通知会向外发请求。
- 设置 API：可改 `upstream`（仍限回环）、`trustProxy`、白名单、访问日志、webhook；保存后需重载。`upstream` 指向任意本机回环服务等价于本机管理能力。
- 通知 webhook 发送 IP/UA/登录事件，不含口令/Cookie；目的地由管理员配置。

## 代码之外无法确认的假设

- Caddy 实际配置未入库：443/TLS 证书、HTTP→HTTPS、HSTS、覆盖/清洗 `X-Forwarded-*`、WS/SSE/大上传、`/gateway/login` 路由、只接受预期 Host。任一缺失都影响本模型。
- 没有公网或不可信机器直达 3083/3080；本机同用户/容器隔离与文件权限（0600/0700）、备份目录保护有效。
- DSH 提供 `webServer`/`connection` 并满足两种 token 获取契约之一；DSH 自身认证仍在；宿主/Node/服务器时钟未被攻陷（TOTP/会话依赖时钟）。
- `dsh-pocket-bridge`/App 继续使用 `dsh_gateway_token`、`/gateway/login`、`dsh_csrf`；手机端 Cookie 存储安全。
- `deploy/systemd/*` 的 Node 绝对路径、数据/备份路径与当前主机一致；`/etc/dsh-gate-monitor.env` 权限与 webhook 接收方可信。
- 若上游用 https，证书能通过 Node 默认 CA 校验；无自定义 CA 配置（仓库未提供）。

## 已知限制

- 已接受（单用户设计）：无多用户/角色/每用户隔离；知道口令并登录者拥有全部权限；IP/UA 不参与会话校验，Cookie 被盗可在吊销/过期前使用。
- 已接受（部署假设）：来源判断依赖 `trustProxy`（默认 true）；直连或代理未覆写时，攻击者可伪造 XFF/XFP 绕过单 IP 限速/白名单或让 Cookie 缺 `Secure`；`allowedIps` 为空表示不限制。要求 Caddy 覆盖 `X-Forwarded-*` 且 3083 不对外可达。
- 已接受（粗粒度限速）：限速为失败 N 次锁 M 分钟（单 IP 默认 5 次/15 分钟、全局 20 次/15 分钟、设置档固定 8 次/15 分钟，覆盖改密与 TOTP 确认/关闭失败）；登录成功会清理该 IP 与全局失败计数，但全局闸仍可被短时间故意打满造成登录路径全员 429；计数每 30 秒落盘，异常退出最多丢最近 30 秒；无验证码/渐进退避。
- 已接受（单机文件信任）：TOTP 已用时间步记在 `gate.json` 的 `totp.lastUsedStep`，同一或更早时间步拒绝、恢复码一次性；但 TOTP 种子明文存 `gate.json`，恢复码为无盐 SHA-256（随机、一次性），无口令强度/泄露库检查（改密最少 8 位，脚本 <12 位仅警告）。`gate.json` 0600 与 OS 账户隔离是唯一保护。
- 已接受（本地文件信任）：`gate.json` 泄漏 = 会话签名密钥 + 口令散列 + TOTP 种子 + 会话表，可伪造会话并离线攻击口令；会话 Cookie payload 只签名不加密（含 sid/iat/exp/epoch）。
- 已接受（本地 CLI 边界）：CLI 改密/开关 TOTP 只递增 epoch；已建立的 WS 依赖下一次 HTTP 请求触发 epoch 检查或 60 秒清理/会话到期才断开，长期无新请求时旧 WS 可能存活到会话过期（本地设置 API 路径立即关闭所有 WS）。
- 已接受（单副本）：单进程状态，不支持多副本；多个实例共用同一数据目录会产生文件/缓存/限速不一致。
- 已修复/已接受（本机探针约束）：`/__gate/health` 仅当 socket 为回环且 XFF 缺失（`trustProxy: false`）或 XFF 全为回环时返回详情；`trustProxy: true` 时缺少 XFF 按 fail-safe 只回 `{"ok":true}`，不再把漏写 XFF 的公网请求当成本机探针。本地运维在 `trustProxy: true` 下查看详情需显式带 `X-Forwarded-For: 127.0.0.1` 或临时关闭 `trustProxy`。
- 已接受（上游信任边界）：代理由网关转发 Host、重建 Cookie（剥离内部 Cookie 后注入上游 Cookie）、过滤响应里的内部 `Set-Cookie`，并按需补 `X-Forwarded-For`/`-Proto`；`Forwarded`、`X-Real-IP`、`X-Forwarded-Host` 等其它头原样转给 DSH。自有路由按 `URL.pathname` 精确匹配，其余路径原样转发。上游是否信任这些头由 DSH 决定。
- 已接受（非目标）：不支持多用户审计隔离；不承诺抗 DoS/资源耗尽（上传/请求体/超时限制与登录限速存在，但非全面防护）；不防 DSH/Node/宿主/浏览器自身漏洞。
- 已接受（运维环境）：`DSH_GATE_PASSWORD` 等环境变量/管道传密可能留痕在 shell 历史/进程环境；文档与日志不得输出密钥。

## 更新触发条件

- 修改认证、口令/TOTP、会话 token/Cookie/CSRF/吊销/限速/审计、DSH token 交换、反代头/路径/上游/Cookie 过滤、设置 API/配置字段、Caddy/systemd 部署方式，或新增外部网络请求（webhook/探测）时更新本文件；同时检查 `SECURITY.md` 不变量与 `docs/verify.md`。
