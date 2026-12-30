# PRODUCT

## 用户与场景

- 单用户自托管 DSH Web：通过 Caddy 的 HTTPS 公网入口访问本机 DSH，需要在 DSH 前加一道口令门，同时不修改 DSH 源码以保持升级。
- 手机端通过 dsh-pocket App / dsh-pocket-bridge 访问同一实例：桥用同名 `dsh_gateway_token` Cookie 回环核验，App 走 `/gateway/login` 网页登录协议。
- 运维者在 DSH 原生「设置 → 访问网关」或服务器 CLI 完成改密、TOTP、限速/白名单、审计/访问日志、备份与健康探测。

## 目标

- 未认证请求到不了 DSH；登录需访问口令，开启后追加 TOTP；会话可查看/吊销，退出/改密全端失效。
- DSH 启动 token 与 `dsh-auth-*` 只经宿主进程内回环交换，浏览器只持有网关自己的 HMAC 会话；DSH 升级尽量只需适配交换层。
- 保留手机桥/App 协议、流式上传/下载、SSE 与 WebSocket（会话流、终端）。
- 暴力尝试有限速且计数可落盘；登录/锁定/退出等关键事件进审计；通知与访问日志可选。
- 配置集中在 DSH 原生设置，不新增独立设置页；流式与 WebSocket 不被网关缓冲。

## 非目标

- 多用户、角色、每用户工作区/配额/审计隔离；通用 SSO/IdP；替代 DSH 自身认证模型。
- 修改 DSH 源码、管理 TLS 证书或作为公网直接监听器（由 Caddy 负责）；高可用/多副本状态共享。
- 防本机 root/宿主进程被攻陷、防 DSH 自身漏洞、防部署层（Caddy/防火墙/DNS）配置错误。
- 提供安全托管服务/SLA、密码自助找回（忘记口令或丢失 TOTP 由运维 CLI 处理）。

## 成功信号

- 未登录访问 `/` 跳 `/__gate/login`，API/XHR 返回 401；登录后首页、历史会话、终端、上传/SSE 正常。
- 退出、改密、TOTP 变更、单设备吊销后旧 Cookie 失效，已建立的 WS 断开；重启后会话登记与限速状态按设计保留/恢复。
- 达到阈值时返回 429/Retry-After；锁定、登录、吊销、设置变更能在审计中查到。
- `/__gate/health` 公网只回 `{"ok":true}`；本机回环能看到 `dshCookie` 自检结果（`trustProxy: true` 时需带显式回环 `X-Forwarded-For`，缺 XFF 按 fail-safe 只回 ok），DSH 升级导致交换失败会暴露。
- 手机桥 `GET /` 回环核验 200，App `/gateway/login` GET/POST 状态码符合协议；口令/token/Cookie 不进日志、审计或浏览器响应。

## 取舍判据

- 遇到方便性/兼容性与安全默认冲突时，优先安全默认：只绑回环、上游只限回环、状态修改要 CSRF、失败要限速、改密/退出全端失效；放宽必须显式配置。
- 遇到 Cookie/协议现代化与手机兼容冲突时，优先手机兼容：保留 `dsh_gateway_token`、`/gateway/login` 与 `dsh_csrf`；改协议需同步桥和 App。
- 遇到“改 DSH 更直接”与“不碰 DSH 本体”冲突时，优先不改 DSH：代价是依赖 DSH 的启动 token 获取接口，升级时可能要适配。
- 遇到多用户诉求与单用户简单模型冲突时，保持单用户：一个口令拥有全部 DSH 与网关设置权限，不做半成品隔离。
- 遇到数据库/多副本与少量 JSON 文件冲突时，保持单进程 JSON：便于 CLI、备份与故障排查，放弃多实例共享状态。
- 遇到原生设置与独立设置页冲突时，优先原生设置：`client.js` 只注册一个设置分区；配置类保存后要求重载插件，避免迁移到不可用配置。

## 约束

- 运行时无第三方 npm 依赖，只用 Node 内置模块 + vendored bcryptjs 3.0.3；CI 用 Node 24，本机 26.15.1 已验证。
- 作为 DSH 插件注入 `webServer`、`connection`；配置 schema 依赖宿主自带的 `@deepseek-ai/schemastery`，加载失败时无配置页但插件照常运行。
- 监听地址与上游都必须是回环；公网 TLS/HTTP→HTTPS、HSTS 由 Caddy 负责（配置在仓库外，实际值待确认）。
- 状态默认在 `$DSH_HOME/dsh-gate`（默认 `~/.dsh/dsh-gate`），单进程；文件权限 0600、目录 0700。
- 登录/管理页不执行 JS（CSP 禁脚本，仅内联样式）；DSH 设置面板依赖 `client.js` 与 DSH slots。
- 单用户单口令；TOTP 为 SHA-1/6 位/30 秒（±1 步，同一时间步不可重放），恢复码一次性；`dsh-pocket-bridge`/App 协议是外部兼容约束。
