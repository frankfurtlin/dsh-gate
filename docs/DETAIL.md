# dsh-gate 说明

## 它解决什么问题

DSH 0.2.2 起，`dsh web` 用「启动 URL 里的一次性 token → authority 绑定的 30 天 Cookie」保护浏览器入口。公网访问需要有人守着密码门；之前的 `dsh-passwords` 通过**运行时修改 DSH 安装目录里的 JS** 来拿到签发 Cookie 的能力，DSH 一升级锚点就变，得人工适配。

`dsh-gate` 不碰 DSH 本体：

1. 取到启动 token（只存在于宿主进程内）：DSH ≤0.3 用公开 Service `connection.authenticatedUrl(origin)`；DSH 0.4+ 监听 `webserver/entry-url` 事件收集带 `token=` 的入口 URL，事件未广播时主动 `emit` 一次兜底。
2. 在服务端向 `127.0.0.1:3080` 发一次回环请求，`Host` 伪装成公网 authority，换回 `dsh-auth-*` Cookie。
3. 浏览器只拿到本插件的会话 Cookie；之后所有请求由本插件注入 DSH Cookie 后反代。

因此 DSH 升级不需要重打任何补丁，最坏情况是回环交换的实现细节变化，插件自身可独立更新。

## 请求路径

```
浏览器 ──HTTPS──▶ Caddy(443) ──HTTP──▶ dsh-gate(127.0.0.1:3083) ──▶ dsh web(127.0.0.1:3080)
                                          │
                                          └─ 服务端注入 dsh-auth-* Cookie
```

- `GET  /__gate/login`：登录页（纯 HTML，无脚本）
- `POST /__gate/login`：口令校验；CSRF 双提交 + Origin 校验 + 失败限速
- `GET|POST /__gate/logout`：吊销全部已签发会话（单用户实例，登出即全端失效）
- `GET  /__gate/health`：健康检查（JSON，无秘密；详情仅回环直连）
- `GET  /gateway/login`：兼容 dsh-passwords 协议的登录页（同时下发 `dsh_csrf` Cookie）
- `POST /gateway/login`：兼容 dsh-pocket「网页登录」的表单（username/password/csrf → 302 + `dsh_gateway_token`）
- 其它路径：需要会话；文档请求跳登录页，API/XHR 返回 401

WebSocket 升级（会话流、终端）与 SSE 分块响应都是流式透传，不缓冲。

## 配置

```yaml
- insert:
    - id: dsh-gate
      name: dsh-gate
      config:
        host: 127.0.0.1          # 只监听回环，公网入口交给 Caddy
        port: 3083
        upstream: http://127.0.0.1:3080
        sessionDays: 30
        trustProxy: true         # 信任 Caddy 的 X-Forwarded-For / -Proto
        maxFailures: 5           # 15 分钟内失败 5 次后锁定 15 分钟
        failureWindowMinutes: 15
        lockMinutes: 15
```

数据默认在 `~/.dsh/dsh-gate/`：

- `gate.json`（0600）：scrypt 口令记录、TOTP（含已用时间步）、会话签名密钥、会话代数、会话登记表、已知设备
- `config.json`（可选，0600）：覆盖 bundle 里的静态配置（`scripts/config.mjs set/get`），重载插件生效
- `access.jsonl`（可选，`accessLog: true`）：逐请求访问日志
- `audit.jsonl`：登录成功/失败/限速/退出审计（5 MB 轮转，保留 3 份）

## 二次验证与会话

```bash
node scripts/setup-totp.mjs          # 绑定 TOTP，打印 10 枚一次性恢复码
node scripts/setup-totp.mjs --disable
node scripts/backup.mjs              # 备份 gate.json + 审计/访问日志
```

- DSH 原生设置「设置 → 访问网关」里集中管理全部配置（中文）：会话/限速、通知/白名单/访问日志、改密码、TOTP 绑定/关闭；通过 `/__gate/api/settings` JSON 接口读写，配置写 `config.json`（重载插件生效），密码与 TOTP 立即生效。退出登录也只在原生设置里（吊销所有设备），侧栏不再放入口。
- 会话：登录时登记 sid；空闲 `sessionIdleDays`（默认 7 天）失效，绝对寿命 `sessionDays`（默认 30 天，续期不延长）；可在 `/__gate/sessions` 单独吊销设备。
- TOTP 开启后登录需要「密码 + 6 位动态码或恢复码」；同一时间步的动态码只能成功使用一次（重启后仍拒绝重放），恢复码一次性；口袋 App 的 `/gateway/login` 兼容端点需要同时提交 `code` 字段。
- 登录/全局锁定可配置 `notifyWebhook` 推送 JSON（默认只提醒新设备）；`allowedIps`/`allowedIpPrefixes` 可做来源白名单。

## 口令管理

```bash
# 设置/重设口令（交互式隐藏输入；也可 DSH_GATE_PASSWORD=... 或管道传入）
node scripts/set-password.mjs

# 从 dsh-passwords 的 platform.db 只读导入 admin 的 bcrypt 口令
node scripts/import-bcrypt.mjs
# 首次用该口令登录成功后自动升级为 scrypt 并写回 gate.json

# 查看状态（不输出 hash/密钥）
node scripts/status.mjs
```

旧口令是 bcrypt（`$2b$…`），插件内置了 bcryptjs 3.0.3（MIT，见 `lib/vendor/bcryptjs/LICENSE`）用于验证，成功后立即换成 scrypt（N=16384, r=8, p=1），之后不再需要 bcrypt 代码路径。

## 手机端兼容

两套协议都保留：

1. **手机桥**（`dsh-pocket-bridge`）：读取 Cookie `dsh_gateway_token`，向网关 `GET /` 回环验证，200 视为有效。本插件沿用同名 Cookie 与请求语义，桥端无需改代码，只需把 `DSH_BRIDGE_GATEWAY` 指向本插件端口。
2. **App 的「网页登录」**（dsh-pocket ≥1.1.7）：`GET /gateway/login` 取 `dsh_csrf`（cookie + 表单隐藏域同值）→ `POST /gateway/login` 提交 `username/password/csrf/next` → 期望 302 + `dsh_gateway_token`。本插件实现了这个兼容端点，账号名忽略（单用户），状态码语义保持 401/403/429。

## 运维与可观测

- 登录/全局/设置限速计数落盘 `limits.json`，重启不清零。
- 审计页支持 `?event=&q=&page=` 筛选与分页；访问日志页 `/__gate/access`（需 `accessLog: true`）。
- `deploy/systemd/` 提供每日备份与每 5 分钟健康探测单元；探测状态翻转才告警。
- Caddy 站点已加 HSTS（`max-age=31536000`）。

## 安全边界

- WebSocket 升级同样校验 IP 白名单与会话；退出/吊销/改密/过期会断开已建立的 WS。
- 设置里的改密码与 TOTP 确认/关闭失败共用设置限速（8 次/15 分钟）。
- 只绑定回环地址，拒绝通配绑定；上游必须是回环。
- 会话 Cookie：`HttpOnly; SameSite=Lax`，HTTPS 入口下自动加 `Secure`；HMAC-SHA256 签名，含过期时间与会话代数。
- 登录：CSRF 双提交 Cookie + Origin 同源校验；口令错误统一回「密码不正确」，不做用户名枚举（单用户无用户名）。
- 失败限速按 IP（默认信任 Caddy 的 X-Forwarded-For，可通过 `trustProxy: false` 关闭）。
- 退出登录 / 改密码会递增会话代数，已签发的所有会话立即失效。
- 上游返回的 `dsh-auth-*` 与插件自身 Cookie 不会被回传给浏览器。
- 审计日志不含口令、token、Cookie。

## 已验证

`node --test test/*.test.mjs`（77 项）覆盖：TOTP（RFC 向量/窗口/恢复码/时间步命中/重放拒绝与落盘重启）、会话登记（空闲/绝对/单设备吊销/迁移）、未认证登出防护、health 隐私（含 trustProxy 缺 XFF fail-safe）、登录成功清理 IP/全局失败计数、TOTP 确认/关闭失败限速、全局失败限速、请求体上限、webhook、IP 白名单、审计页、访问日志、CLI（改密审计/TOTP 绑定与已用时间步/备份/导入收紧），以及原有的：会话签名/过期/代数吊销、scrypt 与 bcrypt 校验及透明升级、损坏口令库拒绝、SQLite 只读导入、限速锁定与窗口、CSRF、登录成功/失败、上传流式、SSE、WebSocket 升级与回显、上游 401 重换 Cookie 重试、上游 Cookie 泄露防护、健康检查与旧地址兼容、App 网页登录协议（/gateway/login + dsh_csrf）、Origin/CORS 判定。

线上验证（2026-11-27）：直连 3083 与经 Caddy 的 `https://dsh.frankfurtlin.top/` 都完成过真实浏览器登录、DSH 首页与历史会话流式加载（WebSocket 经两层反代）；手机桥 `GET /` 回环核验 200、App 兼容端点 GET 200 / 错误口令 401 均实测。

## 未做

- 多用户 / 每用户工作区隔离 / 配额 / 审计查询面板。
