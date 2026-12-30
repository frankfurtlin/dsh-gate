# dsh-gate

给 DeepSeek Harness Web 加一道**单用户密码门**，并把它反向代理到本机 DSH。

- 不改 DSH 本体，DSH 升级不用重新打补丁。
- DSH 启动 token 只在宿主进程内交换成 Cookie；浏览器只持有本插件的 HMAC 会话。
- 支持流式上传/下载、SSE、WebSocket（含终端与会话流）。
- 设置全部在 **DSH 原生设置 → 访问网关** 里，不用额外开页面。
- 兼容 `dsh-pocket-bridge` 的手机端鉴权，以及 App 的 `/gateway/login` 网页登录协议。

## DSH 兼容性

- **DSH ≤ 0.3**：通过 `connection.authenticatedUrl(baseUrl)` 获取带启动 token 的入口 URL。
- **DSH 0.4+**：该方法已移除；改为监听 `webserver/entry-url` 事件并选取带 `token=` 的入口 URL，
  事件尚未广播时主动 `emit` 一次兜底。启动自检在捕获入口 URL 后补测一次。
- 两代接口都拿不到入口 URL 时，Cookie 交换失败并在健康检查的 `dshCookie` 中如实报错。

## 功能

- 密码登录、CSRF 双提交、Origin 校验、失败限速（单 IP + 跨 IP 总闸，计数落盘）
- 会话登记：空闲失效、绝对寿命、设备列表、单设备吊销；吊销/改密会断开已建立的 WebSocket
- IP / IP 前缀白名单，HTTP 与 WebSocket 升级都生效
- 登录/锁定通知 webhook；可选逐请求访问日志
- 审计日志（审计页支持事件/关键词筛选与分页）、访问日志页（筛选 + 分页）
- 备份脚本 + systemd 定时器；外部健康探测 + 状态翻转告警
- 手机端兼容：同名 `dsh_gateway_token`、`/gateway/login`、`dsh_csrf`

## 安装

插件目录：`/root/workspace/plugins/dsh-gate`。

在 DSH 里用插件管理器安装（bundle `dsh-gate`），或把目录 link 进 profile：

```bash
cd /root/.dsh/profiles/web
pnpm add link:/root/workspace/plugins/dsh-gate
```

安装后 bundle 插入 `dsh-gate` 行，默认监听 `127.0.0.1:3083`。

## 首次配置

```bash
cd /root/workspace/plugins/dsh-gate
node scripts/import-bcrypt.mjs   # 从旧 dsh-passwords 的 platform.db 迁移口令（可选）
node scripts/set-password.mjs    # 或直接设置新口令
node scripts/status.mjs          # 查看状态（不含 hash/密钥）
```

浏览器访问 `http://127.0.0.1:3083/`，输入口令后进入 DSH。

## 公网入口

Caddy 主站 `reverse_proxy` 指向 `127.0.0.1:3083`，并同步
`dsh-pocket-bridge` 的 `DSH_BRIDGE_GATEWAY=http://127.0.0.1:3083`。
建议同时加 HSTS（本机 Caddy 已配置 `max-age=31536000`）。

## 原生设置

打开 DSH 的 **账号菜单 → 设置 → 访问网关**：

- 会话与限速：绝对寿命、空闲失效、单 IP/全局失败阈值
- 通知与访问：webhook、只提醒新设备、IP/前缀白名单、访问日志
- 高级：上游地址、请求超时、请求体上限、trust proxy、调试日志
- 修改密码、TOTP 二次验证、退出所有设备

配置类改动写入 `~/.dsh/dsh-gate/config.json`，**重载插件或重启 DSH 后生效**；
改密码、TOTP、退出立即生效。端口与监听地址不在 UI 里改，避免把自己锁在门外。

## 运维

```bash
node scripts/backup.mjs          # 手动备份 gate.json + 审计/访问日志
node scripts/monitor.mjs         # 手动探测公开 health
node scripts/config.mjs get port # 读写 config.json
```

`deploy/systemd/` 提供四个单元：

| 单元 | 作用 |
|---|---|
| `dsh-gate-backup.timer` | 每天 03:30 备份，保留 14 份 |
| `dsh-gate-monitor.timer` | 每 5 分钟探测公开 health，状态翻转时告警 |

安装：

```bash
install -m 644 deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now dsh-gate-backup.timer dsh-gate-monitor.timer
```

告警 webhook 通过 `/etc/dsh-gate-monitor.env` 的
`DSH_GATE_ALERT_WEBHOOK=...` 配置；不配则只写 journal。

## 页面

| 路径 | 说明 |
|---|---|
| `/__gate/login` | 登录页 |
| `/__gate/sessions` | 会话与设备（需登录） |
| `/__gate/audit` | 审计日志，支持 `?event=&q=&page=` |
| `/__gate/access` | 访问日志（需开启 `accessLog`） |
| `/__gate/health` | 公开只回 `{"ok":true}`；回环直连返回版本/会话/自检详情（`trustProxy: true` 时需带显式回环 `X-Forwarded-For`，缺 XFF 按 fail-safe 只回 ok） |
| `/gateway/login` | App 网页登录兼容端点 |

## 配置项

见 `cordis.patch.yml` 与 `docs/DETAIL.md`。常用：

```yaml
config:
  host: 127.0.0.1
  port: 3083
  upstream: http://127.0.0.1:3080
  sessionDays: 30
  sessionIdleDays: 7
  maxFailures: 5
  failureWindowMinutes: 15
  lockMinutes: 15
  globalMaxFailures: 20
  trustProxy: true
  notifyWebhook: ""
```

## 测试

```bash
cd /root/workspace/plugins/dsh-gate
npm run check
node --test test/*.test.mjs
```

## License

MIT
