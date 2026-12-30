# Verify

本仓库没有构建/类型检查/依赖安装；CI 只跑语法检查与 `node:test`。真实 DSH、浏览器渲染与 Caddy 只能手工验证，自动化测试不能替代。

## 一键命令 / 脚本

```bash
cd <仓库根目录>
npm run check && npm test
```

- 单文件：`node --test test/gate.test.mjs`；只做语法检查：`npm run check`。
- CI 等价（`.github/workflows/ci.yml`）：Node 24，`npm run check`、`npm test`，不执行 `npm install`。
- 本次文档核对基线（2026-12-30，Node v26.15.1）：`npm run check` 通过；`npm test` 77 项全部通过。数量随测试变更，以实际输出为准。

## 前置环境

- 按 CI 使用 Node 24 或更新版本（本机 26.15.1 已验证）；`package.json` 无 dependencies/devDependencies，无需安装或构建，只需仓库自带的 `lib/vendor/bcryptjs`。
- 测试只监听 `127.0.0.1` 随机端口，使用 `os.tmpdir()` 临时目录和 `test/helpers.mjs` 的假上游；不需要真实 DSH、公网或浏览器。不要在测试/验证时指向生产 `dataDir`。
- 真实登录、原生设置、手机兼容需要运行中的 DSH（插件已安装/链接）与可选的 Caddy HTTPS 入口；DSH 至少支持一种 token 获取路径。Caddy/DSH 的实际配置在仓库外（待确认）。
- TOTP 手工验证需要可校时的验证器；App 协议验证需要 dsh-pocket 或等价 HTTP 客户端。

## 自动化检查

- `npm run check`：按 `package.json` 里 `scripts.check` 的清单对 lib/client/scripts 逐文件执行 `node --check`；只覆盖语法，不是 lint/类型检查/格式检查。当前清单未包含 `lib/dsh-cookie.js`，只改该文件时另跑 `node --check lib/dsh-cookie.js`（测试也会 import 它）。
- `npm test`（`node --test test/*.test.mjs`）覆盖：
  - 单元：TOTP（RFC 向量/窗口/恢复码/时间步与重放落盘）、会话 token/续期/篡改/epoch、scrypt/bcrypt/存储、限速（含落盘恢复）、`next`/Cookie 工具、CLI（改密审计/TOTP/备份/导入）。
  - 集成（`test/gate.test.mjs`，假上游）：未登录跳转/401、登录/登出、CSRF/Origin、IP 白名单、单 IP/全局/设置限速（含登录成功清计数、TOTP 确认/关闭失败限速）、TOTP 登录与重放拒绝、会话列表/单独吊销、审计/访问日志页、设置 API（改密/TOTP/退出/高级配置）、上传流、SSE、WS 升级与吊销断流、401 换 Cookie 重试、上游 Cookie 过滤、请求体 413、health 详情范围（含 trustProxy 缺 XFF fail-safe）、`/gateway/login` 兼容协议。
  - 不覆盖：真实 DSH 的 token→Cookie 交换（只用 stub）、真实浏览器渲染与原生设置面板、Caddy TLS/HSTS、真实手机 App/桥流程。
- 基线失败处理：先确认是否由本次改动引入；不要跳过检查或改断言让它变绿。把失败命令与原始输出写入交付报告。

## 浏览器 / 真机步骤（UI 改动）

仓库没有浏览器自动化测试；改动 `client.js` 或登录/设置/会话/审计/访问日志页面时必须手工验证。

1. 按 README「安装」把插件装进/链接到运行中的 DSH 并重载；确认原生设置里出现「访问网关」，网关监听 `127.0.0.1:3083`、上游指向本机 `dsh web`。
2. 打开 `http://127.0.0.1:3083/` 或经 Caddy 的 HTTPS 入口：未登录跳 `/__gate/login`；输入口令（启用 TOTP 时再输 6 位码或恢复码）后进入 DSH。
3. 真跑用户流程：打开首页/历史会话（WebSocket 流）、终端（若使用）、上传文件、查看 SSE 输出；确认无整体缓冲、无整页 401。
4. 在「设置 → 访问网关」逐区执行：读取、保存、非法字段报错、改密码（所有设备重新登录）、TOTP 绑定/关闭、退出所有设备；确认面板不白屏，桌面与窄视口（约 375px）都可用。
5. `/__gate/sessions` 单独吊销当前/其他设备；`/__gate/audit` 事件/关键词筛选与分页；开启 `accessLog` 后 `/__gate/access` 分页。
6. 手机兼容：`GET /gateway/login` 200 且含 `dsh_csrf`；`POST /gateway/login` 正确口令（TOTP 开启时含 `code`）返回 302 + `dsh_gateway_token`，错误口令 401；手机桥用该 Cookie 回环 `GET /` 得 200。
7. Caddy 入口：公网 `/__gate/health` 只回 `{"ok":true}`；登录 Cookie 带 `Secure`；部署启用时检查 HSTS；WebSocket/SSE 经反代正常。Caddy 配置不在仓库，未在仓库内验证。

## 需要保存的证据

- 命令输出：`npm run check`、`npm test` 的通过数/失败详情，与改动前基线对比。
- 手工验证：访问地址（不含凭据）、实际操作与预期/实际结果、失败状态码；UI 改动附截图或录屏（登录页、设置面板各状态、会话/审计/访问日志页、窄视口），WS/上传/SSE 可附 DevTools 或代理日志。
- 安全相关：`node scripts/status.mjs --data-dir <测试目录> --json`（不输出 hash/密钥）与 `/__gate/health` 的本机详情（仅回环直连；`trustProxy: true` 时需显式回环 XFF）；日志/截图不得出现 Cookie、token、口令、TOTP 种子或恢复码。
- 临时证据放临时目录，不进仓库、不提交；报告中明确哪些项目已实测、哪些未实测。

## 无法自动验证时的替代检查

- 如果无法运行真实 DSH/浏览器/Caddy，必须在报告中写明未验证项（真实 DSH token 交换路径、`client.js` slot 渲染、Caddy TLS/HSTS/XFF、手机 App/桥），不能把 `npm test` 当作 UI/部署验证。
- 最低要求：`npm run check && npm test` 全过；对新改的 JS/MJS 再跑一次 `node --check`；核对 `client.js` 的请求/字段名与 `server.js`/`config-file.js` 一致，并确认设置分区 `label` thunk 不会抛错（历史上未定义 `isZh` 曾导致整个设置面板报错，见 `client.js` 注释）。
- 若无法起验证器：TOTP 逻辑可由测试中的 RFC 向量/时间窗覆盖，手工验证记入未验证项；若无法读真实 `/__gate/health`，用启动日志或本机 health 的 `dshCookie` 自检结果作为 token 交换的替代证据（含失败原因）。
- 无法验证部署层时，记录假设（Caddy 覆盖 XFF、仅回环可达、HTTPS 下 Cookie 带 Secure）并提醒评审/部署者复核，不要写入“已通过”。
