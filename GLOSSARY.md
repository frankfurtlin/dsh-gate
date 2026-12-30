# GLOSSARY

dsh-gate 的领域语言：DSH Web 前的单用户访问网关，以及它的会话、秘密与部署约束。

## 术语

| 术语 | 定义 | 不要叫成 |
|---|---|---|
| 网关（dsh-gate） | 本插件：在 DSH Web 前提供单用户口令/TOTP 门禁、会话、限速与审计，并把已认证请求反代到本机 dsh web。 | 身份提供商（IdP）、多用户网关 |
| 启动 token | DSH Web 启动入口 URL 里的一次性凭据，由宿主进程取得，只用于进程内回环交换。 | 启动令牌、登录 token、网关会话 |
| 回环交换 | 网关用启动 token 向本机 DSH 换取 authority 绑定的上游 Cookie 的服务端过程。 | Cookie 转发、登录、token 刷新 |
| authority | 浏览器请求的 Host（主机名加端口）；DSH 按它签发并校验上游 Cookie。 | 域名、Origin |
| `dsh-auth-*` | DSH 发给上游浏览器会话的 Cookie 族，只在网关与 dsh web 之间交换/注入，浏览器与日志不可见。 | 网关会话、`dsh_gateway_token` |
| 网关会话（`dsh_gateway_token`） | 网关自己签发的 HMAC 会话 Cookie，是浏览器持有的唯一会话凭据，也用于手机桥兼容。 | 上游 Cookie、DSH 会话、`sessionSecret` |
| CSRF 双提交 | 写操作要求 Cookie 与表单字段或 `x-dsh-gate-csrf` 头携带同一 CSRF 值的校验；App 兼容登录用 `dsh_csrf`。 | Origin 校验、SameSite、Bearer token |
| 会话代数（`sessionEpoch` / epoch） | 单调递增的会话计数，写入 `gate.json` 与会话 token；退出、改密、TOTP 变更时递增，使旧会话与旧 WebSocket 失效。 | 密码版本、会话 ID、过期时间 |
| `gate.json` | 网关数据目录下的 0600 持久状态文件：口令散列、TOTP（含已用时间步）、`sessionSecret`、会话代数、会话表与已知设备。 | 配置文件、`config.json`、口令库 |
| `config.json` | 网关配置覆盖层（数据目录内，0600），仅插件启动时读取，改后需重载插件。 | `gate.json`、bundle YAML、设置页状态 |
| 失败限速 | 对登录失败按单 IP、全局计数，对改密与 TOTP 确认/关闭失败按设置档计数，达到阈值后锁定的机制，计数落盘 `limits.json`；登录成功清理该 IP/全局计数。 | 令牌桶、验证码、风控 |
| 手机兼容协议 | 为 dsh-pocket-bridge/App 保留的 `dsh_gateway_token`、`/gateway/login` 与 `dsh_csrf` 约定，改名称或状态码会破坏手机端。 | 遗留接口、旧版 API |

## 维护规则

- 代码、文档、提交、对话用同一个词；出现新术语当场补。
- 定义变了就改这里，不留两套说法。
- 只收本项目特有的词；通用词不收。
