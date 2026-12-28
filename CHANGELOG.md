# Changelog

## Unreleased

- DSH 0.4 兼容：`connection.authenticatedUrl()` 被移除后，改为从 `webserver/entry-url`
  事件获取带启动 token 的入口 URL（事件尚未广播时主动 `emit` 兜底），启动自检在捕获后补测一次；
  DSH 0.2–0.3 继续走原路径。

## 0.3.0

- WebSocket 升级校验 IP 白名单；按 sid 跟踪连接，退出/吊销/改密/过期会断开旧流
- 设置写操作（改密码）失败限速；登录/全局/设置限速计数落盘，重启不清零
- 原生设置新增「高级」区（上游、超时、请求体上限、trustProxy、调试日志）
- 设置保存支持字段级错误提示；退出改为面板内两步确认
- 版本号统一读取 package.json，设置面板显示版本
- 审计页支持事件/关键词筛选与分页；新增访问日志页 `/__gate/access`
- 新增备份/健康探测 systemd 单元与脚本；Caddy 增加 HSTS

## 0.2.3

- 退出登录只保留在原生设置；移除侧栏与会话页入口

## 0.2.2

- 删除独立设置页，全部设置进入 DSH 原生设置

## 0.2.0

- 新增原生设置页、配置 schema、config.json 覆盖配置
