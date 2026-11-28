/**
 * dsh-gate —— client 半：在侧栏底部（设置按钮旁）加一个「退出登录」。
 *
 * 点击跳到 /__gate/logout 的确认页（真正吊销走 POST + CSRF）。
 * 只有页面确实由 dsh-gate 提供时才显示：直接访问 3080 的本地会话不需要它。
 */
window.__ModuleLoader__.load({
  id: "dsh-gate",
  factory: function (require) {
    var module = { exports: {} };
    var exports = module.exports;

    var react = require("react");
    var h = react.createElement;

    var GATE_FIELDS = [
      { key: "sessionDays", label: "会话绝对寿命（天）", min: 1, max: 365 },
      { key: "sessionIdleDays", label: "空闲失效（天）", min: 1, max: 365 },
      { key: "maxFailures", label: "单 IP 失败上限", min: 1, max: 100 },
      { key: "failureWindowMinutes", label: "单 IP 统计窗口（分钟）", min: 1, max: 1440 },
      { key: "lockMinutes", label: "单 IP 锁定时长（分钟）", min: 1, max: 1440 },
      { key: "globalMaxFailures", label: "跨 IP 失败总上限", min: 1, max: 1000 },
      { key: "globalWindowMinutes", label: "全局统计窗口（分钟）", min: 1, max: 1440 },
      { key: "globalLockMinutes", label: "全局锁定时长（分钟）", min: 1, max: 1440 },
    ];

    var GATE_ADVANCED = [
      { key: "upstream", label: "DSH 上游地址", type: "text", placeholder: "http://127.0.0.1:3080" },
      { key: "requestTimeoutMinutes", label: "请求总超时（分钟）", type: "number", min: 1, max: 1440 },
      { key: "maxRequestBodyBytes", label: "请求体上限（字节）", type: "number", min: 1048576, max: 2147483648 },
      { key: "trustProxy", label: "信任反向代理的 X-Forwarded-*", type: "check" },
      { key: "verbose", label: "调试日志", type: "check" },
    ];

    var GATE_STYLE_ID = "dsh-gate-native-settings-style";
    function ensureGateStyle() {
      if (document.getElementById(GATE_STYLE_ID)) return;
      var style = document.createElement("style");
      style.id = GATE_STYLE_ID;
      style.textContent =
        ".dsh-gate-settings{display:grid;gap:20px;max-width:760px;font-size:13px;line-height:1.6}" +
        ".dsh-gate-settings h3{margin:0 0 4px;font-size:14px;font-weight:600}" +
        ".dsh-gate-settings .hint{margin:0 0 10px;font-size:12px;opacity:.62}" +
        ".dsh-gate-settings .grid{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px}" +
        ".dsh-gate-settings .full{grid-column:1/-1}" +
        ".dsh-gate-settings label{display:block;font-size:12px;opacity:.8}" +
        ".dsh-gate-settings input[type=number],.dsh-gate-settings input[type=text],.dsh-gate-settings input[type=url],.dsh-gate-settings input[type=password],.dsh-gate-settings textarea{" +
        "width:100%;margin-top:4px;padding:6px 9px;font:inherit;font-size:12.5px;color:inherit;background:color-mix(in srgb,currentColor 5%,transparent);" +
        "border:1px solid color-mix(in srgb,currentColor 18%,transparent);border-radius:8px}" +
        ".dsh-gate-settings textarea{min-height:56px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}" +
        ".dsh-gate-settings .check{display:flex;align-items:center;gap:8px;margin-top:18px;font-size:12px;opacity:.85}" +
        ".dsh-gate-settings .check input{width:auto;margin:0}" +
        ".dsh-gate-settings .actions{display:flex;align-items:center;gap:10px;margin-top:12px;flex-wrap:wrap}" +
        ".dsh-gate-settings button{padding:6px 14px;font:inherit;font-size:12.5px;color:inherit;background:color-mix(in srgb,currentColor 9%,transparent);" +
        "border:1px solid color-mix(in srgb,currentColor 20%,transparent);border-radius:8px;cursor:pointer}" +
        ".dsh-gate-settings button:disabled{opacity:.5;cursor:default}" +
        ".dsh-gate-settings .ok{margin-top:10px;padding:7px 10px;border-radius:8px;font-size:12px;color:#22c55e;background:rgba(34,197,94,.09)}" +
        ".dsh-gate-settings .err{margin-top:10px;padding:7px 10px;border-radius:8px;font-size:12px;color:#f25a5a;background:rgba(242,90,90,.09)}" +
        ".dsh-gate-settings .field-error{display:block;margin-top:3px;font-size:11px;color:#f25a5a}" +
        ".dsh-gate-settings .secret{margin:8px 0;padding:7px 10px;border:1px dashed color-mix(in srgb,currentColor 25%,transparent);border-radius:8px;font:11.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}" +
        ".dsh-gate-settings .codes{display:grid;grid-template-columns:repeat(2,1fr);gap:3px 12px;margin:8px 0;font:12px/1.7 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}" +
        ".dsh-gate-settings a{color:inherit;text-decoration:underline;text-underline-offset:2px;opacity:.8}" +
        "@media (max-width:560px){.dsh-gate-settings .grid{grid-template-columns:1fr}}";
      document.head.appendChild(style);
    }

    function GateNativeSettings() {
      var dataState = react.useState(null);
      var data = dataState[0];
      var setData = dataState[1];
      var errorState = react.useState("");
      var error = errorState[0];
      var setError = errorState[1];
      var noticeState = react.useState("");
      var notice = noticeState[0];
      var setNotice = noticeState[1];
      var busyState = react.useState(false);
      var busy = busyState[0];
      var setBusy = busyState[1];
      var csrfState = react.useState("");
      var csrf = csrfState[0];
      var setCsrf = csrfState[1];
      var formState = react.useState(null);
      var form = formState[0];
      var setForm = formState[1];
      var pendingState = react.useState(null);
      var pending = pendingState[0];
      var setPending = pendingState[1];
      var recoveryState = react.useState([]);
      var recovery = recoveryState[0];
      var setRecovery = recoveryState[1];
      var loggedOutState = react.useState(false);
      var loggedOut = loggedOutState[0];
      var setLoggedOut = loggedOutState[1];
      var pwState = react.useState({ current: "", next: "", confirm: "" });
      var pw = pwState[0];
      var setPw = pwState[1];
      var codeState = react.useState("");
      var code = codeState[0];
      var setCode = codeState[1];
      var fieldErrorsState = react.useState({});
      var fieldErrors = fieldErrorsState[0];
      var setFieldErrors = fieldErrorsState[1];
      var logoutArmedState = react.useState(false);
      var logoutArmed = logoutArmedState[0];
      var setLogoutArmed = logoutArmedState[1];
      var securityState = react.useState({ notice: "", error: "" });
      var security = securityState[0];
      var setSecurity = securityState[1];

      react.useEffect(function () {
        ensureGateStyle();
        var cancelled = false;
        fetch("/__gate/api/settings", { headers: { accept: "application/json" } })
          .then(function (response) {
            if (!response.ok) throw new Error("status " + response.status);
            return response.json();
          })
          .then(function (body) {
            if (cancelled) return;
            if (!body || body.ok !== true) throw new Error("bad payload");
            setData(body);
            setCsrf(body.csrf || "");
            var config = body.config || {};
            config.allowedIps = Array.isArray(config.allowedIps) ? config.allowedIps.join("\n") : config.allowedIps || "";
            config.allowedIpPrefixes = Array.isArray(config.allowedIpPrefixes)
              ? config.allowedIpPrefixes.join("\n")
              : config.allowedIpPrefixes || "";
            config.notifyWebhook = config.notifyWebhook || "";
            setForm(config);
            setPending(body.pendingTotp || null);
          })
          .catch(function () {
            if (!cancelled) setError("unavailable");
          });
        return function () {
          cancelled = true;
        };
      }, []);

      function post(payload) {
        return fetch("/__gate/api/settings", {
          method: "POST",
          headers: { "content-type": "application/json", "x-dsh-gate-csrf": csrf },
          body: JSON.stringify(payload),
        }).then(function (response) {
          return response
            .json()
            .catch(function () {
              return {};
            })
            .then(function (body) {
              if (!response.ok || body.ok !== true) {
                var failure = new Error(body.error || "HTTP " + response.status);
                failure.fields = body.fields || {};
                throw failure;
              }
              return body;
            });
        });
      }

      function reason(raw) {
        var code = String(raw && raw.message ? raw.message : raw);
        if (code === "wrong_password") return "当前密码不正确";
        if (code === "password_too_short") return "新密码至少 8 位";
        if (code === "wrong_code") return "验证码不正确";
        if (code === "expired") return "绑定已过期，请重新开始";
        if (code === "invalid csrf token") return "页面已过期，请刷新后重试";
        if (code === "rate_limited") return "尝试次数过多，请稍后再试";
        return "操作失败：" + code;
      }

      if (error === "unavailable") {
        return h(
          "div",
          { className: "dsh-gate-settings" },
          h("h3", null, "访问网关"),
          h(
            "p",
            { className: "hint" },
            "当前页面不是由访问网关提供的（或网关未就绪），所以读不到网关设置。请通过公网域名访问 DSH 后再打开这里；本地直连 3080 时不需要密码门。",
          ),
        );
      }
      if (data === null || form === null) {
        return h("div", { className: "dsh-gate-settings" }, h("p", { className: "hint" }, "正在读取访问网关设置…"));
      }

      if (loggedOut) {
        return h(
          "div",
          { className: "dsh-gate-settings" },
          h("h3", null, "访问网关"),
          h("div", { className: "ok" }, recovery.length > 0 ? "TOTP 已启用，所有设备已退出。" : "所有设备已退出。"),
          recovery.length > 0
            ? h(
                "div",
                null,
                h("p", { className: "hint" }, "恢复码只显示这一次，请立刻保存；每枚只能用一次。"),
                h(
                  "div",
                  { className: "codes" },
                  recovery.map(function (item) {
                    return h("code", { key: item }, item);
                  }),
                ),
              )
            : null,
          h("p", null, h("a", { href: "/__gate/login" }, "重新登录")),
        );
      }

      function update(key, value) {
        setForm(function (previous) {
          var next = {};
          for (var name in previous) next[name] = previous[name];
          next[key] = value;
          return next;
        });
        setNotice("");
      }

      function saveConfig(section) {
        setBusy(true);
        setError("");
        setNotice("");
        setFieldErrors({});
        var values = {};
        if (section === "session") {
          for (var index = 0; index < GATE_FIELDS.length; index += 1) {
            values[GATE_FIELDS[index].key] = form[GATE_FIELDS[index].key];
          }
        } else if (section === "advanced") {
          for (var index2 = 0; index2 < GATE_ADVANCED.length; index2 += 1) {
            values[GATE_ADVANCED[index2].key] = form[GATE_ADVANCED[index2].key];
          }
        } else {
          values.notifyWebhook = form.notifyWebhook || "";
          values.allowedIps = form.allowedIps || "";
          values.allowedIpPrefixes = form.allowedIpPrefixes || "";
          values.notifyNewDeviceOnly = form.notifyNewDeviceOnly === true;
          values.accessLog = form.accessLog === true;
        }
        post({ action: "save-settings", section: section, values: values })
          .then(function () {
            setNotice("已保存。重载插件或重启 DSH 后生效。");
          })
          .catch(function (failure) {
            setFieldErrors(failure.fields || {});
            setError(reason(failure));
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function changePassword() {
        setSecurity({ notice: "", error: "" });
        if (pw.next.length < 8) {
          setSecurity({ notice: "", error: "新密码至少 8 位" });
          return;
        }
        if (pw.next !== pw.confirm) {
          setSecurity({ notice: "", error: "两次输入的新密码不一致" });
          return;
        }
        setBusy(true);
        post({ action: "change-password", current: pw.current, next: pw.next })
          .then(function () {
            setLoggedOut(true);
          })
          .catch(function (failure) {
            setSecurity({ notice: "", error: reason(failure) });
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function totpBegin() {
        setSecurity({ notice: "", error: "" });
        setBusy(true);
        post({ action: "totp-begin" })
          .then(function (body) {
            setPending({ secret: body.secret, uri: body.uri });
            setCode("");
          })
          .catch(function (failure) {
            setSecurity({ notice: "", error: reason(failure) });
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function totpConfirm() {
        setSecurity({ notice: "", error: "" });
        setBusy(true);
        post({ action: "totp-confirm", code: code })
          .then(function (body) {
            setRecovery(body.recovery || []);
            setLoggedOut(true);
          })
          .catch(function (failure) {
            setSecurity({ notice: "", error: reason(failure) });
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function totpCancel() {
        setBusy(true);
        post({ action: "totp-cancel" })
          .then(function () {
            setPending(null);
            setCode("");
          })
          .catch(function (failure) {
            setSecurity({ notice: "", error: reason(failure) });
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function totpDisable() {
        setSecurity({ notice: "", error: "" });
        setBusy(true);
        post({ action: "totp-disable", code: code })
          .then(function () {
            setLoggedOut(true);
          })
          .catch(function (failure) {
            setSecurity({ notice: "", error: reason(failure) });
          })
          .finally(function () {
            setBusy(false);
          });
      }

      function fieldRow(field) {
        return h(
          "label",
          null,
          field.label,
          h("input", {
            type: "number",
            min: field.min,
            max: field.max,
            value: form[field.key] === undefined ? "" : String(form[field.key]),
            onChange: function (event) {
              update(field.key, event.target.value);
            },
          }),
          fieldErrors[field.key] ? h("span", { className: "field-error" }, fieldErrors[field.key]) : null,
        );
      }

      var totpBlock = data.status.totp
        ? h(
            "div",
            null,
            h("h3", { style: { marginTop: 8 } }, "TOTP 二次验证"),
            h("p", { className: "hint" }, "登录需要「密码 + 6 位动态码或恢复码」。关闭需要当前动态码。"),
            h(
              "label",
              { className: "full" },
              "6 位动态码 / 恢复码",
              h("input", {
                type: "text",
                value: code,
                autoComplete: "one-time-code",
                onChange: function (event) {
                  setCode(event.target.value);
                },
              }),
            ),
            h(
              "div",
              { className: "actions" },
              h("button", { type: "button", disabled: busy, onClick: totpDisable }, busy ? "处理中…" : "关闭 TOTP"),
            ),
          )
        : pending !== null
          ? h(
              "div",
              null,
              h("h3", { style: { marginTop: 8 } }, "TOTP 二次验证"),
              h("p", { className: "hint" }, "把下面的密钥加进验证器，然后输入当前 6 位码确认。"),
              h("div", { className: "secret" }, "secret: " + pending.secret + "\n" + pending.uri),
              h(
                "label",
                { className: "full" },
                "6 位动态码",
                h("input", {
                  type: "text",
                  value: code,
                  autoComplete: "one-time-code",
                  onChange: function (event) {
                    setCode(event.target.value);
                  },
                }),
              ),
              h(
                "div",
                { className: "actions" },
                h("button", { type: "button", disabled: busy, onClick: totpConfirm }, busy ? "处理中…" : "确认绑定"),
                h("button", { type: "button", disabled: busy, onClick: totpCancel }, "取消"),
              ),
            )
          : h(
              "div",
              null,
              h("h3", { style: { marginTop: 8 } }, "TOTP 二次验证"),
              h("p", { className: "hint" }, "开启后登录需要动态码；下一步会显示密钥和 10 枚一次性恢复码。"),
              h(
                "div",
                { className: "actions" },
                h("button", { type: "button", disabled: busy, onClick: totpBegin }, busy ? "处理中…" : "开始绑定 TOTP"),
              ),
            );

      return h(
        "div",
        { className: "dsh-gate-settings" },
        h("h3", null, "访问网关" + (data.status.version ? " v" + data.status.version : "")),
        h(
          "p",
          { className: "hint" },
          "单用户密码门。会话、限速、通知与白名单改完保存后，重载插件或重启 DSH 生效；改密码与 TOTP 立即生效。",
        ),
        h(
          "div",
          { className: "grid" },
          GATE_FIELDS.map(function (field) {
            return fieldRow(field);
          }),
        ),
        h(
          "div",
          { className: "actions" },
          h("button", { type: "button", disabled: busy, onClick: function () { saveConfig("session"); } }, busy ? "保存中…" : "保存会话与限速"),
        ),
        h(
          "div",
          null,
          h("h3", { style: { marginTop: 8 } }, "通知与访问"),
          h("p", { className: "hint" }, "Webhook 收到 JSON；白名单留空表示不限制；访问日志写 access.jsonl。"),
          h(
            "div",
            { className: "grid" },
            h(
              "label",
              { className: "full" },
              "通知 Webhook",
              h("input", {
                type: "url",
                value: form.notifyWebhook || "",
                placeholder: "https://example.com/hook",
                onChange: function (event) {
                  update("notifyWebhook", event.target.value);
                },
              }),
            ),
            h(
              "label",
              { className: "full" },
              "IP 白名单（每行一个）",
              h("textarea", {
                value: form.allowedIps || "",
                onChange: function (event) {
                  update("allowedIps", event.target.value);
                },
              }),
            ),
            h(
              "label",
              { className: "full" },
              "IP 前缀白名单（每行一个）",
              h("textarea", {
                value: form.allowedIpPrefixes || "",
                onChange: function (event) {
                  update("allowedIpPrefixes", event.target.value);
                },
              }),
            ),
            h(
              "label",
              { className: "check" },
              h("input", {
                type: "checkbox",
                checked: form.notifyNewDeviceOnly === true,
                onChange: function (event) {
                  update("notifyNewDeviceOnly", event.target.checked);
                },
              }),
              "只在新设备登录时提醒",
            ),
            h(
              "label",
              { className: "check" },
              h("input", {
                type: "checkbox",
                checked: form.accessLog === true,
                onChange: function (event) {
                  update("accessLog", event.target.checked);
                },
              }),
              "写访问日志（access.jsonl）",
            ),
          ),
          h(
            "div",
            { className: "actions" },
            h("button", { type: "button", disabled: busy, onClick: function () { saveConfig("notify"); } }, busy ? "保存中…" : "保存通知与访问"),
          ),
        ),
        h(
          "div",
          null,
          h("h3", { style: { marginTop: 8 } }, "修改密码"),
          h("p", { className: "hint" }, "修改后所有设备（含手机）立即退出，需要用新密码重新登录。"),
          h(
            "div",
            { className: "grid" },
            h(
              "label",
              null,
              "当前密码",
              h("input", {
                type: "password",
                autoComplete: "current-password",
                value: pw.current,
                onChange: function (event) {
                  var value = event.target.value;
                  setPw(function (previous) { return { ...previous, current: value }; });
                },
              }),
            ),
            h(
              "label",
              null,
              "新密码（至少 8 位）",
              h("input", {
                type: "password",
                autoComplete: "new-password",
                value: pw.next,
                onChange: function (event) {
                  var value = event.target.value;
                  setPw(function (previous) { return { ...previous, next: value }; });
                },
              }),
            ),
            h(
              "label",
              { className: "full" },
              "再输一次新密码",
              h("input", {
                type: "password",
                autoComplete: "new-password",
                value: pw.confirm,
                onChange: function (event) {
                  var value = event.target.value;
                  setPw(function (previous) { return { ...previous, confirm: value }; });
                },
              }),
            ),
          ),
          h(
            "div",
            { className: "actions" },
            h("button", { type: "button", disabled: busy, onClick: changePassword }, busy ? "处理中…" : "修改密码"),
          ),
        ),
        totpBlock,
        security.notice ? h("div", { className: "ok" }, security.notice) : null,
        security.error ? h("div", { className: "err" }, security.error) : null,
        h(
          "div",
          null,
          h("h3", { style: { marginTop: 8 } }, "高级"),
          h("p", { className: "hint" }, "修改上游/超时/请求体上限有风险；保存后重载插件或重启 DSH 生效。"),
          h(
            "div",
            { className: "grid" },
            GATE_ADVANCED.map(function (field) {
              if (field.type === "check") {
                return h(
                  "label",
                  { className: "check" },
                  h("input", {
                    type: "checkbox",
                    checked: form[field.key] === true,
                    onChange: function (event) {
                      update(field.key, event.target.checked);
                    },
                  }),
                  field.label,
                );
              }
              return h(
                "label",
                { className: field.key === "upstream" ? "full" : "" },
                field.label,
                h("input", {
                  type: field.type,
                  min: field.min,
                  max: field.max,
                  placeholder: field.placeholder || "",
                  value: form[field.key] === undefined ? "" : String(form[field.key]),
                  onChange: function (event) {
                    update(field.key, event.target.value);
                  },
                }),
                fieldErrors[field.key] ? h("span", { className: "field-error" }, fieldErrors[field.key]) : null,
              );
            }),
          ),
          h(
            "div",
            { className: "actions" },
            h("button", { type: "button", disabled: busy, onClick: function () { saveConfig("advanced"); } }, busy ? "保存中…" : "保存高级设置"),
          ),
        ),
        h(
          "div",
          null,
          h("h3", { style: { marginTop: 8 } }, "退出登录"),
          h("p", { className: "hint" }, "退出会吊销所有设备（包括手机）的网关会话，需要重新输入密码。"),
          h(
            "div",
            { className: "actions" },
            h(
              "button",
              {
                type: "button",
                disabled: busy,
                onClick: function () {
                  if (!logoutArmed) {
                    setLogoutArmed(true);
                    return;
                  }
                  setBusy(true);
                  setError("");
                  post({ action: "logout" })
                    .then(function () {
                      setRecovery([]);
                      setLoggedOut(true);
                    })
                    .catch(function (failure) {
                      setError(reason(failure));
                    })
                    .finally(function () {
                      setBusy(false);
                    });
                },
              },
              busy ? "处理中…" : logoutArmed ? "确认退出（吊销所有设备）" : "退出所有设备",
            ),
            logoutArmed
              ? h(
                  "button",
                  {
                    type: "button",
                    onClick: function () {
                      setLogoutArmed(false);
                    },
                  },
                  "取消",
                )
              : null,
          ),
        ),
        notice ? h("div", { className: "ok" }, notice) : null,
        error ? h("div", { className: "err" }, "保存失败：" + error) : null,
        h(
          "p",
          { className: "hint" },
          "会话与设备：",
          h("a", { href: "/__gate/sessions", target: "_blank", rel: "noreferrer" }, "打开"),
          "　审计日志：",
          h("a", { href: "/__gate/audit", target: "_blank", rel: "noreferrer" }, "打开"),
        ),
      );
    }

    var inject = ["slots"];

    function apply(ctx) {
      var disposers = [];
      try {
        disposers.push(
          ctx.slots.inject("settings.section", function () {
            return ctx.slots.register(
              {
                name: "settings.section",
                id: "dsh-gate",
                order: 60,
                label: function () {
                  return isZh() ? "访问网关" : "Access gate";
                },
              },
              GateNativeSettings,
            );
          }),
        );
      } catch (error) {
        console.warn("[dsh-gate] slot registration failed:", error);
      }
      ctx.effect(function () {
        return function () {
          for (var index = 0; index < disposers.length; index += 1) {
            try {
              disposers[index]();
            } catch (error) {
              /* ignore */
            }
          }
          disposers.length = 0;
        };
      }, "dsh-gate: slots");
    }

    exports.apply = apply;
    exports.inject = inject;
    return module.exports;
  },
});
