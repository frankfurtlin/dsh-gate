/**
 * 登录页与说明页：纯 HTML + 内联 CSS，不需要任何客户端 JS。
 * 页面由门禁自己渲染，CSP 放开内联样式但不允许脚本。
 *
 * 视觉与 dsh-passwords 登录页保持一致（同款卡片/光晕/网格/按钮），
 * 只保留单密码字段；深色模式跟随系统。
 */

const COPY = {
  zh: {
    htmlLang: 'zh-CN',
    title: '登录 · DeepSeek Harness',
    brand: 'DeepSeek Harness',
    heading: '登录 DeepSeek Harness',
    subtitle: '访问受 dsh-gate 密码门保护<br>请输入访问密码',
    password: '访问密码',
    placeholder: '你的访问密码',
    code: '验证码',
    codePlaceholder: '6 位动态码，或一枚恢复码',
    submit: '登录',
    errors: {
      bad_request: '提交内容不完整，请重试。',
      bad_csrf: '表单已过期，请重新输入密码。',
      wrong: '密码不正确。',
      wrong_otp: '密码或验证码不正确。',
      throttled: '尝试次数过多，请在 {retry} 秒后再试。',
      internal: '服务暂时不可用，请稍后重试。',
    },
    footer: '仅限本人使用 · 会话 {days} 天',
    logout: {
      title: '退出登录',
      body: '退出会吊销所有设备上的访问会话，包括手机 App。确定退出？',
      confirm: '退出所有设备',
      cancel: '取消',
      csrf: '表单已过期，请回到登录页重新操作。',
    },
    sessions: {
      title: '会话与设备',
      subtitle: '空闲 {idle} 天自动失效，最长 {absolute} 天；当前 {count} 个。',
      current: '当前设备',
      revoke: '吊销',
      none: '没有其他设备。',
      lastSeen: '最近活跃',
      createdAt: '登录于',
      expiresAt: '最迟到期',
      back: '返回 DSH',
      audit: '审计日志',
    },
    audit: {
      title: '审计日志',
      subtitle: '最近 {count} 条登录、限速、退出与会话操作。',
      empty: '暂无审计记录。',
      time: '时间',
      event: '事件',
      ip: '来源 IP',
      detail: '详情',
      back: '返回会话',
      filterEvent: '事件',
      filterAll: '全部',
      filterPlaceholder: '搜索事件/IP/详情',
      filter: '筛选',
      page: '第 {page} / {pages} 页，共 {total} 条',
      prev: '上一页',
      next: '下一页',
      access: '访问日志',
    },
    access: {
      title: '访问日志',
      subtitle: '最近 {count} 条请求；需在设置里开启“写访问日志”。',
      empty: '暂无访问记录（或访问日志未开启）。',
      disabled: '访问日志未开启。到「设置 → 访问网关 → 通知与访问」里打开“写访问日志”。',
      time: '时间',
      method: '方法',
      path: '路径',
      status: '状态',
      ms: '耗时',
      ip: '来源 IP',
      back: '返回审计',
      filterPlaceholder: '搜索路径/IP',
      filter: '筛选',
      page: '第 {page} / {pages} 页，共 {total} 条',
      prev: '上一页',
      next: '下一页',
    },
    notices: {
      notConfigured: '访问网关尚未设置密码',
      notConfiguredHelp: '在服务器上运行 <code>node {dir}/scripts/set-password.mjs</code> 设置访问密码，然后刷新本页。',
      upstreamDown: '后端暂时不可用',
      upstreamDownHelp: 'DSH 的本地 Web 服务没有响应，请确认 <code>dsh web</code> 仍在运行。',
    },
  },
  en: {
    htmlLang: 'en',
    title: 'Sign in · DeepSeek Harness',
    brand: 'DeepSeek Harness',
    heading: 'Sign in to DeepSeek Harness',
    subtitle: 'This instance is protected by the dsh-gate password gate.<br>Enter the access password.',
    password: 'Access password',
    placeholder: 'Your access password',
    code: 'Verification code',
    codePlaceholder: 'Six-digit code, or a recovery code',
    submit: 'Sign in',
    errors: {
      bad_request: 'The form was incomplete. Try again.',
      bad_csrf: 'This form expired. Enter the password again.',
      wrong: 'Incorrect password.',
      wrong_otp: 'Incorrect password or verification code.',
      throttled: 'Too many attempts. Try again in {retry} seconds.',
      internal: 'The gate is temporarily unavailable. Try again shortly.',
    },
    footer: 'Private instance · sessions last {days} days',
    logout: {
      title: 'Sign out',
      body: 'Signing out revokes the access session on every device, including the phone app. Continue?',
      confirm: 'Sign out everywhere',
      cancel: 'Cancel',
      csrf: 'This form expired. Return to the sign-in page and try again.',
    },
    sessions: {
      title: 'Sessions & devices',
      subtitle: 'Idle sessions expire after {idle} days; absolute lifetime {absolute} days. {count} active.',
      current: 'This device',
      revoke: 'Revoke',
      none: 'No other devices.',
      lastSeen: 'Last seen',
      createdAt: 'Signed in',
      expiresAt: 'Expires by',
      back: 'Back to DSH',
      audit: 'Audit log',
    },
    audit: {
      title: 'Audit log',
      subtitle: 'Last {count} sign-in, rate-limit, sign-out and session events.',
      empty: 'No audit entries yet.',
      time: 'Time',
      event: 'Event',
      ip: 'IP',
      detail: 'Detail',
      back: 'Back to sessions',
      filterEvent: 'Event',
      filterAll: 'All',
      filterPlaceholder: 'Search event/IP/detail',
      filter: 'Filter',
      page: 'Page {page} / {pages}, {total} entries',
      prev: 'Previous',
      next: 'Next',
      access: 'Access log',
    },
    access: {
      title: 'Access log',
      subtitle: 'Latest {count} requests; enable “Write access log” in settings.',
      empty: 'No access entries (or access logging is off).',
      disabled: 'Access logging is off. Enable “Write access log” under Settings → Access gate → Notifications & access.',
      time: 'Time',
      method: 'Method',
      path: 'Path',
      status: 'Status',
      ms: 'Time',
      ip: 'IP',
      back: 'Back to audit',
      filterPlaceholder: 'Search path/IP',
      filter: 'Filter',
      page: 'Page {page} / {pages}, {total} entries',
      prev: 'Previous',
      next: 'Next',
    },
    notices: {
      notConfigured: 'The access gate has no password yet',
      notConfiguredHelp: 'Run <code>node {dir}/scripts/set-password.mjs</code> on the server, then reload this page.',
      upstreamDown: 'Backend unavailable',
      upstreamDownHelp: 'The local DSH web service is not responding. Check that <code>dsh web</code> is still running.',
    },
  },
}

/** @param {string | undefined} header */
export function pickLocale(header) {
  if (typeof header === 'string' && /^\s*en(-|,|;|$)/iu.test(header)) return 'en'
  if (typeof header === 'string' && /(^|,)\s*en\b/iu.test(header)) return 'en'
  return 'zh'
}

/** @param {unknown} value */
export function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function format(template, values) {
  return template.replace(/\{(\w+)\}/gu, (match, key) => (key in values ? String(values[key]) : match))
}

/* 设计令牌与 dsh-passwords 登录页一致；深色模式走系统偏好。 */
const STYLE = `
:root{
  color-scheme:light dark;
  --bg:rgb(255,255,255);
  --card:rgba(255,255,255,.94);
  --field:rgb(255,255,255);
  --txt:rgb(15,17,21);
  --sub:rgb(97,102,107);
  --muted:rgb(129,133,140);
  --caption:rgb(173,178,184);
  --border:rgba(0,0,0,.1);
  --border-soft:rgba(0,0,0,.06);
  --border-strong:rgba(0,0,0,.16);
  --brand:rgb(65,118,230);
  --brand-hi:rgb(86,134,254);
  --danger:rgb(242,90,90);
  --danger-soft:rgba(242,90,90,.08);
  --danger-border:rgba(242,90,90,.3);
  --ok:rgb(34,197,94);
  --ring:rgba(65,118,230,.16);
  --glow-a:rgba(77,147,248,.18);
  --glow-b:rgba(103,65,217,.09);
  --glow-c:rgba(96,165,250,.11);
  --grid-line:rgba(15,17,21,.03);
  --shadow-card:0 24px 48px -24px rgba(15,23,42,.18),0 2px 8px rgba(15,23,42,.05);
  --shadow-field:0 1px 2px rgba(15,23,42,.05);
  --shadow-btn:0 4px 14px -4px rgba(65,118,230,.5);
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:rgb(21,21,23);
    --card:rgba(35,35,36,.92);
    --field:rgb(44,44,46);
    --txt:rgb(249,250,251);
    --sub:rgb(207,211,214);
    --muted:rgb(173,178,184);
    --caption:rgb(129,133,140);
    --border:rgba(255,255,255,.12);
    --border-soft:rgba(255,255,255,.06);
    --border-strong:rgba(255,255,255,.2);
    --brand:rgb(86,134,254);
    --brand-hi:rgb(103,158,254);
    --danger:rgb(242,90,90);
    --danger-soft:rgba(242,90,90,.14);
    --danger-border:rgba(242,90,90,.35);
    --ring:rgba(86,134,254,.28);
    --glow-a:rgba(86,134,254,.15);
    --glow-b:rgba(103,65,217,.13);
    --glow-c:rgba(96,165,250,.09);
    --grid-line:rgba(255,255,255,.025);
    --shadow-card:0 24px 60px -20px rgba(0,0,0,.6);
    --shadow-field:0 1px 2px rgba(0,0,0,.3);
    --shadow-btn:0 4px 18px -4px rgba(86,134,254,.5);
  }
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{
  background:var(--bg);
  color:var(--txt);
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Hiragino Sans GB','Microsoft YaHei','Helvetica Neue',Helvetica,Arial,sans-serif;
  display:flex;align-items:center;justify-content:center;overflow:hidden;
  -webkit-font-smoothing:antialiased;
  padding:24px 0;
}
.orbs{position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:0}
.orbs i{position:absolute;border-radius:50%;filter:blur(80px);will-change:transform;animation:drift 22s ease-in-out infinite}
.orbs .a{width:46vw;height:46vw;max-width:520px;max-height:520px;left:-12vw;top:-14vh;background:radial-gradient(circle,var(--glow-a),transparent 68%)}
.orbs .b{width:40vw;height:40vw;max-width:440px;max-height:440px;right:-10vw;bottom:-12vh;background:radial-gradient(circle,var(--glow-b),transparent 68%);animation-delay:-7s}
.orbs .c{width:30vw;height:30vw;max-width:320px;max-height:320px;right:16vw;top:-16vh;background:radial-gradient(circle,var(--glow-c),transparent 68%);animation-delay:-13s}
@keyframes drift{0%,100%{transform:translate(0,0) scale(1)}33%{transform:translate(4vw,3vh) scale(1.08)}66%{transform:translate(-3vw,2vh) scale(.95)}}
.grid{
  position:fixed;inset:0;pointer-events:none;z-index:0;
  background-image:linear-gradient(var(--grid-line) 1px,transparent 1px),linear-gradient(90deg,var(--grid-line) 1px,transparent 1px);
  background-size:44px 44px;
  -webkit-mask-image:radial-gradient(ellipse 90% 70% at 50% 40%,#000 25%,transparent 78%);
  mask-image:radial-gradient(ellipse 90% 70% at 50% 40%,#000 25%,transparent 78%);
}
.card{
  position:relative;z-index:10;width:100%;max-width:400px;margin:0 16px;
  background:var(--card);border:1px solid var(--border-soft);border-radius:16px;
  padding:32px 32px 28px;
  backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);
  box-shadow:var(--shadow-card);
  animation:enter .55s cubic-bezier(.22,1,.36,1) both;
}
@keyframes enter{from{opacity:0;transform:translateY(20px) scale(.98)}to{opacity:1;transform:translateY(0) scale(1)}}
.logo{
  width:48px;height:48px;margin:0 auto 16px;border-radius:14px;
  background:linear-gradient(135deg,var(--brand-hi),var(--brand));
  display:flex;align-items:center;justify-content:center;
  box-shadow:0 8px 20px -6px var(--shadow-btn);position:relative;
}
.logo::after{content:"";position:absolute;inset:-4px;border-radius:18px;border:1px solid var(--ring);opacity:0;animation:ping 4s ease-out infinite}
@keyframes ping{0%{opacity:.7;transform:scale(.92)}55%{opacity:0;transform:scale(1.18)}100%{opacity:0}}
h1{font-size:20px;font-weight:600;letter-spacing:-.01em;text-align:center}
.sub{margin-top:8px;font-size:13px;color:var(--muted);text-align:center;line-height:1.5}
label{display:block;margin-top:22px}
label span{display:block;margin-bottom:6px;font-size:12px;font-weight:500;color:var(--sub)}
input,button{font-family:inherit}
input{
  width:100%;padding:10px 14px;font-size:14px;line-height:20px;color:var(--txt);
  background:var(--field);border:1px solid var(--border);border-radius:10px;
  box-shadow:var(--shadow-field);transition:border-color .16s,box-shadow .16s;caret-color:var(--brand);
}
input::placeholder{color:var(--caption)}
input::selection{background:var(--ring)}
input:hover{border-color:var(--border-strong)}
input:focus{outline:none;border-color:var(--brand);box-shadow:0 0 0 3px var(--ring),var(--shadow-field)}
input:-webkit-autofill,input:-webkit-autofill:hover,input:-webkit-autofill:focus{
  -webkit-text-fill-color:var(--txt);-webkit-box-shadow:0 0 0 1000px var(--field) inset;
  box-shadow:0 0 0 1000px var(--field) inset;caret-color:var(--txt);
  transition:background-color 999999s ease-in-out 0s;
}
button{
  margin-top:22px;width:100%;padding:10px 16px;font-size:14px;font-weight:500;color:#fff;
  background:linear-gradient(135deg,var(--brand-hi),var(--brand));
  border:none;border-radius:10px;cursor:pointer;box-shadow:var(--shadow-btn);
  transition:transform .16s,box-shadow .16s,filter .16s;
}
button:hover{transform:translateY(-1px);filter:brightness(1.06);box-shadow:0 6px 22px -4px var(--shadow-btn)}
button:active{transform:translateY(0) scale(.99);filter:brightness(.96)}
.error{
  margin-top:14px;padding:8px 12px;font-size:12px;color:var(--danger);
  background:var(--danger-soft);border:1px solid var(--danger-border);border-radius:8px;
  animation:shake .4s;
}
.lang-switch{position:absolute;top:14px;right:16px;display:flex;gap:12px;font-size:12px}
.lang-switch a{color:var(--caption);text-decoration:none;transition:color .15s}
.lang-switch a:hover{color:var(--sub)}
.lang-switch a.on{color:var(--brand);font-weight:600}
@keyframes shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-10px)}40%{transform:translateX(10px)}60%{transform:translateX(-6px)}80%{transform:translateX(6px)}}
footer{margin-top:20px;color:var(--caption);font-size:11px;text-align:center;line-height:1.6;word-break:break-all}
.card{max-height:calc(100vh - 48px);overflow:auto}
.card.wide{max-width:640px}
.card.auditpage{max-width:900px}
.sessions{list-style:none;margin:18px 0 0}
.sessions li{padding:14px 0;border-top:1px solid var(--border-soft)}
.sessions li:first-child{border-top:none;padding-top:4px}
.sessions .row{display:flex;align-items:flex-start;gap:12px}
.sessions .grow{flex:1;min-width:0}
.sessions .name{font-size:13.5px;font-weight:600;word-break:break-all}
.sessions .meta{margin-top:4px;font-size:11.5px;color:var(--muted);line-height:1.6;word-break:break-all}
.sessions .tag{display:inline-block;margin-left:8px;padding:1px 7px;border-radius:999px;font-size:10.5px;font-weight:500;color:var(--brand);background:var(--ring);vertical-align:1px}
.sessions button{margin-top:0;width:auto;padding:6px 12px;font-size:12px;box-shadow:none}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:14px;font-size:12px}
.filters label{display:inline-flex;align-items:center;gap:6px;margin:0;font-size:12px}
.filters input,.filters select{padding:5px 8px;font-size:12px;color:var(--txt);background:var(--field);border:1px solid var(--border);border-radius:7px;width:auto}
.filters input[type=search]{flex:1;min-width:200px}
.filters button{padding:5px 10px;font-size:12px;border-radius:7px;width:auto}
.filters a{color:var(--brand);text-decoration:none;font-size:12px;white-space:nowrap}
.pager{margin-top:14px;display:flex;gap:10px;justify-content:center;align-items:center;font-size:11.5px;color:var(--muted)}
.pager a{color:var(--brand);text-decoration:none}
.links{margin-top:20px;text-align:center;font-size:12px;color:var(--muted)}
.links a{color:var(--brand);text-decoration:none;margin:0 6px}
.audit{width:100%;margin-top:16px;border-collapse:collapse;font-size:11px;table-layout:fixed}
.audit th,.audit td{padding:6px 8px;border-bottom:1px solid var(--border-soft);text-align:left;vertical-align:top}
.audit th{color:var(--muted);font-weight:600;font-size:10.5px}
.audit td{color:var(--sub);overflow:hidden;text-overflow:ellipsis}
.audit .t,.audit .e,.audit .i{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.audit .e code{font-size:10px}
.audit .detail{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10px;word-break:break-all}
.featureless{text-align:center}

.featureless h1{margin-top:2px;font-size:19px}
.featureless p.sub{margin-bottom:4px}
code{
  font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  background:color-mix(in srgb,var(--txt) 7%,transparent);
  padding:2px 5px;border-radius:5px;word-break:break-all;
}
@media (prefers-reduced-motion:reduce){
  .orbs i,.card,.logo::after{animation:none!important}
}
`

function brandMark() {
  return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" stroke="white" stroke-width="1.6"/><path d="M8.5 12l2.5 2.5 4.5-5" stroke="white" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`
}

export function shell({ locale, body, centred, wide, title, audit }) {
  const copy = COPY[locale]
  const pageTitle = title ?? copy.title
  return `<!doctype html>
<html lang="${copy.htmlLang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(pageTitle)}</title>
<style>${STYLE}</style>
</head>
<body>
<div class="orbs" aria-hidden="true"><i class="a"></i><i class="b"></i><i class="c"></i></div>
<div class="grid" aria-hidden="true"></div>
<main class="card${centred === true ? ' featureless' : ''}${wide === true ? ' wide' : ''}${audit === true ? ' auditpage' : ''}">
${body}
</main>
</body>
</html>`
}

/**
 * @param {{ locale: 'zh'|'en', csrf: string, next?: string, error?: string, retrySeconds?: number, days: number, host: string }} options
 */
export function renderLoginPage({ locale, csrf, next, error, retrySeconds, days, host, totp }) {
  const copy = COPY[locale]
  let message = ''
  if (error === 'throttled') {
    message = format(copy.errors.throttled, { retry: retrySeconds ?? 60 })
  } else if (typeof error === 'string' && error in copy.errors) {
    message = copy.errors[error]
  }
  const nextQuery = next === undefined ? '' : `&next=${encodeURIComponent(next)}`
  const body = `<div class="logo">${brandMark()}</div>
<div class="lang-switch"><a class="${locale === 'zh' ? 'on' : ''}" href="/__gate/login?lang=zh${nextQuery}">中文</a><a class="${locale === 'en' ? 'on' : ''}" href="/__gate/login?lang=en${nextQuery}">English</a></div>
<h1>${escapeHtml(copy.heading)}</h1>
<p class="sub">${copy.subtitle}</p>
<form method="post" action="/__gate/login?lang=${locale}" autocomplete="on">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<input type="hidden" name="lang" value="${locale}">
${next === undefined ? '' : `<input type="hidden" name="next" value="${escapeHtml(next)}">`}
<label><span>${escapeHtml(copy.password)}</span><input id="password" name="password" type="password" placeholder="${escapeHtml(copy.placeholder)}" autocomplete="current-password" required autofocus spellcheck="false" autocapitalize="off"></label>
${totp ? `<label><span>${escapeHtml(copy.code)}</span><input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="${escapeHtml(copy.codePlaceholder)}" required spellcheck="false" autocapitalize="characters"></label>` : ''}
${message === '' ? '' : `<div class="error" role="alert">${escapeHtml(message)}</div>`}
<button type="submit">${escapeHtml(copy.submit)}</button>
</form>`
  return shell({ locale, body })
}

/**
 * 起不来/未配置时的说明页（503）与后端不可用（502）。
 * @param {{ locale: 'zh'|'en', kind: 'notConfigured'|'upstreamDown', detail?: string, dataDir?: string }} options
 */
export function renderNoticePage({ locale, kind, detail, dataDir }) {
  const copy = COPY[locale]
  const title = copy.notices[kind]
  const help = format(copy.notices[`${kind}Help`], { dir: escapeHtml(dataDir ?? '') })
  const body = `<div class="logo">${brandMark()}</div>
<h1>${escapeHtml(title)}</h1>
<p class="sub">${help}</p>
${detail === undefined ? '' : `<p class="sub"><code>${escapeHtml(detail)}</code></p>`}`
  return shell({ locale, body, centred: true })
}

/** API/XHR 的纯文本拒绝，避免把 HTML 登录页塞进 fetch。 */
export function renderUnauthorizedText() {
  return 'dsh-gate: authentication required\n'
}

/**
 * 退出确认页（GET /__gate/logout）：真正的吊销走 POST + CSRF，避免被跨站 GET 触发。
 * @param {{ locale: 'zh'|'en', csrf: string, host: string }} options
 */
export function renderLogoutPage({ locale, csrf, host }) {
  const copy = COPY[locale]
  const body = `
<section class="featureless">
<h1>${escapeHtml(copy.logout.title)}</h1>
<p class="sub">${escapeHtml(copy.logout.body)}</p>
<form method="post" action="/__gate/logout">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<button type="submit">${escapeHtml(copy.logout.confirm)}</button>
</form>
<p class="sub" style="margin-top:16px"><a href="/">${escapeHtml(copy.logout.cancel)}</a></p>
</section>`
  return shell({ locale, body, title: `${copy.logout.title} · DeepSeek Harness` })
}

/** CSRF 失效等退出流程错误。 */
export function renderLogoutErrorPage({ locale }) {
  const copy = COPY[locale]
  const body = `
<section class="featureless">
<h1>${escapeHtml(copy.logout.title)}</h1>
<p class="error" role="alert">${escapeHtml(copy.logout.csrf)}</p>
<p class="sub"><a href="/__gate/login">${escapeHtml(copy.logout.cancel)}</a></p>
</section>`
  return shell({ locale, body })
}

/**
 * 会话与设备列表（GET /__gate/sessions）。
 * @param {{ locale: 'zh'|'en', sessions: Array<{sid:string,ua:string,ip:string,createdAt:number,lastSeen:number,expiresAt:number}>, currentSid: string, csrf: string, idleDays: number, absoluteDays: number, host: string }} options
 */
export function renderSessionsPage({ locale, sessions, currentSid, csrf, idleDays, absoluteDays, host }) {
  const copy = COPY[locale]
  const time = (value) => {
    if (!Number.isFinite(value)) return '—'
    try {
      return new Date(value).toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-US', { hour12: false })
    } catch {
      return new Date(value).toISOString()
    }
  }
  const rows = sessions
    .map((session) => {
      const current = session.sid === currentSid
      const name = session.ua === '' ? host : session.ua
      return `<li><div class="row"><div class="grow">
<div class="name">${escapeHtml(name)}${current ? `<span class="tag">${escapeHtml(copy.sessions.current)}</span>` : ''}</div>
<div class="meta">${escapeHtml(session.ip || '—')} · ${escapeHtml(copy.sessions.lastSeen)} ${escapeHtml(time(session.lastSeen))}<br>
${escapeHtml(copy.sessions.createdAt)} ${escapeHtml(time(session.createdAt))} · ${escapeHtml(copy.sessions.expiresAt)} ${escapeHtml(time(session.expiresAt))}</div>
</div>
<form method="post" action="/__gate/sessions/revoke">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<input type="hidden" name="sid" value="${escapeHtml(session.sid)}">
<button type="submit">${escapeHtml(copy.sessions.revoke)}</button>
</form></div></li>`
    })
    .join('')
  const list = rows === '' ? `<p class="sub">${escapeHtml(copy.sessions.none)}</p>` : `<ul class="sessions">${rows}</ul>`
  const body = `<div class="logo">${brandMark()}</div>
<h1>${escapeHtml(copy.sessions.title)}</h1>
<p class="sub">${escapeHtml(
    format(copy.sessions.subtitle, { idle: idleDays, absolute: absoluteDays, count: sessions.length }),
  )}</p>
${list}
<p class="links"><a href="/__gate/audit">${escapeHtml(copy.sessions.audit)}</a>·<a href="/">${escapeHtml(
    copy.sessions.back,
  )}</a></p>`
  return shell({ locale, body, wide: true, title: `${copy.sessions.title} · DeepSeek Harness` })
}

/**
 * 审计日志页（GET /__gate/audit）。
 * @param {{ locale: 'zh'|'en', entries: Array<Record<string, unknown>>, host: string }} options
 */
function pageLinks(base, params, page, pages) {
  const link = (target, label) => {
    const query = new URLSearchParams()
    for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== '') query.set(key, String(value))
    if (target > 1) query.set('page', String(target))
    const suffix = query.toString()
    return `<a href="${base}${suffix ? `?${suffix}` : ''}">${label}</a>`
  }
  const chunks = []
  if (page > 1) chunks.push(link(page - 1, '←'))
  chunks.push(escapeHtml(String(page)))
  if (page < pages) chunks.push(link(page + 1, '→'))
  return `<div class="pager">${chunks.join(' ')}</div>`
}

export function renderAuditPage({ locale, entries, total, page, pages, events, event, q, host }) {
  const copy = COPY[locale]
  const time = (value) => {
    const timestamp = Date.parse(String(value ?? ''))
    if (!Number.isFinite(timestamp)) return String(value ?? '—')
    try {
      return new Date(timestamp).toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-US', { hour12: false })
    } catch {
      return new Date(timestamp).toISOString()
    }
  }
  const rows = entries
    .map((entry) => {
      const detail = Object.fromEntries(
        Object.entries(entry).filter(([key]) => key !== 'ts' && key !== 'event' && key !== 'ip'),
      )
      return `<tr><td class="t">${escapeHtml(time(entry.ts))}</td><td class="e"><code>${escapeHtml(
        String(entry.event ?? ''),
      )}</code></td><td class="i">${escapeHtml(String(entry.ip ?? '—'))}</td><td class="detail">${escapeHtml(
        JSON.stringify(detail).slice(0, 400),
      )}</td></tr>`
    })
    .join('')
  const table =
    rows === ''
      ? `<p class="sub">${escapeHtml(copy.audit.empty)}</p>`
      : `<table class="audit"><colgroup><col style="width:128px"><col style="width:128px"><col style="width:104px"><col></colgroup><thead><tr><th>${escapeHtml(
          copy.audit.time,
        )}</th><th>${escapeHtml(copy.audit.event)}</th><th>${escapeHtml(copy.audit.ip)}</th><th>${escapeHtml(
          copy.audit.detail,
        )}</th></tr></thead><tbody>${rows}</tbody></table>`
  const options = [
    `<option value="">${escapeHtml(copy.audit.filterAll)}</option>`,
    ...events.map(
      (name) =>
        `<option value="${escapeHtml(name)}"${name === event ? ' selected' : ''}>${escapeHtml(name)}</option>`,
    ),
  ].join('')
  const filters = `<form class="filters" method="get" action="/__gate/audit">
<label>${escapeHtml(copy.audit.filterEvent)} <select name="event">${options}</select></label>
<input type="search" name="q" value="${escapeHtml(q ?? '')}" placeholder="${escapeHtml(
    copy.audit.filterPlaceholder,
  )}" size="26">
<button type="submit">${escapeHtml(copy.audit.filter)}</button>
<a href="/__gate/audit">${escapeHtml(copy.audit.filterAll)}</a>
</form>`
  const body = `<div class="logo">${brandMark()}</div>
<h1>${escapeHtml(copy.audit.title)}</h1>
<p class="sub">${escapeHtml(format(copy.audit.subtitle, { count: total }))}</p>
${filters}
${table}
${pages > 1 ? pageLinks('/__gate/audit', { event, q }, page, pages) : ''}
<p class="sub">${escapeHtml(format(copy.audit.page, { page, pages, total }))}</p>
<p class="links"><a href="/__gate/sessions">${escapeHtml(copy.audit.back)}</a>·<a href="/__gate/access">${escapeHtml(
    copy.audit.access,
  )}</a>·<a href="/">${escapeHtml(copy.sessions.back)}</a></p>`
  return shell({
    locale,
    body,
    wide: true,
    audit: true,
    title: `${copy.audit.title} · DeepSeek Harness`,
  })
}

export function renderAccessPage({ locale, entries, total, page, pages, q, enabled }) {
  const copy = COPY[locale]
  const time = (value) => {
    const timestamp = Date.parse(String(value ?? ''))
    if (!Number.isFinite(timestamp)) return String(value ?? '—')
    try {
      return new Date(timestamp).toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-US', { hour12: false })
    } catch {
      return new Date(timestamp).toISOString()
    }
  }
  let table
  if (!enabled) {
    table = `<p class="sub">${escapeHtml(copy.access.disabled)}</p>`
  } else if (entries.length === 0) {
    table = `<p class="sub">${escapeHtml(copy.access.empty)}</p>`
  } else {
    const rows = entries
      .map(
        (entry) =>
          `<tr><td class="t">${escapeHtml(time(entry.ts))}</td><td class="i">${escapeHtml(
            String(entry.method ?? ''),
          )}</td><td class="detail">${escapeHtml(String(entry.path ?? ''))}</td><td class="i">${escapeHtml(
            String(entry.status ?? ''),
          )}</td><td class="i">${escapeHtml(`${entry.ms ?? ''} ms`)}</td><td class="i">${escapeHtml(
            String(entry.ip ?? '—'),
          )}</td></tr>`,
      )
      .join('')
    table = `<table class="audit"><colgroup><col style="width:128px"><col style="width:64px"><col><col style="width:64px"><col style="width:80px"><col style="width:120px"></colgroup><thead><tr><th>${escapeHtml(
      copy.access.time,
    )}</th><th>${escapeHtml(copy.access.method)}</th><th>${escapeHtml(copy.access.path)}</th><th>${escapeHtml(
      copy.access.status,
    )}</th><th>${escapeHtml(copy.access.ms)}</th><th>${escapeHtml(copy.access.ip)}</th></tr></thead><tbody>${rows}</tbody></table>`
  }
  const filter = enabled
    ? `<form class="filters" method="get" action="/__gate/access">
<input type="search" name="q" value="${escapeHtml(q ?? '')}" placeholder="${escapeHtml(
        copy.access.filterPlaceholder,
      )}" size="26">
<button type="submit">${escapeHtml(copy.access.filter)}</button>
<a href="/__gate/access">${escapeHtml(copy.audit.filterAll)}</a>
</form>`
    : ''
  const body = `<div class="logo">${brandMark()}</div>
<h1>${escapeHtml(copy.access.title)}</h1>
<p class="sub">${escapeHtml(format(copy.access.subtitle, { count: total }))}</p>
${filter}
${table}
${pages > 1 ? pageLinks('/__gate/access', { q }, page, pages) : ''}
${enabled ? `<p class="sub">${escapeHtml(format(copy.access.page, { page, pages, total }))}</p>` : ''}
<p class="links"><a href="/__gate/audit">${escapeHtml(copy.access.back)}</a>·<a href="/__gate/sessions">${escapeHtml(
    copy.audit.back,
  )}</a>·<a href="/">${escapeHtml(copy.sessions.back)}</a></p>`
  return shell({
    locale,
    body,
    wide: true,
    audit: true,
    title: `${copy.access.title} · DeepSeek Harness`,
  })
}

export function contentSecurityPolicy() {
  return "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

export { COPY }
