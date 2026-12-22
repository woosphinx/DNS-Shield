/* DNS Shield 前端逻辑（无第三方依赖） */
(function () {
  'use strict';
  const T = (s) => (window.T ? window.T(s) : s);

  const PAGE_META = {
    home: { title: '首页', sub: '打开开关就能保护 DNS，复杂信息收在「高级信息」里' },
    dns: { title: 'DNS 设置', sub: '选择使用哪个加密 DNS。切换后，系统的域名查询会交给它处理' },
    speed: { title: '测速', sub: '测一下当前网络连接各个 DNS 的速度，方便挑一个能用的' },
    leak: { title: '安全检测', sub: '检查域名查询是否真的在加密，有没有从别的通道漏出去' },
    proxy: { title: '代理与诊断', sub: '设置本地代理、本地 DNS 转发，以及排查连接问题' },
    guide: { title: '设置', sub: '这个工具做了什么、会改哪些设置，以及使用时要注意什么' },
  };
  const PAGE_KEYS = ['home', 'dns', 'speed', 'leak', 'proxy', 'guide'];
  const MODE_LABEL = {
    auto: '强制使用加密 DNS',
    enabled: '优先使用加密 DNS',
    disabled: '已关闭',
    unknown: '未知',
  };
  const FAIL_SHORT = {
    timeout: '超时', refused: '连接被拒', reset: '连接重置', unreachable: '网络不可达', network: '网络错误',
    tls_timeout: 'TLS 超时', tls_reset: 'TLS 被重置', tls: 'TLS 失败', tls_cert: '证书错误',
    proxy_unreachable: '代理不可达', proxy_timeout: '代理超时', proxy_auth: '代理认证失败', proxy_reject: '代理拒绝', proxy_protocol: '代理协议错误',
    invalid: '响应无效', dns_rcode_2: 'DNS 失败', dns_rcode_3: '域名不存在', dns_rcode_5: 'DNS 拒绝',
  };

  const ui = {
    page: 'home',
    region: 'all',
    sort: 'default',
    busy: null,
    refreshing: false,
    polling: false,
    overlay: null,
    proxyForm: null,
    proxyTestProvider: '',
    proxyTest: null,
    proxyTestBusy: false,
    proxyScan: null,
    proxyScanBusy: false,
    lpProvider: '',
    lpMode: '',
    homeMode: '',
    appliedRoute: '',
    lpDomestic: '',
    homeSingleProvider: '',
    lpUnknownPolicy: '',
    advancedOpen: false,
    regionInfo: null,
    regionLoading: false,
    collapsed: { proxy: false, localdns: false },
    updatePrompted: '',
    updateReadyPrompted: '',
    updateManualPrompted: '',
    updateAutoTried: '',
    updateDownloading: false,
    updateChecking: false,
    lastUpdateStage: '',
    windowHidden: false,
    lastPaused: false,
  };
  let S = null;
  let pollTimer = null;

  const $ = (selector, root) => (root || document).querySelector(selector);

  function isRenderingPaused() {
    return !!(ui.windowHidden || document.hidden);
  }

  function syncBusyVisual() {
    document.body.classList.toggle('is-busy', !!(ui.busy || (ui.overlay && ui.overlay.type === 'loading')));
  }

  function startPolling() {
    if (!pollTimer) pollTimer = window.setInterval(poll, 2600);
  }

  function stopPolling() {
    if (pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  // 窗口隐藏到托盘或最小化后停止轮询和动画；重新显示时立刻刷新一次。
  function syncWindowVisibility() {
    const paused = isRenderingPaused();
    document.documentElement.classList.toggle('window-hidden', paused);
    if (paused === ui.lastPaused) return paused;
    ui.lastPaused = paused;
    if (paused) {
      stopPolling();
    } else {
      startPolling();
      if (S) {
        poll();
        if (ui.overlay && ui.overlay.type === 'loading') renderOverlay();
      }
    }
    return paused;
  }

  window.__dnsshieldSetHidden = function (hidden) {
    ui.windowHidden = !!hidden;
    syncWindowVisibility();
  };
  document.addEventListener('visibilitychange', syncWindowVisibility);
  const pad2 = (n) => String(n).padStart(2, '0');

  function esc(value) {
    let raw = String(value === null || value === undefined ? '' : value);
    if (window.T) raw = window.T(raw);
    return raw.replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  function icon(name, cls) {
    return '<svg class="ico' + (cls ? ' ' + cls : '') + '" aria-hidden="true"><use href="#i-' + name + '"></use></svg>';
  }

  function providerById(id) {
    if (!S || !id) return null;
    return S.providers.find((p) => p.id === id) || null;
  }

  function seededProvider() {
    if (!S) return null;
    return providerById(S.status && S.status.active_provider);
  }

  function parseDate(iso) {
    if (!iso) return null;
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? null : d;
  }

  function fmtTime(iso) {
    const d = parseDate(iso);
    if (!d) return '—';
    const now = new Date();
    const sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    return (sameDay ? '' : pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ') + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtFull(iso) {
    const d = parseDate(iso);
    if (!d) return '—';
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function hasResults() {
    return !!(S && S.results && Object.keys(S.results).length > 0);
  }

  function okCount() {
    if (!S || !S.results) return 0;
    return S.providers.filter((p) => S.results[p.id] && S.results[p.id].ok).length;
  }

  function fastestId() {
    if (!S || !hasResults()) return null;
    const order = S.order_latency || [];
    for (const id of order) {
      if (S.results[id] && S.results[id].ok) return id;
    }
    return null;
  }

  function normUnknownPolicy(value) {
    return value === 'domestic' || value === 'privacy' ? value : 'foreign';
  }

  function unknownPolicyLabel(value) {
    const v = normUnknownPolicy(value);
    if (v === 'privacy') return T('隐私优先');
    if (v === 'foreign') return T('国外优先');
    return T('国内优先');
  }

  function seedProxyForm(force) {
    if (!S) return;
    const p = S.proxy || {};
    if (force || !ui.proxyForm) {
      ui.proxyForm = {
        mode: isTransparentProxy(p) ? 'transparent' : 'proxy',
        type: p.type || 'http',
        host: p.host || '127.0.0.1',
        port: p.port ? String(p.port) : '7890',
        username: p.username || '',
        password: '',
        enabled: !!p.enabled,
        hasPassword: !!p.has_password,
        clearPassword: false,
      };
    } else {
      ui.proxyForm.hasPassword = !!p.has_password;
    }
    const lp = S.local_proxy || {}, st = S.status || {}, saved = S.home_routes || {};
    const providers = S.providers || [];
    const pick = (region, ...ids) => ids.find(id => providers.some(p =>
      p.id === id && (!region || p.region === region))) || (providers.find(p => p.region === region) || {}).id;
    const currentSplit = lp.mode === 'split' && (lp.enabled || lp.running);
    const signature = JSON.stringify([S.managed, currentSplit, st.active_provider, saved]);
    if (ui.appliedRoute !== signature) {
      ui.appliedRoute = signature;
      const split = S.managed ? currentSplit : saved.split && proxyUsable(p);
      ui.homeMode = ui.lpMode = split ? 'split' : 'single';
      ui.homeSingleProvider = pick(null, !currentSplit && S.managed && st.active_provider,
        saved.single_id, 'alidns', 'dnspod');
      ui.lpProvider = pick('intl', lp.foreign_provider_id, saved.foreign_id, lp.upstream_provider_id, 'cloudflare');
      ui.lpDomestic = pick('cn', lp.domestic_provider_id, saved.domestic_id, 'alidns');
      ui.lpUnknownPolicy = normUnknownPolicy(currentSplit ? lp.unknown_policy : saved.unknown_policy);
    }
  }

  function failLabel(r) {
    const code = (r && r.error_code) || '';
    if (!code) return T('不可用');
    if (FAIL_SHORT[code]) return FAIL_SHORT[code];
    if (code.indexOf('http_') === 0) return 'HTTP ' + code.slice(5);
    if (code.indexOf('dns_rcode_') === 0) return T('DNS 错误 ') + code.slice(10);
    return T('不可用');
  }

  function failDetail(r) {
    if (!r) return '';
    const parts = [];
    if (r.error_code) parts.push(r.error_code);
    if (r.error) parts.push(T(r.error));
    if (r.advice) parts.push(T('建议：') + T(r.advice));
    return parts.join('; ');
  }

  function isTransparentProxy(p) {
    return !!(p && (p.transparent || p.mode === 'transparent'));
  }

  function proxyUsable(p) {
    if (!p) return false;
    if (isTransparentProxy(p)) return true;
    return !!(p.enabled && p.host && p.port);
  }

  function proxyEgress() {
    return (S && (S.proxy_egress || (S.status && S.status.proxy_egress))) || null;
  }

  function transparentPathState() {
    const eg = proxyEgress();
    const verified = !!(eg && eg.verified);
    const label = (eg && eg.label) ? T(eg.label) : T('代理路径未验证');
    const reason = (eg && eg.reason) ? eg.reason : '';
    return { verified, label, reason, raw: eg || {} };
  }

  function proxyDisplay(p) {
    if (!p) return T('未配置');
    if (isTransparentProxy(p)) return T('透明代理 / TUN（无需本地端口）');
    const scheme = p.type === 'socks5' ? 'socks5' : 'http';
    const auth = p.username ? (p.username + (p.has_password ? ':***' : '') + '@') : '';
    return scheme + '://' + auth + (p.host || '127.0.0.1') + ':' + (p.port || '—');
  }

  function isLocalMode() {
    return !!(S && S.status && S.status.mode === 'local');
  }

  function captiveFallbackActive() {
    const st = (S && S.status) || {};
    const lp = (S && S.local_proxy) || {};
    return !!(st.captive_fallback || lp.captive_fallback);
  }

  function captiveWaitKind() {
    const st = (S && S.status) || {};
    const lp = (S && S.local_proxy) || {};
    return (st.captive_fallback_kind || lp.captive_fallback_kind || 'captive');
  }

  function captiveFallbackLabel() {
    return T(captiveWaitKind() === 'proxy' ? '等待代理就绪' : '等待网络登录');
  }

  function captiveFallbackText() {
    if (captiveWaitKind() === 'proxy') {
      return T('代理暂不可用，恢复后会自动重新启用分流。');
    }
    return T('当前网络需要登录或暂时无法上网，已临时改用自动 DNS（DHCP）；登录酒店 / 公共 Wi-Fi 后会自动重新启用本地 DNS 转发。');
  }

  function regionKnownCn() {
    return !!(ui.regionInfo && ui.regionInfo.ok && ui.regionInfo.is_mainland_china);
  }

  function regionLabel() {
    const r = ui.regionInfo;
    if (!r || !r.ok) return '';
    return T(r.country || r.country_code || '未知') + (r.ip ? ' · ' + r.ip : '');
  }

  function protectionConfigured() {
    const st = (S && S.status) || {};
    const lp = (S && S.local_proxy) || {};
    if (isLocalMode()) return !!(lp.running || lp.enabled || st.mode === 'local');
    return !!(st.protection_configured || st.protection_failed || st.encrypted || st.leak_protected || (S && S.managed));
  }

  function protectionOn() {
    const st = (S && S.status) || {};
    if (!protectionConfigured()) return false;
    if (st.protection_failed) return false;
    if (isLocalMode()) return !!((S && S.local_proxy && S.local_proxy.running) && st.leak_protected);
    return !!(st.active_provider && st.leak_protected && !st.protection_failed);
  }

  function protectionStateLabel() {
    if (captiveFallbackActive()) return captiveFallbackLabel();
    if (protectionOn()) return T('已开启');
    if (protectionConfigured()) return T('保护失效');
    return T('未开启');
  }

  /* 普通用户只看四个最终状态：已保护 / 未保护、已验证 / 未验证 / 未启用 等 */
  function simpleDnsStatus() {
    if (captiveFallbackActive()) return { ok: false, label: captiveFallbackLabel(), cls: 'warn' };
    const ok = protectionOn();
    return { ok, label: ok ? T('已保护') : T('未保护'), cls: ok ? 'ok' : 'bad' };
  }

  function simpleProxyStatus() {
    const p = (S && S.proxy) || {};
    const lp = (S && S.local_proxy) || {};
    const localActive = isLocalMode() || !!lp.running || !!lp.enabled;
    if (!localActive || !proxyUsable(p)) {
      return { label: T('未启用'), cls: 'muted', state: 'off' };
    }
    const eg = proxyEgress();
    if (eg && eg.verified) return { label: T('已验证'), cls: 'ok', state: 'verified' };
    if (captiveFallbackActive() && captiveWaitKind() === 'proxy') {
      return { label: captiveFallbackLabel(), cls: 'warn', state: 'waiting' };
    }
    return { label: T('未验证'), cls: 'warn', state: 'unverified' };
  }

  function simpleIpv6Status() {
    if (captiveFallbackActive()) return { label: captiveFallbackLabel(), cls: 'warn' };
    const st = (S && S.status) || {};
    if (!st.v6_expected && !st.v6_available) {
      return { label: T('未启用'), cls: 'muted' };
    }
    if (st.v6_expected && st.v6_synced && st.leak_protected && !st.protection_failed) {
      return { label: T('已保护'), cls: 'ok' };
    }
    return { label: T('未保护'), cls: 'bad' };
  }

  function simpleLeakStatus() {
    const rep = (S && S.leak_report) || null;
    if (!rep || rep.stale) return { label: T('未知'), cls: 'muted', verdict: 'unknown' };
    if (rep.verdict === 'protected' || rep.verdict === 'pass' || rep.verdict === 'safe') return { label: T('通过'), cls: 'ok', verdict: 'protected' };
    if (rep.verdict === 'leaking' || rep.verdict === 'fail' || rep.verdict === 'failed') return { label: T('失败'), cls: 'bad', verdict: 'leaking' };
    if (rep.verdict === 'attention' || rep.verdict === 'warn') return { label: T('警告'), cls: 'warn', verdict: 'attention' };
    return { label: T('未知'), cls: 'muted', verdict: 'unknown' };
  }

  function detailTexts(detail) {
    const out = [];
    const walk = (v) => {
      if (!v) return;
      if (typeof v === 'string') { out.push(v); return; }
      if (Array.isArray(v)) { v.forEach(walk); return; }
      if (typeof v === 'object') {
        if (typeof v.text === 'string') out.push(v.text);
        if (typeof v.summary === 'string') out.push(v.summary);
        if (Array.isArray(v.items)) walk(v.items);
        if (v.detail) walk(v.detail);
      }
    };
    walk(detail);
    return out;
  }

  function actualResolverText() {
    const rep = (S && S.leak_report) || null;
    if (!rep) return T('尚未检测');
    const eg = rep.dns_egress || {};
    if (Array.isArray(eg.resolvers) && eg.resolvers.length) {
      return eg.resolvers.map((r) => {
        const ip = r.ip || r.address || '';
        const org = r.org || r.name || r.provider || r.network || r.region || '';
        return ip ? (org ? ip + '（' + org + '）' : ip) : org;
      }).filter(Boolean).join('，') || T('未知');
    }
    const texts = detailTexts(eg.resolver);
    const ipLike = texts.filter((t) => /\b\d{1,3}(\.\d{1,3}){3}\b/.test(t) || t.indexOf('解析器') >= 0);
    return (ipLike.length ? ipLike : texts).slice(0, 3).join('；') || T('尚未获得有效结果');
  }

  function dnsRouteSummary() {
    const st = (S && S.status) || {};
    const lp = (S && S.local_proxy) || {};
    const p = (S && S.proxy) || {};
    const active = seededProvider();
    const local = isLocalMode();
    const eg = proxyEgress() || {};
    let path = T('直接连接');
    if (local && proxyUsable(p)) {
      path = isTransparentProxy(p)
        ? T('透明代理 / TUN（') + T(eg.label || '代理路径未验证') + '）'
        : (T('本地代理 ') + proxyDisplay(p) + '（' + T(eg.verified ? '已验证' : '未验证') + '）');
    } else if (local) {
      path = T('直接连接（') + T(eg.label || '加密上游未验证') + '）';
    }
    if (local && lp.mode === 'split') {
      return T('本地 DNS 转发（智能分流）：国内 → ') + (lp.domestic_name || T('国内上游')) +
        T('；国外 → ') + (lp.foreign_name || lp.upstream_name || T('境外上游')) + ' · ' + path;
    }
    if (local) {
      return T('本地 DNS 转发（单上游）：') + (lp.upstream_name || T('未知上游')) + ' · ' + path;
    }
    if (active && st.mode === 'direct') {
      return T('Windows 系统 DoH → ') + T(active.name) + ' · ' + T('直接连接');
    }
    return T('未启用 DNS 加密保护');
  }

  function unmanagedAdaptersText() {
    const adapters = ((S && S.status && S.status.adapters) || []).filter((a) => !a.manageable && (a.has_v4 || a.has_v6));
    if (!adapters.length) return T('无');
    return adapters.map((a) => {
      const dns = [].concat(a.ipv4 || [], a.ipv6 || []).filter(Boolean).join(' / ') || T('未设置 DNS');
      return a.name + T('（') + (a.role || a.kind || T('未受管理')) + T('，') + dns + '）';
    }).join('；');
  }

  function noUsableSpeedData() {
    return !hasResults() || okCount() === 0;
  }

  function autoCandidateId() {
    if (!S || !hasResults()) return null;
    const order = S.order_latency || [];
    for (const id of order) {
      const p = providerById(id);
      const r = S.results[id];
      if (!p || !r || !r.ok) continue;
      if (regionKnownCn() && p.region === 'intl') continue;
      return id;
    }
    return null;
  }

  function collapseBtn(panel, collapsed) {
    return '<button class="btn btn-ghost btn-sm collapse-btn" type="button" data-action="toggle-panel" data-panel="' + panel + '" aria-expanded="' + (collapsed ? 'false' : 'true') + '">' +
      (collapsed ? icon('chevron', 'down') + T('展开') : icon('chevron', 'up') + T('缩小')) + '</button>';
  }

  async function loadRegionInfo(refresh) {
    if (ui.regionLoading) return ui.regionInfo;
    ui.regionLoading = true;
    try {
      ui.regionInfo = refresh
        ? await api('/api/region', { method: 'POST', body: { refresh: true } })
        : await api('/api/region');
    } catch (err) {
      ui.regionInfo = null;
    } finally {
      ui.regionLoading = false;
    }
    if (S) render();
    return ui.regionInfo;
  }

  async function api(path, options) {
    const opts = options || {};
    const method = opts.method || 'GET';
    const init = { method: method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
    if (method !== 'GET') {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body || {});
    }
    const controller = new AbortController();
    init.signal = controller.signal;
    const timeoutMs = opts.timeoutMs || (path.indexOf('/api/state') === 0 ? 8000 : 60000);
    const timer = window.setTimeout(function () { controller.abort(); }, timeoutMs);
    let res;
    try {
      res = await fetch(path, init);
    } catch (err) {
      window.clearTimeout(timer);
      if (err && err.name === 'AbortError') {
        throw new Error(T('本地服务响应超时，请稍后再试；如果一直这样请在托盘退出后重新打开'));
      }
      throw new Error(T('无法连接本地服务，请确认 DNS Shield 仍在运行'));
    }
    window.clearTimeout(timer);
    let data = null;
    try { data = await res.json(); } catch (err) { data = null; }
    if (!res.ok) {
      const message = data && (data.error || data.message) ? (data.error || data.message) : T('请求失败（HTTP ') + res.status + '）';
      const error = new Error(message);
      error.status = res.status;
      throw error;
    }
    return data;
  }

  /* ------------------------------------------------------------ 轻提示与弹窗 */
  function toast(type, title, text) {
    const host = $('#toasts');
    if (!host) return;
    const iconName = type === 'success' ? 'check' : type === 'error' ? 'x' : type === 'warn' ? 'alert' : 'info';
    const node = document.createElement('div');
    node.className = 'toast ' + type;
    node.innerHTML = '<div class="toast-ico">' + icon(iconName) + '</div><div class="toast-body"><div class="toast-title">' + esc(title) + '</div>' + (text ? '<div class="toast-text">' + esc(text) + '</div>' : '') + '</div>';
    host.appendChild(node);
    while (host.children.length > 3) host.removeChild(host.firstElementChild);
    window.setTimeout(() => {
      node.classList.add('out');
      window.setTimeout(() => { if (node.parentNode) node.parentNode.removeChild(node); }, 240);
    }, 4600);
  }

  let workTicker = null;
  let workStepTimers = [];
  let workSeq = 0;

  function stopWorkTicker() {
    if (workTicker) {
      window.clearInterval(workTicker);
      workTicker = null;
    }
  }

  function stopWorkTimers() {
    stopWorkTicker();
    if (workStepTimers.length) {
      workStepTimers.forEach((timer) => window.clearTimeout(timer));
      workStepTimers = [];
    }
  }

  function startWorkTicker() {
    if (workTicker) return;
    workTicker = window.setInterval(() => {
      const ov = ui.overlay;
      if (!ov || ov.type !== 'loading') { stopWorkTicker(); return; }
      if (isRenderingPaused()) return;
      const el = document.getElementById('workElapsed');
      if (el && ov.startedAt) {
        const seconds = Math.max(0, Math.floor((Date.now() - ov.startedAt) / 1000));
        el.textContent = T('已等待 {0} 秒').replace('{0}', String(seconds));
      }
    }, 500);
  }

  // 显示一个带步骤和动画的操作进度窗口。所有会等待后台的操作都走这里，
  /// 避免用户点击后面对没有任何反馈的 2～5 秒空白。
  function showWork(title, steps, desc, options) {
    const opts = options || {};
    const list = Array.isArray(steps) ? steps.slice() : [];
    const startedAt = Date.now();
    const token = ++workSeq;
    ui.overlay = {
      type: 'loading',
      icon: opts.icon || 'shield',
      title: title || '',
      desc: desc || '',
      steps: list,
      stepIndex: 0,
      startedAt: startedAt,
      waitText: opts.waitText || '后台正在处理，请不要关闭窗口',
      emergency: opts.emergency !== false,
      _workToken: token,
    };
    stopWorkTimers();
    // 后端接口是一次性返回的；按常见耗时平滑推进步骤高亮，避免窗口看起来停住。
    // 步骤文字只描述该操作确实会做的阶段，不使用夸张的假进度百分比。
    if (list.length > 1 && opts.autoStep !== false) {
      const every = typeof opts.stepEvery === 'number' ? opts.stepEvery : 900;
      for (let i = 1; i < list.length; i++) {
        const idx = i;
        workStepTimers.push(window.setTimeout(() => {
          const ov = ui.overlay;
          if (!ov || ov.type !== 'loading' || ov.startedAt !== startedAt) return;
          if (idx > (ov.stepIndex || 0)) {
            ov.stepIndex = idx;
            if (!isRenderingPaused()) renderOverlay();
          }
        }, every * i));
      }
    }
    renderOverlay();
    return token;
  }

  function updateWork(patch, token) {
    const ov = ui.overlay;
    if (!ov || ov.type !== 'loading') return;
    if (token !== undefined && ov._workToken !== token) return;
    const p = patch || {};
    if (p.title) ov.title = p.title;
    if (p.desc !== undefined) ov.desc = p.desc;
    if (Array.isArray(p.steps)) ov.steps = p.steps;
    if (typeof p.stepIndex === 'number') ov.stepIndex = p.stepIndex;
    if (p.waitText !== undefined) ov.waitText = p.waitText;
    renderOverlay();
  }

  function hideWork(token) {
    const ov = ui.overlay;
    if (token !== undefined && (!ov || ov._workToken !== token)) return;
    stopWorkTimers();
    if (ui.overlay && ui.overlay.type === 'loading') {
      ui.overlay = null;
      renderOverlay();
    }
  }

  function renderOverlay() {
    syncBusyVisual();
    const el = $('#overlay');
    if (!el) return;
    const ov = ui.overlay;
    if (!ov) {
      stopWorkTimers();
      el.classList.remove('show');
      el.setAttribute('aria-hidden', 'true');
      el.innerHTML = '';
      return;
    }
    let html = '';
    if (ov.type === 'loading') {
      startWorkTicker();
      const steps = Array.isArray(ov.steps) ? ov.steps : [];
      const active = steps.length ? Math.min(Math.max(ov.stepIndex || 0, 0), steps.length - 1) : 0;
      const stepsHtml = steps.length
        ? '<div class="work-steps">' + steps.map((step, i) => {
            const cls = i < active ? 'done' : (i === active ? 'active' : 'pending');
            const marker = i < active ? icon('check') : (i === active ? '<span class="work-step-dot"></span>' : '<span>' + (i + 1) + '</span>');
            return '<div class="work-step ' + cls + '">' +
              '<span class="work-step-mark">' + marker + '</span>' +
              '<span class="work-step-text">' + esc(step) + '</span>' +
            '</div>';
          }).join('') + '</div>'
        : '';
      const seconds = ov.startedAt ? Math.max(0, Math.floor((Date.now() - ov.startedAt) / 1000)) : 0;
      const elapsedText = T('已等待 {0} 秒').replace('{0}', String(seconds));
      const resetHint = ov.emergency !== false
        ? '<button class="work-reset-btn" type="button" data-action="overlay-emergency-reset">' + icon('restore') + esc('网络一直不通？立刻改回自动 DNS') + '</button>'
        : '';
      html = '<div class="modal modal-work" role="dialog" aria-modal="true" aria-busy="true" aria-live="polite">' +
        '<div class="work-anim" aria-hidden="true">' +
          '<span class="work-orbit"></span><span class="work-orbit work-orbit-2"></span>' +
          '<span class="work-core">' + icon(ov.icon || 'shield') + '</span>' +
        '</div>' +
        '<h3 class="modal-title">' + esc(ov.title) + '</h3>' +
        '<p class="modal-desc">' + esc(ov.desc || '') + '</p>' +
        stepsHtml +
        '<div class="work-progress" aria-hidden="true"><span></span></div>' +
        '<div class="work-foot"><span id="workElapsed">' + esc(elapsedText) + '</span><span>' + esc(ov.waitText || '后台正在处理，请不要关闭窗口') + '</span></div>' +
        resetHint +
        '</div>';
    } else if (ov.type === 'error') {
      stopWorkTimers();
      const details = Array.isArray(ov.details) && ov.details.length
        ? '<pre class="modal-details">' + esc(ov.details.join('\n')) + '</pre>' : '';
      const actions = (ov.retry ? T('<button class="btn btn-primary" type="button" data-action="boot-retry">重试</button>') : '') +
        T('<button class="btn btn-ghost" type="button" data-action="overlay-close">知道了</button>');
      html = '<div class="modal" role="dialog" aria-modal="true">' +
        '<div class="modal-ico error">' + icon('alert') + '</div>' +
        '<h3 class="modal-title">' + esc(ov.title) + '</h3>' +
        '<p class="modal-desc">' + esc(ov.desc || '') + '</p>' + details +
        '<div class="modal-actions">' + actions + '</div>' +
        '</div>';
    } else if (ov.type === 'notice') {
      html = '<div class="modal" role="dialog" aria-modal="true">' +
        '<div class="modal-ico ' + (ov.danger ? 'warn' : '') + '">' + icon(ov.icon || 'alert') + '</div>' +
        '<h3 class="modal-title">' + esc(ov.title) + '</h3>' +
        '<p class="modal-desc">' + esc(ov.desc || '') + '</p>' +
        '<div class="modal-actions">' +
        '<button class="btn btn-primary" type="button" data-action="overlay-close">' + esc(ov.confirmLabel || T('知道了')) + '</button>' +
        '</div></div>';
    } else if (ov.type === 'confirm') {
      html = '<div class="modal" role="dialog" aria-modal="true">' +
        '<div class="modal-ico ' + (ov.danger ? 'warn' : '') + '">' + icon(ov.icon || 'restore') + '</div>' +
        '<h3 class="modal-title">' + esc(ov.title) + '</h3>' +
        '<p class="modal-desc">' + esc(ov.desc || '') + '</p>' +
        '<div class="modal-actions">' +
        '<button class="btn btn-ghost" type="button" data-action="overlay-close">' + esc(ov.cancelLabel || T('取消')) + '</button>' +
        '<button class="btn ' + (ov.danger ? 'btn-danger' : 'btn-primary') + '" type="button" data-action="overlay-confirm">' + esc(ov.confirmLabel || T('确认')) + '</button>' +
        '</div></div>';
    }
    el.innerHTML = html;
    el.classList.add('show');
    el.setAttribute('aria-hidden', 'false');
  }

  function showConfirm(options) {
    ui.overlay = Object.assign({ type: 'confirm' }, options);
    renderOverlay();
  }

  function closeOverlay() {
    if (ui.overlay && ui.overlay.type === 'loading') return;
    ui.overlay = null;
    renderOverlay();
  }

  /* ------------------------------------------------------------ 顶部与侧栏 */
  function renderSidebar() {
    const st = S.status || {};
    const active = seededProvider();
    let dot = '';
    let title = T('没有开启加密 DNS');
    let text = st.active_dns_v4 && st.active_dns_v4.length
      ? T('当前 DNS 是 ') + st.active_dns_v4.join(' / ') + T('，查询内容是明文')
      : T('在下面选一个服务商，点“启用”就行');
    const lp = S.local_proxy || {};
    if (isLocalMode()) {
      if (captiveFallbackActive()) {
        dot = 'warn';
        title = captiveFallbackLabel();
        text = captiveFallbackText();
      } else {
        title = T('本地 DNS 转发');
        if (lp.running && st.leak_protected && !st.protection_failed) {
        dot = 'on';
        text = T('查询先交给本机程序，再发给 ') + (lp.upstream_name || (active ? T(active.name) : T('未知'))) + (isTransparentProxy(S.proxy) ? T('（经透明代理）') : (S.proxy && S.proxy.enabled ? T('（经过本地代理）') : T('（直接连接）')));
      } else if (lp.running) {
        dot = 'warn';
        title = T('保护失效');
        text = st.protection_reason || (isTransparentProxy(S.proxy) ? T('代理路径未验证，已停止直接连接境外 DNS') : T('本地转发在运行，但上游或代理连接异常；查询会失败，不会改用明文 DNS'));
      } else {
        dot = 'warn';
        title = T('保护失效');
        text = T('本地 DNS 转发没有运行。系统 DNS 可能仍指向 127.0.0.1，域名查询会失败，不会改用明文 DNS。请到「代理与诊断」重新开启，或恢复自动 DNS。');
      }
      }
    } else if (active && st.leak_protected && !st.protection_failed) {
      dot = 'on';
      title = T('加密 DNS 已开启');
      text = T(active.name) + T(' · 系统查询已经走加密连接');
    } else if (active && st.protection_failed) {
      dot = 'warn';
      title = T('保护失效');
      text = st.protection_reason || T('加密 DNS 设置没有完全生效，请查看页面提示并重新应用');
    } else if (active && st.encrypted) {
      dot = 'warn';
      title = T('保护失效');
      text = T(active.name) + T(' · 还有几项设置没有生效，请查看页面提示');
    } else if (active) {
      dot = 'warn';
      title = T('加密 DNS 没有生效');
      text = T('系统 DNS 已改成 ') + T(active.name) + T('，但加密设置没成功，请重新启用一次');
    }
    const rep = S.leak_report;
    if (rep && !rep.stale && rep.verdict !== 'protected' && active && (st.encrypted || isLocalMode()) && !captiveFallbackActive()) {
      dot = 'warn';
      title = isLocalMode() ? T('本地 DNS 转发') : T('加密 DNS 已开启');
      text = (rep.verdict === 'leaking' ? T('泄露检测发现了问题，') : rep.verdict === 'unknown' ? T('泄露检测有未知项，不能判定安全，') : T('泄露检测有几点提醒，')) + T('点“泄露检测”查看详情');
    }
    $('#sideStatus').innerHTML = '<div class="side-status-head"><span class="status-dot ' + dot + '"></span><span>' + esc(title) + '</span></div>' +
      '<div class="side-status-text">' + esc(text) + '</div>';
    const foot = document.querySelector('.side-foot');
    const ver = (S.meta && S.meta.version) ? S.meta.version : '1.4.1';
    if (foot) {
      const u = S.update || {};
      const info = updateStatusInfo(u);
      foot.innerHTML =
        '<div class="side-version">' + (S.meta && S.meta.simulated ? ('v' + esc(ver) + T(' · 演示模式')) : ('v' + esc(ver) + ' · ' + (isLocalMode() ? T('本地 DNS 转发') : T('系统级 DoH')))) + '</div>' +
        '<button class="side-update-btn" type="button" data-action="update-check"' + ((ui.updateChecking || ui.busy) ? ' disabled' : '') + '>' +
          icon('refresh', (ui.updateChecking || u.stage === 'checking') ? 'spin' : '') +
          '<span>' + esc(ui.updateChecking ? T('正在检查更新…') : T('检查更新')) + '</span>' +
        '</button>' +
        (info.side ? '<div class="side-update-hint ' + esc(info.cls) + '">' + esc(info.side) + '</div>' : '');
    }
  }

  function updateStatusInfo(u) {
    const stage = String((u && u.stage) || 'idle');
    const latest = (u && u.latest) ? String(u.latest) : '';
    if (stage === 'checking') {
      return { cls: 'info', side: T('正在检查更新…'), label: T('正在检查更新'), pill: 'info' };
    }
    if (stage === 'available' && latest) {
      const text = (u && u.downloadable === false) ? (T('发现新版本 ') + 'v' + latest) : (T('发现新版本 ') + 'v' + latest);
      return { cls: 'warn', side: text, label: text, pill: 'warn' };
    }
    if (stage === 'downloading') {
      return { cls: 'info', side: T('正在下载新版本'), label: T('正在下载新版本'), pill: 'info' };
    }
    if (stage === 'ready' && latest) {
      return { cls: 'ok', side: T('更新已就绪，重启后生效'), label: T('更新已就绪，重启后生效'), pill: 'good' };
    }
    if (stage === 'up_to_date') {
      return { cls: 'ok', side: T('已是最新版本'), label: T('已是最新版本'), pill: 'good' };
    }
    if (stage === 'local_newer') {
      const text = T('本地版本较新') + (latest ? T('（GitHub 最新 v') + latest + T('）') : '');
      return { cls: 'info', side: text, label: text, pill: 'info' };
    }
    if (stage === 'error') {
      return { cls: 'warn', side: T('检查更新失败'), label: T('检查更新失败'), pill: 'warn' };
    }
    return { cls: '', side: '', label: T('检查更新'), pill: 'info' };
  }

  function updateTopbarUpdateButton() {
    const btn = $('#updateBtn');
    if (!btn) return;
    const u = (S && S.update) || {};
    const checking = !!ui.updateChecking || u.stage === 'checking';
    btn.disabled = checking || !!ui.busy;
    btn.classList.toggle('is-spinning', checking);
    const dot = $('#updateDot');
    if (dot) dot.hidden = !(u.stage === 'available' || u.stage === 'ready' || u.stage === 'local_newer' || u.stage === 'error');
  }

  function renderBanners() {
    const items = [];
    const caps = S.capabilities || {};
    if (S.startup_notice || (S.status && S.status.startup_notice)) {
      const notice = S.startup_notice || S.status.startup_notice;
      const isFail = /失败/.test(notice);
      items.push('<div class="alert ' + (isFail ? 'error' : 'warn') + '">' + icon('alert') + '<div><strong>' + T('上次异常退出：') + '</strong>' + esc(notice) + '</div></div>');
    }
    if (S.meta && S.meta.live_error) {
      items.push('<div class="alert error">' + icon('alert') + T('<div><strong>读取系统设置失败：</strong>') + esc(S.meta.live_error) + '</div></div>');
    }
    if (!caps.supported) {
      items.push('<div class="alert warn">' + icon('alert') + T('<div><strong>这个 Windows 版本不支持系统级 DoH：</strong>') + esc((caps.reason || T('需要 Windows 11（Build 22000 及以上）')) + T('。你仍然可以测速和查看各个服务商，但不能直接改系统 DNS。')) + '</div></div>');
    }
    if (!caps.is_admin) {
      items.push('<div class="alert warn">' + icon('alert') + T('<div><strong>当前不是管理员权限：</strong>修改系统 DNS 需要管理员权限。请关掉程序，右键选择“以管理员身份运行”再打开。</div></div>'));
    }
    const lp = S.local_proxy || {};
    if (lp.error) {
      items.push('<div class="alert error">' + icon('alert') + T('<div><strong>本地 DNS 转发启动失败：</strong>') + esc(lp.error) + T('。系统 DNS 可能还指着 127.0.0.1，这时会打不开网页。请到「代理与诊断」重新开启，或者点「恢复自动 DNS」/「重置为 Windows 自动 (DHCP)」。</div></div>'));
    }
    const rep = S.leak_report;
    if (rep && !rep.stale && rep.verdict !== 'protected') {
      const severe = rep.verdict === 'leaking';
      const unknownVerdict = rep.verdict === 'unknown';
      const cls = severe && S.managed ? 'error' : 'warn';
      const prefix = severe
        ? (S.managed ? T('加密 DNS 还在，但仍有查询可能从别的通道出去，') : T('现在没有开启加密 DNS，'))
        : (unknownVerdict ? T('还有检测项无法验证，不能判定为安全，') : T('有几项设置需要处理，'));
      items.push('<div class="alert ' + cls + '">' + icon(severe ? 'alert' : 'info') + '<div><strong>' + esc(rep.title) + '</strong>　' +
        prefix +
        T('<button class="link-btn" type="button" data-action="nav" data-page="leak">查看检测详情</button></div></div>'));
    }
    $('#bannerArea').innerHTML = items.join('');
  }

  function renderChrome() {
    if (!S) return;
    const st = S.status || {};
    const net = st.network || {};
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.page === (['speed','proxy'].includes(ui.page) ? 'dns' : ui.page));
    });
    PAGE_KEYS.forEach((key) => {
      const section = document.getElementById('page-' + key);
      if (section) section.hidden = ui.page !== key;
    });
    const meta = PAGE_META[ui.page] || PAGE_META.home;
    $('#pageTitle').textContent = T(meta.title);
    $('#pageSubtitle').textContent = T(meta.sub);

    const chip = $('#netChip');
    if (['login','portal'].includes(S.connectivity)) {
      chip.innerHTML = icon('wifi') + '<span>' + esc(net.name || 'Wi-Fi') + '</span>';
    } else if (net.connected) {
      chip.innerHTML = icon('wifi') + '<span>' + esc(net.name || T('活动网卡')) + '</span><code>' + esc(net.ipv4 || T('未获取 IPv4')) + '</code>';
    } else {
      chip.innerHTML = icon('wifi') + T('<span>未检测到网络连接</span>');
    }
    const testBtn = $('#testBtn');
    testBtn.disabled = !!ui.busy;
    testBtn.innerHTML = ui.busy === 'test'
      ? icon('refresh', 'spin') + T('<span id="testBtnText">测速中…</span>')
      : icon('bolt') + T('<span id="testBtnText">测速</span>');
    const refreshBtn = $('#refreshBtn');
    refreshBtn.classList.toggle('is-spinning', !!ui.refreshing);
    refreshBtn.disabled = !!ui.refreshing;
    const quitBtn = $('#quitBtn');
    if (quitBtn) quitBtn.disabled = !!ui.busy;
    renderSidebar();
    const side = document.querySelector('.side-status');
    if (side) side.hidden = ['login','portal','limited','offline','backup'].includes(S.connectivity) || !!S.status?.emergency_upstream_active;
    updateTopbarUpdateButton();
    renderBanners();
  }

  /* ------------------------------------------------------------ DNS 选择页 */
  function latencyBadge(p, bestId) {
    const r = S.results ? S.results[p.id] : null;
    if (!r) return '<span class="latency idle">' + icon('clock') + T('未测速</span>');
    if (r.ok) {
      if (p.id === bestId) return '<span class="latency best">' + icon('bolt') + Math.round(r.latency_ms) + ' ms</span>';
      return '<span class="latency ok">' + icon('bolt') + Math.round(r.latency_ms) + ' ms</span>';
    }
    const label = failLabel(r);
    return '<span class="latency fail" title="' + esc(failDetail(r)) + '">' + icon('alert') + label + '</span>';
  }

  function providerCard(p, bestId) {
    const st = S.status || {};
    const active = st.active_provider === p.id;
    const isBest = bestId === p.id;
    const traits = p.tags.slice(0, 2).map((t) => '# ' + T(t)).join('  ');
    const ipv6Title = p.servers_v6 && p.servers_v6.length ? 'IPv6 DNS：' + p.servers_v6.join(' / ') : '';
    const needLocal = p.region === 'intl' && regionKnownCn();
    const button = active
      ? '<button class="card-btn active" type="button" disabled>' + icon('check') + T('已启用</button>')
      : '<button class="card-btn enable" type="button" data-action="apply" data-id="' + p.id + '"' + (ui.busy ? ' disabled' : '') + ' title="' + (needLocal ? T('你现在在中国大陆，境外的加密 DNS 连不上，需要先开本地 DNS 转发') : '') + '">' + (needLocal ? T('要开本地代理') : T('启用')) + '</button>';
    return '<article class="provider-card brand-' + p.id + (active ? ' is-active' : '') + (isBest ? ' is-fastest' : '') + '" data-provider="' + p.id + '">' +
      '<div class="pc-head">' +
        '<div class="pc-id"><span class="provider-logo" title="' + esc(T(p.name)) + '">' + icon('globe') + '</span>' +
          '<div class="pc-name-wrap"><div class="pc-name">' + esc(T(p.name)) + '<span class="pc-org">' + esc(p.org) + '</span></div>' +
          '<div class="pc-summary" title="' + esc(p.description) + '">' + esc(p.summary) + '</div></div>' +
        '</div>' +
        '<div class="pc-tags">' + (isBest ? '<span class="badge fast">' + icon('bolt') + T('最快</span>') : '') +
          '<span class="badge region-' + p.region + '">' + esc(p.region_label) + '</span></div>' +
      '</div>' +
      '<div class="pc-meta">' +
        '<div class="ip-row"><span class="meta-label">DNS</span>' + p.servers_v4.map((ip) => '<span class="ip-chip">' + esc(ip) + '</span>').join('') +
          (ipv6Title ? '<span class="ip-chip more" title="' + esc(ipv6Title) + '">+ IPv6</span>' : '') + '</div>' +
        '<div class="doh-row"><span class="doh-tag">DoH</span><span class="doh-url" title="' + esc(p.doh_url) + '">' + esc(p.doh_display) + '</span></div>' +
      '</div>' +
      '<div class="pc-foot"><div class="pc-traits">' + latencyBadge(p, bestId) + '<span class="pc-trait">' + esc(traits) + '</span></div>' + button + '</div>' +
      '</article>';
  }

  /* 首页应急恢复 & 公共 Wi-Fi 登录提示卡片 */
  function emergencyCard() {
    return '<section class="emergency-card">' +
      '<div class="emergency-head">' +
        '<div class="emergency-title">' + icon('wifi') + T('<span>上不了网时 &amp; 公共 Wi-Fi 登录提示</span></div>') +
        '<div class="emergency-actions">' +
          '<button class="btn btn-danger-ghost btn-sm" type="button" data-action="restore"' + (!S.managed ? ' disabled' : '') + '>' + icon('restore') + T('恢复自动 DNS</button>') +
          '<button class="btn btn-ghost btn-sm" type="button" data-action="reset">' + icon('ban') + T('改回自动获取（DHCP）</button>') +
        '</div>' +
      '</div>' +
      '<div class="emergency-grid">' +
        '<div class="emergency-col">' +
          '<h4>' + icon('alert') + T('酒店、机场、校园网这类要网页登录的 Wi-Fi</h4>') +
          T('<p>这类 Wi-Fi 往往要先打开一个登录页面，而登录页需要靠 DNS 和网页跳转才能弹出来。如果打不开登录页，先点上面的「恢复自动 DNS」或「改回自动获取（DHCP）」，等登录完、确认能上网了，再回来重新开加密 DNS。</p>') +
        '</div>' +
        '<div class="emergency-col">' +
          '<h4>' + icon('info') + T('程序被删了或打不开，怎么手动改回来</h4>') +
          T('<p>打开「设置 → 网络和 Internet → 当前的网络 → DNS 服务器分配」，把 IPv4 和 IPv6 都改成“自动 (DHCP)”。也可以在管理员终端里执行：</p>') +
          '<code class="emergency-code">netsh interface ipv4 set dnsservers name="WLAN" source=dhcp</code>' +
          '<code class="emergency-code">netsh interface ipv6 set dnsservers name="WLAN" source=dhcp</code>' +
          T('<p class="emergency-note">把 <code>WLAN</code> 换成你实际用的网卡名（插网线一般是“以太网”）。</p>') +
        '</div>' +
      '</div>' +
    '</section>';
  }

  function autostartCard() {
    const a = S.autostart;
    if (!a || typeof a !== 'object') return '';
    const supported = a.supported !== false;
    const enabled = !!a.enabled;
    const busy = ui.busy === 'autostart';
    let desc;
    if (!supported) {
      desc = T('这台电脑现在设不了开机启动：') + (a.error || a.detail || T('系统不支持')) + '。';
    } else if (enabled) {
      desc = T('每次登录 Windows，DNS Shield 会在右下角托盘里自己启动，不弹窗口。之前开着的本地 DNS 转发也会跟着恢复。不想让它自己启动，点右边关掉就行。');
    } else {
      desc = T('现在是关着的，每次开机要自己手动打开。打开以后，每次登录 Windows 会在右下角托盘里自动启动，不弹窗口；之前开着的本地 DNS 转发也会跟着恢复。');
    }
    const extra = [];
    if (supported) extra.push(T('用的是 Windows 自带的计划任务，开机启动时不会弹“是否允许”的管理员确认框；Windows 10 和 Windows 11 都能用。'));
    if (supported && enabled && a.exe_matches === false) extra.push(T('不过登记的路径和现在运行的程序位置不一样（可能你挪过文件夹）。先关掉再打开一次，就会改成现在的位置。'));
    const pill = !supported
      ? T('<span class="pill">不可用</span>')
      : (enabled ? '<span class="pill good">' + icon('check') + T('已开启</span>') : T('<span class="pill">未开启</span>'));
    const btnLabel = busy ? T('处理中…') : (enabled ? T('关闭开机启动') : T('打开开机启动'));
    return '<section class="emergency-card autostart-card">' +
      '<div class="emergency-head">' +
        '<div class="emergency-title">' + icon('power') + T('<span>开机启动</span>') + pill + '</div>' +
        '<div class="emergency-actions">' +
          '<button class="btn ' + (enabled ? 'btn-ghost' : 'btn-primary') + ' btn-sm" type="button" data-action="autostart-toggle"' + ((!supported || ui.busy) ? ' disabled' : '') + '>' + icon(enabled ? 'ban' : 'check') + esc(btnLabel) + '</button>' +
        '</div>' +
      '</div>' +
      '<p class="autostart-desc">' + esc(desc) + '</p>' +
      (extra.length ? '<p class="autostart-note">' + esc(extra.join(' ')) + '</p>' : '') +
    '</section>';
  }

  async function toggleAutostart() {
    if (ui.busy || !S) return;
    const a = S.autostart || {};
    if (a.supported === false) return;
    const want = !a.enabled;
    const seq = ui.seq || 0;
    ui.busy = 'autostart';
    const workToken = showWork(
      want ? '正在打开开机启动' : '正在关闭开机启动',
      ['检查当前开机启动任务', want ? '写入当前程序路径' : '删除开机启动任务', '确认计划任务状态'],
      want ? '打开后每次登录 Windows 会在右下角托盘自动启动，不弹窗口。' : '关闭后下次登录 Windows 不会再自动启动。',
      { icon: 'power' }
    );
    render();
    try {
      const res = await api('/api/autostart', { method: 'POST', body: { enabled: want } });
      if (seq !== (ui.seq || 0)) return;
      if (res && res.autostart) S.autostart = res.autostart;
      if (res && res.ok === false) {
        hideWork(workToken);
        render();
        toast('error', want ? T('开机启动没打开') : T('开机启动没关掉'), res.error || T('Windows 没有给出原因'));
      } else {
        hideWork(workToken);
        render();
        toast('success', want ? T('已打开开机启动') : T('已关闭开机启动'), want ? T('下次登录 Windows 会在托盘自动启动，不弹窗') : T('下次登录 Windows 不会再自动启动'));
      }
    } catch (err) {
      if (seq !== (ui.seq || 0)) return;
      hideWork(workToken);
      render();
      toast('error', T('操作失败'), err.message);
    } finally {
      if (seq === (ui.seq || 0)) {
        ui.busy = null;
        render();
      }
    }
  }

  async function toggleWebrtcGuard() {
    const wg = S?.webrtc_guard || {};
    if (ui.busy || !S) return;
    if (wg.supported === false) return;
    const want = !wg.enabled;
    const seq = ui.seq || 0;
    ui.busy = 'webrtc_guard';
    const workToken = showWork(
      want ? '正在开启 WebRTC 防泄露' : '正在关闭 WebRTC 防泄露',
      [want ? '写入浏览器防泄露策略' : '恢复浏览器原来的策略', '确认设置结果'],
      want ? '重启 Chrome、Edge 或 Brave 后生效。' : '已恢复原来的浏览器策略。',
      { icon: 'shield' }
    );
    render();
    try {
      const res = await api('/api/webrtc_guard', { method: 'POST', body: { enabled: want } });
      if (seq !== (ui.seq || 0)) return;
      if (res && res.webrtc_guard) S.webrtc_guard = res.webrtc_guard;
      hideWork(workToken);
      render();
      if (res && res.ok === false) {
        toast('error', T('WebRTC 防泄露设置失败'), res.error || T('Windows 没有给出原因'));
      } else {
        toast('success', want ? T('已开启 WebRTC 防泄露') : T('已关闭 WebRTC 防泄露'), want ? T('重启 Chrome、Edge 或 Brave 后生效。') : T('已恢复原来的浏览器策略。'));
      }
    } catch (err) {
      if (seq !== (ui.seq || 0)) return;
      hideWork(workToken);
      render();
      toast('error', T('操作失败'), err.message);
    } finally {
      if (seq === (ui.seq || 0)) {
        ui.busy = null;
        render();
      }
    }
  }

  function compactProviderOptions(selected, cnOnly) {
    return (S.providers || [])
      .filter((p) => cnOnly ? p.region === 'cn' : p.region === 'intl')
      .map((p) => '<option value="' + p.id + '"' + (selected === p.id ? ' selected' : '') + '>' + esc(T(p.name)) + '</option>')
      .join('');
  }

  function singleProviderOptions(selected) {
    return (S.providers || [])
      .map((p) => '<option value="' + p.id + '"' + (selected === p.id ? ' selected' : '') + '>' + esc(T(p.name)) + '</option>')
      .join('');
  }

  function homeSingleProviderId() {
    const ps = (S && S.providers) || [];
    const has = (id) => !!(id && ps.some((p) => p.id === id));
    if (has(ui.homeSingleProvider)) return ui.homeSingleProvider;
    const lp = (S && S.local_proxy) || {};
    const st = (S && S.status) || {};
    const candidates = ['alidns', 'dnspod', lp.domestic_provider_id, st.active_provider];
    return candidates.find(has) || ((ps[0] && ps[0].id) || 'alidns');
  }

  function homeApplySingle() {
    if (ui.busy || !S) return;
    const pid = homeSingleProviderId();
    const prov = providerById(pid);
    if (!prov) {
      toast('warn', T('先选一个 DNS 服务商'), T('单点模式需要选择一个加密 DNS 服务商'));
      return;
    }
    const st = S.status || {};
    if (!isLocalMode() && st.active_provider === pid && protectionOn()) {
      render();
      return;
    }
    if (prov.region === 'cn') {
      applyProvider(pid, { auto: true });
      return;
    }
    if (!proxyUsable(S.proxy || {})) {
      if (S.managed) ui.appliedRoute = '';
      ui.overlay = {
        type: 'confirm',
        icon: 'route',
        title: T('单点模式使用境外 DNS 需要先配置代理'),
        desc: T('请先到「代理与诊断」配置本地代理或透明代理；也可以先选 AliDNS、DNSPod 等国内 DNS。'),
        confirmLabel: T('去代理与诊断'),
        cancelLabel: T('取消'),
        onConfirm: () => { closeOverlay(); setPage('proxy'); },
      };
      render();
      return;
    }
    ui.lpMode = 'single';
    ui.lpProvider = pid;
    lpApply();
  }

  function chooseHomeMode(mode) {
    if (ui.busy || !S || !['single', 'split'].includes(mode)) return;
    if (mode === 'split' && !proxyUsable(S.proxy)) {
      showConfirm({
        title: T('智能分流需要先配置代理'),
        desc: T('请先到「代理与诊断」配置本地代理或透明代理，再使用智能分流。'),
        confirmLabel: T('去代理与诊断'), cancelLabel: T('取消'), icon: 'route',
        onConfirm: () => { closeOverlay(); setPage('proxy'); },
      });
      return;
    }
    const same = mode === ui.homeMode;
    ui.homeMode = ui.lpMode = mode;
    if (same || !(S.managed || protectionOn() || S.local_proxy?.running)) {
      render();
      return;
    }
    if (mode === 'single') homeApplySingle();
    else lpApply();
  }

  function homeModeBar(link) {
    const disabled = ui.busy || ['portal','login','offline','limited'].includes(link) ? ' disabled' : '';
    const button = (mode, label, glyph) =>
      '<button type="button" data-action="choose-mode" data-mode="' + mode +
      '" aria-pressed="' + (ui.homeMode === mode) + '"' + disabled + '>' +
      icon(glyph) + esc(T(label)) + '</button>';
    return '<div class="home-mode-bar"><div class="mode-options" role="group" aria-label="' +
      esc(T('DNS 模式')) + '">' + button('single','单 DoH','lock') + button('split','智能分流','route') +
      '</div>' + (ui.homeMode === 'single'
        ? '<select class="input input-sm" aria-label="' + esc(T('单 DoH 服务商')) +
          '" data-home-single' + disabled + '>' + singleProviderOptions(homeSingleProviderId()) + '</select>'
        : '<button type="button" class="link-btn" data-action="nav" data-page="dns">' +
          esc(T('分流设置')) + ' →</button>') + '</div>';
  }

  function webRtcControl() {
    const wg = S.webrtc_guard || {};
    const wgEnabled = !!wg.enabled;
    const wgSupported = wg.supported !== false;
    const webrtcRow = '<div class="home-webrtc-row">' +
      '<div class="home-webrtc-copy">' +
        '<span class="home-webrtc-title">' + icon('shield') + T('浏览器 WebRTC 防泄露') + '</span>' +
        '<small>' + T('对 Chrome、Edge、Brave 生效，重启浏览器后生效') + '</small>' +
      '</div>' +
      '<button class="home-webrtc-switch' + (wgEnabled ? ' on' : '') + '" type="button" data-action="webrtc-guard-toggle" aria-pressed="' + (wgEnabled ? 'true' : 'false') + '"' + ((!wgSupported || ui.busy) ? ' disabled' : '') + ' title="' + esc(T(wgEnabled ? '关闭浏览器 WebRTC 防泄露' : '开启浏览器 WebRTC 防泄露')) + '">' +
        '<span class="home-toggle-track"><span class="home-toggle-knob"></span></span>' +
      '</button>' +
    '</div>';
    return webrtcRow;
  }

  function routeControls() {
    seedProxyForm(false);
    const lp = S.local_proxy || {}, p = S.proxy || {};
    const proxyOk = proxyUsable(p), isTrans = isTransparentProxy(p), tp = transparentPathState();
    const localRunning = !!lp.running;
    const domId = ui.lpDomestic || lp.domestic_provider_id || 'alidns';
    const forId = ui.lpProvider || lp.foreign_provider_id || lp.upstream_provider_id || 'cloudflare';
    const homeSingleId = homeSingleProviderId();
    const splitView = ui.lpMode !== 'single';
    const lpUnknown = normUnknownPolicy(ui.lpUnknownPolicy || lp.unknown_policy);
    const proxyStateHtml = proxyOk
      ? (isTrans
        ? (tp.verified
          ? '<span class="home-proxy-state ok">' + icon('check') + T('透明代理 · 代理路径已验证') + '</span>'
          : '<span class="home-proxy-state warn">' + icon('alert') + T('透明代理 · 代理路径未验证') + '</span>')
        : ((proxyEgress() && proxyEgress().mode === 'local_proxy' && !proxyEgress().verified)
          ? '<span class="home-proxy-state warn">' + icon('alert') + T('本地代理 · 代理路径未验证') + '</span>'
          : '<span class="home-proxy-state ok">' + icon('check') + (T('代理已启用 · ') + esc(proxyDisplay(p))) + '</span>'))
      : '<span class="home-proxy-state warn">' + icon('alert') + T('代理未配置：可填本地代理，或到「代理与诊断」选透明代理') + '</span>';
    const routeHint = '<div class="home-proxy-line home-route-hint">' + proxyStateHtml +
      '<span class="home-policy-hint">' + T('未知域名：') + esc(unknownPolicyLabel(lpUnknown)) + '</span>' +
      '<button class="link-btn home-link" type="button" data-action="nav" data-page="proxy">' + T('代理与诊断') + ' →</button>' +
    '</div>';
    const routeCard = '<section class="home-route-card' + (splitView ? '' : ' is-single') + '">' +
      '<div class="home-route-head">' +
        '<div class="home-route-title">' + icon('route') + '<span>' + T('DNS 选择') + '</span>' +
          '<span class="home-mode-pill ' + (splitView ? 'good' : '') + '">' + T(splitView ? '智能分流' : '单 DoH') + '</span>' +
        '</div>' +
        '<button class="home-mode-btn' + (splitView ? '' : ' is-on') + '" type="button" data-action="home-mode-toggle"' + (ui.busy ? ' disabled' : '') + '>' +
          icon(splitView ? 'ban' : 'route') + esc(splitView ? T('不使用智能分流') : T('使用智能分流')) +
        '</button>' +
      '</div>' +
      (splitView
        ? '<div class="home-dns-row">' +
            '<label class="home-dns-pick">' +
              '<span class="home-dns-tag cn">' + T('国内 DNS') + '</span>' +
              '<select class="input input-sm" data-home-domestic' + (ui.busy ? ' disabled' : '') + '>' + compactProviderOptions(domId, true) + '</select>' +
              '<small>' + T('国内域名直连') + '</small>' +
            '</label>' +
            '<span class="home-dns-arrow" aria-hidden="true">→</span>' +
            '<label class="home-dns-pick">' +
              '<span class="home-dns-tag intl">' + T('国际 DNS') + '</span>' +
              '<select class="input input-sm" data-home-foreign' + (ui.busy ? ' disabled' : '') + '>' + compactProviderOptions(forId, false) + '</select>' +
              '<small>' + T('国外域名经代理') + '</small>' +
            '</label>' +
          '</div>'
        : '<div class="home-dns-row single">' +
            '<label class="home-dns-pick full">' +
              '<span class="home-dns-tag">' + T('单点 DNS') + '</span>' +
              '<select class="input input-sm" data-home-single' + (ui.busy ? ' disabled' : '') + '>' + singleProviderOptions(homeSingleId) + '</select>' +
              '<small>' + T('不做分流，所有域名都交给这一个 DNS') + '</small>' +
            '</label>' +
          '</div>') +
      routeHint +
    '</section>';

    return routeCard;
  }

  function renderHomePage() {
    const el = $('#page-home');
    if (!el) return;
    seedProxyForm(false);
    const st = S.status || {};
    const active = seededProvider();
    const p = S.proxy || {};
    const lp = S.local_proxy || {};
    const local = isLocalMode();
    const localRunning = !!lp.running;
    const actualSplit = lp.mode === 'split';
    const proxyOk = proxyUsable(p);
    const protection = protectionOn() && S.connectivity !== 'login';
    const isTrans = isTransparentProxy(p);
    const tp = transparentPathState();
    const upstreamName = lp.upstream_name || (active ? T(active.name) : T('未知上游'));

    /* 顶部主状态：只保留一句结论 */
    let heroClass = 'idle';
    let heroIcon = 'shield';
    let heroTitle = T('加密 DNS 未开启');
    let heroDesc = T('打开右侧开关即可开启保护。');
    if (local) {
      heroIcon = 'lock';
      if (captiveFallbackActive()) {
        heroClass = 'warn';
        heroIcon = 'alert';
        heroTitle = captiveFallbackLabel();
        heroDesc = captiveFallbackText();
      } else if (localRunning && st.leak_protected && !st.protection_failed) {
        heroClass = 'ok';
        heroTitle = actualSplit ? T('智能分流已开启') : T('加密 DNS 已开启');
        heroDesc = actualSplit
          ? T('国内走 ') + (lp.domestic_name || T('国内上游')) + T('，国外走 ') + upstreamName
          : T('当前上游：') + upstreamName;
      } else if (localRunning) {
        heroClass = 'warn';
        heroIcon = 'alert';
        heroTitle = isTrans && !tp.verified ? T('代理路径未验证') : T('保护失效');
        heroDesc = isTrans && !tp.verified
          ? T('没有确认境外 DNS 流量经过 TUN，已停止直接连接境外 DNS。请检查透明代理 / TUN，或到「代理与诊断」查看。')
          : (st.protection_reason || T('本地转发在运行，但代理或加密上游连接异常；查询会返回 SERVFAIL，不会改用明文 DNS。'));
      } else {
        heroClass = 'warn';
        heroIcon = 'alert';
        heroTitle = T('保护失效');
        heroDesc = T('本地 DNS 转发没有运行。系统 DNS 可能仍指向 127.0.0.1，查询会失败，不会改用明文 DNS。请重新开启，或到「代理与诊断」点「恢复自动 DNS」。');
      }
    } else if (active && st.leak_protected && !st.protection_failed) {
      heroClass = 'ok';
      heroIcon = 'lock';
      heroTitle = T('加密 DNS 已开启');
      heroDesc = T('当前使用 ') + T(active.name);
    } else if (active && (st.protection_failed || st.encrypted)) {
      heroClass = 'warn';
      heroIcon = 'alert';
      heroTitle = T('保护失效');
      heroDesc = st.protection_reason || (T('当前使用 ') + T(active.name) + T('，但还有设置没有生效，请到「DNS 设置」重新应用。'));
    } else if (active) {
      heroClass = 'warn';
      heroIcon = 'alert';
      heroTitle = T('保护失效');
      heroDesc = T('请到「DNS 设置」重新应用。');
    }

    const link = S.connectivity || '';
    if (link === 'portal' || link === 'login') {
      heroClass = 'warn'; heroIcon = 'wifi';
      heroTitle = T('此 Wi-Fi 需要登录');
      heroDesc = T(link === 'login' ? '此连接已暂时停用加密 DNS，登录后会自动恢复。' : '请先完成网络验证。');
    } else if (link === 'offline' || (st.network && st.network.connected === false)) {
      heroClass = 'warn'; heroIcon = 'wifi';
      heroTitle = T('网络未连接'); heroDesc = T('请检查 Wi-Fi 或网线。');
    } else if (link === 'limited') {
      heroClass = 'warn'; heroIcon = 'wifi';
      heroTitle = T('暂时无法确认联网'); heroDesc = T('请检查网络，公共 Wi-Fi 可能需要登录。');
    } else if (st.emergency_upstream_active || link === 'backup') {
      heroClass = 'warn'; heroIcon = 'route';
      heroTitle = T('已切换到国内加密 DNS'); heroDesc = T('智能分流暂不可用，正在尝试恢复。');
    }

    const powerStateText = protectionStateLabel();
    const powerBox = '<div class="dns-power-box' + (protection ? ' is-on' : ' is-off') + '">' +
      T('<div class="dns-power-text"><span class="dns-power-label">加密 DNS 开关</span><span class="dns-power-state">') + esc(powerStateText) + '</span></div>' +
      '<button class="power-switch' + (protection ? ' on' : '') + '" type="button" data-action="home-power-toggle" aria-pressed="' + (protection ? 'true' : 'false') + '"' + (ui.busy ? ' disabled' : '') + ' title="' + esc(S.managed || protection ? T('恢复原设置') : T('开启') + ' · ' + T(ui.homeMode === 'split' ? '智能分流' : '单 DoH')) + '">' +
        '<span class="power-track"><span class="power-knob"></span></span><span>' + (protection ? T('已开启') : (S.managed ? T('恢复原设置') : T('开启'))) + '</span>' +
      '</button>' +
    '</div>';

    const domCount = localRunning ? (lp.domestic_queries || 0) : 0;
    const forCount = localRunning ? (lp.foreign_queries || 0) : 0;
    const okCount = localRunning ? (lp.success || 0) : 0;
    const statsHtml = '<div class="home-stats">' +
      '<div class="home-mini-stat"><span class="home-mini-label">' + icon('globe') + T('国内命中成功') + '</span><strong>' + esc(String(domCount)) + '</strong></div>' +
      '<div class="home-mini-stat"><span class="home-mini-label">' + icon('lock') + T('国外命中成功') + '</span><strong>' + esc(String(forCount)) + '</strong></div>' +
      '<div class="home-mini-stat"><span class="home-mini-label">' + icon('check') + T('累计成功') + '</span><strong>' + esc(String(okCount)) + '</strong></div>' +
    '</div>';

    /* 四个一眼能看懂的最终状态 */
    const dnsSimple = simpleDnsStatus();
    const proxySimple = simpleProxyStatus();
    const v6Simple = simpleIpv6Status();
    const leakSimple = simpleLeakStatus();
    const statusTile = (label, item, hint) =>
      '<div class="home-status-tile is-' + item.cls + '">' +
        '<div class="home-status-label">' + T(label) + '</div>' +
        '<div class="home-status-value"><span class="state-dot ' + item.cls + '"></span>' + esc(item.label) + '</div>' +
        (hint ? '<div class="home-status-hint">' + esc(hint) + '</div>' : '') +
      '</div>';
    const leakHint = (S.leak_report && !S.leak_report.stale)
      ? fmtTime(S.leak_report.checked_at)
      : T('还没检测');
    const statusGrid = '<div class="home-status-grid">' +
      statusTile('DNS 加密', dnsSimple, captiveFallbackActive() ? captiveFallbackLabel() : (protectionOn() ? T('当前查询已受保护') : (protectionConfigured() ? T('保护未完全生效') : T('打开上方开关即可开启')))) +
      statusTile('DNS 代理', proxySimple, proxySimple.state === 'off' ? T('没有走代理') : (proxySimple.state === 'verified' ? T('代理路径已确认') : (proxySimple.state === 'waiting' ? T('代理可用后会自动恢复') : T('无法确认代理路径')))) +
      statusTile('IPv6 DNS', v6Simple, v6Simple.cls === 'muted' ? T('系统未启用 IPv6') : (captiveFallbackActive() ? captiveFallbackLabel() : '')) +
      '<div class="home-status-tile is-' + leakSimple.cls + '">' +
        '<div class="home-status-label">' + T('DNS 泄露检测') + '</div>' +
        '<div class="home-status-value"><span class="state-dot ' + leakSimple.cls + '"></span>' + esc(leakSimple.label) + '</div>' +
        '<div class="home-status-actions"><span class="home-status-hint">' + esc(leakHint) + '</span>' +
          '<button class="link-btn home-leak-btn" type="button" data-action="leakcheck"' + (ui.busy ? ' disabled' : '') + '>' + T(S.leak_report ? '重新检测' : '开始检测') + '</button>' +
        '</div>' +
      '</div>' +
    '</div>';

    /* 高级信息默认折叠：普通用户不需要理解这些参数 */
    const activeP = seededProvider();
    let upstreamDetail = T('未启用');
    if (local && lp.mode === 'split') {
      upstreamDetail = T('国内：') + (lp.domestic_name || T('国内上游')) + T('；国外：') + (lp.foreign_name || lp.upstream_name || T('境外上游'));
    } else if (local) {
      upstreamDetail = lp.upstream_name || T('未知上游');
    } else if (activeP) {
      upstreamDetail = T(activeP.name) + '（' + (activeP.doh_display || activeP.doh_url || '') + '）';
    }
    const eg = proxyEgress() || {};
    let egressDetail = T('未启用');
    if ((local || lp.running || lp.enabled) && proxyUsable(p)) {
      egressDetail = T(eg.label || '代理路径未验证') +
        (eg.reason ? ' — ' + eg.reason : '') +
        (eg.checked_at ? ' · ' + T('检查时间：') + fmtTime(eg.checked_at) : '');
    } else if (local) {
      egressDetail = T(eg.label || '加密上游未验证') +
        (eg.reason ? ' — ' + eg.reason : '') +
        (eg.checked_at ? ' · ' + T('检查时间：') + fmtTime(eg.checked_at) : '');
    }
    const v4Dns = (st.active_dns_v4 || []).length ? st.active_dns_v4.join(' / ') : T('未设置');
    const v6Dns = (st.active_dns_v6 || []).length ? st.active_dns_v6.join(' / ') : T('未设置');
    let ipv6Detail = T('未启用 IPv6');
    if (st.v6_expected || st.v6_available) {
      const bits = [
        T('IPv6 DNS：') + v6Dns,
        T('本地监听：') + (st.v6_listen_ready ? T('已就绪') : T('未就绪')),
        T('保护状态：') + (v6Simple.label),
      ];
      if (st.v6_listen_error) bits.push(T('监听错误：') + st.v6_listen_error);
      ipv6Detail = bits.join('；');
    }
    const detailRow = (label, value) =>
      '<div class="advanced-row"><span class="advanced-key">' + T(label) + '</span><span class="advanced-val">' + esc(value) + '</span></div>';
    const advancedDetails = '<div class="advanced-body">' +
      '<div class="advanced-grid">' +
        detailRow('当前 DNS 上游', upstreamDetail) +
        detailRow('实际 DNS 解析器', actualResolverText()) +
        detailRow('DNS 查询路径', dnsRouteSummary()) +
        detailRow('当前代理出口验证状态', egressDetail) +
        detailRow('IPv4 检查结果', T('IPv4 DNS：') + v4Dns + (local ? T('（本地转发）') : '')) +
        detailRow('IPv6 检查结果', ipv6Detail) +
        detailRow('未受管理的网卡', unmanagedAdaptersText()) +
      '</div>' +
      '<div class="advanced-actions">' +
        T('<button class="btn btn-ghost btn-sm" type="button" data-action="nav" data-page="leak">查看完整泄露检测</button>') +
        T('<button class="btn btn-ghost btn-sm" type="button" data-action="nav" data-page="dns">手动选择 DNS 上游</button>') +
        T('<button class="btn btn-ghost btn-sm" type="button" data-action="nav" data-page="proxy">代理与诊断</button>') +
      '</div>' +
      statsHtml +
    '</div>';

    let html = '<div class="hero home-hero ' + heroClass + '">' +
      '<div class="hero-main">' +
        '<div class="hero-emblem">' + icon(heroIcon) + '</div>' +
        '<div class="hero-copy">' +
          '<span class="eyebrow">' + T('核心控制') + '</span>' +
          '<h2 class="hero-title">' + esc(heroTitle) + '</h2>' +
          '<p class="hero-desc">' + esc(heroDesc) + '</p>' +
        '</div>' +
      '</div>' +
      (['login','portal'].includes(link) ? '' : '<div class="hero-side">' + powerBox + '</div>') +
      homeModeBar(link) +
    '</div>';

    const login = ['portal','login','limited'].includes(link);
    if (!login && link !== 'offline' && link !== 'backup' && !st.emergency_upstream_active) {
      html += statusGrid;
    }
    html += '<div class="quick-actions">' +
      (login ? '<button class="btn btn-primary" data-action="open-login">' + icon('wifi') + T('打开登录页') + '</button>' : '') +
      '<button class="btn btn-ghost" data-action="nav" data-page="dns">' + icon('route') + T('DNS 设置') + '</button>' +
      '<button class="btn btn-ghost" data-action="restore">' + icon('restore') + T('恢复原设置') + '</button></div>';
    html += '<section class="panel-card home-panel home-advanced">' +
      '<button class="advanced-toggle" type="button" data-action="toggle-advanced" aria-expanded="' + (ui.advancedOpen ? 'true' : 'false') + '">' +
        icon('chevron', ui.advancedOpen ? 'rot-down' : '') +
        T('<span><strong>高级信息</strong><small></small></span>') +
        '<span class="advanced-toggle-text">' + T(ui.advancedOpen ? '收起' : '展开') + '</span>' +
      '</button>' +
      (ui.advancedOpen ? advancedDetails : '') +
    '</section>';
    el.innerHTML = html;
  }

  function renderDnsPage() {
    const st = S.status || {};
    const active = seededProvider();
    const bestId = fastestId();
    const resultsExist = hasResults();
    const local = isLocalMode();
    const lp = S.local_proxy || {};
    const dnsTrans = isTransparentProxy(S.proxy);
    const dnsTp = transparentPathState();

    /* 主状态卡 */
    let heroClass = 'idle';
    let heroTitle = T('还没有开启加密 DNS');
    let heroDesc;
    let heroIcon = 'shield';
    if (local) {
      const upstreamName = lp.upstream_name || (active ? T(active.name) : T('未知上游'));
      const routeText = dnsTrans ? (dnsTp.verified ? T('经透明代理，代理路径已验证') : T('经透明代理，代理路径未验证')) : (S.proxy && S.proxy.enabled ? T('经过本地代理 ') + (S.proxy.host || '127.0.0.1') + ':' + (S.proxy.port || '') : T('直接连接'));
      if (captiveFallbackActive()) {
        heroClass = 'warn';
        heroIcon = 'alert';
        heroTitle = captiveFallbackLabel();
        heroDesc = captiveFallbackText();
      } else if (lp.running && st.leak_protected && !st.protection_failed) {
        heroClass = 'ok';
        heroTitle = T('本地 DNS 转发已开启');
        heroIcon = 'lock';
        heroDesc = T('系统把域名查询交给本机的 DNS Shield，再由它加密后发给 ') + upstreamName + '（' + routeText + T('）。上游连不上时会直接报错，不会偷偷改用明文 DNS。');
      } else if (lp.running) {
        heroClass = 'warn';
        heroIcon = 'alert';
        heroTitle = dnsTrans && !dnsTp.verified ? T('代理路径未验证') : T('保护失效');
        heroDesc = dnsTrans && !dnsTp.verified
          ? T('本机转发在运行，上游是 ') + upstreamName + T('，但无法确认发往境外 DNS 的流量经过 TUN，已停止直接连接境外 DNS。请检查透明代理 / TUN，或到「代理与诊断」查看。')
          : (st.protection_reason || (T('本机转发在运行，上游是 ') + upstreamName + '（' + routeText + T('），但代理或加密上游连接异常；查询会返回 SERVFAIL，不会改用明文 DNS。')));
      } else {
        heroClass = 'warn';
        heroTitle = T('保护失效');
        heroIcon = 'alert';
        heroDesc = T('本地 DNS 转发没有运行。系统 DNS 可能还指着 127.0.0.1，但本机转发没开，这时会打不开网页，不会改用明文 DNS。请到「代理与诊断」重新开启，或者马上点「恢复自动 DNS」。');
      }
    } else if (active && st.leak_protected && !st.protection_failed) {
      heroClass = 'ok';
      heroTitle = T('加密 DNS 正在工作');
      heroDesc = T('现在通过 ') + T(active.name) + T(' 查询域名，查询内容用 HTTPS 加密发送，明文 DNS 已经禁用') + (st.smhnr_disabled ? T('，多网卡也做了限制') : '') + '。';
      heroIcon = 'lock';
    } else if (active && (st.protection_failed || st.encrypted)) {
      heroClass = 'warn';
      heroTitle = T('保护失效');
      heroDesc = st.protection_reason || T('加密 DNS 设置没有完全生效（例如还允许在加密失败时回退到明文 DNS）。请点「重新应用」或查看下面的提示。');
      heroIcon = 'alert';
    } else if (active) {
      heroClass = 'warn';
      heroTitle = T('保护失效');
      heroDesc = T('系统 DNS 已经改成 ') + T(active.name) + T('，但加密查询没有真正生效或无法保证加密失败时不回退明文。请点「重新应用」再试一次；如果还是不行，可能是系统版本不支持。');
      heroIcon = 'alert';
    } else if (st.active_dns_v4 && st.active_dns_v4.length) {
      heroDesc = T('现在用的是 ') + st.active_dns_v4.join(' / ') + T('，查询内容是明文，别人有可能看到你访问了哪些网站。在下面选一个服务商点「启用」，就会换成加密 DNS。');
    } else {
      heroDesc = T('没有读到当前 DNS 设置。请先确认网络已经连上，再从下面选一个服务商启用加密 DNS。');
    }

    const pills = [];
    if (ui.regionInfo && ui.regionInfo.ok) {
      pills.push('<span class="pill region-pill ' + (ui.regionInfo.is_mainland_china ? 'warn' : 'good') + '">' + icon('globe') + T('公网位置：') + esc(ui.regionInfo.country || ui.regionInfo.country_code || T('未知')) + '</span>');
    }
    if (local) {
      pills.push('<span class="pill info">' + icon('route') + T('本地 DNS 转发 · 127.0.0.1:53</span>'));
      if (captiveFallbackActive()) pills.push('<span class="pill warn">' + icon('alert') + esc(captiveFallbackLabel()) + '</span>');
      else if (lp.running && st.leak_protected && !st.protection_failed) pills.push('<span class="pill good">' + icon('shield') + T('转发中 · 不会改用明文 DNS</span>'));
      else if (lp.running) pills.push('<span class="pill danger">' + icon('alert') + T('保护失效 · 不会改用明文 DNS</span>'));
      else pills.push('<span class="pill danger">' + icon('alert') + T('本地转发没有运行 · 保护失效</span>'));
      if (dnsTrans) {
        pills.push(dnsTp.verified
          ? '<span class="pill good">' + icon('route') + T('境外查询交给透明代理 · 代理路径已验证</span>')
          : '<span class="pill warn">' + icon('alert') + T('境外查询交给透明代理 · 代理路径未验证</span>'));
      } else if (S.proxy && S.proxy.enabled) {
        const lpe = proxyEgress();
        if (lpe && lpe.mode === 'local_proxy' && lpe.verified) pills.push('<span class="pill good">' + icon('lock') + T('本地代理路径已验证</span>'));
        else if (lpe && lpe.mode === 'local_proxy' && !lpe.verified) pills.push('<span class="pill warn">' + icon('alert') + T('本地代理 · 代理路径未验证</span>'));
        else pills.push('<span class="pill">' + icon('lock') + T('加密请求经过本地代理</span>'));
      } else {
        const eg = proxyEgress();
        if (eg && eg.mode === 'direct' && eg.verified) pills.push('<span class="pill good">' + icon('lock') + T('加密上游连接已验证</span>'));
        else if (eg && eg.mode === 'direct' && !eg.verified) pills.push('<span class="pill warn">' + icon('alert') + T('加密上游不可用</span>'));
        else pills.push('<span class="pill">' + icon('lock') + T('加密请求直接发出</span>'));
      }
      if (!captiveFallbackActive()) {
        if (st.v6_expected && st.v6_synced) pills.push('<span class="pill good">' + icon('globe') + T('IPv6 DNS 已同步 (::1)</span>'));
        else if (st.v6_expected) pills.push('<span class="pill warn">' + icon('alert') + T('IPv6 DNS 没有同步</span>'));
      }
    } else if (active) {
      if (st.strict) pills.push('<span class="pill good">' + icon('shield') + T('强制使用加密 DNS</span>'));
      else if (st.encrypted) pills.push('<span class="pill warn">' + icon('alert') + T('允许回退到普通 DNS</span>'));
      pills.push('<span class="pill info">' + icon('lock') + T('HTTPS 443 端口</span>'));
      if (st.v6_expected && st.v6_synced) pills.push('<span class="pill good">' + icon('globe') + T('IPv6 DNS 已同步</span>'));
      else if (st.v6_expected) pills.push('<span class="pill warn">' + icon('alert') + T('IPv6 DNS 没有同步</span>'));
      else pills.push('<span class="pill">' + icon('globe') + T('当前网络没有 IPv6</span>'));
    } else {
      pills.push('<span class="pill info">' + icon('lock') + T('DoH（HTTPS 加密查询）</span>'));
      pills.push('<span class="pill">' + icon('globe') + T('IPv4 / IPv6 一起设置</span>'));
      pills.push('<span class="pill">' + icon('shield') + T('禁用明文 DNS</span>'));
    }

    const dnsSummary = st.active_dns_v4 && st.active_dns_v4.length ? st.active_dns_v4.join(' / ') : T('没有读到');
    const modeClass = st.doh_mode === 'auto' ? 'good' : (active && !local ? 'warn' : '');
    const hardenClass = st.smhnr_disabled ? 'good' : (active ? 'warn' : '');
    const actions = [];
    if (active && !local) actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="apply" data-id="' + active.id + '"' + (ui.busy ? ' disabled' : '') + '>' + icon('refresh') + T('重新应用</button>'));
    if (local) actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="nav" data-page="proxy">' + icon('route') + T('管理本地转发</button>'));
    if (S.managed) actions.push('<button class="btn btn-danger-ghost btn-sm" type="button" data-action="restore">' + icon('restore') + T('恢复自动 DNS</button>'));
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="reset">' + icon('ban') + T('改回自动获取（DHCP）</button>'));

    const statsHtml = local
      ? T('<div class="stat-row"><span class="stat-label">当前 DNS</span><span class="stat-value mono">') + esc(dnsSummary) + '</span></div>' +
        T('<div class="stat-row"><span class="stat-label">上游服务商</span><span class="stat-value">') + esc(lp.upstream_name || (active ? T(active.name) : T('没有运行'))) + '</span></div>' +
        (dnsTrans ? T('<div class="stat-row"><span class="stat-label">代理出口验证</span><span class="stat-value ') + (dnsTp.verified ? 'good' : 'bad') + '">' + esc(dnsTp.label) + '</span></div>' : '') +
        T('<div class="stat-row"><span class="stat-label">多网卡防泄漏</span><span class="stat-value ') + hardenClass + '">' + (st.smhnr_disabled ? T('已开启') : T('没生效')) + '</span></div>'
      : T('<div class="stat-row"><span class="stat-label">当前 DNS</span><span class="stat-value mono">') + esc(dnsSummary) + '</span></div>' +
        T('<div class="stat-row"><span class="stat-label">系统 DoH 设置</span><span class="stat-value ') + modeClass + '">' + esc(MODE_LABEL[st.doh_mode] || MODE_LABEL.unknown) + '</span></div>' +
        T('<div class="stat-row"><span class="stat-label">多网卡防泄漏</span><span class="stat-value ') + hardenClass + '">' + (st.smhnr_disabled ? T('已开启') : (active ? T('没生效') : T('未设置'))) + '</span></div>';

    const protection = protectionOn();
    const powerStateText = protection ? (local && lp.running ? T('本地转发运行中') : T('已开启')) : (protectionConfigured() ? T('保护失效') : T('未开启'));
    const powerBox = '<div class="dns-power-box' + (protection ? ' is-on' : ' is-off') + '">' +
      T('<div class="dns-power-text"><span class="dns-power-label">加密 DNS 开关</span><span class="dns-power-state">') + esc(powerStateText) + '</span></div>' +
      '<button class="power-switch' + (protection ? ' on' : '') + '" type="button" data-action="dns-toggle" aria-pressed="' + (protection ? 'true' : 'false') + '"' + (ui.busy ? ' disabled' : '') + ' title="' + (protection ? T('关掉加密 DNS，并把系统 DNS 改回原来的设置') : T('打开加密 DNS；如果还没有测速结果，会先测一次并自动选最快的')) + '">' +
        '<span class="power-track"><span class="power-knob"></span></span><span>' + (protection ? T('已开启') : (S.managed ? T('恢复原设置') : T('开启'))) + '</span>' +
      '</button>' +
    '</div>';

    let html = '';

    html += '<div class="hero ' + heroClass + '">' +
      '<div class="hero-main">' +
        '<div class="hero-emblem">' + icon(heroIcon) + '</div>' +
        '<div class="hero-copy">' +
          '<span class="eyebrow">' + (local ? T('本地 DNS 转发') : T('系统 DNS 加密')) + '</span>' +
          '<h2 class="hero-title">' + esc(heroTitle) + '</h2>' +
          '<p class="hero-desc">' + esc(heroDesc) + '</p>' +
          '<div class="hero-pills">' + pills.join('') + '</div>' +
        '</div>' +
      '</div>' +
      '<div class="hero-side">' +
        powerBox +
        '<div class="hero-stats">' + statsHtml + '</div>' +
        (actions.length ? '<div class="hero-actions">' + actions.join('') + '</div>' : '') +
      '</div>' +
    '</div>';

    html += emergencyCard();
    html += autostartCard();

    if (st.warnings && st.warnings.length) {
      html += '<div class="alert warn">' + icon('alert') + T('<div><strong>提示：</strong>') + st.warnings.map(esc).join('；') + '</div></div>';
    }

    if (!local && regionKnownCn()) {
      html += '<div class="alert warn">' + icon('alert') + T('<div><strong>在国内用境外 DNS，要先开本地转发：</strong>你现在在中国大陆（') + esc(regionLabel()) + T('），Cloudflare、Google、Quad9 这些境外 DNS 通常直连不上，也没法直接设成系统加密 DNS。请先到「代理与诊断」配好本地 HTTP / SOCKS5 代理，再开启「本地 DNS 转发」并选一个境外上游。国内的 AliDNS、DNSPod、360 安全DNS、OneDNS、AdGuard Private 可以直接用。 <button class="link-btn" type="button" data-action="nav" data-page="proxy">去设置本地代理</button></div></div>');
    }

    /* 服务商列表 */
    const providers = S.providers;
    const countAll = providers.length;
    const countCn = providers.filter((p) => p.region === 'cn').length;
    const countIntl = providers.filter((p) => p.region === 'intl').length;
    const regionBtn = (key, label, count) => '<button class="seg-btn' + (ui.region === key ? ' is-active' : '') + '" type="button" data-action="region" data-region="' + key + '">' + label + '<span class="seg-count">' + count + '</span></button>';

    const order = (ui.sort === 'latency' && resultsExist) ? S.order_latency : S.order_default;
    const visible = order.map(providerById).filter(Boolean).filter((p) => ui.region === 'all' || p.region === ui.region);

    html += '<div class="section-head">' +
      T('<div><h3>选择 DNS 服务商</h3><p>') + (resultsExist ? T('已经有测速结果，可以按「延迟优先」排序；点「启用」就会切换系统 DNS') : T('分成国内和国外两组。点「启用」会切换系统 DNS，并改用加密查询')) + '</p></div>' +
      '<div class="toolbar">' +
        T('<div class="segmented" role="group" aria-label="地区筛选">') + regionBtn('all', T('全部'), countAll) + regionBtn('cn', T('国内'), countCn) + regionBtn('intl', T('国外'), countIntl) + '</div>' +
        T('<div class="segmented" role="group" aria-label="排序方式">') +
          '<button class="seg-btn is-sort' + (ui.sort === 'default' ? ' is-active' : '') + T('" type="button" data-action="sort" data-sort="default" title="按默认顺序排列">') + icon('sort') + T('默认</button>') +
          '<button class="seg-btn is-sort' + (ui.sort === 'latency' ? ' is-active' : '') + '" type="button" data-action="sort" data-sort="latency" title="' + (resultsExist ? T('按实测延迟从低到高排，连不上的放最后') : T('先测速，再按延迟从低到高排')) + T('">延迟优先</button>') +
        '</div>' +
      '</div>' +
    '</div>';

    const grid = visible.length
      ? '<div class="provider-grid">' + visible.map((p) => providerCard(p, bestId)).join('') + '</div>'
      : T('<div class="empty-card"><div class="empty-title">这个分组里没有服务商</div><div class="empty-sub">换到「全部」或其他分组看看。</div></div>');
    html += grid;

    /* 最近操作 */
    const history = S.history || [];
    let activity;
    if (!history.length) {
      activity = T('<div class="act-empty">还没有操作记录。启用或恢复 DNS 后，这里会记下最近的动作。</div>');
    } else {
      activity = history.slice(0, 5).map((item) => {
        let ic = 'shield';
        if (item.kind === 'restore') ic = 'restore';
        else if (item.kind === 'test') ic = 'gauge';
        if (!item.ok) ic = 'alert';
        const cls = item.ok ? item.kind : 'bad';
        return '<div class="act-row"><span class="act-ico ' + cls + '">' + icon(ic) + '</span><span class="act-text" title="' + esc(item.text) + '">' + esc(item.text) + '</span><span class="act-time">' + esc(fmtTime(item.time)) + '</span></div>';
      }).join('');
    }
    html += T('<div class="section-head compact"><div><h3>最近操作</h3></div></div><div class="activity-card">') + activity + '</div>';

    html += '<div class="footnote">' + icon('info') + T('<span>加密 DNS 只管系统层面的域名查询。浏览器自己开的“安全 DNS”、VPN / 代理，或者某些自带加密 DNS 的软件，可能会走它们自己的通道。想让设置统一生效，建议在浏览器隐私设置里关掉浏览器自带的“安全 DNS”。</span></div>');

    $('#page-dns').innerHTML = html;
  }

  /* ------------------------------------------------------------ 测速排行页 */
  function renderSpeedPage() {
    const el = $('#page-speed');
    const st = S.status || {};
    const resultsExist = hasResults();
    const activeId = st.active_provider;
    let html = '';
    if (ui.busy === 'test') html += '<div class="testing-bar"></div>';

    if (!resultsExist) {
      html += '<div class="empty-card">' +
        '<div class="radar"><span class="radar-sweep"></span><span class="radar-dot">' + icon('bolt') + '</span></div>' +
        T('<h3 class="empty-title">还没有测速数据</h3>') +
        T('<p class="empty-sub">测速会从这台电脑向各个 DNS 服务商的加密节点发一次真实查询，记下花了多少毫秒，再按快慢排好，方便你挑当前网络下能用的那一个。</p>') +
        '<button class="btn btn-primary" type="button" data-action="test"' + (ui.busy ? ' disabled' : '') + '>' + icon(ui.busy === 'test' ? 'refresh' : 'bolt', ui.busy === 'test' ? 'spin' : '') + (ui.busy === 'test' ? T('正在测速…') : T('开始测速')) + '</button>' +
        '</div>';
      el.innerHTML = html;
      return;
    }

    const fastest = fastestId();
    const best = providerById(fastest);
    const bestRes = fastest ? S.results[fastest] : null;
    const available = okCount();
    const ctx = S.results_context || {};
    const net = st.network || {};
    const total = S.providers.length;

    if (best && bestRes) {
      const btn = activeId === best.id
        ? '<button class="card-btn active" type="button" disabled>' + icon('check') + T('已启用</button>')
        : '<button class="btn btn-primary btn-sm" type="button" data-action="apply" data-id="' + best.id + '"' + (ui.busy ? ' disabled' : '') + '>' + icon('bolt') + T('启用最快节点</button>');
      html += '<div class="speed-top">' +
        '<div class="fastest-card brand-' + best.id + '">' +
          T('<div class="fastest-head"><span class="eyebrow">当前网络推荐</span>') + (activeId === best.id ? '<span class="pill good">' + icon('check') + T('正在使用</span>') : '<span class="pill good">' + icon('bolt') + T('最低延迟</span>')) + '</div>' +
          '<div class="fastest-body">' +
            '<div class="fastest-id"><div class="fastest-text"><span class="provider-name-pill lg">' + esc(best.name) + '</span><div class="fastest-sub">' + esc(best.region_label) + ' · ' + esc(best.tags.slice(0, 2).map(function (t) { return T(t); }).join(' / ')) + '</div></div></div>' +
            '<div class="fastest-latency"><span class="big-num">' + Math.round(bestRes.latency_ms) + '</span><span class="unit">ms</span></div>' +
          '</div>' +
          '<div class="fastest-foot"><span class="fastest-foot-text">' + esc(best.servers_v4.join(' / ')) + ' · ' + esc(best.doh_display) + '</span>' + btn + '</div>' +
        '</div>';
    } else {
      html += '<div class="speed-top">' +
        '<div class="fastest-card brand-quad9">' +
          T('<div class="fastest-head"><span class="eyebrow">测速结果</span><span class="pill danger">') + icon('alert') + T('全部不可用</span></div>') +
          '<div class="fastest-body"><div class="fastest-id"><span class="provider-logo lg">' + esc(icon('wifi')) + T('</span><div><div class="fastest-name">当前网络下没有能连上的 DNS</div><div class="fastest-sub">如果你开了代理或 VPN，可以换个节点再测一次。有些网络会挡住 443 端口的加密 DNS。</div></div></div></div>') +
          T('<div class="fastest-foot"><span class="fastest-foot-text">共测试 ') + total + T(' 个节点</span><button class="btn btn-ghost btn-sm" type="button" data-action="test"') + (ui.busy ? ' disabled' : '') + '>' + icon('refresh') + T('重新测速</button></div>') +
        '</div>';
    }
    html += '<div class="speed-info">' +
      '<div><div class="info-title">' + icon('gauge') + T('测速环境</div>') +
      '<div class="info-rows">' +
        T('<div class="info-row"><span class="info-label">测试时间</span><span class="info-value">') + esc(fmtFull(S.results_at)) + '</span></div>' +
        T('<div class="info-row"><span class="info-label">测速网卡</span><span class="info-value">') + esc(ctx.adapter || net.name || '—') + (ctx.dns_v4 && ctx.dns_v4.length ? ' · ' + esc(ctx.dns_v4.join(' / ')) : '') + '</span></div>' +
        T('<div class="info-row"><span class="info-label">当前 DNS</span><span class="info-value mono">') + esc(st.active_dns_v4 && st.active_dns_v4.length ? st.active_dns_v4.join(' / ') : T('没有读到')) + '</span></div>' +
        T('<div class="info-row"><span class="info-label">测速路由</span><span class="info-value ') + (ctx.via_proxy ? 'good' : '') + '">' + (ctx.via_proxy ? T('通过本地代理 ') + esc(ctx.via_proxy) : T('直接连接（没有用代理）')) + '</span></div>' +
        T('<div class="info-row"><span class="info-label">可用节点</span><span class="info-value ') + (available > 0 ? 'good' : 'warn') + '">' + available + ' / ' + total + '</span></div>' +
      '</div></div>' +
      T('<div class="speed-info-foot"><span class="fastest-foot-text">每个节点测 2 次，取最快的一次</span><button class="btn btn-ghost btn-sm" type="button" data-action="test"') + (ui.busy ? ' disabled' : '') + '>' + icon(ui.busy === 'test' ? 'refresh' : 'refresh', ui.busy === 'test' ? 'spin' : '') + (ui.busy === 'test' ? T('测速中…') : T('重新测速')) + '</button></div>' +
    '</div></div>';

    const order = S.order_latency || S.order_default;
    const maxLatency = Math.max.apply(null, S.providers.map((p) => (S.results[p.id] && S.results[p.id].ok ? Number(S.results[p.id].latency_ms) : 0)).concat([1]));
    let rankNo = 0;
    const rows = order.map((id) => {
      const p = providerById(id);
      if (!p) return '';
      const r = S.results[id] || null;
      const ok = !!(r && r.ok);
      const active = activeId === p.id;
      if (ok) rankNo += 1;
      const rankHtml = ok
        ? '<span class="rank-badge r' + rankNo + '">' + rankNo + '</span>'
        : '<span class="rank-dash">—</span>';
      const latencyText = ok ? Math.round(r.latency_ms) + ' ms' : failLabel(r);
      let barHtml = '<span class="rank-dash">—</span>';
      if (ok) {
        const pct = Math.max(10, Math.min(100, Math.round((Number(r.latency_ms) / maxLatency) * 100)));
        barHtml = '<div class="bar-track"><span class="bar-fill' + (p.id === fastest ? ' best' : '') + '" data-bar="' + pct + '"></span></div>';
      }
      const failTip = failDetail(r);
      const statusHtml = ok
        ? T('<span class="status-pill ok">可用</span>')
        : '<span class="status-pill fail" title="' + esc(failTip) + '">' + esc(failLabel(r)) + '</span>';
      const failNote = (!ok && r && (r.error || r.advice))
        ? '<div class="tbl-fail-note" title="' + esc(failTip) + '">' + esc(failTip) + '</div>'
        : '';
      const actionHtml = active
        ? '<button class="card-btn active" type="button" disabled>' + icon('check') + T('已启用</button>')
        : '<button class="card-btn enable" type="button" data-action="apply" data-id="' + p.id + '"' + (ui.busy ? ' disabled' : '') + ' title="' + ((p.region === 'intl' && regionKnownCn()) ? T('你现在在中国大陆，境外的加密 DNS 连不上，需要先开本地 DNS 转发') : '') + '">' + ((p.region === 'intl' && regionKnownCn()) ? T('要开本地代理') : T('启用')) + '</button>';
      return '<tr' + (active ? ' class="row-active"' : '') + '>' +
        '<td>' + rankHtml + '</td>' +
        '<td><div class="tbl-provider"><span class="provider-name-pill sm brand-' + p.id + '" title="' + esc(T(p.name) + ' · ' + T(p.org)) + '">' + esc(T(p.name)) + '</span><div class="tbl-org">' + esc(p.org) + '</div></div>' + failNote + '</td>' +
        '<td><span class="badge region-' + p.region + '">' + esc(p.region_label) + '</span></td>' +
        '<td><span class="tbl-latency ' + (ok ? (p.id === fastest ? 'best' : '') : 'fail') + '" title="' + esc(failTip) + '">' + esc(latencyText) + '</span></td>' +
        '<td class="col-bar">' + barHtml + '</td>' +
        '<td>' + statusHtml + '</td>' +
        '<td class="col-action">' + actionHtml + '</td>' +
      '</tr>';
    }).join('');

    html += '<div class="rank-card">' +
      T('<div class="rank-head"><h3>延迟排行</h3><span>按快慢排序 · 连不上的排在最后</span></div>') +
      T('<table class="rank-table"><thead><tr><th class="col-rank">排名</th><th>DNS 服务商</th><th class="col-region">地区</th><th class="col-latency">延迟</th><th class="col-bar">延迟对比</th><th class="col-status">状态</th><th class="col-action">操作</th></tr></thead>') +
      '<tbody>' + rows + '</tbody></table>' +
      '<div class="table-foot">' + icon('info') + T('<span>这里的延迟是从这台电脑连上节点并完成一次加密查询的总时间（包括建立 HTTPS 连接），每个节点测 2 次取最快的一次。没开代理时，境外节点超时是正常的，说明它不适合当前网络；以实测结果为准。</span></div>') +
    '</div>';

    el.innerHTML = html;
    el.querySelectorAll('[data-bar]').forEach((bar) => { bar.style.width = bar.getAttribute('data-bar') + '%'; });
  }

  /* ------------------------------------------------------------ 防护说明页 */
  function renderGuidePage() {
    const st = S.status || {};
    const caps = S.capabilities || {};
    const meta = S.meta || {};
    const active = seededProvider();
    const local = isLocalMode();
    const stateText = local
      ? T('本地 DNS 转发 · 上游 ') + ((S.local_proxy && S.local_proxy.upstream_name) || (active ? T(active.name) : T('未知')))
      : (active
        ? T(active.name) + ' · ' + (st.leak_protected ? T('加密正常') : (st.encrypted ? T('加密正常，但还有设置没生效') : T('还没生效')))
        : T('没有开启加密 DNS'));

    const sysRows = [
      [T('Windows 版本'), esc(caps.windows_label || T('未知')) + ((caps.build && String(caps.windows_label || '').indexOf('Build') < 0) ? '（Build ' + esc(caps.build) + '）' : '')],
      [T('是否支持系统级 DoH'), caps.supported ? T('<span class="pill good">支持</span>') : T('<span class="pill danger">不支持</span>')],
      [T('管理员权限'), caps.is_admin ? T('<span class="pill good">有</span>') : T('<span class="pill warn">没有</span>')],
      [T('开机启动'), (S.autostart && typeof S.autostart === 'object') ? (S.autostart.supported === false ? T('<span class="pill warn">不可用</span>') : (S.autostart.enabled ? T('<span class="pill good">已开启</span>') : T('<span class="pill">未开启</span>'))) : T('未知')],
      [T('当前模式'), local ? T('<span class="pill info">本地 DNS 转发 (127.0.0.1:53)</span>') : (st.mode === 'direct' ? T('<span class="pill good">系统级加密 DNS</span>') : T('<span class="pill">没开启</span>'))],
      [T('当前状态'), esc(stateText)],
      [T('数据目录'), '<span class="sys-value mono">' + esc(meta.data_dir || '—') + '</span>'],
      [T('日志文件'), '<span class="sys-value mono">' + esc(meta.log_file || T('没有记录')) + '</span>'],
      [T('程序版本'), 'DNS Shield v' + esc(meta.version || '1.4.1')],
      [T('自动更新'), updateGuideSummary(S.update || {})],
    ].map((row) => '<div class="sys-row"><span class="sys-label">' + row[0] + '</span><span class="sys-value">' + row[1] + '</span></div>').join('');

    const actions = [];
    if (S.managed) actions.push('<button class="btn btn-danger-ghost btn-sm" type="button" data-action="restore">' + icon('restore') + T('恢复自动 DNS</button>'));
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="reset">' + icon('ban') + T('改回自动获取（DHCP）</button>'));
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="update-check"' + ((ui.updateChecking || ui.busy) ? ' disabled' : '') + '>' + icon('refresh', ui.updateChecking ? 'spin' : '') + T('检查更新</button>'));
    actions.push('<button class="btn btn-ghost btn-sm" type="button" data-action="update-open-releases">' + icon('globe') + T('打开 GitHub Releases</button>'));
    actions.push('<button class="btn btn-ghost btn-sm" id="quitBtn" type="button" data-action="quit"' + (ui.busy ? ' disabled' : '') + '>' + icon('logout') + T('退出 DNS Shield</button>'));

    const html = '<div class="guide-grid">' +
      '<div class="guide-card wide">' +
        '<div class="guide-head"><span class="guide-ico">' + icon('shield') + T('</span><h3>它是怎么工作的</h3></div>') +
        T('<p>选好服务商并点“启用”后，DNS Shield 会告诉 Windows 这个服务商支持加密 DNS，然后把当前网卡的 IPv4 / IPv6 DNS 都改成它，并让系统优先使用加密查询。之后电脑查域名时，内容会通过 HTTPS（443 端口）发出去，不再用容易被看到的明文 DNS。</p>') +
        '<div class="flow">' +
          '<span class="flow-step">' + icon('server') + T('应用 / 浏览器</span><span class="flow-arrow">') + icon('arrow') + '</span>' +
          '<span class="flow-step">' + icon('shield') + T('Windows 的 DNS 设置</span><span class="flow-arrow">') + icon('arrow') + '</span>' +
          '<span class="flow-step accent">' + icon('lock') + T('HTTPS 加密查询（443 端口）</span><span class="flow-arrow">') + icon('arrow') + '</span>' +
          '<span class="flow-step">' + icon('globe') + T('你选的 DNS 服务商</span>') +
        '</div>' +
      '</div>' +
      '<div class="guide-card">' +
        '<div class="guide-head"><span class="guide-ico">' + icon('lock') + T('</span><h3>启用时会改哪些设置</h3></div>') +
        '<ul class="guide-list">' +
          '<li>' + icon('check') + T('<span><strong>登记加密 DNS：</strong>把这个服务商的 IP 登记为支持 DoH，并禁止回退到明文 DNS。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>让系统优先用加密 DNS：</strong>执行 <code>netsh dns set global doh=auto</code>，让已知支持加密的 DNS 只走加密查询。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>所有网卡一起改：</strong>当前在用的网卡的 IPv4 和 IPv6 DNS 都会指向同一个服务商，避免只改了一半。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>关闭多网卡同时查询：</strong>写入 <code>DisableSmartNameResolution=1</code>，避免 Windows 同时向多张网卡发查询。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>先保存再修改：</strong>应用前会记下原来的 DNS、系统加密 DNS 设置和上面的改动。切换失败会自动改回去；“恢复自动 DNS”会按这份记录还原，包括删掉本程序新增的 DoH 记录。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>自动检查：</strong>启动时，以及每次切换或恢复后，会自动跑一次泄露检测，检查网卡、系统设置、IPv6、加密查询和实际出口有没有问题。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>清一下缓存：</strong>每次切换或恢复后会执行 <code>Clear-DnsClientCache</code>，免得旧的解析结果影响检查。</span></li>') +
        '</ul>' +
      '</div>' +
      '<div class="guide-card">' +
        '<div class="guide-head"><span class="guide-ico violet">' + icon('gauge') + T('</span><h3>怎么选节点</h3></div>') +
        '<ul class="guide-list">' +
          '<li>' + icon('check') + T('<span><strong>在国内：</strong>优先选“国内”分组里延迟低的，比如 AliDNS、DNSPod、360 安全DNS、OneDNS、AdGuard Private。国内节点对国内网站和 CDN 的分配通常更准。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>在国外或开了全局代理：</strong>在“国外”分组里测一下 Cloudflare、Google、Quad9、AdGuard、OpenDNS，哪个能用、延迟低就选哪个。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>先测速再启用：</strong>换了网络，或者开关过代理，最好重新测一次。测速页可以按延迟排好序，直接切换。</span></li>') +
          '<li>' + icon('check') + T('<span><strong>启用后再检查一下：</strong>切换成功后会自动跑泄露检测。也可以随时到「泄露检测」页手动再测一次。</span></li>') +
        '</ul>' +
      '</div>' +
      '<div class="guide-card wide">' +
        '<div class="guide-head"><span class="guide-ico amber">' + icon('alert') + T('</span><h3>需要知道的限制</h3></div>') +
        '<ul class="guide-list warn-list">' +
          '<li>' + icon('alert') + T('<span><strong>管不到浏览器自己的“安全 DNS”：</strong>Edge、Chrome、Firefox 如果开了自带的“安全 DNS”，会按浏览器自己的设置查询，不一定用你在这里选的服务商。想统一的话，去浏览器的隐私设置里把它关掉。</span></li>') +
          '<li>' + icon('alert') + T('<span><strong>管不到 VPN、代理和自带加密 DNS 的软件：</strong>有些 VPN、代理客户端或软件会自己查 DNS，不经过系统设置。可以在它们的设置里关掉“使用自己的 DNS”，或者改成同一个服务商。</span></li>') +
          '<li>' + icon('alert') + T('<span><strong>加密 DNS 不隐藏你访问了哪个网站：</strong>它只是把域名查询加密，不加密网页内容，也不是 VPN。你访问的网站还是能看到你的公网 IP。</span></li>') +
          '<li>' + icon('alert') + T('<span><strong>有些网络会挡住加密 DNS：</strong>一些校园网、公司内网或受限网络会拦 443 端口的 DoH。要是测速全部超时，可以到「代理与诊断」配本地 HTTP / SOCKS5 代理，或者改用本地 DNS 转发。不要在你不信任的网络里关掉系统的强制检查。</span></li>') +
          '<li>' + icon('alert') + T('<span><strong>公共 Wi-Fi 的登录页可能弹不出来：</strong>酒店、机场、校园网这类要先网页登录的 Wi-Fi，需要靠 DNS 和网页跳转才能弹出登录页。开了加密 DNS 可能导致登录页打不开，先在首页点「恢复自动 DNS」或「改回自动获取（DHCP）」，登录完再重新开。</span></li>') +
          '<li>' + icon('alert') + T('<span><strong>本地 DNS 转发（只适合境外 DNS）：</strong>系统把查询发给本机 127.0.0.1 / ::1，DNS Shield 收到后再加密发给境外上游，这一步必须走本地 HTTP / SOCKS5 代理。开启前会先确认代理能连上、加密查询也能成功；运行期间代理设置会被锁住。这个模式需要程序一直开着，退出时会自动恢复原来的 DNS。国内的 AliDNS、DNSPod、360 安全DNS、OneDNS、AdGuard Private 直接用上面的系统级方式就行。程序会自动判断你的公网位置：在中国大陆时，境外 DNS 不能直接设成系统级加密 DNS，必须先开本地 DNS 转发；在境外就不强制。</span></li>') +
        '</ul>' +
      '</div>' +
      '<div class="guide-card wide">' +
        '<div class="guide-head"><span class="guide-ico">' + icon('info') + T('</span><h3>当前系统和程序信息</h3></div>') +
        '<div class="sys-info">' + sysRows + '</div>' +
        '<div class="guide-actions">' + actions.join('') + '</div>' +
      '</div>' +
    '</div>';
    const el = $('#page-guide');
    const opened = !!el.querySelector('details[open]');
    el.innerHTML = html;
    const grid = el.firstElementChild, settings = grid.lastElementChild;
    const help = document.createElement('details');
    help.open = opened;
    help.className = 'help-fold';
    help.innerHTML = '<summary>' + T('使用说明') + '</summary>';
    while (grid.firstElementChild !== settings) help.append(grid.firstElementChild);
    grid.append(help);
  }

  /* ------------------------------------------------------------ 泄露检测页 */
  const LEAK_VERDICT = {
    protected: { cls: 'ok', icon: 'shield', tag: T('正常') },
    attention: { cls: 'warn', icon: 'alert', tag: T('需要注意') },
    leaking: { cls: 'bad', icon: 'alert', tag: T('有泄露风险') },
    unknown: { cls: 'warn', icon: 'info', tag: T('未知') },
  };

  function leakItemInfo(it) {
    if (it && typeof it === 'object') return { text: it.text || '', status: it.status || 'info' };
    return { text: String(it == null ? '' : it), status: 'info' };
  }

  function leakCheckCard(c) {
    const stMain = c.status === 'safe' ? 'pass' : c.status;
    const ico = (c.status === 'safe' || c.status === 'pass') ? 'check' : c.status === 'fail' ? 'x' : c.status === 'warn' ? 'alert' : 'info';
    let h = '<article class="leak-item ' + esc(stMain) + '">' +
      '<span class="leak-ico">' + icon(ico) + '</span>' +
      '<div class="leak-body">' +
        '<div class="leak-head"><h4>' + esc(c.title) + '</h4><span class="leak-tag ' + esc(stMain) + '">' + esc(c.status_label || c.status) + '</span></div>' +
        '<p class="leak-summary">' + esc(c.summary) + '</p>';
    const items = c.items || [];
    if (items.length) {
      if (c.status === 'safe' || c.status === 'pass') {
        h += '<div class="leak-chips">' + items.map((raw) => {
          const it = leakItemInfo(raw);
          return '<span class="leak-chip' + (it.status === 'bad' ? ' bad' : '') + '">' + esc(it.text) + '</span>';
        }).join('') + '</div>';
      } else {
        h += '<ul class="leak-sub">' + items.map((raw) => {
          const it = leakItemInfo(raw);
          const ic = it.status === 'bad' ? 'x' : it.status === 'ok' ? 'check' : 'chevron';
          return '<li class="' + esc(it.status) + '">' + icon(ic) + '<span>' + esc(it.text) + '</span></li>';
        }).join('') + '</ul>';
      }
    }
    if (c.advice) h += '<div class="leak-advice">' + icon('arrow') + T('<span><strong>建议：</strong>') + esc(c.advice) + '</span></div>';
    h += '</div></article>';
    return h;
  }

  function leakDimensionCard(dim) {
    const cls = dim.status === 'safe' ? 'pass' : dim.status;
    return '<section class="leak-dim">' +
      '<div class="leak-dim-head">' +
        '<div><h3>' + esc(dim.title) + '</h3><p>' + esc(dim.description || '') + '</p></div>' +
        '<span class="leak-tag ' + esc(cls) + '">' + esc(dim.status_label || dim.status) + '</span>' +
      '</div>' +
      (dim.summary ? '<p class="leak-dim-summary">' + esc(dim.summary) + '</p>' : '') +
      '<div class="leak-list">' + (dim.checks || []).map(leakCheckCard).join('') + '</div>' +
    '</section>';
  }

  function renderLeakPage() {
    const el = $('#page-leak');
    const rep = S.leak_report || null;
    const busy = ui.busy === 'leak';
    let html = '';
    if (busy) html += '<div class="testing-bar"></div>';

    if (!rep) {
      html += '<div class="empty-card">' +
        '<div class="radar"><span class="radar-sweep"></span><span class="radar-dot">' + icon('scan') + '</span></div>' +
        '<h3 class="empty-title">' + (busy ? T('正在检查 DNS 有没有泄露…') : T('还没有做过泄露检测')) + '</h3>' +
        T('<p class="empty-sub">检测分成两块：本机配置（网卡 DNS、Windows 原生 DoH、AllowFallbackToUdp、本地监听）和 DNS 出口（上游、递归解析器 IP、地区与代理出口是否一致）。未启用 IPv6 时不检查 IPv6；无法验证的项目会标为“未知”，不会默认判定安全。</p>') +
        '<button class="btn btn-primary" type="button" data-action="leakcheck"' + (ui.busy ? ' disabled' : '') + '>' + icon(busy ? 'refresh' : 'scan', busy ? 'spin' : '') + (busy ? T('检测中…') : T('开始检测')) + '</button>' +
        '</div>';
      el.innerHTML = html;
      return;
    }

    const v = LEAK_VERDICT[rep.verdict] || LEAK_VERDICT.attention;
    const active = seededProvider();
    const pills = [
      '<span class="pill good">' + icon('check') + T('安全 ') + (rep.safe_count != null ? rep.safe_count : (rep.pass_count || 0)) + '</span>',
      '<span class="pill warn">' + icon('alert') + T('警告 ') + (rep.warn_count || 0) + '</span>',
      '<span class="pill danger">' + icon('x') + T('失败 ') + (rep.fail_count || 0) + '</span>',
      '<span class="pill info">' + icon('info') + T('未知 ') + (rep.unknown_count != null ? rep.unknown_count : (rep.skip_count || 0)) + '</span>',
    ];
    if (rep.simulated) pills.push('<span class="pill info">' + icon('info') + T('演示模式</span>'));
    const recheck = '<button class="btn btn-primary btn-sm" type="button" data-action="leakcheck"' + (ui.busy ? ' disabled' : '') + '>' + icon('refresh', busy ? 'spin' : '') + (busy ? T('检测中…') : T('重新检测')) + '</button>';

    if (rep.stale) {
      html += '<div class="alert warn">' + icon('alert') + T('<div><strong>结果已经过期：</strong>检测之后系统 DNS 设置又变了') + (busy ? T('，正在重新检测…') : T('，请点「重新检测」看最新结果。')) + '</div></div>';
    }

    html += '<div class="hero ' + v.cls + '">' +
      '<div class="hero-main">' +
        '<div class="hero-emblem">' + icon(v.icon) + '</div>' +
        '<div class="hero-copy">' +
          T('<span class="eyebrow">DNS 泄露检测 · ') + esc(v.tag) + '</span>' +
          '<h2 class="hero-title">' + esc(rep.title) + '</h2>' +
          '<p class="hero-desc">' + esc(rep.summary) + '</p>' +
          '<div class="hero-pills">' + pills.join('') + '</div>' +
        '</div>' +
      '</div>' +
      '<div class="hero-side">' +
        '<div class="hero-stats">' +
          T('<div class="stat-row"><span class="stat-label">检测时间</span><span class="stat-value">') + esc(fmtFull(rep.checked_at)) + '</span></div>' +
          T('<div class="stat-row"><span class="stat-label">检测对象</span><span class="stat-value">') + esc(rep.provider_name || (active ? T(active.name) : T('没有开启加密 DNS'))) + '</span></div>' +
          T('<div class="stat-row"><span class="stat-label">DNS 出口检测</span><span class="stat-value ') + (rep.online ? 'good' : '') + '">' + (rep.online ? T('已执行（未知项见结果）') : (rep.simulated ? T('演示模式没做') : T('没做'))) + '</span></div>' +
        '</div>' +
        '<div class="hero-actions">' + recheck + '</div>' +
      '</div>' +
    '</div>';

    html += T('<div class="section-head"><div><h3>检查结果</h3><p>本机配置检测和 DNS 出口检测分开看；未启用 IPv6 时不涉及 IPv6 检查。失败是明确风险，警告是配置异常或地区不一致，未知是无法完成验证；未知不代表安全</p></div></div>');
    const dims = rep.dimensions || [];
    if (dims.length) {
      html += dims.map(leakDimensionCard).join('');
    } else {
      html += '<div class="leak-list">' + (rep.checks || []).map(leakCheckCard).join('') + '</div>';
    }

    html += '<div class="footnote">' + icon('info') + T('<span>这里检查的是系统层面的设置和 DNS 查询链路。浏览器自己的“安全 DNS”、VPN / 代理，或者软件自带的加密 DNS 看不到。DNS 出口检测用 <code>whoami.akamai.net</code> 观察的是递归解析器来源 IP，不是浏览器访问网站时的公网出口 IP；未启用 IPv6 时不检查 IPv6。</span></div>');

    el.innerHTML = html;
  }

  /* ------------------------------------------------------------ 代理与诊断页 */
  function probeCell(r) {
    if (!r) return '<span class="probe-muted">—</span>';
    if (r.ok) {
      return '<span class="probe-ok">' + icon('check') + Math.round(r.latency_ms) + ' ms</span>' + (r.ip ? '<span class="probe-ip mono">' + esc(r.ip) + '</span>' : '');
    }
    const lines = [];
    lines.push('<span class="probe-fail">' + icon('x') + esc(failLabel(r)) + '</span>');
    if (r.error) lines.push('<div class="probe-err">' + esc(r.error) + '</div>');
    if (r.advice) lines.push(T('<div class="probe-advice">怎么办：') + esc(r.advice) + '</div>');
    return lines.join('');
  }

  function providerOptions(selected, withAuto, intlOnly, cnOnly) {
    const opts = [];
    if (withAuto) opts.push('<option value=""' + (!selected ? ' selected' : '') + T('>自动（跟随当前设置）</option>'));
    (S.providers || []).forEach((p) => {
      if (intlOnly && p.region !== 'intl') return;
      if (cnOnly && p.region !== 'cn') return;
      opts.push('<option value="' + p.id + '"' + (selected === p.id ? ' selected' : '') + '>' + esc(T(p.name)) + '（' + esc(p.doh_display || p.doh_url) + '）</option>');
    });
    return opts.join('');
  }

  function proxyTestResultHtml() {
    const t = ui.proxyTest;
    if (!t) return '';
    if (t.transparent) {
      const pathOk = !!t.proxy_egress_verified;
      const pathLabel = T(t.proxy_path_label || ((t.proxy_egress && t.proxy_egress.label) || '代理路径未验证'));
      const pathReason = t.proxy_path_reason || (t.proxy_egress && t.proxy_egress.reason) || '';
      const encOk = !!(t.dns_encrypted || (t.ok && pathOk));
      const encLabel = encOk ? T('DNS 加密状态：连接成功') : T('DNS 加密状态：连接失败或未验证');
      if (t.ok && pathOk) {
        return '<div class="result-box ok">' + icon('check') + T('<div><strong>DNS 加密与代理路径都已验证</strong>　') +
          esc(t.provider_name || t.provider_id || '') + T(' 用了 ') + Math.round(t.latency_ms) + T(' 毫秒') +
          T('<div class="result-line">') + esc(T('代理路径已验证')) + T('：系统路由确认发往境外 DNS 的流量经过 TUN，实际加密查询已通过这条路径成功。</div></div></div>');
      }
      if (!pathOk) {
        return '<div class="result-box fail">' + icon('alert') + '<div><strong>' + esc(pathLabel + '：' + T('透明代理路径没有确认生效')) + '</strong>' +
          '<div class="result-line">' + esc(encLabel) + '　·　' + esc(pathLabel) + '</div>' +
          (pathReason ? '<div class="result-line">' + esc(pathReason) + '</div>' : '') +
          (t.error_code ? '　<code class="err-code">' + esc(t.error_code) + '</code>' : '') +
          (t.error && t.error !== pathReason ? '<div class="result-line">' + esc(t.error) + '</div>' : '') +
          (t.advice ? T('<div class="result-line">怎么办：') + esc(t.advice) + '</div>' : '') +
          '</div></div>';
      }
      return '<div class="result-box fail">' + icon('alert') + '<div><strong>' + esc(T('DNS 加密连接失败')) + '　·　' + esc(pathLabel) + '</strong>' +
        T('<div class="result-line">代理路径已验证，但通过这条路径访问 ') + esc(t.provider_name || t.provider_id || '') + T(' 失败</div>') +
        (t.error_code ? '　<code class="err-code">' + esc(t.error_code) + '</code>' : '') +
        (t.error ? '<div class="result-line">' + esc(t.error) + '</div>' : '') +
        (t.advice ? T('<div class="result-line">怎么办：') + esc(t.advice) + '</div>' : '') +
        '</div></div>';
    }
    if (t.ok) {
      const endpoint = t.endpoint_latency_ms !== undefined && t.endpoint_latency_ms !== null ? T('连上代理端口用了 ') + Math.round(t.endpoint_latency_ms) + T(' 毫秒 · ') : '';
      return '<div class="result-box ok">' + icon('check') + T('<div><strong>代理能用</strong>　') + esc(endpoint) +
        T('通过代理查询 ') + esc(t.provider_name || t.provider_id || '') + T(' 用了 ') + Math.round(t.latency_ms) + T(' 毫秒</div></div>');
    }
    const head = t.reachable === false ? T('连不上本地代理') : (T('连上了代理，但通过代理查询') + (t.provider_name ? ' ' + t.provider_name : '') + T('失败'));
    return '<div class="result-box fail">' + icon('alert') + '<div><strong>' + esc(head) + '</strong>' +
      (t.error_code ? '　<code class="err-code">' + esc(t.error_code) + '</code>' : '') +
      (t.endpoint_latency_ms ? T('　端口延迟 ') + Math.round(t.endpoint_latency_ms) + ' ms' : '') +
      (t.error ? '<div class="result-line">' + esc(t.error) + '</div>' : '') +
      (t.advice ? T('<div class="result-line">怎么办：') + esc(t.advice) + '</div>' : '') +
      '</div></div>';
  }

  function scanResultHtml() {
    const sc = ui.proxyScan;
    if (!sc) return '';
    const found = sc.found || [];
    let h = '<div class="scan-box">';
    h += T('<div class="scan-head"><strong>扫描结果</strong><span class="scan-time">') + esc(fmtTime(sc.scanned_at)) + '</span></div>';
    if (found.length) {
      h += '<div class="scan-tags">' + found.map((it) => {
        const url = it.url || ((it.type === 'socks5' ? 'socks5' : 'http') + '://' + it.host + ':' + it.port);
        return '<button class="scan-tag" type="button" data-action="use-proxy" data-type="' + esc(it.type || 'http') + '" data-host="' + esc(it.host || '127.0.0.1') + '" data-port="' + esc(it.port || '') + T('" title="点击填入表单">') +
          esc((it.type || 'http').toUpperCase()) + ' · ' + esc((it.host || '127.0.0.1') + ':' + it.port) + '</button>';
      }).join('') + '</div>';
      h += T('<div class="scan-hint">点一下可以填到上面的表单里（只扫描了本机 127.0.0.1 的常用端口）。</div>');
    } else {
      h += T('<div class="scan-hint">在常用端口（7890 / 7897 / 10808 / 10809 / 1080 / 8080 / 8888 等）上没有发现能连上的本地代理。</div>');
    }
    const sp = sc.system_proxy || {};
    const ep = sc.env_proxy || {};
    const envKeys = Object.keys(ep);
    h += '<div class="ref-lines">' +
      T('<div class="ref-line"><span class="ref-label">Windows 系统代理（仅供参考）</span><span class="ref-value">') + (sp.enabled ? esc(sp.server || '') : (sp.server ? T('没开启（已填 ') + esc(sp.server) + '）' : T('没开启'))) + '</span></div>' +
      T('<div class="ref-line"><span class="ref-label">环境变量里的代理（仅供参考）</span><span class="ref-value">') + (envKeys.length ? envKeys.map((k) => '<code>' + esc(k) + '=' + esc(ep[k]) + '</code>').join(' ') : T('无')) + '</span></div>' +
      '</div>';
    h += '</div>';
    return h;
  }

  function renderProxyPage() {
    const el = $('#page-proxy');
    if (!el) return;
    seedProxyForm(false);
    const f = ui.proxyForm;
    const p = S.proxy || {};
    const lp = S.local_proxy || {};
    const busy = !!ui.busy;
    const localRunning = !!lp.running;
    const localMode = isLocalMode();
    const proxyOk = proxyUsable(p);
    const lockAttr = localRunning ? ' disabled' : '';
    const formTransparent = f.mode === 'transparent';
    const eg = transparentPathState();

    /* ① 本地 HTTP / SOCKS5 代理 / 透明代理 */
    let h = '<div class="proxy-stack">';
    const proxyCollapsed = !!(ui.collapsed && ui.collapsed.proxy);
    const proxyPill = isTransparentProxy(p)
      ? (eg.verified
        ? '<span class="pill good">' + icon('check') + T('透明代理 · 代理路径已验证</span>')
        : '<span class="pill warn">' + icon('alert') + T('透明代理 · 代理路径未验证</span>'))
      : (p.enabled ? '<span class="pill good">' + icon('check') + T('已启用</span>') : T('<span class="pill">未启用</span>'));
    if (proxyCollapsed) {
      h += '<section class="panel-card is-collapsed">' +
        '<div class="collapsed-bar">' +
          '<div class="collapsed-main">' + icon('route') +
            T('<div class="collapsed-text"><div class="collapsed-title"><span>代理 / 联网方式</span>') + proxyPill + '</div>' +
            T('<div class="collapsed-sub">当前保存：<code>') + esc(proxyDisplay(p)) + '</code>' + (localRunning ? T(' · 本地 DNS 代理运行中（配置已锁定）') : '') + '</div></div>' +
          '</div>' +
          collapseBtn('proxy', true) +
        '</div></section>';
    } else {
    h += '<section class="panel-card">' +
      '<div class="panel-head">' +
        '<div class="panel-title">' + icon('route') + T('<h3>代理 / 联网方式</h3>') + proxyPill + '</div>' +
        T('<div class="panel-head-right"><span class="panel-meta">当前保存：<code>') + esc(proxyDisplay(p)) + '</code></span>' + collapseBtn('proxy', false) + '</div>' +
      '</div>' +
      T('<p class="panel-sub">如果你用的是普通代理软件（Clash Verge、v2rayN 等），选「本地代理」并填地址和端口；如果你用的是透明代理 / TUN / 全局接管，不需要填写本地端口，选「透明代理 / TUN」即可。透明模式下，DNS Shield 会先确认系统路由确实把发往境外 DNS 的流量送进 TUN 网卡，并实际连一次 DoH；无法确认时显示「代理路径未验证」并拒绝直连境外 DNS，不会偷偷绕过 TUN。只影响本程序，不会改 Windows 的系统代理。</p>') +
      (localRunning ? '<div class="alert info">' + icon('lock') + T('<div><strong>代理设置暂时锁住了：</strong>本地 DNS 转发正在运行，这时候改地址或关掉代理，会让转发中断。要改的话，先去下面「本地 DNS 转发」点「关闭并恢复原 DNS」。</div></div>') : '') +
      '<div class="form-grid">' +
        T('<label class="field field-wide"><span class="field-label">联网方式</span><select class="input" data-proxy-field="mode"') + lockAttr + '>' +
          '<option value="proxy"' + (!formTransparent ? ' selected' : '') + '>' + T('本地 HTTP / SOCKS5 代理（填地址和端口）') + '</option>' +
          '<option value="transparent"' + (formTransparent ? ' selected' : '') + '>' + T('透明代理 / TUN（无需本地端口）') + '</option>' +
        '</select></label>' +
      '</div>' +
      (formTransparent
        ? (eg.verified
          ? T('<div class="alert info">' + icon('check') + '<div><strong>代理路径已验证：</strong>系统路由显示发往境外 DNS 的流量经过 TUN 网卡，并且实际加密查询已经通过这条路径成功。DNS 加密状态和代理出口验证状态是分开检查的。</div></div>')
          : T('<div class="alert warn">' + icon('alert') + '<div><strong>代理路径未验证：</strong>') + esc(eg.reason || T('无法确认发往境外 DNS 的流量经过 TUN 网卡')) + T('<div class="result-line">透明模式不需要填写代理服务器；需要先打开透明代理 / TUN，并让系统路由接管发往境外 DNS 的流量。无法确认时 DNS Shield 会直接报错，不会改走本地直连。可点下面「测试连接」重新检查。</div></div></div>'))
        : '<div class="form-grid">' +
        T('<label class="field"><span class="field-label">代理类型</span><select class="input" data-proxy-field="type"') + lockAttr + '>' +
          '<option value="http"' + (f.type === 'http' ? ' selected' : '') + '>HTTP CONNECT</option>' +
          '<option value="socks5"' + (f.type === 'socks5' ? ' selected' : '') + '>SOCKS5</option>' +
        '</select></label>' +
        T('<label class="field field-wide"><span class="field-label">代理主机 / 地址</span><input class="input" type="text" spellcheck="false" autocomplete="off" data-proxy-field="host" value="') + esc(f.host) + T('" placeholder="127.0.0.1 或直接粘贴 http://127.0.0.1:7890 / socks5://127.0.0.1:10808"') + lockAttr + '></label>' +
        T('<label class="field"><span class="field-label">端口</span><input class="input" type="text" inputmode="numeric" autocomplete="off" data-proxy-field="port" value="') + esc(f.port) + '" placeholder="7890"' + lockAttr + '></label>' +
        T('<label class="field"><span class="field-label">用户名（可选）</span><input class="input" type="text" spellcheck="false" autocomplete="off" data-proxy-field="username" value="') + esc(f.username) + T('" placeholder="代理需要账号时填写"') + lockAttr + '></label>' +
        T('<label class="field"><span class="field-label">密码（可选）</span><input class="input" type="password" autocomplete="new-password" data-proxy-field="password" value="') + esc(f.password) + '" placeholder="' + (f.hasPassword ? T('已保存（留空表示不改）') : T('代理需要账号时填写')) + '"' + lockAttr + '></label>' +
      '</div>' +
      '<label class="switch-row"><input type="checkbox" data-proxy-field="enabled"' + (f.enabled ? ' checked' : '') + lockAttr + '><span class="switch-ui"></span>' +
        T('<span class="switch-text"><strong>启用本地代理</strong><span>打开后，DNS Shield 会让代理去连 DNS 服务商；关掉就直连。</span></span></label>') +
      (f.hasPassword ? '<label class="check-row"><input type="checkbox" data-proxy-field="clearPassword"' + (f.clearPassword ? ' checked' : '') + lockAttr + T('><span>清除已保存的代理密码</span></label>') : '')) +
      '<div class="panel-actions">' +
        '<button class="btn btn-primary btn-sm" type="button" data-action="proxy-save"' + (busy || localRunning ? ' disabled' : '') + '>' + icon('check') + T('保存配置</button>') +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="proxy-test"' + (busy || ui.proxyTestBusy ? ' disabled' : '') + '>' + icon(ui.proxyTestBusy ? 'refresh' : 'bolt', ui.proxyTestBusy ? 'spin' : '') + (ui.proxyTestBusy ? T('测试中…') : T('测试连接')) + '</button>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="proxy-scan"' + (busy || ui.proxyScanBusy ? ' disabled' : '') + '>' + icon(ui.proxyScanBusy ? 'refresh' : 'scan', ui.proxyScanBusy ? 'spin' : '') + (ui.proxyScanBusy ? T('扫描中…') : T('扫描本机代理')) + '</button>' +
        T('<label class="inline-select"><span>测试目标</span><select class="input input-sm" data-proxy-test-provider>') + providerOptions(ui.proxyTestProvider, true) + '</select></label>' +
      '</div>' +
      proxyTestResultHtml() +
      scanResultHtml() +
      '<div class="footnote">' + icon('info') + (formTransparent
        ? T('<span>「测试连接」会先检查 TUN 网卡和发往上游的路由，再实际发一次加密查询；只有两者都成功才显示「代理路径已验证」，否则显示「代理路径未验证」。演示模式不会伪造成功。</span>')
        : T('<span>「测试连接」会先看代理端口通不通，再通过代理向选中的 DNS 服务商发一次加密查询。密码只保存在这台电脑的 <code>state.json</code> 里，界面和状态接口都不会返回明文。</span>')) + '</div>' +
    '</section>';
    }

    /* ② 本地 DNS 代理模式 */
    const routeLabel = isTransparentProxy(p) ? T('经透明代理（无需本地端口）') : (p.enabled ? (T('经过本地代理 ') + proxyDisplay(p)) : T('直接连接 DNS 节点'));
    const lpMode = ui.lpMode === 'split' ? 'split' : 'single';
    const lpDomestic = ui.lpDomestic || lp.domestic_provider_id || 'alidns';
    const lpProvider = ui.lpProvider || lp.foreign_provider_id || lp.upstream_provider_id || 'cloudflare';
    const lpUnknown = normUnknownPolicy(ui.lpUnknownPolicy || lp.unknown_policy);
    const actualSplit = localRunning ? lp.mode === 'split' : lpMode === 'split';
    const domProv = providerById(lpDomestic);
    const forProv = providerById(lpProvider);
    const domSelectedName = domProv ? T(domProv.name) : '—';
    const forSelectedName = forProv ? T(forProv.name) : '—';
    const domActualName = localRunning && actualSplit ? (lp.domestic_name || domSelectedName) : domSelectedName;
    const forActualName = localRunning ? (lp.upstream_name || forSelectedName) : forSelectedName;
    const splitRoute = T('国内 ') + domActualName + T(' 直连 · 国外 ') + forActualName + (isTransparentProxy(p) ? T(' 经透明代理') : T(' 经代理')) + T(' · 未知域名：') + unknownPolicyLabel(lpUnknown);
    const normalRouteLabel = actualSplit ? splitRoute : routeLabel;
    const lpCanEnable = localRunning || proxyOk;
    const lpCollapsed = !!(ui.collapsed && ui.collapsed.localdns);
    const lpStatusPill = localRunning ? '<span class="pill good">' + icon('check') + T('运行中</span>') : T('<span class="pill">已停止</span>');
    const rules = S.rules || {};
    const rulesReady = !!rules.ready;
    const rulesSummary = rulesReady
      ? T('国内域名 ') + (rules.domestic_domains || 0) + T(' 条 · 国外域名 ') + (rules.foreign_domains || 0) + T(' 条 · 中国 IP 段 ') + (rules.cn_ip_ranges || 0) + T(' 段')
      : T('正在使用内置兜底规则，点「更新分流规则」下载完整规则库');
    const rulesUpdated = rules.updated_at ? (String(rules.updated_at).indexOf('unix:') === 0 ? T('本地缓存文件') : fmtFull(rules.updated_at)) : '—';
    const lpModeLabel = actualSplit
      ? (isTransparentProxy(p) ? T('智能分流（国内直连 / 国外走透明代理）') : T('智能分流（国内直连 / 国外走代理）'))
      : (isTransparentProxy(p) ? T('单上游（境外 DNS 经透明代理）') : T('单上游（境外 DNS 经代理）'));

    if (lpCollapsed) {
      const lpLine = localRunning
        ? T('模式：') + (actualSplit ? T('智能分流') : T('单上游')) + ' · ' + normalRouteLabel + T(' · 已转发 ') + (lp.queries || 0) + T(' 次（成功 ') + (lp.success || 0) + T(' / 失败 ') + (lp.failed || 0) + '）'
        : T('已停止 · 本机监听 127.0.0.1:53 / [::1]:53');
      h += '<section class="panel-card is-collapsed">' +
        '<div class="collapsed-bar">' +
          '<div class="collapsed-main">' + icon('server') +
            T('<div class="collapsed-text"><div class="collapsed-title"><span>本地 DNS 转发</span>') + lpStatusPill + (localMode ? T('<span class="pill info">正在使用</span>') : '') + '</div>' +
            '<div class="collapsed-sub">' + esc(lpLine) + (lp.error ? T(' · 异常：') + esc(lp.error) : '') + '</div></div>' +
          '</div>' +
          collapseBtn('localdns', true) +
        '</div></section>';
    } else {
    h += '<section class="panel-card">' +
      '<div class="panel-head">' +
        '<div class="panel-title">' + icon('server') + T('<h3>本地 DNS 转发</h3>') +
          lpStatusPill +
          (localMode ? T('<span class="pill info">正在使用</span>') : '') +
        '</div>' +
        T('<div class="panel-head-right"><span class="panel-meta">本机监听 <code>127.0.0.1:53</code> / <code>[::1]:53</code>（UDP + TCP）</span>') + collapseBtn('localdns', false) + '</div>' +
      '</div>' +
      T('<p class="panel-sub">这个模式不依赖 Windows 自带的加密 DNS：它把网卡的 IPv4 / IPv6 DNS 改成 <code>127.0.0.1</code> / <code>::1</code>，让 DNS Shield 在本机 53 端口接住查询，再加密发给上游。上游不通时会直接返回失败，不会偷偷改回明文 DNS。关闭、恢复、重置或退出程序时，会按之前保存的设置还原原来的 DNS。</p>') +
      '<div class="alert info">' + icon('info') + T('<div><strong>智能分流：</strong>国内域名走国内 DoH 直连，国外域名走境外 DoH（经本地代理）。未知域名有三种策略可选：国内优先（先问国内，返回的 IP 不在中国大陆时再改用国外上游）、国外优先（直接走国外上游）、隐私优先（绝不向国内 DNS 发送，国外上游失败直接返回 SERVFAIL）。规则来自 Loyalsoldier 域名列表和 GeoIP 中国 IP 库，启动后自动检查更新，也可以手动更新。</div></div>') +
      (!localRunning && !proxyOk ? '<div class="alert warn">' + icon('alert') + T('<div><strong>先选好联网方式：</strong>用普通代理软件就在上面选「本地代理」并填地址端口；用透明代理 / TUN 就选「透明代理 / TUN（无需本地端口）」。保存后才能开启本地 DNS 转发或智能分流。</div></div>') : '') +
      ((lp.error ? '<div class="alert error">' + icon('alert') + T('<div><strong>本地转发服务异常：</strong>') + esc(lp.error) + '</div></div>' : '')) +
      ((localRunning && lp.ipv6_listen && !lp.ipv6_listen.ready) ? '<div class="alert warn">' + icon('alert') + T('<div><strong>IPv6 本地 DNS 监听未全部成功：</strong>') + esc((lp.ipv6_listen.errors && lp.ipv6_listen.errors.length ? lp.ipv6_listen.errors.join('；') : T('UDP 53 / TCP 53 未全部成功'))) + T('。系统 IPv6 DNS 不会配置为 ::1；走 IPv6 的查询可能绕过加密。</div></div>') : '') +
      ((isTransparentProxy(p) && !eg.verified) ? '<div class="alert warn">' + icon('alert') + T('<div><strong>代理路径未验证：</strong>') + esc(eg.reason || T('无法确认发往境外 DNS 的流量经过 TUN 网卡')) + T('。为避免流量绕过透明代理，DNS Shield 不会直接连接境外 DNS；境外查询会直接失败。</div></div>') : '') +
      '<div class="kv-grid">' +
        T('<div class="kv-row"><span class="kv-label">运行状态</span><span class="kv-value ') + (localRunning ? 'good' : '') + '">' + (localRunning ? T('运行中') : T('已停止')) + (lp.simulated ? T('（演示模式）') : '') + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">监听地址</span><span class="kv-value mono">') + esc((lp.listen && lp.listen.length ? lp.listen : (localRunning ? ['127.0.0.1:53'] : [])).join(' · ') || T('未监听')) + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">IPv6 本地 DNS</span><span class="kv-value ') + (localRunning ? (lp.ipv6_listen && lp.ipv6_listen.ready ? 'good' : 'bad') : '') + '">' + (localRunning ? (lp.ipv6_listen && lp.ipv6_listen.ready ? T('UDP 53 / TCP 53 均已监听') : T('未就绪（不会把系统 IPv6 DNS 设为 ::1）')) : '—') + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">转发模式</span><span class="kv-value">') + esc(localRunning ? lpModeLabel : (lpMode === 'split' ? T('智能分流（待开启）') : T('单上游（待开启）'))) + '</span></div>' +
        (actualSplit
          ? T('<div class="kv-row"><span class="kv-label">国内上游</span><span class="kv-value">') + esc(domActualName) + T('（直连）</span></div>') +
            T('<div class="kv-row"><span class="kv-label">国外上游</span><span class="kv-value">') + esc(forActualName) + (isTransparentProxy(p) ? T('（经透明代理）</span></div>') : T('（经本地代理）</span></div>')) +
            T('<div class="kv-row"><span class="kv-label">未知域名策略</span><span class="kv-value">') + esc(unknownPolicyLabel(lpUnknown)) + '</span></div>' +
            T('<div class="kv-row"><span class="kv-label">查询分布</span><span class="kv-value">国内 ') + (lp.domestic_queries || 0) + T(' · 国外 ') + (lp.foreign_queries || 0) + T(' · IP 兜底 ') + (lp.ip_fallback_queries || 0) + T(' · 隐私优先 ') + (lp.privacy_queries || 0) + '</span></div>'
          : T('<div class="kv-row"><span class="kv-label">上游服务商</span><span class="kv-value">') + esc(forActualName || (localRunning ? '—' : T('没有运行'))) + '</span></div>') +
        T('<div class="kv-row"><span class="kv-label">查询路线</span><span class="kv-value">') + esc(localRunning ? normalRouteLabel : '—') + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">已转发查询</span><span class="kv-value">') + (lp.queries || 0) + T(' <span class="kv-dim">（成功 ') + (lp.success || 0) + T(' / 失败 ') + (lp.failed || 0) + '）</span></span></div>' +
        T('<div class="kv-row"><span class="kv-label">最近延迟</span><span class="kv-value">') + (lp.last_latency_ms !== null && lp.last_latency_ms !== undefined ? Math.round(lp.last_latency_ms) + ' ms' : '—') + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">最近一次错误</span><span class="kv-value ') + (lp.last_error ? 'bad' : '') + '">' + esc(lp.last_error || T('无')) + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">规则库</span><span class="kv-value ') + (rulesReady ? '' : 'bad') + '">' + esc(rulesSummary) + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">规则更新时间</span><span class="kv-value">') + esc(rulesUpdated) + (rules.last_error ? T(' · 最近更新失败：') + esc(rules.last_error) : '') + '</span></div>' +
        T('<div class="kv-row"><span class="kv-label">启动时间</span><span class="kv-value">') + esc(fmtFull(lp.started_at)) + '</span></div>' +
      '</div>' +
      '<div class="panel-actions">' +
        T('<label class="inline-select"><span>转发模式</span><select class="input input-sm" data-lp-mode') + (busy ? ' disabled' : '') + '>' +
          '<option value="split"' + (lpMode === 'split' ? ' selected' : '') + '>' + T('智能分流（国内 + 国外）') + '</option>' +
          '<option value="single"' + (lpMode === 'single' ? ' selected' : '') + '>' + T('单上游（仅境外）') + '</option>' +
        '</select></label>' +
        (lpMode === 'split'
          ? T('<label class="inline-select"><span>国内上游（直连）</span><select class="input input-sm" data-lp-domestic') + (busy ? ' disabled' : '') + '>' + providerOptions(lpDomestic, false, false, true) + '</select></label>' +
            T('<label class="inline-select"><span>国外上游（走代理）</span><select class="input input-sm" data-lp-provider') + (busy ? ' disabled' : '') + '>' + providerOptions(lpProvider, false, true) + '</select></label>' +
            T('<label class="inline-select"><span>未知域名策略</span><select class="input input-sm" data-lp-unknown-policy') + (busy ? ' disabled' : '') + '>' +
              '<option value="domestic"' + (lpUnknown === 'domestic' ? ' selected' : '') + '>' + T('国内优先（先问国内，非国内 IP 再走国外）') + '</option>' +
              '<option value="foreign"' + (lpUnknown === 'foreign' ? ' selected' : '') + '>' + T('国外优先（直接走国外）') + '</option>' +
              '<option value="privacy"' + (lpUnknown === 'privacy' ? ' selected' : '') + '>' + T('隐私优先（不发给国内，国外失败即失败）') + '</option>' +
            '</select></label>'
          : T('<label class="inline-select"><span>上游服务商（只列境外）</span><select class="input input-sm" data-lp-provider') + (busy ? ' disabled' : '') + '>' + providerOptions(lpProvider, false, true) + '</select></label>') +
        '<button class="btn btn-primary btn-sm" type="button" data-action="lp-apply"' + ((busy || !lpCanEnable) ? ' disabled' : '') + ' title="' + (!lpCanEnable ? T('请先在「代理 / 联网方式」里选本地代理或透明代理并保存') : '') + '">' + icon(localRunning ? 'refresh' : 'power') + (localRunning ? (lpMode === 'split' ? T('应用分流配置') : T('切换上游')) : (lpMode === 'split' ? T('开启智能分流') : T('开启本地 DNS 转发'))) + '</button>' +
        (localRunning ? '<button class="btn btn-ghost btn-sm" type="button" data-action="lp-restart"' + (busy ? ' disabled' : '') + '>' + icon('refresh') + T('重新启动</button>') : '') +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="lp-rules-update"' + (busy ? ' disabled' : '') + '>' + icon(busy === 'lrules' ? 'refresh' : 'globe', busy === 'lrules' ? 'spin' : '') + (busy === 'lrules' ? T('更新规则中…') : T('更新分流规则')) + '</button>' +
        ((localRunning || localMode) ? '<button class="btn btn-danger-ghost btn-sm" type="button" data-action="lp-disable"' + (busy ? ' disabled' : '') + '>' + icon('ban') + T('关闭并恢复原 DNS</button>') : '') +
      '</div>' +
      '<div class="footnote">' + icon('alert') + T('<span>本地模式下，系统把这台电脑的查询发给 <code>127.0.0.1:53</code>，这一段只在电脑内部走，不会出网卡；发到外面的，是经过代理的 HTTPS（443）加密查询。开启前程序会先检查国内上游直连是否可用、代理端口能不能连上，以及能不能通过代理查到境外结果。运行期间代理设置会锁住，免得误改导致上不了网。这个模式需要程序一直开着并占用 53 端口；如果 53 端口被别的 DNS 软件占了，会启动失败。</span></div>') +
    '</section>';
    }

    /* ③ 网络诊断 */
    const d = S.diagnose || null;
    h += '<section class="panel-card">' +
      '<div class="panel-head">' +
        '<div class="panel-title">' + icon('scan') + T('<h3>网络诊断</h3>') +
          (d ? '<span class="pill info">' + icon('clock') + esc(fmtTime(d.checked_at)) + '</span>' : '') +
        '</div>' +
        '<div class="panel-actions compact">' +
          '<button class="btn btn-primary btn-sm" type="button" data-action="diagnose"' + (busy ? ' disabled' : '') + '>' + icon(busy === 'diagnose' ? 'refresh' : 'scan', busy === 'diagnose' ? 'spin' : '') + (busy === 'diagnose' ? T('诊断中…') : (d ? T('重新诊断') : T('开始诊断'))) + '</button>' +
        '</div>' +
      '</div>';
    if (!d) {
      h += T('<div class="diag-empty">会分别测试当前上游、AliDNS、Cloudflare 的“直接连接”和“通过本地代理”，同时扫一下电脑上的代理端口，并给出排查建议。诊断只做检查，不会改网卡的 DNS 或代理设置。</div>');
    } else {
      const sum = d.summary || {};
      const pe = d.proxy_endpoint || {};
      h += '<div class="diag-summary">' +
        '<span class="pill ' + (sum.direct_ok === sum.direct_total && sum.direct_total ? 'good' : 'warn') + '">' + icon('globe') + T('直接连接可用 ') + (sum.direct_ok || 0) + ' / ' + (sum.direct_total || 0) + '</span>' +
        '<span class="pill ' + (sum.proxy_total > 0 ? (sum.proxy_ok === sum.proxy_total ? 'good' : 'warn') : '') + '">' + icon('route') + T('走代理可用 ') + (sum.proxy_ok || 0) + ' / ' + (sum.proxy_total || 0) + '</span>' +
        '<span class="pill ' + (pe.reachable ? 'good' : (pe.enabled ? 'danger' : '')) + '">' + icon('server') + T('代理端口：') +
          (pe.enabled ? (pe.reachable ? T('能连上，') + Math.round(pe.latency_ms) + ' ms' : T('连不上')) : (pe.configured ? T('没开启（已填 ') + esc((pe.host || '') + ':' + (pe.port || '')) + '）' : T('没配置'))) + '</span>' +
        (pe.enabled && pe.host ? '<span class="pill">' + esc(((pe.type === 'socks5') ? 'SOCKS5' : 'HTTP') + ' ' + pe.host + ':' + pe.port) + '</span>' : '') +
      '</div>';
      if (pe.enabled && !pe.reachable && pe.error) {
        h += '<div class="result-box fail">' + icon('alert') + '<div><strong>' + esc(pe.error) + '</strong>' + (pe.error_code ? '　<code class="err-code">' + esc(pe.error_code) + '</code>' : '') + (pe.advice ? T('<div class="result-line">建议：') + esc(pe.advice) + '</div>' : '') + '</div></div>';
      }
      h += T('<div class="diag-table-wrap"><table class="diag-table"><thead><tr><th>测试目标</th><th>直接连接</th><th>通过本地代理</th></tr></thead><tbody>');
      (d.rows || []).forEach((r) => {
        h += '<tr>' +
          '<td><div class="diag-target"><strong>' + esc(r.name) + '</strong>' + (r.current ? T('<span class="pill info">当前上游</span>') : '') + '</div>' +
            '<div class="diag-target-sub mono">' + esc(r.host || '') + (r.ip ? ' · ' + esc(r.ip) : '') + '</div></td>' +
          '<td>' + probeCell(r.direct) + '</td>' +
          '<td>' + (r.proxy ? probeCell(r.proxy) : T('<span class="probe-muted">没开本地代理，跳过</span>')) + '</td>' +
        '</tr>';
      });
      h += '</tbody></table></div>';
      const advice = d.advice || [];
      if (advice.length) {
        h += '<div class="advice-box"><div class="advice-title">' + icon('info') + T('排查建议</div><ul>') + advice.map((a) => '<li>' + esc(a) + '</li>').join('') + '</ul></div>';
      }
      const fp = d.found_ports || [];
      h += '<div class="ref-lines">' +
        T('<div class="ref-line"><span class="ref-label">找到的本机代理端口</span><span class="ref-value">') + (fp.length
          ? fp.map((it) => '<button class="scan-tag sm" type="button" data-action="use-proxy" data-type="' + esc(it.type || 'http') + '" data-host="' + esc(it.host || '127.0.0.1') + '" data-port="' + esc(it.port || '') + '">' + esc((it.type || 'http').toUpperCase() + ' ' + (it.host || '127.0.0.1') + ':' + it.port) + '</button>').join(' ')
          : T('没有发现')) + '</span></div>' +
        (() => {
          const sp = d.system_proxy || {};
          const ep = d.env_proxy || {};
          const keys = Object.keys(ep);
          return T('<div class="ref-line"><span class="ref-label">Windows 系统代理（仅供参考）</span><span class="ref-value">') + (sp.enabled ? esc(sp.server || '') : (sp.server ? T('没开启（已填 ') + esc(sp.server) + '）' : T('没开启'))) + '</span></div>' +
            T('<div class="ref-line"><span class="ref-label">环境变量里的代理（仅供参考）</span><span class="ref-value">') + (keys.length ? keys.map((k) => '<code>' + esc(k) + '=' + esc(ep[k]) + '</code>').join(' ') : T('无')) + '</span></div>';
        })() +
      '</div>' +
      '<div class="footnote">' + icon('info') + T('<span>诊断只看不改。结果可以帮你判断“境外 DNS 连不上”是因为网络挡了 443、代理没开或没启用，还是代理规则不让连。</span></div>');
    }
    h += '</section></div>';

    el.innerHTML = h;
  }

  /* ------------------------------------------------------------ 总渲染 */
  function render() {
    syncBusyVisual();
    if (!S) return;
    renderChrome();
    const renderPage = {home:renderHomePage, dns:renderDnsPage, speed:renderSpeedPage,
      proxy:renderProxyPage, leak:renderLeakPage, guide:renderGuidePage};
    const page = $('#page-' + ui.page);
    renderPage[ui.page]();
    if (['dns','speed','proxy'].includes(ui.page)) {
      const tabs = ['dns','speed','proxy'].map(k => '<button class="btn ' +
        (ui.page === k ? 'btn-primary' : 'btn-ghost') + '" data-action="nav" data-page="' +
        k + '">' + T(PAGE_META[k].title) + '</button>').join('');
      page.insertAdjacentHTML('afterbegin','<div class="quick-actions">' + tabs + '</div>' +
        (ui.page === 'dns' ? routeControls() : ''));
    } else if (ui.page === 'leak') {
      page.insertAdjacentHTML('afterbegin','<div class="quick-actions"><button class="btn btn-ghost" data-action="restore">' +
        T('恢复原设置') + '</button><button class="btn btn-ghost" data-action="reset">' +
        T('改回自动获取（DHCP）') + '</button><button class="btn btn-ghost" data-action="open-login">' +
        T('打开登录页') + '</button></div>' + webRtcControl());
    }
    renderOverlay();
  }

  /* ------------------------------------------------------------ 业务动作 */
  async function runAutoSelectFromSwitch() {
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'auto';
    const workToken = showWork(
      '正在测速并自动选择最快的 DNS',
      ['测试国内加密 DNS', '测试境外加密 DNS', '按延迟排序并选择最快节点', '启用并检查加密 DNS'],
      '当前还没有测速结果，会先测试所有节点，再自动启用当前网络下能用的最快一个。',
      { icon: 'bolt', stepEvery: 1100 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/auto', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (res && res.ok) {
      hideWork(workToken);
      render();
      const best = res.provider_id ? providerById(res.provider_id) : null;
      const title = res.already_active ? T('现在用的已经是最快 DNS') : T('已经自动选好最快的 DNS');
      const text = res.message || ((best ? best.name : T('加密 DNS')) + T(' 已启用'));
      toast('success', title, text);
      if (!res.already_active) window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      ui.overlay = {
        type: 'error',
        title: T('自动选择失败'),
        desc: (res && res.error) || errMsg || T('测速或切换没有成功，请检查网络或代理设置后重试'),
        details: [],
      };
      render();
    }
  }

  function toggleDnsProtection() {
    if (ui.busy || !S) return;
    const on = protectionOn();
    const lp = S.local_proxy || {};
    if (on) {
      if (isLocalMode() || lp.running) {
        showConfirm({
          title: T('关掉加密 DNS？'),
          desc: T('会停止本地 DNS 转发，并把系统 DNS 改回开启前的设置。关掉后，域名查询就不再加密了。'),
          confirmLabel: T('关掉并恢复 DNS'),
          cancelLabel: T('取消'),
          danger: true,
          icon: 'power',
          onConfirm: () => { closeOverlay(); lpDisable(); },
        });
      } else if (S.managed) {
        confirmRestore();
      } else {
        confirmReset();
      }
      return;
    }
    if (isLocalMode()) {
      lpApply();
      return;
    }
    if (noUsableSpeedData()) {
      runAutoSelectFromSwitch();
      return;
    }
    const id = autoCandidateId();
    if (!id) {
      if (regionKnownCn()) {
        toast('warn', T('没有可用的国内 DNS'), T('现在能连上的最快节点都是境外的。在国内要先配好本地代理并开启本地 DNS 转发，才能用境外 DNS。'));
      } else {
        toast('warn', T('没有能用的 DNS'), T('先到「测速」重新测一次，或者手动选一个服务商。'));
      }
      return;
    }
    applyProvider(id, { auto: true });
  }

  function homePowerToggle() {
    if (ui.busy || !S) return;
    if (S.managed && !protectionOn()) { confirmRestore(); return; }
    if (protectionOn()) { toggleDnsProtection(); return; }
    ui.lpMode = ui.homeMode;
    if (ui.homeMode === 'single') { homeApplySingle(); return; }
    if (!proxyUsable(S.proxy)) { chooseHomeMode('split'); return; }
    lpApply();
  }

  async function applyProvider(id, options) {
    if (ui.busy) return;
    const p = providerById(id);
    if (!p) return;
    const noSpeed = noUsableSpeedData();
    if (p.region === 'intl') {
      const regionSeq = ui.seq || 0;
      showWork(
        '正在确认你的公网位置',
        ['检查当前网络出口位置', '判断境外 DNS 是否可以直接启用'],
        '境外 DNS 要先确认你是否在中国大陆，才能决定启用方式，请稍候…',
        { icon: 'globe', stepEvery: 800 }
      );
      render();
      const reg = await loadRegionInfo(true);
      if (regionSeq !== (ui.seq || 0)) return;
      if (reg && reg.ok && reg.is_mainland_china) {
        const localNow = isLocalMode();
        const desc = localNow
          ? T('你现在在中国大陆（') + (reg.country ? T(reg.country) : T('中国')) + '，IP ' + (reg.ip || '—') + T('）。境外 DNS（') + T(p.name) + T('）不能直接设成系统加密 DNS。当前已经在用本地 DNS 转发，请到「代理与诊断」的「本地 DNS 转发」里换上游。')
          : T('你现在在中国大陆（') + (reg.country ? T(reg.country) : T('中国')) + '，IP ' + (reg.ip || '—') + T('）。境外 DNS（') + T(p.name) + T('）一般直连不上，需要先开本地 DNS 转发：先到「代理与诊断」配好本地 HTTP / SOCKS5 代理并启用，再回到「本地 DNS 转发」里选这个境外服务商。');
        ui.overlay = {
          type: 'confirm',
          icon: 'route',
          title: T('需要先开本地 DNS 转发'),
          desc: desc,
          confirmLabel: T('去代理与诊断'),
          cancelLabel: T('取消'),
          onConfirm: () => { closeOverlay(); setPage('proxy'); },
        };
        render();
        return;
      }
    }
    const seq = ui.seq || 0;
    ui.busy = 'apply';
    const workToken = showWork(
      T('正在切换到 ') + T(p.name),
      ['检查当前网络与代理状态', '写入加密 DNS 记录', '修改活动网卡 DNS 配置', '刷新解析缓存并检查生效状态'],
      '正在把系统 DNS 切换到所选加密 DNS，并确认设置已经生效。',
      { icon: 'lock', stepEvery: 850 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/apply', { method: 'POST', body: { provider_id: id } });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (res && res.ok) {
      const manualNoSpeed = noSpeed && !(options && options.auto);
      hideWork(workToken);
      ui.overlay = manualNoSpeed ? {
        type: 'notice',
        icon: 'alert',
        danger: true,
        title: '已按手动选择切换，但还没有测速数据',
        desc: '无dns测速数据，如切换后无法上网，请恢复dns自动获取，测速后再选择能连通的dns连接',
        confirmLabel: '知道了',
      } : null;
      render();
      const warnings = res.warnings || [];
      if (manualNoSpeed) {
        toast('warn', T('已手动切换到 ') + T(p.name), T('无dns测速数据，如切换后无法上网，请恢复dns自动获取，测速后再选择能连通的dns连接'));
      } else if (warnings.length) {
        toast('warn', T('已切换到 ') + T(p.name), warnings[0] + (warnings.length > 1 ? T('（另外还有 ') + (warnings.length - 1) + T(' 条提示，详见页面）') : ''));
      } else {
        toast('success', T('已切换到 ') + T(p.name), T('加密 DNS 已经生效，系统查询会走加密连接'));
      }
      window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      const message = (res && res.error) || errMsg || T('切换没有成功，请稍后再试');
      if (S.managed) ui.appliedRoute = '';
      ui.overlay = { type: 'error', title: T('切换失败'), desc: message, details: (res && res.warnings) || [] };
      render();
    }
  }

  function confirmRestore() {
    if (!S.managed) {
      toast('info', T('没有保存原来的设置'), T('需要先启用一次加密 DNS，程序才能记住原来的 DNS 设置。'));
      return;
    }
    showConfirm({
      title: T('恢复原来的 DNS？'),
      desc: T('会把系统 DNS 改回启用前的样子（原来是自动获取就改回 DHCP 自动获取），同时还原系统加密 DNS 设置和多网卡限制，并删掉本程序添加或修改过的加密 DNS 记录。加密 DNS 会被关闭。'),
      confirmLabel: T('恢复 DNS'),
      danger: true,
      icon: 'restore',
      onConfirm: doRestore,
    });
  }

  async function doRestore() {
    // 最高优先级恢复：不因其他操作 busy 而拒绝，也不等待它们结束。
    const seq = (ui.seq = (ui.seq || 0) + 1);
    ui.busy = 'restore';
    const workToken = showWork(
      '正在恢复原来的 DNS 设置',
      ['抢占并暂停其他后台操作', '恢复活动网卡的原始 DNS', '还原系统加密 DNS 设置', '刷新解析缓存并确认状态'],
      '已暂停其他操作，优先把系统 DNS 恢复到启用前的状态。',
      { icon: 'restore', stepEvery: 850 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/restore', { method: 'POST', body: {}, timeoutMs: 120000 });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== ui.seq) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (res && res.ok) {
      hideWork(workToken);
      render();
      const warnings = res.warnings || [];
      toast('success', T('已恢复原来的 DNS 设置'), warnings.length ? warnings[0] : T('加密 DNS 已关闭，系统 DNS 回到了之前的状态'));
      window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      ui.overlay = {
        type: 'error',
        title: T('恢复失败'),
        desc: (res && res.error) || errMsg || T('恢复失败，请稍后重试'),
        details: (res && res.warnings) || [],
      };
      render();
    }
  }

  function confirmReset() {
    // 最高优先级 fail-safe：点一下立即执行，不再弹二次确认，也不等待其他操作。
    doReset();
  }

  async function doReset() {
    const seq = (ui.seq = (ui.seq || 0) + 1);
    ui.busy = 'reset';
    const workToken = showWork(
      '正在改回自动获取（DHCP）',
      ['抢占并暂停其他后台操作', '把活动网卡改回自动获取', '清理本程序写入的加密 DNS 记录', '刷新解析缓存并确认网络恢复'],
      '已抢占并暂停其他操作，第一优先级是先让网络恢复通畅。',
      { icon: 'restore', stepEvery: 850, emergency: false }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/reset', { method: 'POST', body: {}, timeoutMs: 120000 });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== ui.seq) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (res && res.ok) {
      hideWork(workToken);
      render();
      const warnings = res.warnings || [];
      toast('success', T('已改回自动获取（DHCP）'), warnings.length ? warnings[0] : T('所有网卡的 DNS 都改回自动获取了，相关设置也已清理'));
      window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      ui.overlay = {
        type: 'error',
        title: T('重置失败'),
        desc: (res && res.error) || errMsg || T('重置失败，请稍后重试'),
        details: (res && res.warnings) || [],
      };
      render();
    }
  }

  async function saveProxy() {
    if (ui.busy || !ui.proxyForm) return;
    const f = ui.proxyForm;
    const transparent = f.mode === 'transparent';
    const portNum = parseInt(String(f.port || '').trim(), 10);
    if (!transparent) {
      if (String(f.host || '').trim() === '') {
        toast('warn', T('请填写代理地址'), T('比如 127.0.0.1，或者直接粘贴 http://127.0.0.1:7890'));
        return;
      }
      if (!Number.isFinite(portNum) || portNum <= 0 || portNum > 65535) {
        toast('warn', T('代理端口不对'), T('请填 1 到 65535 之间的端口号，比如 7890'));
        return;
      }
    }
    const seq = ui.seq || 0;
    ui.busy = 'proxy';
    const workToken = showWork(
      '正在保存代理设置',
      ['检查代理地址与端口', '保存联网方式配置', '刷新当前网络状态'],
      transparent ? '透明代理 / TUN 模式不需要本地端口，正在保存配置。' : '正在保存本地 HTTP / SOCKS5 代理配置并更新状态。',
      { icon: 'route' }
    );
    render();
    const body = {
      mode: transparent ? 'transparent' : 'proxy',
      enabled: transparent ? true : !!f.enabled,
    };
    if (!transparent) {
      body.type = f.type === 'socks5' ? 'socks5' : 'http';
      body.host = String(f.host).trim();
      body.port = portNum;
      body.username = f.username || '';
      if (f.password) body.password = f.password;
      if (f.clearPassword) body.clear_password = true;
    }
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/proxy', { method: 'POST', body: body });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (res && res.ok) {
      seedProxyForm(true);
      ui.proxyTest = null;
      hideWork(workToken);
      render();
      toast('success', T('代理设置已保存'), res.message || T('代理设置已经生效'));
    } else {
      hideWork(workToken);
      render();
      toast('error', T('保存代理设置失败'), (res && res.error) || errMsg || T('请检查填写的内容'));
    }
  }

  async function testProxy() {
    if (ui.busy || ui.proxyTestBusy) return;
    const seq = ui.seq || 0;
    ui.proxyTestBusy = true;
    const workToken = showWork(
      '正在测试代理连接',
      ['连接本地代理端口', '经代理发起加密 DNS 请求', '检查 TLS 与解析结果'],
      '会通过当前填写的代理去连一次加密 DNS，确认代理真的能正常工作。',
      { icon: 'route', stepEvery: 850 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      const body = {};
      if (ui.proxyTestProvider) body.provider_id = ui.proxyTestProvider;
      res = await api('/api/proxy/test', { method: 'POST', body: body });
    } catch (err) {
      errMsg = err.message;
    }
    ui.proxyTestBusy = false;
    if (seq !== (ui.seq || 0)) return;
    if (res) {
      if (res.state) S = res.state;
      ui.proxyTest = res;
    } else {
      ui.proxyTest = { ok: false, reachable: false, error: errMsg || T('测试没有成功，请稍后再试'), error_code: null, advice: null };
    }
    hideWork(workToken);
    render();
  }

  async function scanProxy() {
    if (ui.busy || ui.proxyScanBusy) return;
    const seq = ui.seq || 0;
    ui.proxyScanBusy = true;
    const workToken = showWork(
      '正在扫描本机代理',
      ['检查常见本地代理端口', '识别 HTTP / SOCKS5 端口', '整理可用的代理地址'],
      '正在本机回环地址上寻找 Clash、v2rayN 等常用代理端口。',
      { icon: 'scan' }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/proxy/scan', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    ui.proxyScanBusy = false;
    if (seq !== (ui.seq || 0)) return;
    if (res && res.ok) {
      ui.proxyScan = res;
    } else {
      toast('error', T('扫描失败'), (res && res.error) || errMsg || T('请稍后再试'));
    }
    hideWork(workToken);
    render();
  }

  async function runDiagnose() {
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'diagnose';
    const workToken = showWork(
      '正在进行网络诊断',
      ['读取系统 DNS 和代理设置', '直连测试国内加密 DNS', '经代理测试境外加密 DNS', '汇总诊断结果'],
      '诊断只看不改，会分别测试直连和经代理两条路径，通常需要几秒钟。',
      { icon: 'scan', stepEvery: 1000 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/diagnose', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    hideWork(workToken);
    render();
    if (res && res.ok) {
      const d = res.diagnose || (S && S.diagnose) || {};
      const sum = d.summary || {};
      toast('info', T('网络诊断完成'), T('直接连接可用 ') + (sum.direct_ok || 0) + '/' + (sum.direct_total || 0) + T('，通过代理可用 ') + (sum.proxy_ok || 0) + '/' + (sum.proxy_total || 0));
    } else {
      toast('error', T('网络诊断失败'), (res && res.error) || errMsg || T('请稍后再试'));
    }
  }

  async function lpApply() {
    if (ui.busy) return;
    const mode = ui.lpMode === 'split' ? 'split' : 'single';
    const pid = ui.lpProvider || '';
    const domestic = ui.lpDomestic || '';
    const unknownPolicy = normUnknownPolicy(ui.lpUnknownPolicy || (S.local_proxy && S.local_proxy.unknown_policy));
    if (!pid) {
      toast('warn', T('先选一个上游服务商'), T('本地 DNS 转发需要选一个境外的 DNS 服务商'));
      return;
    }
    if (mode === 'split' && !domestic) {
      toast('warn', T('先选一个国内上游服务商'), T('智能分流需要同时选择国内直连的 DNS 服务商'));
      return;
    }
    const seq = ui.seq || 0;
    ui.busy = 'localproxy';
    const workToken = showWork(
      mode === 'split' ? '正在开启智能分流' : '正在开启本地 DNS 转发',
      ['检查本地代理与上游配置', '启动本地 DNS 服务并检查 53 端口', '修改活动网卡 DNS 指向本机', '验证本地监听与加密上游'],
      '开启后系统查询会先交给本机 DNS Shield，再加密转发到上游；不会回退到明文 DNS。',
      { icon: 'route', stepEvery: 950 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/local_proxy', { method: 'POST', body: { enable: true, mode: mode, provider_id: pid, domestic_provider_id: domestic, unknown_policy: unknownPolicy } });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    if (!res?.ok && S.managed) ui.appliedRoute = '';
    hideWork(workToken);
    render();
    if (res && res.ok) {
      toast('success', mode === 'split' ? T('智能分流已开启') : T('本地 DNS 转发已开启'), res.message || T('系统 DNS 已改成 127.0.0.1 / ::1，本机 53 端口正在转发查询'));
      window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      toast('error', T('开启本地 DNS 转发失败'), (res && res.error) || errMsg || T('请检查 53 端口是不是被占用了'));
    }
  }

  async function lpRestart() {
    if (ui.busy) return;
    const lp = S.local_proxy || {};
    const mode = (lp.mode === 'split' || ui.lpMode === 'split') ? 'split' : 'single';
    const pid = ui.lpProvider || lp.foreign_provider_id || lp.upstream_provider_id || '';
    const domestic = ui.lpDomestic || lp.domestic_provider_id || '';
    const unknownPolicy = normUnknownPolicy(ui.lpUnknownPolicy || lp.unknown_policy);
    const seq = ui.seq || 0;
    ui.busy = 'localproxy';
    const workToken = showWork(
      '正在重新启动本地 DNS 转发',
      ['停止当前的本地 DNS 服务', '重新启动监听并检查 53 端口', '重新写入系统 DNS 设置', '确认加密上游可用'],
      '需要先停掉旧服务再重新启动，期间系统 DNS 会短暂等待，请不要关闭窗口。',
      { icon: 'refresh', stepEvery: 900 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      updateWork({ stepIndex: 0 }, workToken);
      await api('/api/local_proxy', { method: 'POST', body: { enable: false } });
      updateWork({ stepIndex: 1, desc: '旧服务已停止，正在重新启动本地 DNS 转发…' }, workToken);
      res = await api('/api/local_proxy', { method: 'POST', body: { enable: true, mode: mode, provider_id: pid, domestic_provider_id: domestic, unknown_policy: unknownPolicy } });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    hideWork(workToken);
    render();
    if (res && res.ok) {
      toast('success', T('本地 DNS 转发已重启'), res.message || T('本地转发服务已经重新启动'));
    } else {
      toast('error', T('重启失败'), (res && res.error) || errMsg || T('请检查网络和 53 端口'));
    }
  }

  async function lpUpdateRules() {
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'lrules';
    const workToken = showWork(
      '正在更新分流规则',
      ['连接规则更新地址', '下载国内 / 国外域名列表', '下载中国 IP 段列表', '整理并写入本地规则'],
      '正在获取最新的域名和 IP 分流规则，可能需要几秒钟。',
      { icon: 'globe', stepEvery: 950 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/rules/update', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    hideWork(workToken);
    render();
    if (res && res.ok) {
      toast('success', T('分流规则已更新'), T('国内域名 ') + ((S.rules && S.rules.domestic_domains) || 0) + T(' 条，国外域名 ') + ((S.rules && S.rules.foreign_domains) || 0) + T(' 条，中国 IP 段 ') + ((S.rules && S.rules.cn_ip_ranges) || 0) + T(' 段'));
    } else {
      toast('error', T('更新分流规则失败'), (res && res.error) || errMsg || T('请检查网络或本地代理后重试'));
    }
  }

  async function lpDisable() {
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'localproxy';
    const workToken = showWork(
      '正在关闭本地 DNS 转发',
      ['停止本地 DNS 服务', '恢复活动网卡原来的 DNS', '清理本地监听与状态'],
      '正在停止本机转发并把系统 DNS 恢复到开启前的设置。',
      { icon: 'ban', stepEvery: 700 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/local_proxy', { method: 'POST', body: { enable: false } });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (res && res.state) S = res.state;
    hideWork(workToken);
    render();
    if (res && res.ok) {
      toast('success', T('本地 DNS 转发已关闭'), res.message || T('本地转发已停止，原来的 DNS 已经恢复'));
      window.setTimeout(() => { if (S && !ui.busy) runLeakCheck({ auto: true }); }, 300);
    } else {
      toast('error', T('关闭失败'), (res && res.error) || errMsg || T('请稍后再试'));
    }
  }

  async function runTest() {
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'test';
    const workToken = showWork(
      '正在测试所有加密 DNS 节点',
      ['准备测速节点', '测试国内加密 DNS', '测试境外加密 DNS（经代理）', '比较延迟并整理排序'],
      '每个节点会测试两次并取最快的一次，通常需要几秒钟。',
      { icon: 'bolt', stepEvery: 1100 }
    );
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/test', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    hideWork(workToken);
    if (res && res.ok) {
      if (res.state) S = res.state;
      ui.sort = 'latency';
      render();
      if (res.fastest) {
        const best = providerById(res.fastest);
        const bestRes = S.results ? S.results[res.fastest] : null;
        if (best && bestRes) {
          toast('success', T('测速完成'), T('最快：') + T(best.name) + ' · ' + Math.round(bestRes.latency_ms) + ' ms（' + res.ok_count + '/' + S.providers.length + T(' 个节点能用）'));
        }
      } else {
        toast('warn', T('测速完成'), T('当前网络下没有能连上的 DNS，请检查网络或代理设置'));
      }
    } else {
      toast('error', T('测速失败'), (res && res.error) || errMsg || T('请稍后再试'));
    }
    render();
  }

  async function runLeakCheck(options) {
    const auto = !!(options && options.auto);
    if (ui.busy) return;
    const seq = ui.seq || 0;
    ui.busy = 'leak';
    let workToken = null;
    if (!auto) {
      workToken = showWork(
        '正在检查 DNS 有没有泄露',
        ['读取活动网卡与系统加密 DNS 配置', '检查本地 DNS 服务与活动网卡状态', '对比系统解析与加密 DNS 出口', '生成检测结论'],
        '会检查本机配置和 DNS 出口，未启用 IPv6 时不涉及 IPv6 检查，无法确认时会明确显示未知。',
        { icon: 'scan', stepEvery: 1000 }
      );
    }
    render();
    let res = null;
    let errMsg = null;
    try {
      res = await api('/api/leakcheck', { method: 'POST', body: {} });
    } catch (err) {
      errMsg = err.message;
    }
    if (seq !== (ui.seq || 0)) return;
    ui.busy = null;
    if (!auto) hideWork(workToken);
    if (res && res.state) S = res.state;
    else if (res && res.ok && res.report && S) S.leak_report = Object.assign({ stale: false }, res.report);
    if (S) seedProxyForm(false);
    render();
    if (res && res.ok) {
      const rep = res.report || (S && S.leak_report) || null;
      if (!rep) return;
      if (rep.verdict === 'leaking') {
        toast((S && S.managed) ? 'error' : 'warn', rep.title, rep.summary);
      } else if (rep.verdict === 'attention' || rep.verdict === 'unknown') {
        toast('warn', rep.title, rep.summary);
      } else if (!auto) {
        toast('success', T('没有发现 DNS 泄露'), rep.summary);
      }
    } else if (!auto) {
      toast('error', T('泄露检测失败'), (res && res.error) || errMsg || T('请稍后再试'));
    }
  }

  function scheduleAutoLeakCheck(delay) {
    window.setTimeout(() => {
      if (!S || ui.busy) return;
      const rep = S.leak_report;
      if (!rep || rep.stale) runLeakCheck({ auto: true });
    }, typeof delay === 'number' ? delay : 200);
  }

  async function refreshState() {
    if (ui.refreshing) return;
    const seq = ui.seq || 0;
    ui.refreshing = true;
    const workToken = showWork(
      '正在刷新状态',
      ['重新读取网卡与系统加密 DNS 设置', '检查本地 DNS 服务状态', '更新界面显示'],
      '正在向 Windows 重新查询当前网络配置，请稍候。',
      { icon: 'refresh', stepEvery: 650 }
    );
    render();
    try {
      const res = await api('/api/refresh', { method: 'POST', body: {} });
      if (seq !== (ui.seq || 0)) return;
      if (res && res.state) S = res.state;
      hideWork(workToken);
      render();
      toast('success', T('已刷新'), T('已重新读取网卡和加密 DNS 状态'));
      scheduleAutoLeakCheck(300);
    } catch (err) {
      if (seq !== (ui.seq || 0)) return;
      hideWork(workToken);
      render();
      toast('error', T('刷新失败'), err.message);
    } finally {
      ui.refreshing = false;
      if (seq === (ui.seq || 0)) render();
    }
  }

  function confirmQuit() {
    if (ui.busy) return;
    showConfirm({
      title: T('退出 DNS Shield？'),
      desc: T('退出后会关掉托盘图标和这个窗口。已经开启的加密 DNS 会留在系统里，下次打开 DNS Shield 可以继续管理，或者恢复原来的 DNS。'),
      confirmLabel: T('退出程序'),
      danger: true,
      icon: 'power',
      onConfirm: doQuit,
    });
  }

  async function doQuit() {
    showWork(
      '正在退出 DNS Shield',
      ['停止后台服务', '保存当前运行状态', '关闭窗口和托盘图标'],
      '退出前会做收尾清理，请稍候。',
      { icon: 'logout', emergency: false }
    );
    try {
      await api('/api/quit', { method: 'POST', body: {} });
    } catch (err) { /* 退出过程中连接中断属于正常现象 */ }
    ui.overlay = { type: 'loading', icon: 'check', title: T('DNS Shield 已退出'), desc: T('现在可以关掉这个窗口了。'), emergency: false };
    renderOverlay();
    window.setTimeout(() => { try { window.close(); } catch (err) { /* ignore */ } }, 350);
  }

  function setPage(page) {
    if (!PAGE_META[page]) page = 'home';
    ui.page = page;
    const hash = '#/' + page;
    if (window.location.hash !== hash) {
      try { window.history.replaceState(null, '', hash); } catch (err) { window.location.hash = hash; }
    }
    render();
    const main = $('#mainScroll');
    if (main) main.scrollTop = 0;
  }

  /* ------------------------------------------------------------ 轮询同步 */
  function visibleStatus(state) {
    const st = state.status || {}, lp = state.local_proxy || {};
    return JSON.stringify([state.connectivity, st.protection_status, st.protection_failed,
      st.leak_protected, st.emergency_upstream_active, st.protection_reason, st.network,
      st.captive_fallback, lp.running, st.warnings]);
  }
  async function poll() {
    if (!S || ui.busy || ui.polling || isRenderingPaused()) return;
    ui.polling = true;
    try {
      const res = await api('/api/state');
      if (res && res.update) handleUpdate(res.update);
      if (res && typeof res.revision === 'number' && S &&
          (res.revision !== S.revision || visibleStatus(res) !== visibleStatus(S))) {
        if (ui.busy || document.activeElement?.matches('input,select,textarea')) return;
        S = res;
        seedProxyForm(false);
        if (ui.sort === 'latency' && !hasResults()) ui.sort = 'default';
        render();
        if (S.leak_report && S.leak_report.stale && !ui.busy) scheduleAutoLeakCheck(200);
      } else if (res && res.update && S) {
        S.update = res.update;
      }
    } catch (err) { /* 忽略瞬时轮询错误，下次继续 */ }
    finally { ui.polling = false; }
  }

  /* ------------------------------------------------------------ 自动更新 */
  function updateGuideSummary(u) {
    const info = updateStatusInfo(u);
    let detail = '';
    if (u && u.latest) {
      if (u.stage === 'available') {
        detail = 'GitHub v' + u.latest + ' · ' + ((u.downloadable === false) ? T('需手动下载') : T('可自动安装'));
      } else if (u.stage === 'local_newer') {
        detail = T('GitHub 最新 v') + u.latest;
      } else if (u.stage === 'ready' || u.stage === 'up_to_date') {
        detail = 'v' + u.latest;
      }
    }
    if (u && u.stage === 'error' && u.error) detail = String(u.error);
    return '<span class="pill ' + (info.pill === 'good' ? 'good' : info.pill === 'warn' ? 'warn' : 'info') + '">' + esc(info.label) + '</span>' +
      (detail ? ' <span class="sys-update-detail">' + esc(detail) + '</span>' : '');
  }

  function syncUpdateUi() {
    if (!S) return;
    renderSidebar();
    const side = document.querySelector('.side-status');
    if (side) side.hidden = ['login','portal','limited','offline','backup'].includes(S.connectivity) || !!S.status?.emergency_upstream_active;
    updateTopbarUpdateButton();
    if (ui.page === 'guide') renderGuidePage();
  }

  function showUpdateRestart(version) {
    const ver = version || '';
    if (ui.updateReadyPrompted === ver) return;
    ui.updateReadyPrompted = ver;
    ui.updateDownloading = false;
    ui.overlay = {
      type: 'confirm',
      icon: 'check',
      title: T('更新已安装，重启后生效'),
      desc: T('新版本 ') + 'v' + ver + T(' 已经下载并覆盖当前程序。现在重启 DNS Shield 吗？'),
      confirmLabel: T('立即重启'),
      cancelLabel: T('稍后'),
      onConfirm: restartUpdate,
    };
    renderOverlay();
  }

  function showManualUpdatePrompt(version, detail, force) {
    const ver = version || '';
    if (!force && ui.updateManualPrompted === ver) return;
    if (!force && ui.overlay && ui.overlay.type === 'loading') return;
    ui.updateManualPrompted = ver;
    ui.updateDownloading = false;
    const base = T('发现新版本 ') + 'v' + ver + T('，但当前无法自动安装。点击“确定更新”会打开 GitHub Releases 页面，请手动下载新版本。');
    const extra = detail ? (' ' + T('原因：') + String(detail)) : '';
    ui.overlay = {
      type: 'confirm',
      icon: 'globe',
      title: T('发现新版本 ') + 'v' + ver,
      desc: base + extra,
      confirmLabel: T('确定更新'),
      cancelLabel: T('稍后'),
      onConfirm: openReleasesPage,
    };
    renderOverlay();
  }

  async function openReleasesPage() {
    ui.overlay = null;
    renderOverlay();
    try {
      const res = await api('/api/update/open-releases', { method: 'POST', body: {} });
      if (!res || !res.ok) throw new Error((res && res.error) || T('无法打开浏览器'));
      toast('info', T('已打开 GitHub Releases'), '');
    } catch (err) {
      const link = (S && S.update && S.update.releases_url) || 'https://github.com/woosphinx/DNS-Shield/releases';
      ui.overlay = {
        type: 'notice',
        icon: 'alert',
        title: T('打开 GitHub Releases 失败'),
        desc: (err.message || T('无法打开浏览器')) + ' ' + link,
      };
      renderOverlay();
    }
  }

  function handleUpdate(u) {
    if (!u || !u.stage) return;
    if (S) S.update = u;
    const stage = String(u.stage);
    if (stage === 'available' && u.latest) {
      if (u.downloadable === false) {
        showManualUpdatePrompt(u.latest, '', false);
      } else if (ui.updateAutoTried !== u.latest && !ui.updateDownloading && !ui.busy) {
        ui.updateAutoTried = u.latest;
        downloadUpdate(true);
      }
    } else if (stage === 'downloading') {
      if (!ui.updateDownloading) {
        ui.updateDownloading = true;
        showWork(
          '正在下载新版本',
          ['连接更新服务器', '下载新版本文件', '替换当前程序并校验'],
          '下载完成后会自动替换当前程序，请稍候。',
          { icon: 'refresh', emergency: false }
        );
        renderOverlay();
      }
    } else if (stage === 'ready' && u.latest) {
      showUpdateRestart(u.latest);
    }
    if (ui.lastUpdateStage !== stage) syncUpdateUi();
    ui.lastUpdateStage = stage;
  }

  function updateErrorMessage(res, err) {
    if (err && err.message) return err.message;
    if (res && res.error) return res.error;
    return T('下载或安装更新时出了问题，请稍后重试。');
  }

  async function downloadUpdate(auto) {
    if (ui.updateDownloading) return;
    ui.updateDownloading = true;
    const ver = (S && S.update && S.update.latest) || '';
    showWork(
      '正在下载新版本',
      ['连接更新服务器', '下载新版本文件', '替换当前程序并校验'],
      '下载完成后会自动替换当前程序，请稍候。',
      { icon: 'refresh', emergency: false }
    );
    renderOverlay();
    syncUpdateUi();
    try {
      const res = await api('/api/update/download', { method: 'POST', body: {} });
      if (res && res.ok && res.update) {
        ui.updateDownloading = false;
        S.update = res.update;
        syncUpdateUi();
        showUpdateRestart(res.update.latest || ver);
      } else {
        ui.updateDownloading = false;
        if (res && res.update && S) S.update = res.update;
        syncUpdateUi();
        showManualUpdatePrompt(ver || ((res && res.update && res.update.latest) || ''), updateErrorMessage(res, null), true);
      }
    } catch (err) {
      ui.updateDownloading = false;
      syncUpdateUi();
      showManualUpdatePrompt(ver, updateErrorMessage(null, err), true);
    }
  }

  async function checkUpdate(manual) {
    if (ui.updateChecking || ui.busy) return;
    ui.updateChecking = true;
    ui.updatePrompted = '';
    ui.updateReadyPrompted = '';
    ui.updateManualPrompted = '';
    ui.updateAutoTried = '';
    showWork(
      '正在检查更新',
      ['连接 GitHub 更新服务器', '读取最新版本号', '比对当前版本'],
      '正在向 GitHub Releases 查询最新版本，请稍候。',
      { icon: 'refresh', emergency: false }
    );
    syncUpdateUi();
    try {
      const res = await api('/api/update/check', { method: 'POST', body: {} });
      ui.updateChecking = false;
      const u = res && res.update;
      if (u && S) S.update = u;
      hideWork();
      syncUpdateUi();
      if (res && res.ok && u) {
        if (u.stage === 'available' || u.stage === 'ready') {
          handleUpdate(u);
        } else if (manual && u.stage === 'up_to_date') {
          toast('success', T('已是最新版本'), T('当前版本 ') + 'v' + (u.current || '') + T(' 与 GitHub 最新发布一致。'));
        } else if (manual && u.stage === 'local_newer') {
          ui.overlay = {
            type: 'confirm',
            icon: 'info',
            title: T('GitHub 上还没有更新的版本'),
            desc: T('当前版本 ') + 'v' + (u.current || '') + T('，GitHub 最新发布是 ') + 'v' + (u.latest || '—') + T('。可能新版本还没发布到 Releases。'),
            confirmLabel: T('打开 GitHub Releases'),
            cancelLabel: T('关闭'),
            onConfirm: openReleasesPage,
          };
          renderOverlay();
        }
      } else {
        const msg = (res && res.error) || T('检查更新失败，请检查网络或代理后重试。');
        if (manual) {
          ui.overlay = {
            type: 'confirm',
            icon: 'alert',
            title: T('检查更新失败'),
            desc: msg,
            confirmLabel: T('重试'),
            cancelLabel: T('关闭'),
            onConfirm: function () { checkUpdate(true); },
          };
          renderOverlay();
        } else {
          toast('warn', T('自动检查更新失败'), msg);
        }
      }
    } catch (err) {
      ui.updateChecking = false;
      hideWork();
      syncUpdateUi();
      const msg = (err && err.message) || T('检查更新失败，请检查网络或代理后重试。');
      if (manual) {
        ui.overlay = {
          type: 'confirm',
          icon: 'alert',
          title: T('检查更新失败'),
          desc: msg,
          confirmLabel: T('重试'),
          cancelLabel: T('关闭'),
          onConfirm: function () { checkUpdate(true); },
        };
        renderOverlay();
      } else {
        toast('warn', T('自动检查更新失败'), msg);
      }
    }
  }

  async function restartUpdate() {
    showWork(
      '正在重启 DNS Shield',
      ['保存更新状态', '关闭当前进程', '启动新版本'],
      'DNS Shield 正在重新启动，请稍候。',
      { icon: 'refresh', emergency: false }
    );
    renderOverlay();
    try { await api('/api/update/restart', { method: 'POST', body: {} }); } catch (err) { /* 程序退出时连接会断开 */ }
  }

  /* ------------------------------------------------------------ 启动与事件 */
  async function boot(showError) {
    const hash = (window.location.hash || '').replace(/^#\/?/, '');
    ui.page = PAGE_META[hash] ? hash : 'home';
    try {
      S = await api('/api/state');
      seedProxyForm(true);
      if (ui.page === 'speed' && hasResults()) ui.sort = 'latency';
      ui.overlay = null;
      render();
      handleUpdate(S.update);
      loadRegionInfo(false);
      scheduleAutoLeakCheck(250);
    } catch (err) {
      if (showError === false) {
        S = null;
      }
      ui.overlay = {
        type: 'error',
        title: T('连不上 DNS Shield 的本地服务'),
        desc: (err.message || T('请求失败')) + T('。请从系统托盘的图标重新打开主界面。'),
        details: [],
        retry: true,
      };
      renderOverlay();
    }
  }

  function bindEvents() {
    document.addEventListener('click', (event) => {
      const target = event.target.closest ? event.target.closest('[data-action]') : null;
      if (!target) {
        if (event.target && event.target.id === 'overlay' && ui.overlay && ui.overlay.type !== 'loading') closeOverlay();
        return;
      }
      const action = target.getAttribute('data-action');
      if (action === 'nav') {
        if (ui.busy === 'reset' || ui.busy === 'restore') return;
        setPage(target.getAttribute('data-page'));
      } else if (action === 'region') {
        ui.region = target.getAttribute('data-region') || 'all';
        render();
      } else if (action === 'sort') {
        ui.sort = target.getAttribute('data-sort') === 'latency' ? 'latency' : 'default';
        render();
      } else if (action === 'apply') {
        applyProvider(target.getAttribute('data-id'));
      } else if (action === 'dns-toggle') {
        toggleDnsProtection();
      } else if (action === 'home-power-toggle') {
        homePowerToggle();
      } else if (action === 'choose-mode') {
        chooseHomeMode(target.getAttribute('data-mode'));
      } else if (action === 'home-mode-toggle') {
        chooseHomeMode(ui.lpMode === 'single' ? 'split' : 'single');
      } else if (action === 'toggle-advanced') {
        ui.advancedOpen = !ui.advancedOpen;
        render();
      } else if (action === 'autostart-toggle') {
        toggleAutostart();
      } else if (action === 'webrtc-guard-toggle') {
        toggleWebrtcGuard();
      } else if (action === 'toggle-panel') {
        const panel = target.getAttribute('data-panel');
        if (panel && ui.collapsed && Object.prototype.hasOwnProperty.call(ui.collapsed, panel)) {
          ui.collapsed[panel] = !ui.collapsed[panel];
          render();
        }
      } else if (action === 'restore') {
        confirmRestore();
      } else if (action === 'reset') {
        confirmReset();
      } else if (action === 'proxy-save') {
        saveProxy();
      } else if (action === 'proxy-test') {
        testProxy();
      } else if (action === 'proxy-scan') {
        scanProxy();
      } else if (action === 'use-proxy') {
        seedProxyForm(false);
        if (ui.proxyForm) {
          const type = target.getAttribute('data-type');
          ui.proxyForm.type = type === 'socks5' ? 'socks5' : 'http';
          ui.proxyForm.host = target.getAttribute('data-host') || '127.0.0.1';
          ui.proxyForm.port = target.getAttribute('data-port') || '';
          render();
          toast('info', T('已填入代理地址'), proxyDisplay({ type: ui.proxyForm.type, host: ui.proxyForm.host, port: ui.proxyForm.port, username: ui.proxyForm.username, has_password: ui.proxyForm.hasPassword }) + T('，点「保存配置」生效'));
        }
      } else if (action === 'diagnose') {
        runDiagnose();
      } else if (action === 'lp-apply') {
        if (target.getAttribute('data-mode') === 'split') ui.lpMode = 'split';
        lpApply();
      } else if (action === 'lp-restart') {
        lpRestart();
      } else if (action === 'lp-disable') {
        lpDisable();
      } else if (action === 'lp-rules-update') {
        lpUpdateRules();
      } else if (action === 'test') {
        runTest();
      } else if (action === 'leakcheck') {
        runLeakCheck();
      } else if (action === 'refresh') {
        refreshState();
      } else if (action === 'update-check') {
        checkUpdate(true);
      } else if (action === 'open-login') {
        api('/api/network/login', {method:'POST', body:{}}).then(r => {
          if (!r.ok) toast('error', r.error || T('请检查默认浏览器'));
        }).catch(err => toast('error', err.message));
      } else if (action === 'update-open-releases') {
        openReleasesPage();
      } else if (action === 'overlay-emergency-reset') {
        doReset();
      } else if (action === 'overlay-close') {
        if (ui.overlay && ui.overlay.type !== 'loading') closeOverlay();
      } else if (action === 'overlay-confirm') {
        const ov = ui.overlay;
        const callback = ov && ov.onConfirm;
        if (typeof callback === 'function') callback();
      } else if (action === 'quit') {
        confirmQuit();
      } else if (action === 'boot-retry') {
        ui.overlay = null;
        boot(false);
      }
    });
    document.addEventListener('input', (event) => {
      const t = event.target;
      if (!t || !t.getAttribute) return;
      const field = t.getAttribute('data-proxy-field');
      if (field && ui.proxyForm) {
        if (field === 'host' || field === 'port' || field === 'username' || field === 'password') {
          ui.proxyForm[field] = t.value;
          if (field === 'password' && t.value) ui.proxyForm.clearPassword = false;
        }
      }
    });
    document.addEventListener('change', (event) => {
      const t = event.target;
      if (!t || !t.getAttribute) return;
      const field = t.getAttribute('data-proxy-field');
      if (field && ui.proxyForm) {
        if (field === 'enabled') ui.proxyForm.enabled = !!t.checked;
        else if (field === 'clearPassword') ui.proxyForm.clearPassword = !!t.checked;
        else if (field === 'mode') { ui.proxyForm.mode = t.value === 'transparent' ? 'transparent' : 'proxy'; render(); }
        else if (field === 'type') ui.proxyForm.type = t.value === 'socks5' ? 'socks5' : 'http';
        else if (field === 'host' || field === 'port' || field === 'username') ui.proxyForm[field] = t.value;
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-proxy-test-provider')) {
        ui.proxyTestProvider = t.value || '';
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-home-domestic')) {
        ui.lpDomestic = t.value || '';
        ui.lpMode = 'split';
        const lpNow = (S && S.local_proxy) || {};
        if (lpNow.running && lpNow.mode === 'split' && !ui.busy) {
          lpApply();
        } else {
          render();
        }
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-home-foreign')) {
        ui.lpProvider = t.value || '';
        ui.lpMode = 'split';
        const lpNow = (S && S.local_proxy) || {};
        if (lpNow.running && lpNow.mode === 'split' && !ui.busy) {
          lpApply();
        } else {
          render();
        }
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-home-single')) {
        if (ui.busy) return;
        ui.homeSingleProvider = t.value || '';
        ui.homeMode = ui.lpMode = 'single';
        const runningNow = !!(S && S.status && (protectionOn() || ((S.local_proxy || {}).running || S.status.mode === 'local')));
        if (runningNow && !ui.busy) {
          homeApplySingle();
        } else {
          render();
        }
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-lp-provider')) {
        ui.lpProvider = t.value || '';
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-lp-mode')) {
        ui.lpMode = t.value === 'split' ? 'split' : 'single';
        render();
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-lp-domestic')) {
        ui.lpDomestic = t.value || '';
        return;
      }
      if (t.hasAttribute && t.hasAttribute('data-lp-unknown-policy')) {
        ui.lpUnknownPolicy = normUnknownPolicy(t.value);
        return;
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && ui.overlay && ui.overlay.type !== 'loading') {
        closeOverlay();
      }
    });
    window.addEventListener('hashchange', () => {
      const hash = (window.location.hash || '').replace(/^#\/?/, '');
      const page = PAGE_META[hash] ? hash : 'home';
      if (page !== ui.page) {
        ui.page = page;
        render();
      }
    });
  }

  window.__dnsshieldRerender = render;

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    const paused = syncWindowVisibility();
    boot(false);
    if (!paused) startPolling();
  });
})();

