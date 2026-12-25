(function () {
  "use strict";

  const state = {
    user: null,
    appName: "MySSH",
    appVersion: "0.1.0",
    route: "overview",
    theme: localStorage.getItem("myssh_theme") || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"),
    collapsed: localStorage.getItem("myssh_sidebar_collapsed") === "1",
    usersQuery: { q: "", role: "", status: "", sort: "", page: 1, page_size: 20 },
    selectedUsers: new Set(),
    regPolicy: null,
    captchaId: "",
    auditQuery: { q: "", action: "", page: 1, page_size: 20 },
    logTab: "audit", // "audit" | "system"
    sysLogLevel: "",
    sysLogSearch: "",
    sysLogAuto: false,
    sysLogTimer: null,
    overviewTimer: null,
  };

  const ACTION_META = {
    login_success: { label: "登录成功", cls: "badge-green" },
    user_register: { label: "自助注册", cls: "badge-green" },
    login_failed: { label: "登录失败", cls: "badge-red" },
    login_2fa_failed: { label: "2FA 校验失败", cls: "badge-red" },
    login_blocked: { label: "禁用账号拦截", cls: "badge-red" },
    sync_push: { label: "云端同步推送", cls: "badge-blue" },
    device_revoke: { label: "设备下线", cls: "badge-amber" },
    admin_revoke_device: { label: "强制踢下线", cls: "badge-amber" },
    change_password: { label: "修改主密码", cls: "badge-amber" },
    admin_reset_password: { label: "重置密码", cls: "badge-amber" },
    enable_2fa: { label: "开启 2FA", cls: "badge-green" },
    disable_2fa: { label: "关闭 2FA", cls: "badge-amber" },
    admin_create_user: { label: "开通账号", cls: "badge-green" },
    admin_update_user: { label: "更新账号", cls: "badge-blue" },
    admin_purge_revisions: { label: "清理旧快照", cls: "badge-amber" },
    admin_batch_users: { label: "批量管理用户", cls: "badge-blue" },
    admin_update_registration: { label: "修改注册策略", cls: "badge-blue" },
    admin_create_invite: { label: "生成邀请码", cls: "badge-green" },
    admin_delete_invite: { label: "删除邀请码", cls: "badge-red" },
    admin_kick_user: { label: "踢出全部设备", cls: "badge-amber" },
    admin_delete_user: { label: "删除账号", cls: "badge-red" },
    backup_create: { label: "创建备份", cls: "badge-blue" },
    backup_auto: { label: "自动定时备份", cls: "badge-green" },
    backup_schedule_update: { label: "更新备份策略", cls: "badge-blue" },
    backup_restore: { label: "快照还原", cls: "badge-amber" },
    backup_upload_restore: { label: "上传还原", cls: "badge-amber" },
    backup_delete: { label: "删除备份", cls: "badge-red" },
  };

  function fmtActionBadge(action) {
    const m = ACTION_META[action] || { label: action || "-", cls: "badge-gray" };
    return `<span class="badge ${m.cls}">${esc(m.label)}</span>`;
  }

  function fmtAuditTarget(action, target) {
    if (!target) return "-";
    if (target === "web") return "Web 管理台";
    if (target === "sync") return "桌面客户端";
    if (action === "sync_push" && /^v\d+$/.test(target)) return `版本 ${target}`;
    return target;
  }

  function fmtAuditDetail(raw) {
    if (!raw) return "-";
    const text = String(raw);
    const parts = [];
    const devMatch = text.match(/device=([^\s]+(?:\s+[^\s=]+)*?)(?=\s+(?:platform|bytes)=|$)/);
    if (devMatch) {
      const devName = devMatch[1] === "Web Console" ? "Web 管理台" : devMatch[1];
      parts.push(`设备：${devName}`);
    }
    const platMatch = text.match(/platform=([^\s]+)/);
    if (platMatch) parts.push(`平台：${platMatch[1]}`);
    const bytesMatch = text.match(/bytes=(\d+)/);
    if (bytesMatch) parts.push(`密文体积：${fmtBytes(parseInt(bytesMatch[1], 10))}`);
    const sizeMatch = text.match(/size=(\d+)/);
    if (sizeMatch) parts.push(`大小：${fmtBytes(parseInt(sizeMatch[1], 10))}`);
    const roleMatch = text.match(/role=([^\s]+)/);
    if (roleMatch) parts.push(`角色：${roleMatch[1] === "admin" ? "管理员" : "普通成员"}`);
    const statusMatch = text.match(/status=([^\s]+)/);
    if (statusMatch) parts.push(`状态：${statusMatch[1] === "active" ? "启用" : "禁用"}`);
    const quotaMatch = text.match(/quota=(\d+MB)/i);
    if (quotaMatch) parts.push(`配额：${quotaMatch[1]}`);
    const guardMatch = text.match(/guard=([^\s]+)/);
    if (guardMatch) parts.push(`保护快照：${guardMatch[1]}`);
    if (parts.length > 0) return parts.join(" · ");

    const dict = {
      "user not found": "账号不存在",
      "invalid password": "主密码校验失败",
      "invalid totp": "2FA 动态验证码无效",
      "account disabled": "该账号已被禁用",
      "password updated": "用户已更新主密码",
      "totp enabled": "已绑定 TOTP 两步验证",
      "totp disabled": "已解除 TOTP 两步验证",
      "revoked by owner": "本人主动下线设备",
      "all sessions revoked": "已强制注销该账号下全部会话",
      "password reset & sessions revoked": "已重置密码并强制下线旧会话",
      "user & encrypted revisions deleted": "已删除账号及其同步密文记录",
    };
    return dict[text] || text;
  }

  const ICONS = {
    overview: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>`,
    users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
    devices: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="14" rx="2"/><path d="M8 21h8m-4-3v3"/></svg>`,
    logs: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>`,
    backups: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4.03 3 9 3s9-1.34 9-3"/></svg>`,
    security: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
    revisions: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>`,
  };

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + " MB";
    return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    try {
      return new Date(iso).toLocaleString("zh-CN", { hour12: false });
    } catch (_) {
      return iso;
    }
  }

  function toast(msg, type) {
    const wrap = document.getElementById("toast-wrap");
    const el = document.createElement("div");
    el.className = "toast " + (type === "err" ? "err" : "ok");
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  async function api(url, opts) {
    const res = await fetch(url, Object.assign({ credentials: "same-origin" }, opts));
    let data = {};
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      data = await res.json().catch(() => ({}));
    }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("myssh_theme", state.theme);
  }

  function applyVersionUI() {
    const verText = "v" + state.appVersion;
    const year = new Date().getFullYear();
    const lv = document.getElementById("login-version");
    const sv = document.getElementById("sidebar-version");
    const fc = document.getElementById("footer-copy");
    if (lv) lv.textContent = verText;
    if (sv) sv.textContent = verText;
    if (fc) fc.textContent = `© ${year} ${state.appName} ${verText}`;
  }

  function closeModal() {
    document.getElementById("modal-root").innerHTML = "";
  }

  function openModal(title, bodyHtml, footHtml) {
    document.getElementById("modal-root").innerHTML = `
      <div class="modal-mask" id="modal-mask">
        <div class="modal">
          <div class="modal-head">
            <span>${esc(title)}</span>
            <button class="btn btn-sm" id="modal-close">✕</button>
          </div>
          <div class="modal-body">${bodyHtml}</div>
          <div class="modal-foot">${footHtml}</div>
        </div>
      </div>`;
    document.getElementById("modal-close").onclick = closeModal;
    document.getElementById("modal-mask").onclick = (e) => {
      if (e.target.id === "modal-mask") closeModal();
    };
  }

  function showLogin() {
    clearInterval(state.overviewTimer);
    clearInterval(state.sysLogTimer);
    document.getElementById("app-view").classList.add("hidden");
    document.getElementById("login-view").classList.remove("hidden");
  }

  function showApp() {
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    const sb = document.getElementById("sidebar");
    sb.classList.toggle("collapsed", state.collapsed);
    document.getElementById("sidebar-user-badge").textContent =
      `${state.user.username} (${state.user.role === "admin" ? "管理员" : "成员"})`;
    renderNav();
    const defaultRoute = state.user.role === "admin" ? "overview" : "devices";
    navigate(defaultRoute);
  }

  function getNavItems() {
    if (state.user && state.user.role === "admin") {
      return [
        { id: "overview", label: "运行概览", icon: ICONS.overview },
        { id: "users", label: "账号管理", icon: ICONS.users },
        { id: "devices", label: "设备会话", icon: ICONS.devices },
        { id: "logs", label: "审计与日志", icon: ICONS.logs },
        { id: "backups", label: "备份与还原", icon: ICONS.backups },
        { id: "security", label: "账户安全", icon: ICONS.security },
      ];
    }
    return [
      { id: "devices", label: "我的设备", icon: ICONS.devices },
      { id: "revisions", label: "同步历史", icon: ICONS.revisions },
      { id: "security", label: "账户安全", icon: ICONS.security },
    ];
  }

  function renderNav() {
    const nav = document.getElementById("sidebar-nav");
    nav.innerHTML = getNavItems()
      .map(
        (it) => `<button class="nav-item ${state.route === it.id ? "active" : ""}" data-route="${it.id}">
          ${it.icon}<span class="nav-label">${esc(it.label)}</span>
        </button>`
      )
      .join("");
    nav.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => {
        closeMobileSidebar();
        navigate(btn.dataset.route);
      };
    });
  }

  function closeMobileSidebar() {
    document.getElementById("sidebar").classList.remove("mobile-open");
    document.getElementById("mobile-backdrop").classList.remove("open");
  }

  function navigate(route) {
    clearInterval(state.overviewTimer);
    clearInterval(state.sysLogTimer);
    state.route = route;
    renderNav();
    const item = getNavItems().find((i) => i.id === route);
    document.getElementById("topbar-title").textContent = item ? item.label : "MySSH 同步中心";
    renderRoute();
  }

  async function renderRoute() {
    const container = document.getElementById("workspace-inner");
    container.innerHTML = `<div class="card"><div class="card-body muted">正在加载数据...</div></div>`;
    try {
      if (state.route === "overview") await renderOverview(container);
      else if (state.route === "users") await renderUsers(container);
      else if (state.route === "devices") await renderDevices(container);
      else if (state.route === "revisions") await renderRevisions(container);
      else if (state.route === "logs") await renderLogs(container);
      else if (state.route === "backups") await renderBackups(container);
      else if (state.route === "security") await renderSecurity(container);
    } catch (err) {
      if (err.status === 401) {
        state.user = null;
        showLogin();
        return;
      }
      container.innerHTML = `<div class="card"><div class="card-body" style="color:var(--danger)">加载失败：${esc(err.message)}</div></div>`;
    }
  }

  function barClass(pct) {
    if (pct >= 85) return "danger";
    if (pct >= 65) return "warn";
    return "";
  }

  // ── 1. 运行概览（三段式：宿主机硬件与服务状态卡 → 4 宫格 KPI → 最近审计日志表）
  async function renderOverview(container) {
    const data = await api("/api/v1/admin/overview");
    const hw = data.hardware || {};
    const st = data.stats || {};
    const totalMbps = ((hw.net_rx_mbps || 0) + (hw.net_tx_mbps || 0)).toFixed(2);
    const loadPct = Math.min(100, ((hw.load1 || 0) / Math.max(1, hw.num_cpu || 1)) * 100);

    container.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div class="card-title">
            <span>宿主机硬件与本服务运行态</span>
            <span class="badge badge-green">运行正常</span>
            <span class="badge badge-gray mono">${esc(hw.net_iface || "eth0")}</span>
          </div>
          <div class="hw-meta mono">
            <span>${esc(hw.arch || "-")}</span>·
            <span>${hw.num_cpu || 0} 核</span>·
            <span>${esc(hw.data_dir || "/data")}</span>·
            <span>进程 ${(hw.proc_mem_mb || 0).toFixed(1)} MB</span>·
            <span>${hw.goroutines || 0} 协程</span>·
            <span>运行 ${fmtUptime(hw.uptime_seconds)}</span>
          </div>
        </div>
        <div class="card-body">
          <div class="hw-grid">
            <div class="hw-sub">
              <div class="hw-sub-top"><span>CPU 占用</span><span class="mono">${hw.num_cpu || 0}C</span></div>
              <div class="hw-sub-val num">${(hw.cpu_percent || 0).toFixed(1)}%</div>
              <div>
                <div class="bar-track"><div class="bar-fill ${barClass(hw.cpu_percent)}" style="width:${Math.min(100, hw.cpu_percent || 0)}%"></div></div>
                <div class="hw-sub-foot"><span>实时采样</span><span class="mono">${esc(hw.arch || "")}</span></div>
              </div>
            </div>
            <div class="hw-sub">
              <div class="hw-sub-top"><span>宿主机内存</span><span class="num">${(hw.mem_percent || 0).toFixed(1)}%</span></div>
              <div class="hw-sub-val num">${(hw.mem_used_mb || 0).toFixed(0)} <span style="font-size:12px;font-weight:500" class="muted">MB</span></div>
              <div>
                <div class="bar-track"><div class="bar-fill ${barClass(hw.mem_percent)}" style="width:${Math.min(100, hw.mem_percent || 0)}%"></div></div>
                <div class="hw-sub-foot"><span>总计</span><span class="mono">${(hw.mem_total_mb || 0).toFixed(0)} MB</span></div>
              </div>
            </div>
            <div class="hw-sub">
              <div class="hw-sub-top"><span>硬盘占用</span><span class="num">${(hw.disk_percent || 0).toFixed(1)}%</span></div>
              <div class="hw-sub-val num">${(hw.disk_used_gb || 0).toFixed(1)} <span style="font-size:12px;font-weight:500" class="muted">GB</span></div>
              <div>
                <div class="bar-track"><div class="bar-fill ${barClass(hw.disk_percent)}" style="width:${Math.min(100, hw.disk_percent || 0)}%"></div></div>
                <div class="hw-sub-foot"><span>数据卷容量</span><span class="mono">${(hw.disk_total_gb || 0).toFixed(1)} GB</span></div>
              </div>
            </div>
            <div class="hw-sub">
              <div class="hw-sub-top"><span>系统负载</span><span class="muted">1 / 5 / 15m</span></div>
              <div class="hw-sub-val num">${(hw.load1 || 0).toFixed(2)}</div>
              <div>
                <div class="bar-track"><div class="bar-fill ${barClass(loadPct)}" style="width:${loadPct}%"></div></div>
                <div class="hw-sub-foot mono"><span>5m ${(hw.load5 || 0).toFixed(2)}</span><span>15m ${(hw.load15 || 0).toFixed(2)}</span></div>
              </div>
            </div>
            <div class="hw-sub">
              <div class="hw-sub-top"><span>实时上下行</span><span class="mono" style="color:var(--primary);font-weight:600">${totalMbps} Mbps</span></div>
              <div class="hw-sub-val num" style="font-size:16px;margin:8px 0;">
                <div style="color:var(--success)">↑ ${(hw.net_tx_mbps || 0).toFixed(2)} Mbps</div>
                <div style="color:var(--primary);margin-top:2px;">↓ ${(hw.net_rx_mbps || 0).toFixed(2)} Mbps</div>
              </div>
              <div class="hw-sub-foot mono"><span>开机 ↑${fmtBytes(hw.net_boot_tx_bytes)}</span><span>↓${fmtBytes(hw.net_boot_rx_bytes)}</span></div>
            </div>
          </div>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-icon blue">${ICONS.users}</div>
          <div>
            <div class="kpi-label">独立同步账号</div>
            <div class="kpi-val num">${st.total_users || 0}</div>
            <div class="kpi-sub">活跃 ${st.active_users || 0} · 禁用 ${(st.total_users || 0) - (st.active_users || 0)}</div>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-icon green">${ICONS.devices}</div>
          <div>
            <div class="kpi-label">已登记设备</div>
            <div class="kpi-val num">${st.total_devices || 0}</div>
            <div class="kpi-sub">实时 WS 在线 ${data.active_ws_clients || 0} 台</div>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-icon purple">${ICONS.revisions}</div>
          <div>
            <div class="kpi-label">加密同步版本</div>
            <div class="kpi-val num">${st.total_revisions || 0}</div>
            <div class="kpi-sub">今日新增同步 ${st.today_syncs || 0} 次</div>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-icon cyan">${ICONS.backups}</div>
          <div>
            <div class="kpi-label">密文总存储</div>
            <div class="kpi-val num">${fmtBytes(st.total_storage_bytes)}</div>
            <div class="kpi-sub">系统备份快照 ${data.backup_count || 0} 份</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">最近安全与同步动态</div>
          <button class="btn btn-sm" id="btn-goto-logs">查看全部日志</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th style="width:52px">#</th><th>时间</th><th>账号</th><th>操作</th><th>目标</th><th>来源 IP</th><th>详情</th></tr>
            </thead>
            <tbody>
              ${
                (data.recent_audit_logs || []).length
                  ? data.recent_audit_logs
                      .map(
                        (r, idx) => `<tr>
                          <td class="num muted">${idx + 1}</td>
                          <td class="mono">${esc(fmtTime(r.created_at))}</td>
                          <td><strong>${esc(r.username || "-")}</strong></td>
                          <td>${fmtActionBadge(r.action)}</td>
                          <td class="mono">${esc(fmtAuditTarget(r.action, r.target))}</td>
                          <td class="mono">${esc(r.ip || "-")}</td>
                          <td class="muted">${esc(fmtAuditDetail(r.detail))}</td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">暂无审计记录</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("btn-goto-logs").onclick = () => navigate("logs");
    clearInterval(state.overviewTimer);
    state.overviewTimer = setInterval(() => {
      if (state.route === "overview") renderOverview(container).catch(() => {});
    }, 8000);
  }

  // ── 2. 账号管理（多用户筛选、排序、批量管理、注册策略与邀请码）────────────
  async function renderUsers(container) {
    const q = state.usersQuery;
    const qs = new URLSearchParams({
      q: q.q,
      role: q.role || "",
      status: q.status || "",
      sort: q.sort || "",
      page: String(q.page),
      page_size: String(q.page_size),
    });
    const data = await api("/api/v1/admin/users?" + qs.toString());
    const startIdx = (data.page - 1) * data.page_size;
    const policy = data.registration_policy || { mode: "open", default_quota_mb: 10, default_max_revisions: 10, max_users: 5000, require_captcha: true };
    const modeMeta = {
      open: { label: "已开放自由注册", cls: "badge-green" },
      invite: { label: "仅邀请码注册", cls: "badge-amber" },
      closed: { label: "已暂停自助注册", cls: "badge-red" },
    }[policy.mode] || { label: policy.mode, cls: "badge-gray" };

    // 仅保留当前页存在的勾选
    const pageIds = new Set((data.items || []).map((u) => u.id));
    for (const id of Array.from(state.selectedUsers)) {
      if (!pageIds.has(id)) state.selectedUsers.delete(id);
    }
    const selCount = state.selectedUsers.size;

    container.innerHTML = `
      <div class="policy-banner">
        <div class="toolbar-group" style="gap:10px;">
          <span class="badge ${modeMeta.cls}">${esc(modeMeta.label)}</span>
          <span class="muted">新用户默认配额 <strong class="num">${policy.default_quota_mb} MB</strong> · 保留 <strong class="num">${policy.default_max_revisions}</strong> 版 · 上限 <strong class="num">${policy.max_users > 0 ? policy.max_users + " 人" : "不限"}</strong> · ${policy.require_captcha ? "已开验证码防刷" : "未开验证码"}</span>
        </div>
        <button id="btn-reg-policy" class="btn btn-sm btn-primary">注册策略与邀请码</button>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="toolbar" style="width:100%">
            <div class="toolbar-group">
              <input id="user-search" class="input" style="width:200px" placeholder="搜索用户名/昵称/注册IP..." value="${esc(q.q)}" />
              <select id="user-role" class="select" style="width:104px">
                <option value="" ${!q.role ? "selected" : ""}>全部角色</option>
                <option value="user" ${q.role === "user" ? "selected" : ""}>普通成员</option>
                <option value="admin" ${q.role === "admin" ? "selected" : ""}>管理员</option>
              </select>
              <select id="user-status" class="select" style="width:104px">
                <option value="" ${!q.status ? "selected" : ""}>全部状态</option>
                <option value="active" ${q.status === "active" ? "selected" : ""}>启用</option>
                <option value="disabled" ${q.status === "disabled" ? "selected" : ""}>禁用</option>
              </select>
              <select id="user-sort" class="select" style="width:136px">
                <option value="" ${!q.sort ? "selected" : ""}>默认（管前新后）</option>
                <option value="storage_desc" ${q.sort === "storage_desc" ? "selected" : ""}>密文占用高→低</option>
                <option value="last_login_desc" ${q.sort === "last_login_desc" ? "selected" : ""}>最近活跃优先</option>
                <option value="created_desc" ${q.sort === "created_desc" ? "selected" : ""}>最新注册优先</option>
                <option value="username_asc" ${q.sort === "username_asc" ? "selected" : ""}>用户名 A→Z</option>
              </select>
              <button id="btn-user-search" class="btn">筛选</button>
            </div>
            <button id="btn-create-user" class="btn btn-primary">+ 开通独立账号</button>
          </div>
        </div>
        ${
          selCount > 0
            ? `<div class="batch-bar">
                <div>已选中 <strong class="num">${selCount}</strong> 个账号（批量禁用会自动保护管理员自身）</div>
                <div class="toolbar-group">
                  <button class="btn btn-sm" id="btn-batch-enable">批量启用</button>
                  <button class="btn btn-sm" id="btn-batch-quota">批量调配额</button>
                  <button class="btn btn-sm" id="btn-batch-purge">批量清理旧快照</button>
                  <button class="btn btn-sm btn-danger" id="btn-batch-disable">批量禁用</button>
                  <button class="btn btn-sm" id="btn-batch-clear">取消选择</button>
                </div>
              </div>`
            : ""
        }
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width:34px"><input type="checkbox" id="user-sel-all" ${selCount > 0 && selCount === (data.items || []).length ? "checked" : ""} /></th>
                <th style="width:44px">#</th>
                <th>账号 / 昵称 / 来源</th>
                <th>角色 / 2FA</th>
                <th>状态</th>
                <th>设备</th>
                <th>密文占用 / 配额</th>
                <th>最近登录 / 注册时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${
                (data.items || []).length
                  ? data.items
                      .map((u, idx) => {
                        const quotaBytes = Math.max(1, (u.quota_mb || 10) * 1024 * 1024);
                        const pct = Math.min(100, Math.round(((u.storage_bytes || 0) / quotaBytes) * 100));
                        const pCls = pct >= 85 ? "danger" : pct >= 65 ? "warn" : "";
                        const checked = state.selectedUsers.has(u.id) ? "checked" : "";
                        return `<tr>
                          <td><input type="checkbox" class="user-sel-cb" data-id="${esc(u.id)}" ${checked} /></td>
                          <td class="num muted">${startIdx + idx + 1}</td>
                          <td>
                            <div><strong>${esc(u.username)}</strong>${u.display_name && u.display_name !== u.username ? ` <span class="muted">(${esc(u.display_name)})</span>` : ""}</div>
                            ${u.register_ip ? `<div class="mono muted" style="font-size:11px;">注册 IP：${esc(u.register_ip)}</div>` : ""}
                          </td>
                          <td>
                            <span class="badge ${u.role === "admin" ? "badge-blue" : "badge-gray"}">${u.role === "admin" ? "管理员" : "成员"}</span>
                            <span class="badge ${u.totp_enabled ? "badge-green" : "badge-gray"}" style="margin-left:4px;">${u.totp_enabled ? "2FA" : "无2FA"}</span>
                          </td>
                          <td><span class="badge ${u.status === "active" ? "badge-green" : "badge-red"}">${u.status === "active" ? "启用" : "禁用"}</span></td>
                          <td class="num">${u.device_count || 0}</td>
                          <td>
                            <div class="mono" style="font-size:12px;">${fmtBytes(u.storage_bytes)} / ${u.quota_mb} MB <span class="muted">(${u.revision_count || 0} 版 · v${u.latest_version || 0})</span></div>
                            <div class="quota-bar"><i class="${pCls}" style="width:${pct}%"></i></div>
                          </td>
                          <td class="mono muted" style="font-size:11.5px;">
                            <div>登录：${esc(fmtTime(u.last_login_at))}</div>
                            <div>注册：${esc(fmtTime(u.created_at))}</div>
                          </td>
                          <td>
                            <div class="toolbar-group">
                              <button class="btn btn-sm" data-act="edit" data-id="${esc(u.id)}">编辑</button>
                              ${(u.revision_count || 0) > 1 ? `<button class="btn btn-sm" data-act="purge" data-id="${esc(u.id)}" data-name="${esc(u.username)}">清旧版</button>` : ""}
                              <button class="btn btn-sm" data-act="reset" data-id="${esc(u.id)}" data-name="${esc(u.username)}">改密</button>
                              <button class="btn btn-sm" data-act="kick" data-id="${esc(u.id)}" data-name="${esc(u.username)}">踢线</button>
                              ${u.id !== state.user.id ? `<button class="btn btn-sm btn-danger" data-act="del" data-id="${esc(u.id)}" data-name="${esc(u.username)}">删除</button>` : ""}
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")
                  : `<tr><td colspan="9" class="muted" style="text-align:center;padding:24px;">暂无匹配账号</td></tr>`
              }
            </tbody>
          </table>
        </div>
        <div class="card-body" style="padding-top:4px">${renderPager("users", data.page, data.page_size, data.total)}</div>
      </div>
    `;

    const applyFilter = () => {
      state.usersQuery.q = document.getElementById("user-search").value.trim();
      state.usersQuery.role = document.getElementById("user-role").value;
      state.usersQuery.status = document.getElementById("user-status").value;
      state.usersQuery.sort = document.getElementById("user-sort").value;
      state.usersQuery.page = 1;
      state.selectedUsers.clear();
      renderUsers(container);
    };
    document.getElementById("btn-user-search").onclick = applyFilter;
    document.getElementById("user-role").onchange = applyFilter;
    document.getElementById("user-status").onchange = applyFilter;
    document.getElementById("user-sort").onchange = applyFilter;
    document.getElementById("user-search").onkeydown = (e) => {
      if (e.key === "Enter") applyFilter();
    };
    document.getElementById("btn-create-user").onclick = () => openCreateUserModal(container, policy);
    document.getElementById("btn-reg-policy").onclick = () => openRegistrationModal(container);
    bindPager(container, "users", state.usersQuery, renderUsers);

    const selAll = document.getElementById("user-sel-all");
    if (selAll) {
      selAll.onchange = () => {
        if (selAll.checked) {
          (data.items || []).forEach((u) => state.selectedUsers.add(u.id));
        } else {
          state.selectedUsers.clear();
        }
        renderUsers(container);
      };
    }
    container.querySelectorAll(".user-sel-cb").forEach((cb) => {
      cb.onchange = () => {
        if (cb.checked) state.selectedUsers.add(cb.dataset.id);
        else state.selectedUsers.delete(cb.dataset.id);
        renderUsers(container);
      };
    });

    if (selCount > 0) {
      const ids = Array.from(state.selectedUsers);
      document.getElementById("btn-batch-clear").onclick = () => { state.selectedUsers.clear(); renderUsers(container); };
      document.getElementById("btn-batch-disable").onclick = async () => {
        if (!confirm(`确定批量禁用已选中的 ${ids.length} 个账号并踢下线？`)) return;
        const r = await api("/api/v1/admin/users/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_ids: ids, action: "disable" }),
        });
        state.selectedUsers.clear();
        toast(`已禁用 ${r.affected} 个账号${r.skipped ? `（跳过 ${r.skipped} 个管理员）` : ""}`);
        renderUsers(container);
      };
      document.getElementById("btn-batch-enable").onclick = async () => {
        const r = await api("/api/v1/admin/users/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_ids: ids, action: "enable" }),
        });
        state.selectedUsers.clear();
        toast(`已启用 ${r.affected} 个账号`);
        renderUsers(container);
      };
      document.getElementById("btn-batch-purge").onclick = async () => {
        if (!confirm(`确定为已选中的 ${ids.length} 个账号清理历史旧快照（每人保留最新 1 份）？`)) return;
        const r = await api("/api/v1/admin/users/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_ids: ids, action: "purge_revisions" }),
        });
        state.selectedUsers.clear();
        toast(`已清理 ${r.affected} 个账号旧快照，释放 ${fmtBytes(r.freed_bytes)}`);
        renderUsers(container);
      };
      document.getElementById("btn-batch-quota").onclick = () => {
        openModal(
          `批量调整配额（${ids.length} 个账号）`,
          `
          <div class="grid-2">
            <div class="field"><label>存储配额（MB）</label><input id="bq-quota" class="input num" type="number" value="${policy.default_quota_mb}" min="1" /></div>
            <div class="field"><label>保留历史版本数</label><input id="bq-rev" class="input num" type="number" value="${policy.default_max_revisions}" min="1" /></div>
          </div>
          `,
          `<button class="btn" id="m-cancel">取消</button><button class="btn btn-primary" id="m-submit">确认应用</button>`
        );
        document.getElementById("m-cancel").onclick = closeModal;
        document.getElementById("m-submit").onclick = async () => {
          const r = await api("/api/v1/admin/users/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              user_ids: ids,
              action: "set_quota",
              quota_mb: parseInt(document.getElementById("bq-quota").value, 10) || 10,
              max_revisions: parseInt(document.getElementById("bq-rev").value, 10) || 10,
            }),
          });
          closeModal();
          state.selectedUsers.clear();
          toast(`已更新 ${r.affected} 个账号的配额设置`);
          renderUsers(container);
        };
      };
    }

    const userMap = new Map((data.items || []).map((u) => [u.id, u]));
    container.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.onclick = async () => {
        const { act, id, name } = btn.dataset;
        if (act === "edit") openEditUserModal(userMap.get(id), container);
        else if (act === "reset") openResetPasswordModal(id, name, container);
        else if (act === "purge") {
          if (!confirm(`确定清理账号 ${name} 的历史旧快照，仅保留最新 1 份以释放空间？`)) return;
          const r = await api(`/api/v1/admin/users/${id}/purge-revisions`, { method: "POST" });
          toast(`已清理 ${name} 的 ${r.deleted} 份旧快照，释放 ${fmtBytes(r.freed_bytes)}`);
          renderUsers(container);
        } else if (act === "kick") {
          if (!confirm(`确定强制下线账号 ${name} 的所有已登录设备？`)) return;
          await api(`/api/v1/admin/users/${id}/kick`, { method: "POST" });
          toast(`已强制下线 ${name} 的所有设备`);
          renderUsers(container);
        } else if (act === "del") {
          if (!confirm(`确定永久删除账号 ${name} 及其全部同步密文历史？此操作不可恢复！`)) return;
          await api(`/api/v1/admin/users/${id}`, { method: "DELETE" });
          toast(`已删除账号 ${name}`);
          renderUsers(container);
        }
      };
    });
  }

  async function openRegistrationModal(container) {
    const data = await api("/api/v1/admin/registration");
    const p = data.policy || { mode: "open", default_quota_mb: 10, default_max_revisions: 10, max_users: 5000, require_captcha: true };
    const invites = data.invites || [];

    openModal(
      "开放注册策略与邀请码管理",
      `
      <div style="margin-bottom:16px;">
        <div class="grid-2">
          <div class="field">
            <label>自助注册模式</label>
            <select id="rp-mode" class="select">
              <option value="open" ${p.mode === "open" ? "selected" : ""}>开放自由注册（推荐）</option>
              <option value="invite" ${p.mode === "invite" ? "selected" : ""}>仅限邀请码注册</option>
              <option value="closed" ${p.mode === "closed" ? "selected" : ""}>暂停新用户注册</option>
            </select>
          </div>
          <div class="field">
            <label>注册防刷验证</label>
            <select id="rp-captcha" class="select">
              <option value="1" ${p.require_captcha ? "selected" : ""}>开启内置图形算术验证码</option>
              <option value="0" ${!p.require_captcha ? "selected" : ""}>关闭验证码（仅 IP 限流）</option>
            </select>
          </div>
        </div>
        <div class="grid-2">
          <div class="field"><label>新用户默认配额（MB）</label><input id="rp-quota" class="input num" type="number" value="${p.default_quota_mb}" min="1" max="10240" /></div>
          <div class="field"><label>新用户保留历史版本数</label><input id="rp-rev" class="input num" type="number" value="${p.default_max_revisions}" min="1" max="200" /></div>
        </div>
        <div class="field">
          <label>全站最大用户数上限（0 表示不限制，当前已注册 ${data.total_users || 0} 人）</label>
          <input id="rp-maxusers" class="input num" type="number" value="${p.max_users}" min="0" />
        </div>
        <button class="btn btn-primary btn-sm" id="btn-save-policy">保存注册策略</button>
      </div>

      <hr style="border:0;border-top:1px solid var(--border);margin:14px 0;" />

      <div>
        <div style="font-weight:600;margin-bottom:8px;">邀请码列表（可用于邀请制注册或发放专属大配额）</div>
        <div class="toolbar-group" style="margin-bottom:10px;">
          <input id="inv-note" class="input" style="flex:1;min-width:120px" placeholder="备注（如：VIP好友）" />
          <input id="inv-uses" class="input num" style="width:76px" type="number" value="5" min="1" title="可用次数" />
          <input id="inv-quota" class="input num" style="width:92px" type="number" value="0" min="0" placeholder="配额MB" title="专属配额(0=默认)" />
          <button class="btn btn-sm btn-primary" id="btn-gen-invite">生成邀请码</button>
        </div>
        <div class="table-wrap" style="max-height:210px;overflow:auto;">
          <table>
            <thead><tr><th>邀请码</th><th>备注</th><th>已用/上限</th><th>专属配额</th><th>操作</th></tr></thead>
            <tbody>
              ${
                invites.length
                  ? invites
                      .map(
                        (inv) => `<tr>
                          <td class="mono"><strong>${esc(inv.code)}</strong></td>
                          <td class="muted">${esc(inv.note || "-")}</td>
                          <td class="num">${inv.used_count} / ${inv.max_uses}</td>
                          <td class="num">${inv.quota_mb > 0 ? inv.quota_mb + " MB" : "默认"}</td>
                          <td>
                            <div class="toolbar-group">
                              <button class="btn btn-sm" data-copy-inv="${esc(inv.code)}">复制</button>
                              <button class="btn btn-sm btn-danger" data-del-inv="${esc(inv.code)}">删除</button>
                            </div>
                          </td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="5" class="muted" style="text-align:center;padding:12px;">暂无邀请码</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
      `,
      `<button class="btn" id="m-cancel">关闭</button>`
    );

    document.getElementById("m-cancel").onclick = () => { closeModal(); renderUsers(container); };
    document.getElementById("btn-save-policy").onclick = async () => {
      try {
        await api("/api/v1/admin/registration", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            mode: document.getElementById("rp-mode").value,
            require_captcha: document.getElementById("rp-captcha").value === "1",
            default_quota_mb: parseInt(document.getElementById("rp-quota").value, 10) || 10,
            default_max_revisions: parseInt(document.getElementById("rp-rev").value, 10) || 10,
            max_users: parseInt(document.getElementById("rp-maxusers").value, 10) || 0,
          }),
        });
        toast("注册策略已更新并立即生效");
        openRegistrationModal(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };
    document.getElementById("btn-gen-invite").onclick = async () => {
      try {
        await api("/api/v1/admin/invites", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            note: document.getElementById("inv-note").value.trim(),
            max_uses: parseInt(document.getElementById("inv-uses").value, 10) || 1,
            quota_mb: parseInt(document.getElementById("inv-quota").value, 10) || 0,
          }),
        });
        toast("已生成新邀请码");
        openRegistrationModal(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };
    document.querySelectorAll("button[data-copy-inv]").forEach((b) => {
      b.onclick = () => {
        const code = b.dataset.copyInv;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(code).then(() => toast(`已复制邀请码 ${code}`)).catch(() => prompt("请复制邀请码：", code));
        } else {
          prompt("请复制邀请码：", code);
        }
      };
    });
    document.querySelectorAll("button[data-del-inv]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/v1/admin/invites/${encodeURIComponent(b.dataset.delInv)}`, { method: "DELETE" });
        toast("已删除邀请码");
        openRegistrationModal(container);
      };
    });
  }

  function openCreateUserModal(container, policy) {
    const defQuota = (policy && policy.default_quota_mb) || 10;
    const defRev = (policy && policy.default_max_revisions) || 10;
    openModal(
      "开通独立同步账号",
      `
      <div class="field"><label>用户名（2~32 位字母/数字/._-）</label><input id="cu-name" class="input" placeholder="例如：family1 或 colleague" /></div>
      <div class="field"><label>显示名称</label><input id="cu-display" class="input" placeholder="例如：家人 / 同事小王" /></div>
      <div class="grid-2">
        <div class="field"><label>初始主密码</label><input id="cu-pass" class="input" type="password" placeholder="至少 8 位" /></div>
        <div class="field"><label>确认初始主密码</label><input id="cu-pass2" class="input" type="password" placeholder="再次输入主密码" /></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>角色</label><select id="cu-role" class="select"><option value="user">普通成员（数据完全隔离）</option><option value="admin">管理员</option></select></div>
        <div class="field"><label>存储配额（MB）</label><input id="cu-quota" class="input num" type="number" value="${defQuota}" min="1" /></div>
      </div>
      <div class="muted" style="font-size:12px;">密码在浏览器端本地派生后上传，服务端不保存明文；成员拿到账号密码后可直接在 MySSH 客户端登录并自动端到端加密同步。</div>
      `,
      `<button class="btn" id="m-cancel">取消</button><button class="btn btn-primary" id="m-submit">确认开通</button>`
    );
    document.getElementById("m-cancel").onclick = closeModal;
    document.getElementById("m-submit").onclick = async () => {
      const username = document.getElementById("cu-name").value.trim();
      const display_name = document.getElementById("cu-display").value.trim();
      const p1 = document.getElementById("cu-pass").value;
      const p2 = document.getElementById("cu-pass2").value;
      const role = document.getElementById("cu-role").value;
      const quota_mb = parseInt(document.getElementById("cu-quota").value, 10) || defQuota;
      if (!username || p1.length < 8) return toast("请输入用户名且初始密码不少于 8 位", "err");
      if (p1 !== p2) return toast("两次输入的初始密码不一致", "err");
      try {
        const salt = MySSHCrypto.randomSaltHex(16);
        const authKey = await MySSHCrypto.deriveAuthKey(p1, salt, 100000);
        const confirmKey = await MySSHCrypto.deriveAuthKey(p2, salt, 100000);
        await api("/api/v1/admin/users", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username,
            display_name,
            role,
            client_salt: salt,
            kdf_iterations: 100000,
            auth_key: authKey,
            confirm_auth_key: confirmKey,
            quota_mb,
            max_revisions: defRev,
          }),
        });
        closeModal();
        toast(`账号 ${username} 已开通`);
        renderUsers(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  function openEditUserModal(u, container) {
    openModal(
      `编辑账号：${u.username}`,
      `
      <div class="field"><label>显示名称</label><input id="eu-display" class="input" value="${esc(u.display_name)}" /></div>
      <div class="grid-2">
        <div class="field"><label>角色</label><select id="eu-role" class="select">
          <option value="user" ${u.role === "user" ? "selected" : ""}>普通成员</option>
          <option value="admin" ${u.role === "admin" ? "selected" : ""}>管理员</option>
        </select></div>
        <div class="field"><label>状态</label><select id="eu-status" class="select">
          <option value="active" ${u.status === "active" ? "selected" : ""}>启用</option>
          <option value="disabled" ${u.status === "disabled" ? "selected" : ""}>禁用（立即踢下线）</option>
        </select></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>存储配额（MB）</label><input id="eu-quota" class="input num" type="number" value="${u.quota_mb}" min="1" /></div>
        <div class="field"><label>保留历史版本数</label><input id="eu-rev" class="input num" type="number" value="${u.max_revisions}" min="1" /></div>
      </div>
      `,
      `<button class="btn" id="m-cancel">取消</button><button class="btn btn-primary" id="m-submit">保存修改</button>`
    );
    document.getElementById("m-cancel").onclick = closeModal;
    document.getElementById("m-submit").onclick = async () => {
      try {
        await api(`/api/v1/admin/users/${u.id}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            display_name: document.getElementById("eu-display").value.trim(),
            role: document.getElementById("eu-role").value,
            status: document.getElementById("eu-status").value,
            quota_mb: parseInt(document.getElementById("eu-quota").value, 10) || 100,
            max_revisions: parseInt(document.getElementById("eu-rev").value, 10) || 30,
          }),
        });
        closeModal();
        toast("账号配置已更新");
        renderUsers(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  function openResetPasswordModal(id, username, container) {
    openModal(
      `重置密码：${username}`,
      `
      <div class="field"><label>新主密码</label><input id="rp-p1" class="input" type="password" placeholder="至少 8 位" /></div>
      <div class="field"><label>确认新主密码</label><input id="rp-p2" class="input" type="password" placeholder="再次输入新密码" /></div>
      <div style="font-size:12px;color:var(--warning);">注意：因采用本地端到端加密（服务端零明文），重置密码后该用户旧云端密文需用新密码在已有本地客户端重新加密推送覆盖，且原有设备会被踢下线。</div>
      `,
      `<button class="btn" id="m-cancel">取消</button><button class="btn btn-primary" id="m-submit">确认重置</button>`
    );
    document.getElementById("m-cancel").onclick = closeModal;
    document.getElementById("m-submit").onclick = async () => {
      const p1 = document.getElementById("rp-p1").value;
      const p2 = document.getElementById("rp-p2").value;
      if (p1.length < 8) return toast("新密码长度不能少于 8 位", "err");
      if (p1 !== p2) return toast("两次输入的新密码不一致", "err");
      try {
        const salt = MySSHCrypto.randomSaltHex(16);
        const k1 = await MySSHCrypto.deriveAuthKey(p1, salt, 100000);
        const k2 = await MySSHCrypto.deriveAuthKey(p2, salt, 100000);
        await api(`/api/v1/admin/users/${id}/reset-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ new_client_salt: salt, new_kdf_iterations: 100000, new_auth_key: k1, confirm_auth_key: k2 }),
        });
        closeModal();
        toast(`已重置 ${username} 的密码并下线旧设备`);
        renderUsers(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  // ── 3. 设备会话 ───────────────────────────────────────────────────────────
  async function renderDevices(container) {
    const isAdmin = state.user.role === "admin";
    const data = isAdmin ? await api("/api/v1/admin/devices") : await api("/api/v1/sync/devices");
    const items = isAdmin ? data.items || [] : data.devices || [];

    container.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div class="card-title">${isAdmin ? "全站活跃设备会话" : "我的已登录同步设备"}</div>
          <span class="badge badge-blue num">共 ${items.length} 台</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th style="width:52px">#</th>${isAdmin ? "<th>所属账号</th>" : ""}<th>设备名称</th><th>系统平台</th><th>设备 ID</th><th>最近 IP</th><th>最近同步</th><th>操作</th></tr>
            </thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map(
                        (d, idx) => `<tr>
                          <td class="num muted">${idx + 1}</td>
                          ${isAdmin ? `<td><strong>${esc(d.username)}</strong></td>` : ""}
                          <td><strong>${esc(d.name)}</strong></td>
                          <td><span class="badge badge-gray">${esc(d.platform || "Desktop")}</span></td>
                          <td class="mono muted">${esc(d.id.slice(0, 14))}</td>
                          <td class="mono">${esc(d.last_ip || "-")}</td>
                          <td class="mono muted">${esc(fmtTime(d.last_sync_at || d.created_at))}</td>
                          <td><button class="btn btn-sm btn-danger" data-uid="${esc(d.user_id)}" data-did="${esc(d.id)}" data-name="${esc(d.name)}">强制下线</button></td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="${isAdmin ? 8 : 7}" class="muted" style="text-align:center;padding:24px;">暂无活跃设备，在 MySSH 客户端登录后将自动显示</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    container.querySelectorAll("button[data-did]").forEach((btn) => {
      btn.onclick = async () => {
        const { uid, did, name } = btn.dataset;
        if (!confirm(`确定强制下线设备「${name}」？该设备需重新输入密码登录。`)) return;
        const url = isAdmin ? `/api/v1/admin/devices/${uid}/${encodeURIComponent(did)}` : `/api/v1/sync/devices/${encodeURIComponent(did)}`;
        await api(url, { method: "DELETE" });
        toast(`已下线设备 ${name}`);
        renderDevices(container);
      };
    });
  }

  // ── 3b. 普通用户同步历史 ──────────────────────────────────────────────────
  async function renderRevisions(container) {
    const data = await api("/api/v1/sync/revisions");
    const items = data.revisions || [];
    container.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div class="card-title">我的加密同步版本历史（服务端仅存密文）</div>
          <span class="badge badge-gray num">共 ${items.length} 个版本</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th style="width:52px">#</th><th>版本号</th><th>推送设备</th><th>密文体积</th><th>SHA-256 摘要</th><th>同步时间</th></tr></thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map(
                        (r, idx) => `<tr>
                          <td class="num muted">${idx + 1}</td>
                          <td><span class="badge badge-blue mono">v${r.version}</span></td>
                          <td>${esc(r.device_name)}</td>
                          <td class="mono">${fmtBytes(r.blob_size)}</td>
                          <td class="mono muted">${esc((r.sha256 || "").slice(0, 16))}…</td>
                          <td class="mono">${esc(fmtTime(r.created_at))}</td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">尚未有同步记录</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ── 4. 审计日志与倒序运行日志 ─────────────────────────────────────────────
  async function renderLogs(container) {
    clearInterval(state.sysLogTimer);

    if (state.logTab === "system") {
      const data = await api("/api/v1/admin/logs");
      const allItems = data.items || [];
      const lvl = state.sysLogLevel;
      const kw = state.sysLogSearch.trim().toLowerCase();
      const items = allItems.filter((l) => {
        if (lvl && l.level !== lvl) return false;
        if (kw && !(String(l.message || "").toLowerCase().includes(kw) || String(l.time || "").toLowerCase().includes(kw))) {
          return false;
        }
        return true;
      });
      container.innerHTML = `
        <div class="card">
          <div class="card-head">
            <div class="toolbar" style="width:100%">
              <div class="toolbar-group">
                <button class="btn btn-sm" id="tab-audit">安全审计日志</button>
                <button class="btn btn-sm btn-primary" id="tab-sys">实时系统日志（最新在顶）</button>
                <span class="badge badge-gray num">${items.length} / ${allItems.length} 条</span>
              </div>
              <div class="toolbar-group">
                <select id="sys-level" class="select" style="width:104px;height:30px;font-size:12px;">
                  <option value="" ${lvl === "" ? "selected" : ""}>全部级别</option>
                  <option value="INFO" ${lvl === "INFO" ? "selected" : ""}>INFO</option>
                  <option value="WARN" ${lvl === "WARN" ? "selected" : ""}>WARN</option>
                  <option value="ERROR" ${lvl === "ERROR" ? "selected" : ""}>ERROR</option>
                </select>
                <input id="sys-search" class="input" style="width:190px;height:30px;font-size:12px;" placeholder="过滤关键词..." value="${esc(state.sysLogSearch)}" />
                <label class="btn btn-sm" style="cursor:pointer;">
                  <input id="sys-auto" type="checkbox" ${state.sysLogAuto ? "checked" : ""} style="margin:0 4px 0 0;" />
                  自动刷新
                </label>
                <button class="btn btn-sm" id="btn-reload-sys">刷新</button>
              </div>
            </div>
          </div>
          <div class="card-body">
            <div class="log-box">
              ${
                items.length
                  ? items
                      .map(
                        (l) => `<div class="log-line">
                          <span class="muted" style="flex-shrink:0">${esc(l.time)}</span>
                          <span class="log-lvl-${esc(l.level)}" style="width:54px;flex-shrink:0">[${esc(l.level)}]</span>
                          <span style="word-break:break-all;">${esc(l.message)}</span>
                        </div>`
                      )
                      .join("")
                  : `<div class="muted">暂无匹配的运行日志</div>`
              }
            </div>
          </div>
        </div>
      `;
      document.getElementById("tab-audit").onclick = () => { state.logTab = "audit"; renderLogs(container); };
      document.getElementById("btn-reload-sys").onclick = () => renderLogs(container);
      document.getElementById("sys-level").onchange = (e) => { state.sysLogLevel = e.target.value; renderLogs(container); };
      document.getElementById("sys-search").oninput = (e) => { state.sysLogSearch = e.target.value; };
      document.getElementById("sys-search").onkeydown = (e) => { if (e.key === "Enter") renderLogs(container); };
      document.getElementById("sys-auto").onchange = (e) => { state.sysLogAuto = e.target.checked; renderLogs(container); };
      if (state.sysLogAuto) {
        state.sysLogTimer = setInterval(() => {
          if (state.route === "logs" && state.logTab === "system") renderLogs(container).catch(() => {});
        }, 5000);
      }
      return;
    }

    const q = state.auditQuery;
    const qs = new URLSearchParams({ q: q.q, action: q.action || "", page: String(q.page), page_size: String(q.page_size) });
    const data = await api("/api/v1/admin/audit-logs?" + qs.toString());
    const startIdx = (data.page - 1) * data.page_size;

    container.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div class="toolbar" style="width:100%">
            <div class="toolbar-group">
              <button class="btn btn-sm btn-primary" id="tab-audit">安全审计日志</button>
              <button class="btn btn-sm" id="tab-sys">实时系统日志（最新在顶）</button>
            </div>
            <div class="toolbar-group">
              <select id="audit-action" class="select" style="width:136px;height:30px;font-size:12px;">
                <option value="" ${!q.action ? "selected" : ""}>全部操作类型</option>
                <option value="sync_push" ${q.action === "sync_push" ? "selected" : ""}>云端同步推送</option>
                <option value="login_success" ${q.action === "login_success" ? "selected" : ""}>登录成功</option>
                <option value="login_failed" ${q.action === "login_failed" ? "selected" : ""}>登录失败</option>
                <option value="device_" ${q.action === "device_" ? "selected" : ""}>设备会话操作</option>
                <option value="admin_" ${q.action === "admin_" ? "selected" : ""}>管理员操作</option>
                <option value="backup_" ${q.action === "backup_" ? "selected" : ""}>备份与还原</option>
              </select>
              <input id="audit-search" class="input" style="width:200px;height:30px;font-size:12px;" placeholder="搜索账号/IP/详情..." value="${esc(q.q)}" />
              <button id="btn-audit-search" class="btn btn-sm">筛选</button>
              ${(q.q || q.action) ? `<button id="btn-audit-reset" class="btn btn-sm">重置</button>` : ""}
            </div>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th style="width:52px">#</th><th>时间</th><th>账号</th><th>操作</th><th>目标</th><th>来源 IP</th><th>详情</th></tr></thead>
            <tbody>
              ${
                (data.items || []).length
                  ? data.items
                      .map(
                        (r, idx) => `<tr>
                          <td class="num muted">${startIdx + idx + 1}</td>
                          <td class="mono">${esc(fmtTime(r.created_at))}</td>
                          <td><strong>${esc(r.username || "-")}</strong></td>
                          <td>${fmtActionBadge(r.action)}</td>
                          <td class="mono">${esc(fmtAuditTarget(r.action, r.target))}</td>
                          <td class="mono">${esc(r.ip || "-")}</td>
                          <td class="muted">${esc(fmtAuditDetail(r.detail))}</td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">暂无匹配的审计记录</td></tr>`
              }
            </tbody>
          </table>
        </div>
        <div class="card-body" style="padding-top:4px">${renderPager("audit", data.page, data.page_size, data.total)}</div>
      </div>
    `;
    document.getElementById("tab-sys").onclick = () => { state.logTab = "system"; renderLogs(container); };
    document.getElementById("audit-action").onchange = (e) => {
      state.auditQuery.action = e.target.value;
      state.auditQuery.page = 1;
      renderLogs(container);
    };
    document.getElementById("btn-audit-search").onclick = () => {
      state.auditQuery.q = document.getElementById("audit-search").value.trim();
      state.auditQuery.page = 1;
      renderLogs(container);
    };
    document.getElementById("audit-search").onkeydown = (e) => {
      if (e.key === "Enter") document.getElementById("btn-audit-search").click();
    };
    const resetBtn = document.getElementById("btn-audit-reset");
    if (resetBtn) {
      resetBtn.onclick = () => {
        state.auditQuery.q = "";
        state.auditQuery.action = "";
        state.auditQuery.page = 1;
        renderLogs(container);
      };
    }
    bindPager(container, "audit", state.auditQuery, renderLogs);
  }

  // ── 5. 备份与还原（含可视化 Cron 自动备份策略）────────────────────────────
  function parseCronToVisual(enabled, cron) {
    if (!enabled) return { mode: "manual", hour: 3, minute: 30, dow: 0, dom: 1, everyH: 6, everyM: 30, custom: cron || "30 3 * * *" };
    const parts = String(cron || "30 3 * * *").trim().split(/\s+/);
    if (parts.length !== 5) return { mode: "custom", hour: 3, minute: 30, dow: 0, dom: 1, everyH: 6, everyM: 30, custom: cron || "30 3 * * *" };
    const [m, h, dom, mon, dow] = parts;
    const isNum = (s) => /^\d+$/.test(s);
    if (isNum(m) && isNum(h) && dom === "*" && mon === "*" && dow === "*") {
      return { mode: "daily", hour: +h, minute: +m, dow: 0, dom: 1, everyH: 6, everyM: 30, custom: cron };
    }
    if (isNum(m) && isNum(h) && dom === "*" && mon === "*" && /^[0-7]$/.test(dow)) {
      return { mode: "weekly", hour: +h, minute: +m, dow: (+dow) % 7, dom: 1, everyH: 6, everyM: 30, custom: cron };
    }
    if (isNum(m) && isNum(h) && isNum(dom) && mon === "*" && dow === "*") {
      return { mode: "monthly", hour: +h, minute: +m, dow: 0, dom: Math.min(28, Math.max(1, +dom)), everyH: 6, everyM: 30, custom: cron };
    }
    if (isNum(m) && /^\*\/\d+$/.test(h) && dom === "*" && mon === "*" && dow === "*") {
      return { mode: "every_hours", hour: 3, minute: +m, dow: 0, dom: 1, everyH: +h.slice(2), everyM: 30, custom: cron };
    }
    if (/^\*\/\d+$/.test(m) && h === "*" && dom === "*" && mon === "*" && dow === "*") {
      return { mode: "every_minutes", hour: 3, minute: 0, dow: 0, dom: 1, everyH: 6, everyM: +m.slice(2), custom: cron };
    }
    return { mode: "custom", hour: 3, minute: 30, dow: 0, dom: 1, everyH: 6, everyM: 30, custom: cron };
  }

  function buildVisualCron(v) {
    const pad2 = (n) => String(n).padStart(2, "0");
    const wk = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
    switch (v.mode) {
      case "manual":
        return { enabled: false, cron: v.custom || "30 3 * * *", desc: "仅手动备份（未启用定时自动备份）" };
      case "daily":
        return { enabled: true, cron: `${v.minute} ${v.hour} * * *`, desc: `每天 ${pad2(v.hour)}:${pad2(v.minute)} 自动执行备份` };
      case "weekly":
        return { enabled: true, cron: `${v.minute} ${v.hour} * * ${v.dow}`, desc: `每周${wk[v.dow] || "日"} ${pad2(v.hour)}:${pad2(v.minute)} 自动执行备份` };
      case "monthly":
        return { enabled: true, cron: `${v.minute} ${v.hour} ${v.dom} * *`, desc: `每月 ${v.dom} 日 ${pad2(v.hour)}:${pad2(v.minute)} 自动执行备份` };
      case "every_hours":
        return { enabled: true, cron: `0 */${v.everyH} * * *`, desc: `每隔 ${v.everyH} 小时整点自动执行备份` };
      case "every_minutes":
        return { enabled: true, cron: `*/${v.everyM} * * * *`, desc: `每隔 ${v.everyM} 分钟自动执行备份` };
      default:
        return { enabled: true, cron: String(v.custom || "30 3 * * *").trim(), desc: `按自定义 Cron 规则自动执行备份` };
    }
  }

  async function renderBackups(container) {
    const [data, schedRes] = await Promise.all([
      api("/api/v1/admin/backups"),
      api("/api/v1/admin/backups/schedule").catch(() => ({
        schedule: { enabled: true, cron: "30 3 * * *", retain_days: 10, timezone: "Asia/Shanghai" },
      })),
    ]);
    const items = data.items || [];
    const sched = schedRes.schedule || { enabled: true, cron: "30 3 * * *", retain_days: 10, timezone: "Asia/Shanghai" };
    const vis = parseCronToVisual(sched.enabled, sched.cron);

    const pad2 = (n) => String(n).padStart(2, "0");
    const kindBadge = (kind) => {
      if (kind === "auto") return `<span class="badge badge-green">自动备份</span>`;
      if (kind === "pre-restore") return `<span class="badge badge-amber">还原前保护</span>`;
      return `<span class="badge badge-blue">手动备份</span>`;
    };

    container.innerHTML = `
      <div class="card" style="margin-bottom:16px;">
        <div class="card-head">
          <div>
            <div class="card-title">自动定时备份策略</div>
            <div class="muted" style="font-size:12px;margin-top:2px;">默认每天 03:30 自动创建全量加密快照，并自动清理超出保留天数的历史自动备份（手动备份不受影响）。</div>
          </div>
          <span class="badge ${sched.enabled ? "badge-green" : "badge-gray"}">${sched.enabled ? "定时已开启" : "仅手动"}</span>
        </div>
        <div class="card-body">
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;align-items:end;">
            <div class="field" style="margin:0;">
              <label>调度周期</label>
              <select id="bk-mode" class="select">
                <option value="daily" ${vis.mode === "daily" ? "selected" : ""}>每天定时（推荐）</option>
                <option value="weekly" ${vis.mode === "weekly" ? "selected" : ""}>每周定时</option>
                <option value="monthly" ${vis.mode === "monthly" ? "selected" : ""}>每月定时</option>
                <option value="every_hours" ${vis.mode === "every_hours" ? "selected" : ""}>每隔 N 小时</option>
                <option value="every_minutes" ${vis.mode === "every_minutes" ? "selected" : ""}>每隔 N 分钟</option>
                <option value="custom" ${vis.mode === "custom" ? "selected" : ""}>高级自定义 Cron</option>
                <option value="manual" ${vis.mode === "manual" ? "selected" : ""}>仅手动（关闭定时）</option>
              </select>
            </div>
            <div class="field" id="bk-time-wrap" style="margin:0;">
              <label>执行时间（时:分）</label>
              <input id="bk-time" class="input mono" type="time" value="${pad2(vis.hour)}:${pad2(vis.minute)}" />
            </div>
            <div class="field hidden" id="bk-dow-wrap" style="margin:0;">
              <label>星期</label>
              <select id="bk-dow" class="select">
                <option value="0" ${vis.dow === 0 ? "selected" : ""}>周日</option>
                <option value="1" ${vis.dow === 1 ? "selected" : ""}>周一</option>
                <option value="2" ${vis.dow === 2 ? "selected" : ""}>周二</option>
                <option value="3" ${vis.dow === 3 ? "selected" : ""}>周三</option>
                <option value="4" ${vis.dow === 4 ? "selected" : ""}>周四</option>
                <option value="5" ${vis.dow === 5 ? "selected" : ""}>周五</option>
                <option value="6" ${vis.dow === 6 ? "selected" : ""}>周六</option>
              </select>
            </div>
            <div class="field hidden" id="bk-dom-wrap" style="margin:0;">
              <label>每月几号（1-28）</label>
              <input id="bk-dom" class="input mono" type="number" min="1" max="28" value="${vis.dom}" />
            </div>
            <div class="field hidden" id="bk-everyh-wrap" style="margin:0;">
              <label>间隔小时数</label>
              <select id="bk-everyh" class="select">
                ${[1, 2, 3, 4, 6, 8, 12].map((n) => `<option value="${n}" ${vis.everyH === n ? "selected" : ""}>每 ${n} 小时</option>`).join("")}
              </select>
            </div>
            <div class="field hidden" id="bk-everym-wrap" style="margin:0;">
              <label>间隔分钟数</label>
              <select id="bk-everym" class="select">
                ${[5, 10, 15, 20, 30].map((n) => `<option value="${n}" ${vis.everyM === n ? "selected" : ""}>每 ${n} 分钟</option>`).join("")}
              </select>
            </div>
            <div class="field hidden" id="bk-custom-wrap" style="margin:0;">
              <label>自定义 5 段 Cron（分 时 日 月 周）</label>
              <input id="bk-custom" class="input mono" type="text" value="${esc(vis.custom)}" placeholder="30 3 * * *" />
            </div>
            <div class="field" style="margin:0;">
              <label>自动备份保留天数</label>
              <input id="bk-retain" class="input mono" type="number" min="1" max="365" value="${sched.retain_days || 10}" />
            </div>
            <div>
              <button id="btn-save-bk-sched" class="btn btn-primary" style="width:100%;">保存备份策略</button>
            </div>
          </div>
          <div style="margin-top:12px;padding:10px 12px;border-radius:9px;background:var(--surface-subtle);border:1px solid var(--border);display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;font-size:12px;">
            <span id="bk-desc" style="font-weight:500;"></span>
            <span class="muted">Cron：<code id="bk-cron-preview" class="mono"></code></span>
            <span class="muted">时区：<span class="mono">${esc(sched.timezone || "Asia/Shanghai")}</span></span>
            ${sched.next_run_at ? `<span class="muted">下次执行：<span class="mono">${esc(fmtTime(sched.next_run_at))}</span></span>` : ""}
            ${sched.last_run_at ? `<span class="muted">上次执行：<span class="mono">${esc(fmtTime(sched.last_run_at))}</span>（${sched.last_status === "ok" ? "成功" : "失败: " + esc(sched.last_error || "")}）</span>` : ""}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <div class="card-title">系统备份与一键还原</div>
            <div class="muted" style="font-size:12px;margin-top:2px;">归档（.tar.gz）包含全量 SQLite 数据库、服务端签名密钥与 SHA-256 校验清单；还原前自动留存保护快照，失败自动回滚。</div>
          </div>
          <div class="toolbar-group">
            <label class="btn" style="cursor:pointer;">
              上传本地备份还原
              <input id="backup-upload-input" type="file" accept=".tar.gz,application/gzip" class="hidden" />
            </label>
            <button id="btn-create-backup" class="btn btn-primary">+ 立即创建备份</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th style="width:52px">#</th><th>快照文件名</th><th>类型</th><th>体积</th><th>创建时间</th><th>操作</th></tr></thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map(
                        (b, idx) => `<tr>
                          <td class="num muted">${idx + 1}</td>
                          <td class="mono"><strong>${esc(b.filename)}</strong></td>
                          <td>${kindBadge(b.kind)}</td>
                          <td class="mono">${fmtBytes(b.size)}</td>
                          <td class="mono">${esc(fmtTime(b.created_at))}</td>
                          <td>
                            <div class="toolbar-group">
                              <a class="btn btn-sm" href="/api/v1/admin/backups/${encodeURIComponent(b.filename)}/download">下载</a>
                              <button class="btn btn-sm" data-bk-act="restore" data-name="${esc(b.filename)}">一键还原</button>
                              <button class="btn btn-sm btn-danger" data-bk-act="del" data-name="${esc(b.filename)}">删除</button>
                            </div>
                          </td>
                        </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">暂无备份快照，点击右上角即可一键生成</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    const elMode = document.getElementById("bk-mode");
    const elTime = document.getElementById("bk-time");
    const elDow = document.getElementById("bk-dow");
    const elDom = document.getElementById("bk-dom");
    const elEveryH = document.getElementById("bk-everyh");
    const elEveryM = document.getElementById("bk-everym");
    const elCustom = document.getElementById("bk-custom");
    const elRetain = document.getElementById("bk-retain");

    function readVisual() {
      const [hh, mm] = String(elTime.value || "03:30").split(":").map((x) => parseInt(x, 10) || 0);
      return {
        mode: elMode.value,
        hour: Math.min(23, Math.max(0, hh)),
        minute: Math.min(59, Math.max(0, mm)),
        dow: parseInt(elDow.value, 10) || 0,
        dom: Math.min(28, Math.max(1, parseInt(elDom.value, 10) || 1)),
        everyH: parseInt(elEveryH.value, 10) || 6,
        everyM: parseInt(elEveryM.value, 10) || 30,
        custom: elCustom.value,
      };
    }

    function syncVisualUI() {
      const m = elMode.value;
      document.getElementById("bk-time-wrap").classList.toggle("hidden", !["daily", "weekly", "monthly"].includes(m));
      document.getElementById("bk-dow-wrap").classList.toggle("hidden", m !== "weekly");
      document.getElementById("bk-dom-wrap").classList.toggle("hidden", m !== "monthly");
      document.getElementById("bk-everyh-wrap").classList.toggle("hidden", m !== "every_hours");
      document.getElementById("bk-everym-wrap").classList.toggle("hidden", m !== "every_minutes");
      document.getElementById("bk-custom-wrap").classList.toggle("hidden", m !== "custom");
      const built = buildVisualCron(readVisual());
      const days = Math.min(365, Math.max(1, parseInt(elRetain.value, 10) || 10));
      document.getElementById("bk-desc").textContent = built.enabled
        ? `${built.desc}，保留最近 ${days} 天`
        : built.desc;
      document.getElementById("bk-cron-preview").textContent = built.enabled ? built.cron : "-";
    }

    [elMode, elTime, elDow, elDom, elEveryH, elEveryM, elCustom, elRetain].forEach((el) => {
      el.addEventListener("input", syncVisualUI);
      el.addEventListener("change", syncVisualUI);
    });
    syncVisualUI();

    document.getElementById("btn-save-bk-sched").onclick = async () => {
      const built = buildVisualCron(readVisual());
      const retainDays = parseInt(elRetain.value, 10) || 10;
      try {
        await api("/api/v1/admin/backups/schedule", {
          method: "PUT",
          body: JSON.stringify({ enabled: built.enabled, cron: built.cron, retain_days: retainDays }),
        });
        toast("自动备份策略已保存并生效");
        renderBackups(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };

    document.getElementById("btn-create-backup").onclick = async () => {
      try {
        await api("/api/v1/admin/backups", { method: "POST" });
        toast("系统备份创建成功");
        renderBackups(container);
      } catch (e) {
        toast(e.message, "err");
      }
    };

    document.getElementById("backup-upload-input").onchange = async (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = "";
      if (!file) return;
      if (!confirm(`确定上传并还原备份文件「${file.name}」？\n系统将在还原前自动创建保护快照，并校验 SHA-256 与 SQLite 完整性。`)) return;
      const fd = new FormData();
      fd.append("file", file);
      try {
        await api("/api/v1/admin/backups/upload-restore", { method: "POST", body: fd });
        toast("上传备份已校验并成功还原！");
        renderBackups(container);
      } catch (err) {
        toast(err.message, "err");
      }
    };

    container.querySelectorAll("button[data-bk-act]").forEach((btn) => {
      btn.onclick = async () => {
        const { bkAct, name } = btn.dataset;
        if (bkAct === "restore") {
          if (!confirm(`确定还原快照「${name}」？当前数据会先自动留存一份保护快照。`)) return;
          try {
            await api(`/api/v1/admin/backups/${encodeURIComponent(name)}/restore`, { method: "POST" });
            toast("快照还原成功！");
            renderBackups(container);
          } catch (e) {
            toast(e.message, "err");
          }
        } else if (bkAct === "del") {
          if (!confirm(`确定删除备份快照「${name}」？`)) return;
          await api(`/api/v1/admin/backups/${encodeURIComponent(name)}`, { method: "DELETE" });
          toast("快照已删除");
          renderBackups(container);
        }
      };
    });
  }

  // ── 6. 账户安全（密码二次确认 + TOTP 2FA）─────────────────────────────────
  async function renderSecurity(container) {
    const me = await api("/api/v1/auth/me");
    state.user = me.user;
    const totpOn = !!me.user.totp_enabled;

    container.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-head"><div class="card-title">修改主密码</div></div>
          <div class="card-body">
            <form id="chg-pwd-form">
              <div class="field"><label>当前主密码</label><input id="cp-old" class="input" type="password" required /></div>
              <div class="field"><label>新主密码（至少 8 位）</label><input id="cp-new1" class="input" type="password" minlength="8" required /></div>
              <div class="field"><label>确认新主密码</label><input id="cp-new2" class="input" type="password" minlength="8" required /></div>
              <div class="field" style="display:flex;align-items:center;gap:8px;">
                <input id="cp-kick" type="checkbox" checked />
                <label for="cp-kick" style="margin:0;cursor:pointer;">修改后踢下线其他所有设备</label>
              </div>
              <button class="btn btn-primary" type="submit">保存新密码</button>
            </form>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div class="card-title">两步验证（TOTP 2FA）</div>
            <span class="badge ${totpOn ? "badge-green" : "badge-gray"}">${totpOn ? "已开启" : "未开启"}</span>
          </div>
          <div class="card-body" id="totp-box">
            ${
              totpOn
                ? `<p class="muted" style="margin-top:0">你的账号已开启 TOTP 动态验证码保护。如需关闭，请输入当前主密码和 6 位验证码。</p>
                   <div class="field"><label>当前主密码</label><input id="tfa-dis-pwd" class="input" type="password" /></div>
                   <div class="field"><label>6 位动态验证码</label><input id="tfa-dis-code" class="input mono" maxlength="6" placeholder="000000" /></div>
                   <button id="btn-disable-2fa" class="btn btn-danger">关闭两步验证</button>`
                : `<p class="muted" style="margin-top:0">推荐开启两步验证（支持 Google Authenticator、Microsoft Authenticator、Bitwarden、1Password 等）。</p>
                   <button id="btn-setup-2fa" class="btn btn-primary">生成 2FA 密钥</button>
                   <div id="totp-setup-panel" class="hidden" style="margin-top:14px;"></div>`
            }
          </div>
        </div>
      </div>
    `;

    document.getElementById("chg-pwd-form").onsubmit = async (e) => {
      e.preventDefault();
      const oldP = document.getElementById("cp-old").value;
      const n1 = document.getElementById("cp-new1").value;
      const n2 = document.getElementById("cp-new2").value;
      const kick = document.getElementById("cp-kick").checked;
      if (n1.length < 8) return toast("新密码至少需要 8 位", "err");
      if (n1 !== n2) return toast("两次输入的新密码不一致", "err");
      try {
        const pre = await api("/api/v1/auth/prelogin", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: state.user.username }),
        });
        const curKey = await MySSHCrypto.deriveAuthKey(oldP, pre.client_salt, pre.kdf_iterations);
        const newSalt = MySSHCrypto.randomSaltHex(16);
        const newKey = await MySSHCrypto.deriveAuthKey(n1, newSalt, 100000);
        const confirmKey = await MySSHCrypto.deriveAuthKey(n2, newSalt, 100000);
        await api("/api/v1/auth/change-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            current_auth_key: curKey,
            new_client_salt: newSalt,
            new_kdf_iterations: 100000,
            new_auth_key: newKey,
            confirm_auth_key: confirmKey,
            kick_other_devices: kick,
          }),
        });
        toast("密码修改成功，请妥善保管新主密码！");
        e.target.reset();
      } catch (err) {
        toast(err.message, "err");
      }
    };

    const btnSetup = document.getElementById("btn-setup-2fa");
    if (btnSetup) {
      btnSetup.onclick = async () => {
        const res = await api("/api/v1/auth/2fa/setup", { method: "POST" });
        const panel = document.getElementById("totp-setup-panel");
        panel.classList.remove("hidden");
        panel.innerHTML = `
          <div class="field">
            <label>Base32 密钥（手动输入到手机验证器）</label>
            <div style="display:flex;gap:8px;">
              <input class="input mono" readonly value="${esc(res.secret)}" />
              <button type="button" class="btn" id="btn-copy-totp">复制</button>
            </div>
          </div>
          <div class="field"><label>OTPAuth URI</label><input class="input mono" readonly value="${esc(res.otpauth_uri)}" /></div>
          <div class="field"><label>验证当前主密码</label><input id="tfa-en-pwd" class="input" type="password" /></div>
          <div class="field"><label>输入验证器显示的 6 位数字</label><input id="tfa-en-code" class="input mono" maxlength="6" placeholder="000000" /></div>
          <button type="button" id="btn-enable-2fa" class="btn btn-primary">验证并启用 2FA</button>
        `;
        document.getElementById("btn-copy-totp").onclick = async () => {
          const ok = await MySSHCrypto.copyText(res.secret);
          toast(ok ? "密钥已复制到剪贴板" : "复制失败，请手动选中复制", ok ? "ok" : "err");
        };
        document.getElementById("btn-enable-2fa").onclick = async () => {
          const pwd = document.getElementById("tfa-en-pwd").value;
          const code = document.getElementById("tfa-en-code").value.trim();
          if (!pwd || code.length !== 6) return toast("请输入当前主密码和 6 位验证码", "err");
          try {
            const pre = await api("/api/v1/auth/prelogin", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ username: state.user.username }),
            });
            const curKey = await MySSHCrypto.deriveAuthKey(pwd, pre.client_salt, pre.kdf_iterations);
            await api("/api/v1/auth/2fa/enable", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ current_auth_key: curKey, totp_code: code }),
            });
            toast("两步验证已开启！");
            renderSecurity(container);
          } catch (err) {
            toast(err.message, "err");
          }
        };
      };
    }

    const btnDis = document.getElementById("btn-disable-2fa");
    if (btnDis) {
      btnDis.onclick = async () => {
        const pwd = document.getElementById("tfa-dis-pwd").value;
        const code = document.getElementById("tfa-dis-code").value.trim();
        if (!pwd || code.length !== 6) return toast("请输入主密码和 6 位验证码", "err");
        try {
          const pre = await api("/api/v1/auth/prelogin", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: state.user.username }),
          });
          const curKey = await MySSHCrypto.deriveAuthKey(pwd, pre.client_salt, pre.kdf_iterations);
          await api("/api/v1/auth/2fa/disable", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ current_auth_key: curKey, totp_code: code }),
          });
          toast("两步验证已关闭");
          renderSecurity(container);
        } catch (err) {
          toast(err.message, "err");
        }
      };
    }
  }

  // ── 通用分页器（20 / 50 / 100）───────────────────────────────────────────
  function renderPager(prefix, page, pageSize, total) {
    const pages = Math.max(1, Math.ceil((total || 0) / pageSize));
    return `
      <div class="pager">
        <div class="num">共 ${total || 0} 条 · 第 ${page} / ${pages} 页</div>
        <div class="toolbar-group">
          <select id="${prefix}-ps" class="select" style="width:94px;height:30px;font-size:12px;">
            <option value="20" ${pageSize === 20 ? "selected" : ""}>20 条/页</option>
            <option value="50" ${pageSize === 50 ? "selected" : ""}>50 条/页</option>
            <option value="100" ${pageSize === 100 ? "selected" : ""}>100 条/页</option>
          </select>
          <button id="${prefix}-prev" class="btn btn-sm" ${page <= 1 ? "disabled" : ""}>上一页</button>
          <button id="${prefix}-next" class="btn btn-sm" ${page >= pages ? "disabled" : ""}>下一页</button>
        </div>
      </div>`;
  }

  function bindPager(container, prefix, queryObj, renderFn) {
    const ps = document.getElementById(`${prefix}-ps`);
    const prev = document.getElementById(`${prefix}-prev`);
    const next = document.getElementById(`${prefix}-next`);
    if (ps) ps.onchange = () => { queryObj.page_size = parseInt(ps.value, 10); queryObj.page = 1; renderFn(container); };
    if (prev) prev.onclick = () => { if (queryObj.page > 1) { queryObj.page--; renderFn(container); } };
    if (next) next.onclick = () => { queryObj.page++; renderFn(container); };
  }

  // ── 启动初始化 ────────────────────────────────────────────────────────────
  async function bootstrap() {
    applyTheme();

    document.getElementById("btn-theme").onclick = () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      applyTheme();
    };
    document.getElementById("btn-collapse").onclick = () => {
      state.collapsed = !state.collapsed;
      localStorage.setItem("myssh_sidebar_collapsed", state.collapsed ? "1" : "0");
      document.getElementById("sidebar").classList.toggle("collapsed", state.collapsed);
    };
    document.getElementById("btn-mobile-menu").onclick = () => {
      document.getElementById("sidebar").classList.add("mobile-open");
      document.getElementById("mobile-backdrop").classList.add("open");
    };
    document.getElementById("mobile-backdrop").onclick = closeMobileSidebar;
    document.getElementById("brand-home").onclick = () => {
      navigate(state.user && state.user.role === "admin" ? "overview" : "devices");
    };
    document.getElementById("btn-refresh").onclick = () => renderRoute();
    document.getElementById("btn-logout").onclick = async () => {
      await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
      state.user = null;
      showLogin();
    };

    document.getElementById("login-form").onsubmit = async (e) => {
      e.preventDefault();
      const errEl = document.getElementById("login-err");
      const btn = document.getElementById("login-submit");
      errEl.textContent = "";
      btn.disabled = true;
      btn.textContent = "正在派生密钥并登录...";
      try {
        const username = document.getElementById("login-username").value.trim();
        const password = document.getElementById("login-password").value;
        const totp = document.getElementById("login-totp").value.trim();
        const pre = await api("/api/v1/auth/prelogin", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username }),
        });
        const authKey = await MySSHCrypto.deriveAuthKey(password, pre.client_salt, pre.kdf_iterations);
        const res = await api("/api/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username,
            auth_key: authKey,
            totp_code: totp,
            scope: "web",
            device_name: "Web Console",
            platform: "Web",
          }),
        });
        state.user = res.user;
        document.getElementById("login-password").value = "";
        document.getElementById("login-totp").value = "";
        document.getElementById("login-totp-wrap").classList.add("hidden");
        showApp();
      } catch (err) {
        if (err.data && err.data.totp_required) {
          document.getElementById("login-totp-wrap").classList.remove("hidden");
          document.getElementById("login-totp").focus();
        }
        errEl.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "登录同步中心";
      }
    };

    async function loadCaptcha() {
      try {
        const c = await api("/api/v1/auth/captcha");
        state.captchaId = c.captcha_id;
        const img = document.getElementById("reg-captcha-img");
        if (img) img.src = c.svg_data_url;
        const ans = document.getElementById("reg-captcha-ans");
        if (ans) ans.value = "";
      } catch (_) {}
    }

    async function initRegistrationUI() {
      try {
        const p = await api("/api/v1/auth/registration-policy");
        state.regPolicy = p;
        const tabs = document.getElementById("auth-tabs");
        if (p.mode && p.mode !== "closed") {
          tabs.classList.remove("hidden");
          const invWrap = document.getElementById("reg-invite-wrap");
          if (p.mode === "invite") {
            invWrap.classList.remove("hidden");
            document.getElementById("reg-invite").required = true;
          } else {
            invWrap.classList.add("hidden");
            document.getElementById("reg-invite").required = false;
          }
          const capWrap = document.getElementById("reg-captcha-wrap");
          if (p.require_captcha) {
            capWrap.classList.remove("hidden");
            document.getElementById("reg-captcha-ans").required = true;
          } else {
            capWrap.classList.add("hidden");
            document.getElementById("reg-captcha-ans").required = false;
          }
        } else {
          tabs.classList.add("hidden");
        }
      } catch (_) {}
    }

    const tabLogin = document.getElementById("tab-auth-login");
    const tabReg = document.getElementById("tab-auth-register");
    const loginForm = document.getElementById("login-form");
    const regForm = document.getElementById("register-form");
    if (tabLogin && tabReg) {
      tabLogin.onclick = () => {
        tabLogin.classList.add("active");
        tabReg.classList.remove("active");
        loginForm.classList.remove("hidden");
        regForm.classList.add("hidden");
      };
      tabReg.onclick = () => {
        tabReg.classList.add("active");
        tabLogin.classList.remove("active");
        regForm.classList.remove("hidden");
        loginForm.classList.add("hidden");
        if (state.regPolicy && state.regPolicy.require_captcha) {
          loadCaptcha();
        }
      };
    }
    const capImg = document.getElementById("reg-captcha-img");
    if (capImg) capImg.onclick = loadCaptcha;

    if (regForm) {
      regForm.onsubmit = async (e) => {
        e.preventDefault();
        const errEl = document.getElementById("reg-err");
        const btn = document.getElementById("reg-submit");
        errEl.textContent = "";
        const username = document.getElementById("reg-username").value.trim();
        const displayName = document.getElementById("reg-display").value.trim();
        const p1 = document.getElementById("reg-password").value;
        const p2 = document.getElementById("reg-password2").value;
        const inviteCode = document.getElementById("reg-invite").value.trim();
        const captchaAns = document.getElementById("reg-captcha-ans").value.trim();
        if (username.length < 3) { errEl.textContent = "用户名至少 3 个字符"; return; }
        if (p1.length < 8) { errEl.textContent = "主密码长度不能少于 8 位"; return; }
        if (p1 !== p2) { errEl.textContent = "两次输入的主密码不一致"; return; }

        btn.disabled = true;
        btn.textContent = "正在本地派生密钥并注册...";
        try {
          const iter = (state.regPolicy && state.regPolicy.kdf_iterations) || 100000;
          const salt = MySSHCrypto.randomSaltHex(16);
          const k1 = await MySSHCrypto.deriveAuthKey(p1, salt, iter);
          const k2 = await MySSHCrypto.deriveAuthKey(p2, salt, iter);
          const res = await api("/api/v1/auth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              username,
              display_name: displayName,
              client_salt: salt,
              kdf_iterations: iter,
              auth_key: k1,
              confirm_auth_key: k2,
              captcha_id: state.captchaId,
              captcha_answer: captchaAns,
              invite_code: inviteCode,
              scope: "web",
              device_name: "Web Console",
              platform: "Web",
            }),
          });
          state.user = res.user;
          regForm.reset();
          toast(`欢迎加入 MySSH，账号 ${res.user.username} 注册成功！`);
          showApp();
        } catch (err) {
          errEl.textContent = err.message;
          if (state.regPolicy && state.regPolicy.require_captcha) {
            loadCaptcha();
          }
        } finally {
          btn.disabled = false;
          btn.textContent = "免费注册并登录";
        }
      };
    }

    try {
      const health = await api("/health");
      if (health.app_name) state.appName = health.app_name;
      if (health.version) state.appVersion = health.version;
    } catch (_) {}
    applyVersionUI();
    await initRegistrationUI();

    try {
      const me = await api("/api/v1/auth/me");
      state.user = me.user;
      if (me.app_name) state.appName = me.app_name;
      if (me.app_version) state.appVersion = me.app_version;
      applyVersionUI();
      showApp();
    } catch (_) {
      showLogin();
    }
  }

  bootstrap();
})();
