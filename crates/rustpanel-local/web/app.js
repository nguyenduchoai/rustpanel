"use strict";

const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("vi-VN", { maximumFractionDigits: 1 });
const clock = new Intl.DateTimeFormat("vi-VN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const createDialog = byId("create-dialog");
const manageDialog = byId("manage-dialog");
const siteLogsDialog = byId("site-logs-dialog");
const siteEditDialog = byId("site-edit-dialog");
const siteDeleteDialog = byId("site-delete-dialog");
const runtimes = {
  static: { label: "Website tĩnh", source: "Đặt index.html hoặc index.htm tại thư mục gốc của nhánh này." },
  proxy: { label: "Reverse proxy" },
  php: { label: "PHP", versions: ["8.3", "8.4", "8.5", "8.2", "8.1", "8.0", "7.4", "7.3", "7.2", "7.1", "7.0"], source: "Đặt index.php tại thư mục gốc. PHP-FPM phục vụ website trên VPS." },
  node: { label: "Node.js", versions: ["22", "24", "20", "18"], entry: "Tệp chạy Node.js", example: "server.js", source: "RustPanel dùng npm để cài các gói trong package.json." },
  python: { label: "Python", versions: ["3.12", "3.13", "3.11", "3.10", "3.9"], entry: "Module và tên ứng dụng", example: "main:app", source: "RustPanel tạo môi trường ảo và cài thư viện cho ứng dụng Python." },
  go: { label: "Go", versions: ["1.24", "1.23", "1.22", "1.21"], entry: "Package để biên dịch", example: ".", source: "RustPanel biên dịch mã nguồn Go trong kho Git trên VPS." },
  rust: { label: "Rust", versions: ["stable", "1.90", "1.89", "1.88"], entry: "Tên binary trong Cargo.toml", example: "", source: "RustPanel chạy Cargo để biên dịch binary ở chế độ release trên VPS." },
};
const states = {
  pending: ["Đang xử lý", "busy"], running: ["Đã khởi chạy", "good"], stopped: ["Đã dừng", "neutral"],
  removed: ["Đã xoá", "neutral"], failed: ["Thao tác lỗi", "bad"], unknown: ["Chưa xác định", "neutral"],
};
const actions = { create: "Tạo website", redeploy: "Triển khai lại", update: "Cập nhật cấu hình", delete: "Xoá website", start: "Khởi chạy", stop: "Dừng", restart: "Khởi động lại", enable_https: "Bật HTTPS", "enable-https": "Bật HTTPS" };
const sites = new Map();
const rows = new Map();
const busySites = new Set();
const retryKeys = new Map();
let session = null;
let refreshTask = null;
let overviewRevision = 0;
let lastRefresh = 0;
let creating = false;
let selected = null;
let haveOverview = false;

const toastNoticeIds = new Set([
  "dashboard-status", "dashboard-error", "manage-notice", "deployments-notice",
  "obs-notice", "users-notice", "db-notice", "apps-notice", "files-notice",
]);

function notice(id, message = "", error = false) {
  const el = byId(id);
  if (!el) return;
  el.textContent = message;
  el.classList.toggle("error", error);
  el.hidden = !message;
  if (message && toastNoticeIds.has(id) && !message.startsWith("Đang ")) {
    window.rustpanelToast?.(message, error ? "error" : "success");
  }
}

function errorWithStatus(message, status, data = null) {
  return Object.assign(new Error(message), { status, data });
}

async function request(path, { body, active, key } = {}) {
  const headers = { Accept: "application/json" };
  const options = { headers, cache: "no-store", mode: "same-origin", credentials: "same-origin" };
  if (body !== undefined) {
    options.method = "POST";
    options.body = JSON.stringify(body);
    headers["Content-Type"] = "application/json";
    if (active) headers["X-RustPanel-CSRF"] = active.csrf;
    if (key) headers["Idempotency-Key"] = key;
  }
  let response;
  try {
    response = await fetch("/panel/api/" + path, options);
  } catch {
    throw errorWithStatus("Không kết nối được với VPS. Hãy kiểm tra kết nối và thử lại.", 0);
  }
  if (response.status === 204) return null;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && active && active === session) {
      showLogin("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
    }
    const message = typeof data?.error === "string" ? data.error : "Máy chủ trả về HTTP " + response.status + ".";
    throw errorWithStatus(message, response.status, data);
  }
  if (!data || typeof data !== "object") throw errorWithStatus("VPS trả về dữ liệu không hợp lệ.", 502);
  return data;
}

// A lost response may follow a successful write. A retry of that same request keeps its key.
async function writeSite(path, body, active) {
  const fingerprint = JSON.stringify([path, body]);
  if (!retryKeys.has(fingerprint)) retryKeys.set(fingerprint, crypto.randomUUID());
  try {
    const summary = await request(path, { body, active, key: retryKeys.get(fingerprint) });
    if (typeof summary?.name !== "string") throw errorWithStatus("Chưa xác nhận được kết quả từ VPS. Hãy thử gửi lại.", 502);
    if (session === active) retryKeys.delete(fingerprint);
    return summary;
  } catch (error) {
    if (session === active && error.status >= 400 && error.status < 500 && error.status !== 408) {
      retryKeys.delete(fingerprint);
    }
    throw error;
  }
}

function showLogin(message = "") {
  const previousUsername = message ? session?.username || "" : "";
  session = null;
  document.dispatchEvent(new Event("rustpanel-session-changed"));
  refreshTask = null;
  selected = null;
  creating = false;
  haveOverview = false;
  for (const dialog of [createDialog, manageDialog, siteLogsDialog, siteEditDialog, siteDeleteDialog, byId("site-ssl-dialog"), byId("site-env-dialog")]) if (dialog && dialog.open) dialog.close();
  sites.clear(); rows.clear(); busySites.clear(); retryKeys.clear();
  byId("site-list").replaceChildren();
  resetCreate();
  byId("new-site").disabled = false;
  byId("create-submit").disabled = false;
  byId("create-fields").inert = false;
  byId("site-search").value = "";
  byId("login-form").reset();
  byId("username").value = previousUsername;
  const totpWrap = byId("login-totp-wrap");
  if (totpWrap) totpWrap.hidden = true;
  const totpInput = byId("totp-code");
  if (totpInput) totpInput.value = "";
  showPassword(false);
  byId("connecting").hidden = true;
  byId("dashboard").hidden = true;
  byId("login-view").hidden = false;
  resetOverviewExtras();
  notice("login-error", message, true);
  byId(previousUsername ? "password" : "username").focus();
}

function showPassword(visible) {
  byId("password").type = visible ? "text" : "password";
  byId("toggle-password").textContent = visible ? "Ẩn" : "Hiện";
  byId("toggle-password").setAttribute("aria-label", visible ? "Ẩn mật khẩu" : "Hiện mật khẩu");
  byId("toggle-password").setAttribute("aria-pressed", String(visible));
}

function applyRoleUi() {
  const isAdmin = Boolean(session?.is_admin);
  const canWrite = Boolean(session?.can_write);
  const roleBadge = byId("account-role-badge");
  if (roleBadge) {
    const map = {
      super_admin: ["Super Admin", "good"],
      admin: ["Admin", "good"],
      operator: ["Kỹ thuật viên", "busy"],
      viewer: ["Chỉ xem", "neutral"],
    };
    const [label, tone] = map[session?.role] || ["User", "neutral"];
    roleBadge.textContent = label;
    roleBadge.dataset.tone = tone;
    roleBadge.hidden = !session;
  }
  for (const el of document.querySelectorAll('[data-admin-only="1"]')) {
    el.hidden = !isAdmin;
  }
  for (const id of ["open-ai-drawer", "new-site", "open-backups", "open-import", "manage-delete-btn", "overview-goto-system"]) {
    const el = byId(id);
    if (el) el.hidden = !isAdmin;
  }
  for (const goto of ["docker", "security"]) {
    const card = document.querySelector(`.summary-card[data-goto="${goto}"]`);
    if (card) card.hidden = !isAdmin;
  }
  if (!isAdmin) {
    const banner = byId("backup-alert-banner");
    if (banner) banner.hidden = true;
  }
  if (byId("manage-env-btn")) byId("manage-env-btn").disabled = !canWrite;
}

function enterDashboard(credentials) {
  if (typeof credentials?.username !== "string" || typeof credentials.csrf !== "string" || !credentials.csrf) {
    throw errorWithStatus("VPS trả về phiên đăng nhập không hợp lệ.", 502);
  }
  session = credentials;
  document.dispatchEvent(new Event("rustpanel-session-changed"));
  byId("password").value = "";
  byId("account-name").textContent = session.username;
  applyRoleUi();
  byId("connecting").hidden = true;
  byId("login-view").hidden = true;
  byId("dashboard").hidden = false;
  notice("dashboard-status"); notice("dashboard-error");
  byId("updated-at").textContent = "";
  renderTelemetry({}, null);
  renderResourceCharts([]);
  renderSites();
  const initialView = typeof window.rustpanelShowView === "function"
    ? window.rustpanelShowView(location.hash.replace("#", "") || "overview", { updateHash: false })
    : "overview";
  if (initialView === "overview") byId("overview-title").focus({ preventScroll: true });
  refresh();
}

async function checkSession() {
  byId("retry-session").hidden = true;
  byId("connection-message").textContent = "Đang kết nối với VPS…";
  try {
    enterDashboard(await request("session"));
  } catch (error) {
    if (error.status === 401) return showLogin();
    byId("connection-message").textContent = error.message;
    byId("retry-session").hidden = false;
  }
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("login-submit");
  if (button.disabled) return;
  notice("login-error");
  button.disabled = true;
  button.textContent = "Đang đăng nhập…";
  try {
    const body = { username: byId("username").value.trim(), password: byId("password").value };
    const totpVal = byId("totp-code")?.value.trim();
    if (totpVal) body.totp_code = totpVal;
    enterDashboard(await request("login", { body }));
  } catch (error) {
    if (error.data?.totp_required) {
      const wrap = byId("login-totp-wrap");
      if (wrap) wrap.hidden = false;
      notice("login-error", error.message, true);
      byId("totp-code")?.focus();
    } else {
      notice("login-error", error.status === 401 ? "Tên đăng nhập hoặc mật khẩu chưa đúng." : error.message, true);
      if (error.status === 401) { byId("password").focus(); byId("password").select(); }
    }
  } finally {
    button.disabled = false;
    button.textContent = "Đăng nhập";
  }
});

byId("logout").addEventListener("click", async () => {
  const active = session;
  byId("logout").disabled = true;
  try {
    await request("logout", { body: {}, active });
    if (session === active) showLogin();
  } catch (error) {
    if (session === active) notice("dashboard-error", error.message, true);
  } finally { byId("logout").disabled = false; }
});

const validNumber = (value) => Number.isFinite(value) && value >= 0;
const percent = (value) => number.format(value) + " %";
const memory = (mb) => mb < 1024 ? number.format(mb) + " MiB" : number.format(mb / 1024) + " GiB";
const disk = (gb) => number.format(gb) + " GiB";

function meter(name, value, detail, percentage) {
  byId(name + "-value").textContent = value;
  byId(name + "-detail").textContent = detail;
  const el = byId(name + "-meter");
  el.hidden = !validNumber(percentage);
  if (!el.hidden) {
    el.value = Math.min(100, percentage);
    el.dataset.level = percentage >= 85 ? "high" : percentage >= 70 ? "warn" : "ok";
  }
}

function capacity(name, used, total, format) {
  if (!validNumber(used) || !validNumber(total) || total === 0) return meter(name, "—", "Chưa có số liệu");
  const ratio = used / total * 100;
  meter(name, format(used), "Trên " + format(total) + " · " + percent(ratio) + " đã dùng", ratio);
}

function renderTelemetry(data, helperOnline) {
  const state = byId("helper-state");
  state.dataset.tone = helperOnline === true ? "good" : helperOnline === false ? "bad" : "neutral";
  state.textContent = helperOnline === true ? "Dịch vụ điều khiển đã kết nối" : helperOnline === false ? "Dịch vụ điều khiển ngoại tuyến" : "Đang kết nối";
  const cpu = data.cpu_usage_percent;
  const load = data.load_avg_1m;
  meter("cpu", validNumber(cpu) ? percent(cpu) : "—", validNumber(load) ? "Tải trung bình 1 phút · " + number.format(load) : "Chưa có số liệu tải", cpu);
  capacity("ram", data.ram_used_mb, data.ram_total_mb, memory);
  capacity("disk", data.disk_used_gb, data.disk_total_gb, disk);
  const os = [data.os_distro, data.arch].filter(Boolean).join(" / ");
  const seconds = data.uptime_seconds;
  let uptime = "";
  if (validNumber(seconds)) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor(seconds % 86400 / 3600);
    const minutes = Math.floor(seconds % 3600 / 60);
    uptime = "Đã chạy " + (days ? days + " ngày " + hours + " giờ" : hours ? hours + " giờ " + minutes + " phút" : minutes + " phút");
  }
  byId("os-fact").textContent = os;
  byId("uptime-fact").textContent = uptime;
  const loadEl = byId("load-fact");
  if (loadEl) {
    loadEl.textContent = validNumber(load)
      ? `Load: ${number.format(load)} / ${number.format(data.load_avg_5m || 0)} / ${number.format(data.load_avg_15m || 0)}`
      : "";
  }
  const swapEl = byId("swap-fact");
  if (swapEl) {
    swapEl.textContent = validNumber(data.swap_total_mb) && data.swap_total_mb > 0
      ? `Swap: ${memory(data.swap_used_mb || 0)} / ${memory(data.swap_total_mb)}`
      : "Swap: 0 MiB";
  }
  const ioEl = byId("io-fact");
  if (ioEl) {
    ioEl.textContent = `Net ↓${number.format(data.net_rx_kb_s || 0)} ↑${number.format(data.net_tx_kb_s || 0)} KB/s · Disk R ${number.format(data.disk_read_kb_s || 0)} / W ${number.format(data.disk_write_kb_s || 0)} KB/s`;
  }
  byId("machine-facts").hidden = !os && !uptime;
}

const SVG_NS = "http://www.w3.org/2000/svg";
let lastBackupCheck = 0;
let lastBackupSiteKey = "";
let backupCheckTask = null;

function resetOverviewExtras() {
  lastBackupCheck = 0;
  lastBackupSiteKey = "";
  backupCheckTask = null;
  const banner = byId("backup-alert-banner");
  if (banner) banner.hidden = true;
  for (const key of ["sites", "db", "docker", "sec"]) {
    const val = byId("sum-" + key + "-value");
    const meta = byId("sum-" + key + "-meta");
    if (val) val.textContent = "—";
    if (meta) meta.textContent = "Đang tải…";
  }
  renderResourceCharts([]);
}

function updateSiteSummary() {
  const valEl = byId("sum-sites-value");
  const metaEl = byId("sum-sites-meta");
  if (!valEl || !metaEl) return;
  if (!haveOverview) {
    valEl.textContent = "—";
    metaEl.textContent = "Đang tải…";
    return;
  }
  let running = 0;
  let failed = 0;
  let stopped = 0;
  for (const s of sites.values()) {
    if (s.status === "running") running++;
    else if (s.status === "failed") failed++;
    else if (s.status === "stopped") stopped++;
  }
  valEl.textContent = String(sites.size);
  if (sites.size === 0) {
    metaEl.textContent = "Chưa có website";
  } else {
    const parts = [running + " chạy"];
    if (failed) parts.push(failed + " lỗi");
    else if (stopped) parts.push(stopped + " dừng");
    metaEl.textContent = parts.join(" · ");
  }
}

function renderSingleChart(key, values) {
  const svg = byId("chart-" + key + "-svg");
  const nowEl = byId("chart-" + key + "-now");
  const rangeEl = byId("chart-" + key + "-range");
  if (!svg || !nowEl || !rangeEl) return;
  svg.replaceChildren();

  const w = 280;
  const h = 96;
  const padX = 4;
  const topY = 8;
  const botY = 88;
  const spanY = botY - topY;
  const yFor = (val) => botY - (Math.max(0, Math.min(100, val)) / 100) * spanY;

  for (const pct of [25, 50, 75]) {
    const line = document.createElementNS(SVG_NS, "line");
    const gy = yFor(pct).toFixed(1);
    line.setAttribute("class", "chart-gridline");
    line.setAttribute("x1", String(padX));
    line.setAttribute("y1", gy);
    line.setAttribute("x2", String(w - padX));
    line.setAttribute("y2", gy);
    svg.append(line);
  }

  const clean = values.filter((v) => Number.isFinite(v));
  if (!clean.length) {
    nowEl.textContent = "—";
    rangeEl.textContent = "Đang chờ mẫu dữ liệu";
    return;
  }

  const pts = clean.length === 1
    ? [[padX, yFor(clean[0])], [w - padX, yFor(clean[0])]]
    : clean.map((v, i) => [
        padX + (i / (clean.length - 1)) * (w - padX * 2),
        yFor(v),
      ]);

  const lineD = pts
    .map(([x, y], idx) => (idx === 0 ? "M" : "L") + x.toFixed(1) + " " + y.toFixed(1))
    .join(" ");
  const areaD = lineD
    + " L" + pts[pts.length - 1][0].toFixed(1) + " " + botY.toFixed(1)
    + " L" + pts[0][0].toFixed(1) + " " + botY.toFixed(1) + " Z";

  const area = document.createElementNS(SVG_NS, "path");
  area.setAttribute("class", "chart-area");
  area.setAttribute("d", areaD);

  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("class", "chart-line");
  path.setAttribute("d", lineD);

  const last = pts[pts.length - 1];
  const dot = document.createElementNS(SVG_NS, "circle");
  dot.setAttribute("class", "chart-dot");
  dot.setAttribute("cx", last[0].toFixed(1));
  dot.setAttribute("cy", last[1].toFixed(1));
  dot.setAttribute("r", "3.5");

  svg.append(area, path, dot);

  const latest = clean[clean.length - 1];
  const minVal = Math.min(...clean);
  const maxVal = Math.max(...clean);
  nowEl.textContent = percent(latest);
  rangeEl.textContent =
    "Thấp " + number.format(minVal) + "% · Cao " + number.format(maxVal) + "% · " + clean.length + " mẫu";
}

function renderResourceCharts(history) {
  const list = Array.isArray(history) ? history : [];
  renderSingleChart("cpu", list.map((p) => Number(p.cpu_usage_percent)));
  renderSingleChart("ram", list.map((p) => Number(p.ram_percent)));
  renderSingleChart("disk", list.map((p) => Number(p.disk_percent)));
}

async function refreshBackupAlert(force = false) {
  const banner = byId("backup-alert-banner");
  const textEl = byId("backup-alert-text");
  if (!banner || !textEl || !session || !session.is_admin) {
    if (banner) banner.hidden = true;
    return;
  }

  const activeSites = Array.from(sites.values())
    .filter((s) => s.status !== "removed")
    .map((s) => s.name)
    .sort();

  if (!activeSites.length) {
    banner.hidden = true;
    lastBackupSiteKey = "";
    return;
  }

  const siteKey = activeSites.join(",");
  if (!force && siteKey === lastBackupSiteKey && Date.now() - lastBackupCheck < 60000) return;
  if (backupCheckTask) return backupCheckTask;

  const active = session;
  lastBackupSiteKey = siteKey;
  lastBackupCheck = Date.now();

  backupCheckTask = (async () => {
    try {
      const info = await request("backups", { active });
      if (session !== active) return;
      const eligible = Array.isArray(info.sites) && info.sites.length ? info.sites : activeSites;
      const scheduled = new Set((info.schedules || []).map((p) => p.site));
      const missing = eligible.filter((name) => !scheduled.has(name));
      if (!missing.length) {
        banner.hidden = true;
        return;
      }
      const preview = missing.slice(0, 4).join(", ") + (missing.length > 4 ? " (+" + (missing.length - 4) + " khác)" : "");
      const hasProfiles = Array.isArray(info.profiles) && info.profiles.length > 0;
      textEl.textContent = hasProfiles
        ? missing.length + " website chưa đặt lịch sao lưu hằng ngày: " + preview + "."
        : "Chưa cấu hình kho sao lưu và " + missing.length + " website chưa có lịch sao lưu: " + preview + ".";
      banner.hidden = false;
    } catch {
      if (session === active) banner.hidden = true;
    } finally {
      backupCheckTask = null;
    }
  })();
  return backupCheckTask;
}

document.addEventListener("rustpanel-module-summary", (ev) => {
  const d = ev.detail || {};
  if (!d.module) return;
  const val = byId("sum-" + d.module + "-value");
  const meta = byId("sum-" + d.module + "-meta");
  if (val && typeof d.value === "string") val.textContent = d.value;
  if (meta && typeof d.meta === "string") meta.textContent = d.meta;
});

document.addEventListener("rustpanel-backups-updated", () => {
  if (session) refreshBackupAlert(true);
});

function refresh() {
  const active = session;
  if (!active || refreshTask) return refreshTask;
  const revision = overviewRevision;
  lastRefresh = Date.now();
  byId("refresh").setAttribute("aria-disabled", "true");
  byId("refresh").textContent = "Đang tải…";
  refreshTask = (async () => {
    try {
      const overview = await request("overview", { active });
      if (session !== active || overviewRevision !== revision) return;
      if (!Array.isArray(overview.sites)) throw new Error("VPS trả về danh sách website không hợp lệ.");
      const data = overview.telemetry || {};
      renderTelemetry(data, overview.helper_online);
      renderResourceCharts(overview.telemetry_history || []);
      const stamp = data.timestamp && new Date(data.timestamp);
      byId("updated-at").textContent = stamp && Number.isFinite(stamp.getTime()) ? "Cập nhật lúc " + clock.format(stamp) : "";
      sites.clear();
      for (const site of overview.sites) if (typeof site.name === "string") sites.set(site.name, site);
      haveOverview = true;
      renderSites();
      updateDetails();
      notice("dashboard-error");
      refreshBackupAlert(false);
      document.dispatchEvent(new Event("rustpanel-overview-loaded"));
    } catch (error) {
      if (session === active && overviewRevision === revision) {
        notice("dashboard-error", "Chưa cập nhật được tổng quan. " + error.message, true);
        if (!haveOverview) byId("empty-title").textContent = "Chưa tải được danh sách website.";
      }
    } finally {
      if (session === active) {
        refreshTask = null;
        byId("refresh").removeAttribute("aria-disabled");
        byId("refresh").textContent = "Làm mới";
      }
    }
  })();
  return refreshTask;
}

function validHost(host) {
  return typeof host === "string" && host.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host);
}

function renderHost(element, site) {
  const key = site.hostname + "/" + site.ssl_mode;
  if (element.dataset.hostKey === key) return;
  element.dataset.hostKey = key;
  element.textContent = site.hostname || "—";
  if (!validHost(site.hostname) || !["none", "lets_encrypt", "custom"].includes(site.ssl_mode)) return;
  const link = document.createElement("a");
  link.href = (site.ssl_mode === "none" ? "http://" : "https://") + site.hostname + "/";
  link.textContent = site.hostname;
  link.title = "Mở website trong thẻ mới";
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  element.replaceChildren(link);
}

function setState(element, status) {
  const [label, tone] = Object.hasOwn(states, status) ? states[status] : states.unknown;
  element.textContent = label;
  element.dataset.tone = tone;
}

function runtimeLabel(kind) {
  return Object.hasOwn(runtimes, kind) ? runtimes[kind].label : "Chưa xác định";
}

// Keep focused links and controls in place when polling updates a row.
function renderSites() {
  const query = byId("site-search").value.trim().toLowerCase();
  let visible = 0;
  for (const [name, row] of rows) {
    if (!sites.has(name)) { row.remove(); rows.delete(name); }
  }
  for (const site of sites.values()) {
    let row = rows.get(site.name);
    if (!row) {
      row = byId("site-row").content.firstElementChild.cloneNode(true);
      row.querySelector(".row-name").textContent = site.name;
      const avatar = row.querySelector(".site-avatar");
      if (avatar) avatar.textContent = site.name.slice(0, 2).toUpperCase();
      const manage = row.querySelector(".row-manage");
      manage.setAttribute("aria-label", "Quản lý " + site.name);
      manage.addEventListener("click", () => openDetails(site.name));
      row.querySelector(".row-logs")?.addEventListener("click", () => window.rustpanelOpenSiteLogs?.(site.name));
      row.querySelector(".row-files")?.addEventListener("click", () => {
        document.dispatchEvent(new CustomEvent("rustpanel-open-files", { detail: { site: site.name } }));
      });
      row.querySelector(".row-deploy")?.addEventListener("click", async () => {
        if (!session?.can_write || busySites.has(site.name)) return;
        const active = session;
        busySites.add(site.name);
        renderSites();
        notice("dashboard-status", "Đang triển khai lại " + site.name + "…");
        try {
          const summary = await writeSite("sites/" + encodeURIComponent(site.name) + "/redeploy", {}, active);
          if (session !== active) return;
          postResult(summary, active);
          notice("dashboard-status", "Đã gửi lệnh triển khai lại " + site.name + ".", summary.status === "failed");
        } catch (err) {
          if (session === active) notice("dashboard-status", err.message, true);
        } finally {
          busySites.delete(site.name);
          renderSites();
        }
      });
      rows.set(site.name, row);
      byId("site-list").append(row);
    }
    const pills = row.querySelector(".site-meta-pills");
    if (pills) {
      pills.replaceChildren();
      if (site.ssl_mode && site.ssl_mode !== "none") {
        const p = document.createElement("span");
        p.className = "mini-pill ssl";
        p.textContent = "HTTPS";
        pills.append(p);
      }
      if (site.git_branch) {
        const p = document.createElement("span");
        p.className = "mini-pill";
        p.textContent = site.git_branch;
        pills.append(p);
      }
    }
    const deployBtn = row.querySelector(".row-deploy");
    if (deployBtn) {
      deployBtn.hidden = !session?.can_write;
      deployBtn.disabled = busySites.has(site.name) || site.status === "pending";
    }
    renderHost(row.querySelector(".row-host"), site);
    row.querySelector(".row-runtime").textContent = runtimeLabel(site.runtime);
    setState(row.querySelector(".row-state"), site.status);
    row.hidden = !(site.name + " " + (site.hostname || "")).toLowerCase().includes(query);
    if (!row.hidden) visible++;
  }
  byId("site-count").textContent = haveOverview ? "(" + sites.size + ")" : "";
  byId("site-search-wrap").hidden = !sites.size;
  byId("site-columns").hidden = !visible;
  byId("site-empty").hidden = visible > 0;
  byId("empty-title").textContent = !haveOverview ? "Đang tải website…" : sites.size ? "Không tìm thấy website." : "Chưa có website";
  byId("empty-detail").textContent = !haveOverview ? "" : sites.size ? "Thử tìm bằng tên hoặc tên miền khác." : "Tạo website từ kho Git hoặc kết nối tới ứng dụng đang chạy trên VPS.";
  updateSiteSummary();
}

function openDetails(name) {
  selected = name;
  notice("manage-notice");
  updateDetails();
  manageDialog.showModal();
}

function renderDetailsHosts(element, site) {
  const list = Array.isArray(site.hostnames) && site.hostnames.length ? site.hostnames : (site.hostname ? [site.hostname] : []);
  if (!list.length) {
    element.textContent = "—";
    return;
  }
  const nodes = [];
  list.forEach((host, idx) => {
    if (idx > 0) nodes.push(document.createTextNode(", "));
    if (validHost(host) && ["none", "lets_encrypt", "custom"].includes(site.ssl_mode)) {
      const link = document.createElement("a");
      link.href = (site.ssl_mode === "none" ? "http://" : "https://") + host + "/";
      link.textContent = host;
      link.title = "Mở website trong thẻ mới";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      nodes.push(link);
    } else {
      nodes.push(document.createTextNode(host));
    }
  });
  element.replaceChildren(...nodes);
}

function updateDetails() {
  if (!selected) return;
  const site = sites.get(selected);
  if (!site) { if (manageDialog.open) manageDialog.close(); selected = null; return; }
  byId("manage-title").textContent = site.name;
  renderDetailsHosts(byId("manage-host"), site);
  byId("manage-runtime").textContent = runtimeLabel(site.runtime);
  byId("manage-root").textContent = site.root_dir || "—";
  setState(byId("manage-state"), site.status);
  const actionLabel = Object.hasOwn(actions, site.last_action) ? actions[site.last_action] : "";
  const message = [actionLabel, site.message].filter(Boolean).join(" · ");
  byId("manage-message").textContent = message;
  byId("manage-message").hidden = !message;
  byId("manage-operation").textContent = site.operation_id ? "Mã thao tác " + site.operation_id : "";
  byId("manage-operation").hidden = !site.operation_id;
  byId("control-hint").hidden = site.runtime !== "proxy";
  byId("control-hint").textContent = site.imported ? "RustPanel quản lý cả dịch vụ web và dữ liệu của website đã nhập. Để bật HTTPS, trước hết hãy trỏ mọi tên miền của site tới VPS này." : "Các thao tác điều khiển Nginx của website. Ứng dụng phía sau proxy chạy độc lập.";
  const isBusy = busySites.has(selected) || ["pending", "unknown"].includes(site.status);
  const firstDeployFailed = site.last_action === "create" && site.status === "failed";
  const canWrite = Boolean(session?.can_write);
  for (const btn of byId("site-actions").querySelectorAll("button")) {
    if (btn.dataset.action === "enable-https") btn.hidden = site.ssl_mode !== "none" || site.status === "stopped";
    btn.disabled = !canWrite || isBusy || (firstDeployFailed && btn.dataset.action !== "redeploy");
  }
  const filesBtn = byId("manage-files-btn");
  if (filesBtn) filesBtn.disabled = isBusy;
  const logsBtn = byId("manage-logs-btn");
  if (logsBtn) logsBtn.disabled = !session;
  const autoDeployBtn = byId("manage-autodeploy-btn");
  if (autoDeployBtn) {
    autoDeployBtn.hidden = !site.git_branch;
    autoDeployBtn.disabled = !session;
  }
  const editBtn = byId("manage-edit-btn");
  if (editBtn) editBtn.disabled = !canWrite || isBusy || firstDeployFailed;
  const sslBtn = byId("manage-ssl-btn");
  if (sslBtn) sslBtn.disabled = !canWrite || isBusy || firstDeployFailed;
  const deleteBtn = byId("manage-delete-btn");
  if (deleteBtn) deleteBtn.disabled = !session?.is_admin || busySites.has(selected) || ["pending", "unknown"].includes(site.status);
  loadSiteSslFact(site);
}

let lastSslFactKey = "";
async function loadSiteSslFact(site) {
  const el = byId("manage-ssl-fact");
  if (!el || !session) return;
  if (site.ssl_mode === "none") {
    el.textContent = "Chưa bật HTTPS (HTTP)";
    lastSslFactKey = "";
    return;
  }
  const key = site.name + ":" + site.ssl_mode;
  if (lastSslFactKey === key) return;
  lastSslFactKey = key;
  el.textContent = "Đang kiểm tra hạn SSL…";
  const active = session;
  try {
    const info = await request("sites/" + encodeURIComponent(site.name) + "/ssl", { active });
    if (session !== active || selected !== site.name) return;
    if (!info.has_cert) {
      el.textContent = site.ssl_mode === "custom" ? "Chứng chỉ tuỳ chỉnh (chưa tải lên)" : "Let's Encrypt (đang chờ cấp)";
      return;
    }
    const modeTxt = site.ssl_mode === "custom" ? "SSL Tuỳ chỉnh" : "Let's Encrypt";
    if (typeof info.days_remaining === "number") {
      el.textContent = `${modeTxt} · còn ${info.days_remaining} ngày (${info.not_after || ""})`;
    } else {
      el.textContent = `${modeTxt} · ${info.not_after || "Đang hoạt động"}`;
    }
  } catch {
    if (selected === site.name) el.textContent = site.ssl_mode === "custom" ? "SSL Tuỳ chỉnh" : "Let's Encrypt";
  }
}

function fieldset(id, visible) {
  byId(id).hidden = !visible;
  byId(id).disabled = !visible;
}

function configureForm() {
  const kind = byId("site-kind").value;
  const runtime = runtimes[kind];
  const canBlank = kind === "static" || kind === "php";
  const srcWrap = byId("source-mode-wrap");
  const srcMode = byId("site-source-mode");
  if (srcWrap) srcWrap.hidden = !canBlank;
  const useGit = kind !== "proxy" && (!canBlank || !srcMode || srcMode.value === "git");
  fieldset("git-fields", useGit);
  fieldset("runtime-fields", Boolean(runtime.versions));
  fieldset("port-fields", !["static", "php"].includes(kind));
  byId("static-fields").hidden = kind !== "static";
  const phpWrap = byId("php-preset-wrap");
  if (phpWrap) phpWrap.hidden = kind !== "php";
  byId("source-hint").textContent = runtime.source || "";
  byId("websocket-field").hidden = kind !== "proxy";
  byId("port-hint").textContent = kind === "proxy" ? "Nginx chuyển tiếp đến http://127.0.0.1 ở cổng này. Hãy khởi chạy ứng dụng trước khi tạo website." : "Chọn một cổng riêng cho ứng dụng trên VPS.";
  byId("runtime-version").replaceChildren(...(runtime.versions || []).map((v) => new Option(v, v)));
  byId("entry-field").hidden = !runtime.entry;
  byId("runtime-entry").disabled = !runtime.entry;
  byId("entry-label").textContent = runtime.entry || "";
  byId("runtime-entry").value = runtime.example || "";
  byId("python-field").hidden = kind !== "python";
  const nodeBuildWrap = byId("node-build-fields");
  if (nodeBuildWrap) nodeBuildWrap.hidden = kind !== "node";
  byId("memory-field").hidden = !runtime.entry;
  byId("runtime-memory").disabled = !runtime.entry;
  byId("site-port").setCustomValidity("");
  byId("runtime-entry").setCustomValidity("");
}

function resetCreate() {
  byId("create-form").reset();
  for (const input of byId("create-form").querySelectorAll("input")) input.setCustomValidity("");
  byId("tls-hint").hidden = true;
  if (byId("create-db-wrap")) byId("create-db-wrap").hidden = true;
  configureForm();
}

function checked(input, valid, message) {
  input.setCustomValidity(valid ? "" : message);
  if (!valid) { input.reportValidity(); input.focus(); }
  return valid;
}

function siteConfig() {
  const kind = byId("site-kind").value;
  const name = byId("site-name").value;
  const host = byId("site-host").value.trim().toLowerCase();
  if (!checked(byId("site-host"), validHost(host), "Nhập tên miền, chẳng hạn shop.example.com.")) return;
  const repo = byId("site-repo").value.trim();
  const branch = byId("site-branch").value.trim();
  const useGit = !byId("git-fields").disabled;
  if (useGit) {
    let validHttps = false;
    try {
      const url = new URL(repo);
      validHttps = url.protocol === "https:" && url.pathname.length > 1 && !url.username && !url.password && !url.search && !url.hash;
    } catch { /* May be an SSH URL below. */ }
    const validSsh = /^git@[A-Za-z0-9.-]+:[A-Za-z0-9._~/-]+$/.test(repo)
      && !repo.includes("..")
      && !repo.split(":")[1].split("/").some((p) => !p || p === "." || p.startsWith("-"));
    if (!checked(byId("site-repo"), validHttps || validSsh, "Nhập URL Git HTTPS công khai (không kèm mật khẩu) hoặc SSH dạng git@github.com:org/repo.git.")) return;
    const validBranch = /^[a-zA-Z0-9_./-]+$/.test(branch) && !branch.startsWith("-") && !branch.includes("..");
    if (!checked(byId("site-branch"), validBranch, "Nhập tên nhánh Git hợp lệ, chẳng hạn main.")) return;
  }
  const version = byId("runtime-version").value;
  const entry = byId("runtime-entry").value.trim();
  const entries = {
    node: [/^[A-Za-z0-9_.][A-Za-z0-9_./-]*$/, "Nhập đường dẫn tệp chạy trong kho, chẳng hạn server.js."],
    python: [/^[A-Za-z0-9_.]+:[A-Za-z0-9_()]+$/, "Nhập module và tên ứng dụng, chẳng hạn main:app."],
    go: [/^(?:\.|(?:\.\/)?[A-Za-z0-9_][A-Za-z0-9_./-]*)$/, "Nhập package như . hoặc ./cmd/server."],
    rust: [/^[A-Za-z0-9_-]{1,64}$/, "Nhập tên binary đã khai báo trong Cargo.toml."],
  };
  if (Object.hasOwn(entries, kind)) {
    const [pattern, message] = entries[kind];
    if (!checked(byId("runtime-entry"), pattern.test(entry) && !entry.includes("..") && (kind !== "node" || entry !== "."), message)) return;
  }
  const port = Number(byId("site-port").value);
  if (!byId("port-fields").disabled) {
    const reserved = [2375, 2376, 2610, 3306, 5432, 6379, Number(location.port)];
    if (!checked(byId("site-port"), !reserved.includes(port), "Cổng này dành cho dịch vụ khác. Chọn một cổng ứng dụng riêng.")) return;
  }
  const app = { kind, version, internal_port: port, memory_mb: Number(byId("runtime-memory").value), env_vars: {} };
  let runtime;
  switch (kind) {
    case "static": runtime = { kind, spa_fallback: byId("spa").checked }; break;
    case "proxy": runtime = { kind, upstream_url: "http://127.0.0.1:" + port, pass_websocket: byId("websocket").checked }; break;
    case "php": runtime = { kind, version, app_preset: byId("php-preset")?.value || null, extensions: [], composer_install: false, php_ini_overrides: {}, max_children: 5 }; break;
    case "node": {
      const pm = byId("node-pm")?.value || "npm";
      const buildRaw = byId("node-build-script")?.value.trim() || "";
      if (buildRaw && !checked(byId("node-build-script"), /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(buildRaw), "Tên script build chỉ gồm chữ, số và ký tự . _ : - (tối đa 64 ký tự).")) return;
      runtime = { ...app, entry_script: entry, package_manager: pm, build_script: buildRaw || null };
      break;
    }
    case "python": runtime = { ...app, runner_mode: byId("python-runner").value, app_target: entry, workers: 1, auto_install_deps: true }; break;
    case "go": runtime = { ...app, binary_name: "app", runtime_args: [], execution_mode: { mode: "build_from_source", package_path: entry, cgo_enabled: false } }; break;
    case "rust": runtime = { ...app, binary_name: entry, runtime_args: [], execution_mode: { mode: "build_from_source", cargo_bin: entry, features: [] } }; break;
  }
  const user = "site_" + name.replaceAll("-", "_");
  return {
    name, system_user: user, root_dir: "/home/" + user + "/www", hostnames: [host], runtime,
    isolation: "native_systemd", ssl_mode: byId("site-ssl").value, speed_boost: false,
    waf_mode: "off", custom_vhost: null,
    codebase: { git_repo_url: useGit ? repo : null, git_branch: useGit ? branch : "main", post_deploy_script: null, current_commit: null },
  };
}

function postResult(summary, active) {
  if (session !== active) return;
  overviewRevision++;
  sites.set(summary.name, summary);
  renderSites();
  updateDetails();
  // Let an earlier poll settle before asking for the state after this write.
  Promise.resolve(refreshTask).then(() => { if (session === active) refresh(); });
}

byId("create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (creating || !session) return;
  const payload = siteConfig();
  if (!payload) return;
  const wantDb = Boolean(byId("create-with-db")?.checked);
  const dbEngine = byId("create-db-engine")?.value || "mariadb";
  const active = session;
  creating = true;
  byId("create-fields").inert = true;
  byId("create-submit").disabled = true;
  byId("new-site").disabled = true;
  notice("create-notice", "Đang gửi cấu hình tới VPS…");
  try {
    const summary = await writeSite("sites", payload, active);
    if (session !== active) return;
    postResult(summary, active);
    let dbBanner = "";
    if (wantDb) {
      try {
        const cleanSlug = payload.name.replaceAll("-", "_").replace(/[^a-z0-9_]/g, "");
        const dbName = ("db_" + cleanSlug).slice(0, 48);
        const dbUser = ("u_" + cleanSlug).slice(0, 48);
        const dbRes = await request("databases", {
          active,
          body: { engine: dbEngine, db_name: dbName, username: dbUser, password: null },
        });
        dbBanner = ` Đã tạo DB (${dbRes.engine}): ${dbRes.db_name} | User: ${dbRes.username} | Pass: ${dbRes.password}`;
      } catch (dbErr) {
        dbBanner = ` (Tạo DB kèm thất bại: ${dbErr.message})`;
      }
    }
    const wasOpen = createDialog.open;
    if (wasOpen) createDialog.close();
    resetCreate();
    if (wasOpen) {
      openDetails(summary.name);
      if (dbBanner) notice("manage-notice", "Tạo website thành công." + dbBanner);
    } else {
      notice("dashboard-status", "Đã nhận kết quả tạo website " + summary.name + "." + dbBanner);
    }
  } catch (error) {
    if (session === active) notice(createDialog.open ? "create-notice" : "dashboard-status", error.message, true);
  } finally {
    if (session === active) creating = false;
    byId("create-fields").inert = creating;
    byId("create-submit").disabled = creating;
    byId("new-site").disabled = creating;
  }
});

byId("site-actions").addEventListener("click", async (event) => {
  const btn = event.target.closest("button[data-action]");
  if (!btn || btn.disabled || !session || !selected) return;
  const active = session;
  const name = selected;
  const action = btn.dataset.action;
  busySites.add(name);
  updateDetails();
  notice("manage-notice", "Đang gửi lệnh tới VPS…");
  const feedback = () => manageDialog.open && selected === name ? "manage-notice" : "dashboard-status";
  try {
    const summary = await writeSite("sites/" + encodeURIComponent(name) + "/" + action, {}, active);
    if (session !== active) return;
    postResult(summary, active);
    const state = Object.hasOwn(states, summary.status) ? states[summary.status][0] : states.unknown[0];
    notice(feedback(), name + " · " + actions[action] + " · " + state, summary.status === "failed");
  } catch (error) {
    if (session === active) notice(feedback(), error.message, true);
  } finally {
    if (session === active) {
      busySites.delete(name);
      updateDetails();
      if (manageDialog.open && selected === name && !btn.disabled && document.activeElement === document.body) btn.focus();
    }
  }
});

byId("new-site").addEventListener("click", () => {
  notice("create-notice");
  createDialog.showModal();
  byId("site-name").focus();
});
byId("manage-files-btn")?.addEventListener("click", () => {
  if (!selected) return;
  const targetSite = selected;
  manageDialog.close();
  document.dispatchEvent(new CustomEvent("rustpanel-open-files", { detail: { site: targetSite } }));
});

const siteEnvDialog = byId("site-env-dialog");
byId("manage-env-btn")?.addEventListener("click", async () => {
  if (!selected || !session || !siteEnvDialog) return;
  const targetSite = selected;
  siteEnvDialog.dataset.site = targetSite;
  byId("site-env-title").textContent = "Biến môi trường (.env) · " + targetSite;
  byId("site-env-content").value = "";
  byId("site-env-restart").checked = true;
  notice("site-env-notice", "Đang tải tệp .env…");
  siteEnvDialog.showModal();
  try {
    const res = await request("sites/" + encodeURIComponent(targetSite) + "/file?path=.env", { active: session });
    byId("site-env-content").value = typeof res.content === "string" ? res.content : "";
    notice("site-env-notice");
  } catch (err) {
    notice("site-env-notice", "Chưa có tệp .env — nhập nội dung bên dưới rồi bấm Lưu để tạo mới (0600).");
  }
});
byId("site-env-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = siteEnvDialog?.dataset.site;
  if (!name || !session) return;
  const btn = byId("site-env-submit");
  btn.disabled = true;
  notice("site-env-notice", "Đang lưu tệp .env (0600)…");
  try {
    const res = await request("sites/" + encodeURIComponent(name) + "/file", {
      active: session,
      body: {
        rel_path: ".env",
        content: byId("site-env-content").value,
        permissions: "0600",
        restart_service: byId("site-env-restart").checked,
      },
    });
    notice("site-env-notice", res.message || "Đã lưu .env thành công.");
  } catch (err) {
    notice("site-env-notice", err.message, true);
  } finally {
    btn.disabled = false;
  }
});

byId("open-backups-nav")?.addEventListener("click", (e) => {
  e.preventDefault();
  byId("open-backups")?.click();
});

let rawSiteLogs = "";
function renderFilteredSiteLogs() {
  const out = byId("site-logs-output");
  if (!out) return;
  const q = (byId("site-logs-filter")?.value || "").trim().toLowerCase();
  if (!rawSiteLogs) {
    out.textContent = "(Chưa có dữ liệu nhật ký)";
    return;
  }
  if (!q) {
    out.textContent = rawSiteLogs;
    return;
  }
  const matched = rawSiteLogs.split("\n").filter((line) => line.toLowerCase().includes(q));
  out.textContent = matched.length ? matched.join("\n") : `(Không có dòng log nào chứa "${q}")`;
}

async function loadSiteLogs(name) {
  const kind = byId("site-logs-kind").value;
  notice("site-logs-notice", "Đang tải nhật ký…");
  byId("site-logs-source").textContent = "";
  try {
    const res = await request("sites/" + encodeURIComponent(name) + "/logs?kind=" + encodeURIComponent(kind) + "&tail=200", { active: session });
    notice("site-logs-notice");
    byId("site-logs-source").textContent = res.source ? "Nguồn: " + res.source : "";
    rawSiteLogs = res.logs || "";
    renderFilteredSiteLogs();
  } catch (error) {
    notice("site-logs-notice", error.message, true);
    rawSiteLogs = "";
    byId("site-logs-output").textContent = "";
  }
}

byId("site-logs-filter")?.addEventListener("input", renderFilteredSiteLogs);
byId("site-logs-wrap")?.addEventListener("change", () => {
  byId("site-logs-output")?.classList.toggle("nowrap", !byId("site-logs-wrap").checked);
});
byId("site-logs-copy")?.addEventListener("click", async () => {
  const text = byId("site-logs-output")?.textContent || "";
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    window.rustpanelToast?.("Đã sao chép nhật ký vào clipboard.", "success");
  } catch {
    window.rustpanelToast?.("Không tự sao chép được — hãy bôi đen và copy thủ công.", "error");
  }
});

byId("manage-logs-btn")?.addEventListener("click", () => {
  if (!selected || !session) return;
  window.rustpanelOpenSiteLogs(selected);
});
window.rustpanelOpenSiteLogs = (targetSite) => {
  if (!targetSite || !session) return;
  byId("site-logs-title").textContent = "Nhật ký · " + targetSite;
  byId("site-logs-dialog").dataset.site = targetSite;
  const site = sites.get(targetSite);
  byId("site-logs-kind").value = site?.runtime === "php" ? "php_fpm" : "service";
  siteLogsDialog.showModal();
  loadSiteLogs(targetSite);
};
byId("manage-autodeploy-btn")?.addEventListener("click", () => {
  if (!selected) return;
  const targetSite = selected;
  if (manageDialog.open) manageDialog.close();
  window.rustpanelOpenDeployments?.(targetSite);
});
byId("site-logs-kind")?.addEventListener("change", () => {
  const name = siteLogsDialog.dataset.site;
  if (name && session) loadSiteLogs(name);
});
byId("site-logs-refresh")?.addEventListener("click", () => {
  const name = siteLogsDialog.dataset.site;
  if (name && session) loadSiteLogs(name);
});

const siteSslDialog = byId("site-ssl-dialog");
byId("manage-ssl-btn")?.addEventListener("click", () => {
  if (!selected || !session || !siteSslDialog) return;
  siteSslDialog.dataset.site = selected;
  byId("site-ssl-title").textContent = "Chứng chỉ SSL tuỳ chỉnh · " + selected;
  byId("site-ssl-form").reset();
  byId("site-ssl-activate").checked = true;
  notice("site-ssl-notice");
  siteSslDialog.showModal();
});
byId("site-ssl-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = siteSslDialog?.dataset.site;
  if (!name || !session) return;
  const active = session;
  const btn = byId("site-ssl-submit");
  btn.disabled = true;
  notice("site-ssl-notice", "Đang kiểm tra cặp chứng chỉ OpenSSL và cài đặt…");
  try {
    const res = await request("sites/" + encodeURIComponent(name) + "/ssl/custom", {
      active,
      body: {
        cert_pem: byId("site-ssl-cert").value,
        key_pem: byId("site-ssl-key").value,
        activate: byId("site-ssl-activate").checked,
      },
    });
    if (session !== active) return;
    lastSslFactKey = "";
    if (res.site) postResult(res.site, active);
    siteSslDialog.close();
    notice("manage-notice", res.message || "Đã cài chứng chỉ SSL tuỳ chỉnh thành công.");
  } catch (err) {
    if (session === active) notice("site-ssl-notice", err.message, true);
  } finally {
    btn.disabled = false;
  }
});

byId("create-with-db")?.addEventListener("change", () => {
  const wrap = byId("create-db-wrap");
  if (wrap) wrap.hidden = !byId("create-with-db").checked;
});

byId("manage-edit-btn")?.addEventListener("click", () => {
  if (!selected) return;
  const site = sites.get(selected);
  if (!site) return;
  siteEditDialog.dataset.site = site.name;
  byId("site-edit-title").textContent = "Sửa cấu hình · " + site.name;
  byId("edit-hostnames").value = (site.hostnames || [site.hostname]).join("\n");
  byId("edit-ssl").value = ["none", "lets_encrypt", "custom"].includes(site.ssl_mode) ? site.ssl_mode : "none";

  const opts = site.nginx_options || {};
  if (byId("edit-rewrite")) byId("edit-rewrite").value = opts.rewrite_preset || "";
  if (byId("edit-redirect")) byId("edit-redirect").value = opts.redirect_host || "";
  if (byId("edit-max-upload")) byId("edit-max-upload").value = String(opts.max_upload_mb || 64);
  if (byId("edit-extra-proxy")) {
    const lines = (opts.extra_proxy_paths || []).map((r) => `${r.path} ${r.upstream_url}${r.pass_websocket ? " ws" : ""}`);
    byId("edit-extra-proxy").value = lines.join("\n");
  }

  const hasMemory = typeof site.memory_mb === "number";
  byId("edit-memory-wrap").hidden = !hasMemory;
  byId("edit-memory").disabled = !hasMemory;
  if (hasMemory) byId("edit-memory").value = String(site.memory_mb);

  const hasBranch = typeof site.git_branch === "string";
  byId("edit-branch-wrap").hidden = !hasBranch;
  byId("edit-branch").disabled = !hasBranch;
  if (hasBranch) byId("edit-branch").value = site.git_branch;

  const hasSpa = typeof site.spa_fallback === "boolean";
  byId("edit-spa-wrap").hidden = !hasSpa;
  byId("edit-spa").disabled = !hasSpa;
  if (hasSpa) byId("edit-spa").checked = site.spa_fallback;

  const hasWs = typeof site.pass_websocket === "boolean";
  byId("edit-ws-wrap").hidden = !hasWs;
  byId("edit-ws").disabled = !hasWs;
  if (hasWs) byId("edit-ws").checked = site.pass_websocket;

  notice("site-edit-notice");
  siteEditDialog.showModal();
});

byId("site-edit-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = siteEditDialog.dataset.site;
  if (!name || !session) return;
  const hostInput = byId("edit-hostnames");
  const hosts = hostInput.value.split(/[\s,;]+/).map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (!hosts.length || hosts.length > 10 || !hosts.every(validHost)) {
    return checked(hostInput, false, "Nhập từ 1 đến 10 tên miền hợp lệ.");
  }
  hostInput.setCustomValidity("");

  const extraLines = (byId("edit-extra-proxy")?.value || "")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  const extra_proxy_paths = [];
  for (const line of extraLines) {
    const parts = line.split(/\s+/);
    if (parts.length < 2) {
      notice("site-edit-notice", "Mỗi dòng Reverse Proxy phụ cần dạng: /api/ http://127.0.0.1:8000", true);
      return;
    }
    extra_proxy_paths.push({
      path: parts[0],
      upstream_url: parts[1],
      pass_websocket: parts[2] === "ws" || parts[2] === "websocket",
    });
  }

  const maxUploadRaw = Number(byId("edit-max-upload")?.value || 64);
  const patch = {
    hostnames: hosts,
    ssl_mode: byId("edit-ssl").value,
    nginx_options: {
      rewrite_preset: byId("edit-rewrite")?.value || null,
      redirect_host: byId("edit-redirect")?.value || null,
      max_upload_mb: Number.isFinite(maxUploadRaw) ? maxUploadRaw : 64,
      extra_proxy_paths,
    },
  };
  if (!byId("edit-memory").disabled) patch.memory_mb = Number(byId("edit-memory").value);
  if (!byId("edit-branch").disabled) patch.git_branch = byId("edit-branch").value.trim();
  if (!byId("edit-spa").disabled) patch.spa_fallback = byId("edit-spa").checked;
  if (!byId("edit-ws").disabled) patch.pass_websocket = byId("edit-ws").checked;

  const active = session;
  const btn = byId("site-edit-submit");
  btn.disabled = true;
  busySites.add(name);
  updateDetails();
  notice("site-edit-notice", "Đang cập nhật cấu hình và triển khai lại…");
  try {
    const summary = await writeSite("sites/" + encodeURIComponent(name) + "/update", patch, active);
    if (session !== active) return;
    postResult(summary, active);
    siteEditDialog.close();
    notice("manage-notice", "Đã cập nhật cấu hình website " + name + ".", summary.status === "failed");
  } catch (error) {
    if (session === active) notice("site-edit-notice", error.message, true);
  } finally {
    btn.disabled = false;
    busySites.delete(name);
    updateDetails();
  }
});

byId("manage-delete-btn")?.addEventListener("click", () => {
  if (!selected) return;
  siteDeleteDialog.dataset.site = selected;
  byId("delete-site-name").textContent = selected;
  byId("delete-purge-files").checked = false;
  notice("site-delete-notice");
  siteDeleteDialog.showModal();
});

byId("site-delete-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = siteDeleteDialog.dataset.site;
  if (!name || !session) return;
  const active = session;
  const purge = byId("delete-purge-files").checked;
  const btn = byId("site-delete-submit");
  btn.disabled = true;
  busySites.add(name);
  updateDetails();
  notice("site-delete-notice", "Đang xoá website khỏi VPS…");
  try {
    const result = await writeSite("sites/" + encodeURIComponent(name) + "/delete", { purge_files: purge }, active);
    if (session !== active) return;
    if (result.deleted) {
      sites.delete(name);
      rows.get(name)?.remove();
      rows.delete(name);
      siteDeleteDialog.close();
      if (manageDialog.open && selected === name) {
        selected = null;
        manageDialog.close();
      }
      renderSites();
      document.dispatchEvent(new Event("rustpanel-overview-loaded"));
      notice("dashboard-status", result.message || ("Đã xoá website " + name + "."));
      Promise.resolve(refreshTask).then(() => { if (session === active) refresh(); });
    } else {
      postResult(result, active);
      siteDeleteDialog.close();
    }
  } catch (error) {
    if (session === active) notice("site-delete-notice", error.message, true);
  } finally {
    btn.disabled = false;
    busySites.delete(name);
    updateDetails();
  }
});
for (const button of document.querySelectorAll("[data-close]")) button.addEventListener("click", () => button.closest("dialog").close());
manageDialog.addEventListener("close", () => {
  if (!manageDialog.open) {
    if (document.activeElement === document.body) {
      rows.get(selected)?.querySelector(".row-manage")?.focus({ preventScroll: true });
    }
    selected = null;
  }
});
byId("create-form").addEventListener("input", (event) => {
  if (event.target.setCustomValidity) event.target.setCustomValidity("");
});
byId("site-kind").addEventListener("change", configureForm);
byId("site-source-mode")?.addEventListener("change", configureForm);
byId("site-ssl").addEventListener("change", () => { byId("tls-hint").hidden = byId("site-ssl").value === "none"; });
byId("site-search").addEventListener("input", () => {
  renderSites();
  const count = Array.from(rows.values()).filter((row) => !row.hidden).length;
  byId("filter-result").textContent = "Tìm thấy " + count + " website.";
});
byId("retry-session").addEventListener("click", checkSession);
byId("refresh").addEventListener("click", refresh);
byId("toggle-password").addEventListener("click", () => showPassword(byId("password").type === "password"));
document.addEventListener("visibilitychange", () => { if (!document.hidden && session) refresh(); });
setInterval(() => {
  if (!document.hidden && session && (sites.get(selected)?.status === "pending" || Date.now() - lastRefresh >= 15000)) refresh();
}, 5000);
for (const host of document.querySelectorAll(".host-value")) host.textContent = location.host;

(() => {
  const shell = byId("dashboard");
  const backdrop = byId("sidebar-backdrop");
  const navLinks = Array.from(document.querySelectorAll("#sidebar-nav a[data-nav]"));
  const pages = Array.from(document.querySelectorAll(".view-page"));
  const validViews = new Set(pages.map((p) => p.id));
  const toggleBtn = byId("sidebar-toggle");
  const toggleText = toggleBtn?.querySelector(".nav-text");
  const storageKey = "rustpanel-sidebar-collapsed";

  function applyCollapsed(collapsed) {
    shell?.classList.toggle("sidebar-collapsed", collapsed);
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", String(!collapsed));
    if (toggleText) toggleText.textContent = collapsed ? "Mở rộng thanh bên" : "Thu gọn thanh bên";
  }

  function closeMobileMenu() {
    shell?.classList.remove("sidebar-mobile-open");
    if (backdrop) backdrop.hidden = true;
  }

  const adminOnlyViews = new Set(["apps", "backups", "runtimes", "docker", "tunnel", "cron", "system", "security", "ai-center", "users"]);
  function showView(rawId, { updateHash = true } = {}) {
    let id = validViews.has(rawId) ? rawId : "overview";
    if (session && !session.is_admin && adminOnlyViews.has(id)) {
      id = "websites";
    }
    for (const sec of pages) {
      sec.hidden = sec.id !== id;
    }
    for (const a of navLinks) {
      const active = a.dataset.nav === id;
      a.classList.toggle("active", active);
      if (active) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    const pill = byId("ai-context-pill");
    if (pill) pill.textContent = "Đang xem: " + id;
    if (updateHash && location.hash !== "#" + id) {
      history.replaceState(null, "", "#" + id);
    }
    closeMobileMenu();
    window.scrollTo({ top: 0, behavior: "instant" });
    document.dispatchEvent(new CustomEvent("rustpanel-view-changed", { detail: { view: id } }));
    return id;
  }

  window.rustpanelShowView = showView;

  try {
    if (localStorage.getItem(storageKey) === "1") applyCollapsed(true);
  } catch {}

  toggleBtn?.addEventListener("click", () => {
    const collapsed = !shell?.classList.contains("sidebar-collapsed");
    applyCollapsed(collapsed);
    try { localStorage.setItem(storageKey, collapsed ? "1" : "0"); } catch {}
  });

  byId("sidebar-mobile-btn")?.addEventListener("click", () => {
    const open = shell?.classList.toggle("sidebar-mobile-open");
    if (backdrop) backdrop.hidden = !open;
  });

  backdrop?.addEventListener("click", closeMobileMenu);

  byId("sidebar-brand")?.addEventListener("click", (ev) => {
    ev.preventDefault();
    showView("overview");
  });

  for (const a of navLinks) {
    a.addEventListener("click", (ev) => {
      ev.preventDefault();
      showView(a.dataset.nav);
    });
  }

  for (const card of document.querySelectorAll(".summary-card[data-goto]")) {
    card.addEventListener("click", () => showView(card.dataset.goto));
  }

  byId("overview-open-backups")?.addEventListener("click", () => {
    showView("backups");
  });

  window.addEventListener("hashchange", () => {
    showView(location.hash.replace("#", "") || "overview", { updateHash: false });
  });

  showView(location.hash.replace("#", "") || "overview", { updateHash: false });
})();

window.rustpanelGetSites = () => Array.from(sites.values());
window.rustpanelRefresh = () => refresh();

configureForm();
checkSession();
