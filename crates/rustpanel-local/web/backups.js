"use strict";
(() => {
  const dialog = byId("backups-dialog");
  const site = byId("backup-site"), profile = byId("backup-profile"), snapshots = byId("backup-snapshot");
  const restore = byId("backup-restore-form"), keys = new Map();
  const when = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" });
  const labels = { queued: "Đang chờ", offline: "Chờ dịch vụ", running: "Đang xử lý", succeeded: "Hoàn tất", failed: "Thất bại", interrupted: "Cần kiểm tra" };
  let epoch = 0, listRevision = 0, timer, busy = false, reading = false;
  const alive = (view) => view === epoch && dialog.open && session;
  const msg = (message = "", bad = false) => notice("backup-status", message, bad);
  const scope = () => ({ site: site.value, profile: profile.value });
  function displayTime(value) { const t = new Date(value); return Number.isNaN(t.valueOf()) ? value : when.format(t); }
  function setControls() {
    const disabled = !site.value || !profile.value || busy;
    for (const id of ["backup-now", "backup-list", "backup-save-schedule"]) byId(id).disabled = disabled;
    restore.querySelector("button").disabled = disabled || !snapshots.value;
    site.disabled = busy || !site.options.length; profile.disabled = busy || !profile.options.length;
  }
  function sourceHint() {
    const selected = sites.get(site.value);
    const hint = byId("backup-source-hint");
    const hints = [];
    if (profile.value === "local") hints.push("Kho local do trình cài tạo nằm trên VPS. Để dự phòng mất máy, chọn kho đặt ngoài VPS.");
    if (selected?.runtime === "proxy" && !selected.imported) hints.push(`Reverse proxy cần khai báo nguồn ứng dụng và PostgreSQL trong /etc/rustpanel/backup-sources/${site.value}.json trên VPS.`);
    hint.textContent = hints.join(" ");
    hint.hidden = !hint.textContent;
  }
  function clearSnapshots() { listRevision++; snapshots.replaceChildren(); restore.hidden = true; setControls(); }
  function choices(select, values) {
    if (select.options.length === values.length && values.every((s, i) => select.options[i].value === s)) return;
    const previous = select.value;
    select.replaceChildren(...values.map(v => new Option(v, v)));
    if (values.includes(previous)) select.value = previous;
    if (select.value !== previous) clearSnapshots();
  }
  function line(el, value) {
    const p = document.createElement("p"); p.textContent = value; el.append(p);
  }
  function history(jobs) {
    const list = byId("backup-history"); list.replaceChildren();
    for (const j of jobs) {
      const row = document.createElement("li"), title = document.createElement("strong");
      const action = j.action.kind === "restore" ? "Khôi phục" : j.scheduled_for ? "Sao lưu theo lịch" : "Sao lưu";
      title.textContent = `${j.site} · ${action} · ${labels[j.phase] || j.phase}`; row.append(title);
      line(row, `${j.profile} · ${displayTime(j.updated_at)} · ${j.detail}`);
      if (j.snapshot) line(row, `Snapshot ${j.snapshot}`);
      if (j.restore_path) line(row, j.restore_path);
      line(row, `Mã tác vụ ${j.id}`); list.append(row);
    }
    byId("backup-empty").hidden = jobs.length > 0;
  }
  function schedules(plans) {
    const ul = byId("backup-schedules"); ul.replaceChildren();
    for (const plan of plans) {
      const li = document.createElement("li"), b = document.createElement("button");
      line(li, `${plan.site} · ${plan.profile} · ${String(plan.hour_utc).padStart(2, "0")}:00 UTC hằng ngày`);
      line(li, `Lần tới ${displayTime(plan.next_run)} theo giờ trình duyệt`);
      b.type = "button"; b.className = "button secondary"; b.textContent = "Tắt lịch";
      b.addEventListener("click", () => updateSchedule({ site: plan.site, profile: plan.profile, hour_utc: null }));
      li.append(b); ul.append(li);
    }
  }
  async function refresh(view) {
    if (!alive(view) || reading) return;
    reading = true;
    try {
      const info = await request("backups", { active: session });
      if (!alive(view)) return;
      choices(site, info.sites); choices(profile, info.profiles);
      const setup = [];
      if (info.profiles_error) setup.push(info.profiles_error);
      else if (!info.profiles.length) setup.push("Chưa có kho. Tại console VPS, chạy sudo bash scripts/install-backup-engine.sh trong mã nguồn RustPanel để tạo kho cục bộ đầu tiên.");
      if (!info.sites.length) setup.push("Chưa có website phù hợp. Panel hỗ trợ website tĩnh, website đã nhập, và reverse proxy PostgreSQL đã cấu hình nguồn.");
      byId("backup-config-message").textContent = setup.join(" ");
      schedules(info.schedules); history(info.jobs); sourceHint(); setControls();
    } catch (e) { if (alive(view)) msg(e.message, true); }
    finally { if (view === epoch) reading = false; }
  }
  async function submitJob(action) {
    if (busy || !session || !site.value || !profile.value) return;
    const view = epoch, body = { ...scope(), action }, fingerprint = JSON.stringify(body);
    if (!keys.has(fingerprint)) keys.set(fingerprint, crypto.randomUUID());
    busy = true; setControls(); msg();
    try {
      const j = await request("backups/jobs", { body, active: session, key: keys.get(fingerprint) });
      if (!alive(view)) return;
      keys.delete(fingerprint); msg(`Đã ghi nhận tác vụ ${j.id}. Xem kết quả trong lịch sử.`);
      await refresh(view);
    } catch (e) {
      if (alive(view)) { if (e.status >= 400 && e.status < 500 && e.status !== 408) keys.delete(fingerprint); msg(e.message, true); }
    } finally { if (alive(view)) { busy = false; setControls(); } }
  }
  async function updateSchedule(body) {
    if (busy || !session) return;
    const view = epoch; busy = true; setControls(); msg();
    try {
      await request("backups/schedules", { active: session, body });
      if (alive(view)) { msg(body.hour_utc === null ? "Đã tắt lịch." : "Đã lưu lịch sao lưu."); await refresh(view); document.dispatchEvent(new Event("rustpanel-backups-updated")); }
    } catch (e) { if (alive(view)) msg(e.message, true); }
    finally { if (alive(view)) { busy = false; setControls(); } }
  }
  async function loadSnapshots() {
    clearSnapshots(); msg("Đang đọc kho sao lưu…");
    const view = epoch, version = listRevision;
    busy = true; setControls();
    try {
      const path = "backups/snapshots/" + encodeURIComponent(site.value) + "/" + encodeURIComponent(profile.value);
      const items = await request(path, { active: session });
      if (!alive(view) || version !== listRevision) return;
      for (const s of items) snapshots.add(new Option(`${displayTime(s.time)} · ${s.id.slice(0, 12)}`, s.id));
      restore.hidden = !items.length;
      msg(items.length ? "" : "Kho chưa có bản sao cho website này.");
    } catch (e) { if (alive(view) && version === listRevision) msg(e.message, true); }
    finally { if (alive(view)) { busy = false; setControls(); } }
  }
  for (const el of [site, profile]) el.addEventListener("change", () => { clearSnapshots(); sourceHint(); msg(); });
  byId("backup-now").addEventListener("click", () => submitJob({ kind: "backup" }));
  byId("backup-list").addEventListener("click", loadSnapshots);
  restore.addEventListener("submit", e => { e.preventDefault(); if (snapshots.value) submitJob({ kind: "restore", snapshot: snapshots.value }); });
  byId("backup-schedule-form").addEventListener("submit", e => { e.preventDefault(); updateSchedule({ ...scope(), hour_utc: Number(byId("backup-hour").value) }); });
  byId("open-backups").addEventListener("click", () => {
    dialog.showModal(); const view = ++epoch; msg(); refresh(view);
    timer = setInterval(() => { if (!document.hidden) refresh(view); }, 5000);
  });
  dialog.addEventListener("close", () => {
    epoch++; clearInterval(timer); reading = busy = false; clearSnapshots();
    byId("backup-history").replaceChildren(); byId("backup-schedules").replaceChildren();
    site.replaceChildren(); profile.replaceChildren(); msg(); setControls();
    if (session) document.dispatchEvent(new Event("rustpanel-backups-updated"));
  });
  document.addEventListener("rustpanel-session-changed", () => { keys.clear(); if (dialog.open) dialog.close(); });
})();
