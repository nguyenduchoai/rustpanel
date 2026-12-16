"use strict";
(() => {
  const page = byId("backups"), form = byId("recovery-form");
  const profile = byId("backup-profile"), picker = byId("recovery-source"), read = byId("recovery-read");
  const message = (text = "", failed = false) => notice("recovery-status", text, failed);
  let snapshots = [], version = 0, origin = "", keys = new Map();
  function reset() {
    version++; snapshots = []; origin = ""; form.hidden = true;
    picker.replaceChildren(); read.disabled = false; message();
  }
  function select() {
    const snapshot = snapshots[picker.selectedIndex];
    if (snapshot) byId("recovery-target").value = snapshot.site;
  }
  read.addEventListener("click", async () => {
    reset();
    const active = session, current = version, name = profile.value;
    if (!active || !name) return message("Chọn kho sao lưu để đọc danh sách.", true);
    read.disabled = true; message("Đang đọc kho đã chọn…");
    try {
      const result = await request("backups/recovery/" + encodeURIComponent(name), { active });
      if (current !== version || !page || page.hidden || active !== session || name !== profile.value) return;
      origin = name; snapshots = result.filter(s => s.full_site !== false);
      for (const s of snapshots) picker.add(new Option(s.site + " · " + new Date(s.time).toLocaleString("vi-VN") + " · " + s.id.slice(0,12), s.id));
      form.hidden = !snapshots.length; select();
      message(snapshots.length ? "" : result.length ? "Kho chỉ có bản sao dữ liệu. Tạo snapshot có cấu hình phục hồi ở VPS nguồn để dựng cả site." : "Kho chưa có snapshot website.");
    } catch (e) { if (current === version) message(e.message, true); }
    finally { if (current === version) read.disabled = false; }
  });
  picker.addEventListener("change", select);
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const active = session, s = snapshots[picker.selectedIndex], current = version;
    if (!s || !active || origin !== profile.value) return reset();
    const body = { profile:origin, site:s.site, owner:s.owner, snapshot:s.id,
      target:byId("recovery-target").value.trim(), hostname:byId("recovery-host").value.trim(),
      port:Number(byId("recovery-port").value), https:byId("recovery-https").checked };
    const fingerprint = JSON.stringify(body);
    if (!keys.has(fingerprint)) keys.set(fingerprint, crypto.randomUUID());
    const button = form.querySelector("button"); button.disabled = true;
    try {
      const site = await request("backups/recover", { active, body, key:keys.get(fingerprint) });
      if (active !== session || current !== version) return;
      keys.delete(fingerprint);
      message(site.name + " · " + site.message + " Mã thao tác " + site.operation_id + ". Xem tiến độ trong danh sách Website.", site.status === "failed");
      refresh();
    } catch (e) {
      if (active === session && current === version) message(e.message, true);
      if (e.status >= 400 && e.status < 500 && e.status !== 408) keys.delete(fingerprint);
    } finally { button.disabled = false; }
  });
  profile.addEventListener("change", reset);
  document.addEventListener("rustpanel-view-changed", (ev) => { if (ev.detail?.view !== "backups") reset(); });
  document.addEventListener("rustpanel-session-changed", () => { keys.clear(); reset(); });
})();
