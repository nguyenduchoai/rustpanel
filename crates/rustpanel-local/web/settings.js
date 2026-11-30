"use strict";

(() => {
  const open = byId("open-settings");
  const dialog = document.createElement("dialog");
  dialog.id = "settings-dialog";
  dialog.setAttribute("aria-labelledby", "settings-title");
  // All markup here is static. Messages and server values are inserted as text.
  dialog.innerHTML = `
    <header class="dialog-heading"><h2 id="settings-title">Cài đặt</h2><button type="button" class="close" id="settings-close" aria-label="Đóng cài đặt">×</button></header>
    <div class="manage-body">
      <details><summary><strong>Đổi mật khẩu quản trị</strong></summary>
        <form id="settings-password" class="form-stack">
          <label>Mật khẩu hiện tại<input type="password" id="settings-current" autocomplete="current-password" required></label>
          <label>Mật khẩu mới<input type="password" id="settings-new" autocomplete="new-password" aria-describedby="settings-password-hint" required></label>
          <label>Nhập lại mật khẩu mới<input type="password" id="settings-confirm" autocomplete="new-password" required></label>
          <p id="settings-password-hint" class="hint">Dùng ít nhất 12 byte. Sau khi đổi, hãy đăng nhập lại trên các thiết bị.</p>
          <button class="button primary" type="submit">Đổi mật khẩu</button>
        </form>
      </details>
      <details><summary><strong>Tùy chọn thông báo</strong></summary>
        <form id="settings-preferences" class="form-stack">
          <fieldset class="field-group" id="notification-options" disabled>
            <legend>Nhận trong Panel</legend>
            <label class="check"><input type="checkbox" name="website"> Kết quả thao tác website</label>
            <label class="check"><input type="checkbox" name="migration"> Kết quả chuyển website</label>
            <label class="check"><input type="checkbox" name="server"> Mất kết nối hoặc kết nối lại với mpn-root</label>
          </fieldset>
          <p class="hint">Panel luôn ghi thông báo khi quản trị viên đổi mật khẩu từ trình duyệt.</p>
          <button class="button" id="save-notifications" type="submit" disabled>Lưu tùy chọn</button>
        </form>
      </details>
      <section class="form-stack" aria-labelledby="notifications-title">
        <div class="section-heading"><h3 id="notifications-title">Hộp thông báo</h3><button class="button" type="button" id="notifications-read" disabled>Đánh dấu tất cả đã đọc</button></div>
        <ul id="notifications-list" class="form-stack"></ul><p class="muted" id="notifications-empty">Đang tải…</p>
      </section>
      <p class="notice" id="settings-feedback" role="status" hidden></p>
    </div>`;
  document.body.append(dialog);
  const form = byId("settings-preferences");
  const passwordForm = byId("settings-password");
  const list = byId("notifications-list");
  const dates = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "short" });
  const labels = { account: "Tài khoản", website: "Website", migration: "Chuyển website", server: "Máy chủ" };
  let unread = [];
  let revision = 0;
  let busy = false;

  function enablePreferences(enabled) {
    byId("notification-options").disabled = !enabled;
    byId("save-notifications").disabled = !enabled;
  }

  function render(data, fillPreferences) {
    const entries = data.notifications;
    if (!Array.isArray(entries) || !data.preferences) throw new Error("VPS trả về cài đặt không hợp lệ.");
    unread = entries.filter(item => !item.read).map(item => item.id);
    byId("settings-unread").textContent = unread.length ? " (" + unread.length + ")" : "";
    byId("notifications-read").disabled = !unread.length;
    if (fillPreferences) {
      for (const name of ["website", "migration", "server"]) form.elements[name].checked = data.preferences[name] === true;
      enablePreferences(true);
    }
    list.replaceChildren();
    for (const item of entries) {
      const row = document.createElement("li");
      const heading = document.createElement("strong");
      const stamp = document.createElement("time");
      const message = document.createElement("p");
      heading.textContent = labels[item.category] || "Thông báo";
      stamp.dateTime = item.at;
      stamp.textContent = dates.format(new Date(item.at));
      message.textContent = item.message;
      row.append(heading, " · ", stamp, message);
      if (!item.read) {
        const read = document.createElement("button");
        read.className = "button"; read.type = "button"; read.textContent = "Đánh dấu đã đọc";
        read.addEventListener("click", () => markRead([item.id]));
        row.append(read);
      }
      list.append(row);
    }
    byId("notifications-empty").hidden = entries.length > 0;
    byId("notifications-empty").textContent = "Chưa có thông báo.";
  }

  async function refreshSettings(fillPreferences = false) {
    if (!session || busy) return;
    const active = session;
    const generation = ++revision;
    try {
      const data = await request("settings", { active });
      if (active === session && generation === revision) render(data, fillPreferences || (dialog.open && byId("notification-options").disabled));
    } catch (error) {
      if (active === session && generation === revision && dialog.open) notice("settings-feedback", error.message, true);
    }
  }

  async function store(path, body, success) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    revision++;
    for (const f of [form, passwordForm, list]) f.inert = true;
    try {
      const response = await request("settings/" + path, { active, body });
      if (session === active) success(response, active);
    } catch (error) {
      if (session === active) notice("settings-feedback", error.message, true);
    } finally {
      if (session === active) {
        busy = false;
        for (const f of [form, passwordForm, list]) f.inert = false;
        if (dialog.open && byId("notification-options").disabled) refreshSettings(true);
      }
    }
  }

  function markRead(ids) {
    if (ids.length) store("notifications/read", { ids }, data => render(data, false));
  }
  byId("notifications-read").addEventListener("click", () => markRead(unread));
  form.addEventListener("submit", event => {
    event.preventDefault();
    const body = {};
    for (const name of ["website", "migration", "server"]) body[name] = form.elements[name].checked;
    store("notifications", body, data => { render(data, true); notice("settings-feedback", "Đã lưu tùy chọn thông báo."); });
  });
  passwordForm.addEventListener("submit", event => {
    event.preventDefault();
    const next = byId("settings-new").value;
    const confirm = byId("settings-confirm");
    confirm.setCustomValidity(next === confirm.value ? "" : "Hai mật khẩu mới khác nhau.");
    if (!confirm.reportValidity()) return;
    const body = { current_password: byId("settings-current").value, new_password: next, confirmation: confirm.value };
    store("password", body, (_response, active) => {
      showLogin(); byId("username").value = active.username;
      notice("login-error", "Đã đổi mật khẩu. Hãy đăng nhập bằng mật khẩu mới.");
      byId("password").focus();
    });
  });
  passwordForm.addEventListener("input", () => byId("settings-confirm").setCustomValidity(""));
  open.addEventListener("click", () => {
    if (!session) return;
    notice("settings-feedback"); enablePreferences(false); dialog.showModal(); refreshSettings(true);
  });
  byId("settings-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => { passwordForm.reset(); byId("settings-confirm").setCustomValidity(""); });
  document.addEventListener("rustpanel-session-changed", () => {
    revision++; busy = false; unread = [];
    for (const f of [form, passwordForm, list]) f.inert = false;
    if (dialog.open) dialog.close();
    for (const details of dialog.querySelectorAll("details")) details.open = false;
    passwordForm.reset(); form.reset(); list.replaceChildren();
    enablePreferences(false); byId("settings-unread").textContent = "";
    if (session) refreshSettings();
  });
  setInterval(() => { if (session && !document.hidden) refreshSettings(); }, 60000);
  if (session) refreshSettings();
})();
