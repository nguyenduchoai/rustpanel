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
      <details id="settings-2fa-details"><summary><strong>Xác thực 2 lớp (2FA / Authenticator)</strong> <span id="twofa-badge" class="state" data-tone="neutral">Chưa bật</span></summary>
        <div class="form-stack">
          <p id="twofa-status-text" class="hint">Bảo vệ tài khoản bằng mã 6 chữ số TOTP (Google Authenticator, Authy, 1Password, Apple Passwords).</p>
          <div id="twofa-setup-controls" class="form-stack">
            <button class="button secondary" type="button" id="twofa-start-btn">Thiết lập 2FA</button>
            <div id="twofa-pending-box" class="totp-secret-box" hidden>
              <p class="hint">Thêm khoá bí mật sau vào ứng dụng Authenticator, sau đó nhập mã 6 chữ số để xác nhận bật:</p>
              <div class="webhook-field-row"><input id="twofa-secret" type="text" readonly aria-label="Khoá bí mật 2FA"><button type="button" class="button secondary btn-sm" id="twofa-copy-secret">Copy</button></div>
              <div class="webhook-field-row"><input id="twofa-uri" type="text" readonly aria-label="URI otpauth"><button type="button" class="button secondary btn-sm" id="twofa-copy-uri">Copy URI</button></div>
              <form id="twofa-enable-form" class="form-stack">
                <label>Mã xác nhận 6 chữ số<input type="text" id="twofa-enable-code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" maxlength="8" required></label>
                <button class="button primary" type="submit">Xác nhận bật 2FA</button>
              </form>
            </div>
          </div>
          <div id="twofa-recovery-box" class="totp-secret-box" hidden>
            <strong>Lưu ngay 8 mã khôi phục dùng một lần</strong>
            <p class="hint">Mỗi mã chỉ dùng được 1 lần nếu bạn mất điện thoại. Chúng sẽ không hiển thị lại sau khi đóng hộp thoại này.</p>
            <div id="twofa-recovery-grid" class="recovery-grid"></div>
            <button type="button" class="button secondary btn-sm" id="twofa-copy-recovery">Copy tất cả mã khôi phục</button>
          </div>
          <form id="twofa-disable-form" class="form-stack" hidden>
            <label>Nhập mã 2FA hoặc mã khôi phục để tắt<input type="text" id="twofa-disable-code" autocomplete="one-time-code" placeholder="123456 hoặc XXXX-XXXX" maxlength="16" required></label>
            <button class="button danger" type="submit">Tắt xác thực 2 lớp</button>
          </form>
        </div>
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
    notice("settings-feedback"); enablePreferences(false); dialog.showModal(); refreshSettings(true); refresh2fa();
  });
  byId("settings-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    passwordForm.reset();
    byId("settings-confirm").setCustomValidity("");
    byId("twofa-enable-form")?.reset();
    byId("twofa-disable-form")?.reset();
    if (byId("twofa-recovery-box")) byId("twofa-recovery-box").hidden = true;
    if (byId("twofa-recovery-grid")) byId("twofa-recovery-grid").replaceChildren();
  });

  let lastRecoveryCodes = [];
  function render2fa(data) {
    const enabled = Boolean(data?.enabled);
    const badge = byId("twofa-badge");
    if (badge) {
      badge.textContent = enabled ? "Đang bật" : "Chưa bật";
      badge.dataset.tone = enabled ? "good" : "neutral";
    }
    const statusText = byId("twofa-status-text");
    if (statusText) {
      statusText.textContent = enabled
        ? `Xác thực 2 lớp đang bật. Còn lại ${data.recovery_remaining ?? 0} mã khôi phục dùng một lần.`
        : "Bảo vệ tài khoản bằng mã 6 chữ số TOTP (Google Authenticator, Authy, 1Password, Apple Passwords).";
    }
    byId("twofa-setup-controls").hidden = enabled;
    byId("twofa-disable-form").hidden = !enabled;
    if (enabled) byId("twofa-pending-box").hidden = true;
  }

  async function refresh2fa() {
    if (!session) return;
    const active = session;
    try {
      const data = await request("settings/2fa", { active });
      if (session === active) render2fa(data);
    } catch (error) {
      if (session === active && dialog.open) notice("settings-feedback", error.message, true);
    }
  }

  async function copyVal(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      notice("settings-feedback", "Đã sao chép " + label + ".");
    } catch {
      notice("settings-feedback", "Không tự sao chép được — hãy copy thủ công.", true);
    }
  }

  byId("twofa-start-btn")?.addEventListener("click", async () => {
    if (!session || busy) return;
    const active = session;
    try {
      const res = await request("settings/2fa/setup", { active, body: {} });
      if (session !== active) return;
      byId("twofa-secret").value = res.secret || "";
      byId("twofa-uri").value = res.otpauth_uri || "";
      byId("twofa-pending-box").hidden = false;
      byId("twofa-recovery-box").hidden = true;
      byId("twofa-enable-code").focus();
      notice("settings-feedback", "Đã tạo khoá 2FA. Thêm vào ứng dụng Authenticator và xác nhận bằng mã 6 chữ số.");
    } catch (error) {
      if (session === active) notice("settings-feedback", error.message, true);
    }
  });
  byId("twofa-copy-secret")?.addEventListener("click", () => copyVal(byId("twofa-secret").value, "khoá bí mật 2FA"));
  byId("twofa-copy-uri")?.addEventListener("click", () => copyVal(byId("twofa-uri").value, "URI otpauth"));
  byId("twofa-copy-recovery")?.addEventListener("click", () => copyVal(lastRecoveryCodes.join("\n"), "mã khôi phục"));

  byId("twofa-enable-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!session || busy) return;
    const active = session;
    const code = byId("twofa-enable-code").value.trim();
    try {
      const res = await request("settings/2fa/enable", { active, body: { code } });
      if (session !== active) return;
      lastRecoveryCodes = Array.isArray(res.recovery_codes) ? res.recovery_codes : [];
      const grid = byId("twofa-recovery-grid");
      grid.replaceChildren();
      for (const rc of lastRecoveryCodes) {
        const chip = document.createElement("code");
        chip.className = "commit-chip";
        chip.textContent = rc;
        grid.append(chip);
      }
      byId("twofa-recovery-box").hidden = !lastRecoveryCodes.length;
      byId("twofa-enable-form").reset();
      notice("settings-feedback", "Đã bật xác thực 2 lớp! Hãy lưu lại 8 mã khôi phục ngay bây giờ.");
      await refresh2fa();
    } catch (error) {
      if (session === active) notice("settings-feedback", error.message, true);
    }
  });

  byId("twofa-disable-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!session || busy) return;
    if (!confirm("Tắt xác thực 2 lớp cho tài khoản này?")) return;
    const active = session;
    const code = byId("twofa-disable-code").value.trim();
    try {
      await request("settings/2fa/disable", { active, body: { code } });
      if (session !== active) return;
      byId("twofa-disable-form").reset();
      byId("twofa-recovery-box").hidden = true;
      notice("settings-feedback", "Đã tắt xác thực 2 lớp.");
      await refresh2fa();
    } catch (error) {
      if (session === active) notice("settings-feedback", error.message, true);
    }
  });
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
