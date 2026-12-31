"use strict";
(() => {
  const tbody = byId("users-table-body");
  const superNote = byId("users-super-note");
  const dialog = byId("user-form-dialog");
  const form = byId("user-form");
  const roleSelect = byId("user-role");
  const sitesBox = byId("user-sites-checklist");
  const dbsBox = byId("user-dbs-checklist");
  const scopeWrap = byId("user-scope-wrap");
  const adminHint = byId("user-admin-hint");
  const pwInput = byId("user-password");
  const pwHint = byId("user-pw-hint");
  const fmtTime = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "short" });

  let data = { super_admin: "", users: [], available_sites: [], available_databases: [] };
  let editingUsername = null;
  let busy = false;

  const msg = (text = "", bad = false) => notice("users-notice", text, bad);

  const roleLabels = {
    super_admin: ["Super Admin", "good"],
    admin: ["Admin (toàn VPS)", "good"],
    operator: ["Kỹ thuật viên", "busy"],
    viewer: ["Chỉ xem", "neutral"],
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderChips(items, emptyText) {
    const wrap = el("div");
    if (!items || !items.length) {
      wrap.append(el("span", "muted", emptyText));
      return wrap;
    }
    for (const item of items) {
      wrap.append(el("span", "perm-chip", item));
    }
    return wrap;
  }

  function renderTable() {
    if (!tbody) return;
    tbody.replaceChildren();
    if (superNote) {
      superNote.textContent = data.super_admin
        ? `Tài khoản Super Admin gốc: ${data.super_admin} (quản lý bằng CLI sudo rustpanel-password ${data.super_admin}).`
        : "";
    }
    const list = data.users || [];
    if (!list.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "Chưa có tài khoản kỹ thuật phụ nào. Nhấn \"Tạo tài khoản kỹ thuật\" để phân quyền theo Domain & Database.");
      td.colSpan = 7;
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const u of list) {
      const tr = document.createElement("tr");
      const nameTd = document.createElement("td");
      nameTd.append(el("strong", "mono", u.username));
      if (u.display_name) nameTd.append(el("div", "muted", u.display_name));
      tr.append(nameTd);

      const roleTd = document.createElement("td");
      const [rlbl, rtone] = roleLabels[u.role] || [u.role, "neutral"];
      const rBadge = el("span", "state", rlbl);
      rBadge.dataset.tone = rtone;
      roleTd.append(rBadge);
      tr.append(roleTd);

      const stTd = document.createElement("td");
      const stBadge = el("span", "state", u.enabled ? "Hoạt động" : "Đã khoá");
      stBadge.dataset.tone = u.enabled ? "good" : "bad";
      stTd.append(stBadge);
      if (u.totp_enabled) {
        const twoFaBadge = el("span", "state", "2FA");
        twoFaBadge.dataset.tone = "good";
        stTd.append(" ", twoFaBadge);
      }
      tr.append(stTd);

      const isAdminRole = u.role === "admin" || u.role === "super_admin";
      tr.append(el("td").appendChild(isAdminRole ? el("span", "muted", "Tất cả Website") : renderChips(u.allowed_sites, "Chưa gán")).parentNode);
      tr.append(el("td").appendChild(isAdminRole ? el("span", "muted", "Tất cả Database") : renderChips(u.allowed_databases, "Chưa gán")).parentNode);

      const lastTd = el("td", "mono muted");
      if (u.last_login_at) {
        const d = new Date(u.last_login_at);
        lastTd.textContent = Number.isNaN(d.getTime()) ? "—" : fmtTime.format(d);
      } else {
        lastTd.textContent = "Chưa đăng nhập";
      }
      tr.append(lastTd);

      const actTd = document.createElement("td");
      const acts = el("div", "heading-actions");

      const editBtn = el("button", "button secondary btn-sm", "Sửa quyền");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => openDialog(u));

      const toggleBtn = el("button", "button secondary btn-sm", u.enabled ? "Khoá" : "Mở khoá");
      toggleBtn.type = "button";
      toggleBtn.addEventListener("click", () => toggleEnabled(u));

      acts.append(editBtn, toggleBtn);
      if (u.totp_enabled) {
        const reset2faBtn = el("button", "button secondary btn-sm", "Gỡ 2FA");
        reset2faBtn.type = "button";
        reset2faBtn.addEventListener("click", () => resetUser2fa(u));
        acts.append(reset2faBtn);
      }
      const delBtn = el("button", "button danger btn-sm", "Xoá");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteUser(u));

      acts.append(delBtn);
      actTd.append(acts);
      tr.append(actTd);
      tbody.append(tr);
    }
  }

  function syncRoleScopeVisibility() {
    const isAdmin = roleSelect?.value === "admin";
    if (scopeWrap) scopeWrap.hidden = isAdmin;
    if (adminHint) adminHint.hidden = !isAdmin;
  }

  function fillChecklist(container, items, selectedValues, emptyMsg) {
    if (!container) return;
    container.replaceChildren();
    const chosen = new Set(selectedValues || []);
    if (!items.length) {
      container.append(el("span", "muted", emptyMsg));
      return;
    }
    for (const item of items) {
      const label = el("label", "check");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = item.value;
      cb.checked = chosen.has(item.value);
      label.append(cb, el("span", "mono", item.label));
      container.append(label);
    }
  }

  function checkedValues(container) {
    return Array.from(container?.querySelectorAll('input[type="checkbox"]:checked') || []).map((el) => el.value);
  }

  function openDialog(user = null) {
    editingUsername = user ? user.username : null;
    byId("user-form-title").textContent = user ? `Sửa quyền · ${user.username}` : "Tạo tài khoản kỹ thuật";
    const userInput = byId("user-username");
    userInput.value = user ? user.username : "";
    userInput.readOnly = Boolean(user);
    byId("user-display-name").value = user ? (user.display_name || "") : "";
    roleSelect.value = user ? user.role : "operator";
    byId("user-enabled").checked = user ? Boolean(user.enabled) : true;
    pwInput.value = "";
    pwInput.required = !user;
    pwHint.textContent = user ? "(bỏ trống nếu giữ mật khẩu cũ)" : "(tối thiểu 12 ký tự)";

    fillChecklist(
      sitesBox,
      (data.available_sites || []).map((s) => ({ value: s.name, label: `${s.name} (${s.hostname})` })),
      user ? user.allowed_sites : [],
      "Chưa có website nào.",
    );
    fillChecklist(
      dbsBox,
      (data.available_databases || []).map((d) => ({ value: d.key, label: d.key })),
      user ? user.allowed_databases : [],
      "Chưa có database nào (hoặc engine chưa chạy).",
    );
    syncRoleScopeVisibility();
    notice("user-form-notice");
    dialog.showModal();
  }

  async function refreshUsers() {
    if (!session?.is_admin) return;
    const active = session;
    try {
      const res = await request("users", { active });
      if (session !== active) return;
      data = res;
      renderTable();
    } catch (err) {
      if (session === active) msg(err.message, true);
    }
  }

  async function toggleEnabled(u) {
    if (!session?.is_admin || busy) return;
    const active = session;
    busy = true;
    try {
      const res = await request("users/" + encodeURIComponent(u.username) + "/update", {
        active,
        body: { enabled: !u.enabled },
      });
      if (session !== active) return;
      msg(res.message || "Đã cập nhật trạng thái tài khoản.");
      await refreshUsers();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function deleteUser(u) {
    if (!session?.is_admin || busy) return;
    if (!confirm(`Xoá tài khoản "${u.username}"? Mọi phiên đăng nhập đang mở sẽ bị đăng xuất ngay.`)) return;
    const active = session;
    busy = true;
    try {
      const res = await request("users/" + encodeURIComponent(u.username) + "/delete", {
        active,
        body: {},
      });
      if (session !== active) return;
      msg(res.message || "Đã xoá tài khoản.");
      await refreshUsers();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  roleSelect?.addEventListener("change", syncRoleScopeVisibility);
  byId("user-new-btn")?.addEventListener("click", () => openDialog(null));
  byId("users-refresh-btn")?.addEventListener("click", refreshUsers);

  form?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!session?.is_admin || busy) return;
    const active = session;
    const isAdmin = roleSelect.value === "admin";
    const submitBtn = byId("user-form-submit");
    busy = true;
    submitBtn.disabled = true;
    try {
      if (editingUsername) {
        const body = {
          display_name: byId("user-display-name").value.trim(),
          role: roleSelect.value,
          enabled: byId("user-enabled").checked,
          allowed_sites: isAdmin ? [] : checkedValues(sitesBox),
          allowed_databases: isAdmin ? [] : checkedValues(dbsBox),
        };
        if (pwInput.value) body.new_password = pwInput.value;
        const res = await request("users/" + encodeURIComponent(editingUsername) + "/update", { active, body });
        if (session !== active) return;
        dialog.close();
        msg(res.message || "Đã cập nhật quyền.");
      } else {
        const body = {
          username: byId("user-username").value.trim(),
          display_name: byId("user-display-name").value.trim(),
          password: pwInput.value,
          role: roleSelect.value,
          enabled: byId("user-enabled").checked,
          allowed_sites: isAdmin ? [] : checkedValues(sitesBox),
          allowed_databases: isAdmin ? [] : checkedValues(dbsBox),
        };
        const res = await request("users", { active, body });
        if (session !== active) return;
        dialog.close();
        msg(res.message || "Đã tạo tài khoản.");
      }
      await refreshUsers();
    } catch (err) {
      if (session === active) notice("user-form-notice", err.message, true);
    } finally {
      busy = false;
      submitBtn.disabled = false;
    }
  });

  async function resetUser2fa(u) {
    if (!session?.is_admin || busy) return;
    if (!confirm(`Gỡ xác thực 2 lớp (2FA) cho tài khoản "${u.username}"?`)) return;
    const active = session;
    busy = true;
    try {
      const res = await request("users/" + encodeURIComponent(u.username) + "/reset-2fa", {
        active,
        body: {},
      });
      if (session !== active) return;
      msg(res.message || "Đã gỡ 2FA.");
      await refreshUsers();
      await refreshAudit();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function refreshAudit() {
    const body = byId("audit-table-body");
    if (!body || !session?.is_admin) return;
    const active = session;
    const userFilter = (byId("audit-user-filter")?.value || "").trim();
    const qs = userFilter ? "?limit=100&user=" + encodeURIComponent(userFilter) : "?limit=100";
    try {
      const res = await request("audit" + qs, { active });
      if (session !== active) return;
      body.replaceChildren();
      const entries = Array.isArray(res.entries) ? res.entries : [];
      if (!entries.length) {
        const tr = document.createElement("tr");
        const td = el("td", "muted", "Chưa có nhật ký hoạt động nào.");
        td.colSpan = 7;
        tr.append(td);
        body.append(tr);
        return;
      }
      for (const e of entries) {
        const tr = document.createElement("tr");
        const d = new Date(e.timestamp);
        tr.append(el("td", "mono muted", Number.isNaN(d.getTime()) ? "—" : fmtTime.format(d)));
        tr.append(el("td", "mono", e.username));
        tr.append(el("td", "mono", e.action));
        tr.append(el("td", "mono muted", e.target));
        tr.append(el("td", "mono muted", e.ip));
        const stTd = document.createElement("td");
        const st = el("span", "state", e.ok ? "OK" : "Lỗi");
        st.dataset.tone = e.ok ? "good" : "bad";
        stTd.append(st);
        tr.append(stTd);
        tr.append(el("td", "muted", e.detail || "—"));
        body.append(tr);
      }
    } catch (err) {
      if (session === active) msg(err.message, true);
    }
  }

  byId("audit-refresh-btn")?.addEventListener("click", refreshAudit);
  byId("audit-user-filter")?.addEventListener("input", refreshAudit);

  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "users" && session?.is_admin) {
      refreshUsers();
      refreshAudit();
    }
  });

  document.addEventListener("rustpanel-session-changed", () => {
    data = { super_admin: "", users: [], available_sites: [], available_databases: [] };
    if (dialog?.open) dialog.close();
    msg();
  });
})();
