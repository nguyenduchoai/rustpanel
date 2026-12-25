"use strict";
(() => {
  const enginesEl = byId("db-engines");
  const tbody = byId("db-table-body");
  const emptyEl = byId("db-empty");
  const credsBox = byId("db-credentials-box");
  const credsText = byId("db-credentials-text");
  const createDialog = byId("db-create-dialog");
  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("db-notice", text, bad);

  function formatBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return "0 KB";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function showCredentials(text) {
    credsText.textContent = text;
    credsBox.hidden = !text;
  }

  function engineLabel(engine, long = false) {
    if (engine === "postgres") return "PostgreSQL";
    if (engine === "mongodb") return "MongoDB";
    return long ? "MariaDB / MySQL" : "MariaDB";
  }

  function renderEngines(engines) {
    enginesEl.replaceChildren();
    for (const e of engines || []) {
      const chip = document.createElement("div");
      chip.className = "status-chip";
      const label = document.createElement("strong");
      label.textContent = engineLabel(e.engine, true);
      const state = document.createElement("span");
      state.className = "state";
      state.dataset.tone = e.running ? "good" : e.installed ? "bad" : "neutral";
      state.textContent = e.running ? "Đang chạy" : e.installed ? "Đã dừng" : "Chưa cài";
      chip.append(label, state);
      if (e.version) {
        const ver = document.createElement("span");
        ver.className = "muted";
        ver.textContent = e.version.split(" ").slice(0, 3).join(" ");
        chip.append(ver);
      }
      if (!e.installed && session?.is_admin) {
        const instBtn = document.createElement("button");
        instBtn.type = "button";
        instBtn.className = "button primary btn-sm";
        instBtn.textContent = "Cài đặt";
        instBtn.disabled = busy;
        instBtn.addEventListener("click", () => installDbEngine(e.engine, instBtn));
        chip.append(instBtn);
      }
      enginesEl.append(chip);
    }
  }

  async function installDbEngine(engine, btn) {
    if (!session || busy) return;
    const runtimeLabel = engine === "postgres" ? "postgresql" : engine;
    const active = session;
    busy = true;
    btn.disabled = true;
    msg("Đang cài đặt " + engineLabel(engine, true) + " trên VPS (có thể mất vài phút)…");
    try {
      const res = await request("runtimes/install", { active, body: { runtime_label: runtimeLabel } });
      if (session !== active) return;
      msg(res.message || "Đã cài đặt " + engineLabel(engine, true) + ".");
      await refreshDatabases();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
      btn.disabled = false;
    }
  }

  function renderDatabases(databases) {
    tbody.replaceChildren();
    for (const db of databases || []) {
      const tr = document.createElement("tr");
      const engTd = document.createElement("td");
      engTd.textContent = engineLabel(db.engine, false);
      const nameTd = document.createElement("td");
      nameTd.className = "mono";
      nameTd.textContent = db.name;
      const sizeTd = document.createElement("td");
      sizeTd.textContent = formatBytes(db.size_bytes);
      const ownerTd = document.createElement("td");
      ownerTd.className = "mono";
      ownerTd.textContent = db.owner || "—";
      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "heading-actions";

      if ((db.engine === "mariadb" || db.engine === "postgres") && session?.can_write) {
        const dumpBtn = document.createElement("button");
        dumpBtn.type = "button";
        dumpBtn.className = "button secondary btn-sm";
        dumpBtn.textContent = "Tải SQL";
        dumpBtn.disabled = busy;
        dumpBtn.addEventListener("click", () => {
          const url = "/panel/api/databases/" + encodeURIComponent(db.engine) + "/" + encodeURIComponent(db.name) + "/dump";
          const a = document.createElement("a");
          a.href = url;
          a.download = db.name + ".sql";
          document.body.append(a);
          a.click();
          a.remove();
        });
        const impBtn = document.createElement("button");
        impBtn.type = "button";
        impBtn.className = "button secondary btn-sm";
        impBtn.textContent = "Nhập SQL";
        impBtn.disabled = busy;
        impBtn.addEventListener("click", () => startImportSql(db));
        wrap.append(dumpBtn, impBtn);
      }

      if (session?.is_admin) {
        const pwBtn = document.createElement("button");
        pwBtn.type = "button";
        pwBtn.className = "button secondary btn-sm";
        pwBtn.textContent = "Đổi mật khẩu";
        pwBtn.disabled = busy;
        pwBtn.addEventListener("click", () => handleResetPassword(db));

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "button danger btn-sm";
        delBtn.textContent = "Xoá";
        delBtn.disabled = busy;
        delBtn.addEventListener("click", () => handleDelete(db));

        wrap.append(pwBtn, delBtn);
      }
      actTd.append(wrap);
      tr.append(engTd, nameTd, sizeTd, ownerTd, actTd);
      tbody.append(tr);
    }
    emptyEl.hidden = (databases || []).length > 0;
  }

  async function refreshDatabases() {
    if (!session) return;
    const active = session;
    const createBtn = byId("db-create-btn");
    if (createBtn) createBtn.hidden = !session.is_admin;
    const adminerBtn = byId("db-open-adminer");
    if (adminerBtn) adminerBtn.hidden = !session.is_admin;
    byId("db-refresh-btn").disabled = true;
    try {
      const data = await request("databases", { active });
      if (session !== active) return;
      renderEngines(data.engines);
      renderDatabases(data.databases);
      const engines = data.engines || [];
      const runningEngines = engines.filter((e) => e.running).length;
      document.dispatchEvent(new CustomEvent("rustpanel-module-summary", {
        detail: {
          module: "db",
          value: String((data.databases || []).length),
          meta: runningEngines + "/" + engines.length + " engine đang chạy",
        },
      }));
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("db-refresh-btn").disabled = false;
    }
  }

  async function handleResetPassword(db) {
    if (!session || busy) return;
    const defaultUser = db.owner || db.name;
    const username = window.prompt("Nhập tên user DB cần đặt lại mật khẩu:", defaultUser);
    if (!username) return;
    const active = session;
    busy = true;
    msg("Đang đặt lại mật khẩu cho " + username + "…");
    try {
      const res = await request("databases/password", {
        active,
        body: { engine: db.engine, username: username.trim(), password: null, db_name: db.name },
      });
      if (session !== active) return;
      msg(res.message || "Đã cập nhật mật khẩu.");
      showCredentials(`Engine: ${res.engine} | User: ${res.username} | Password: ${res.password}`);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
      refreshDatabases();
    }
  }

  async function handleDelete(db) {
    if (!session || busy) return;
    if (!window.confirm(`Xoá vĩnh viễn database '${db.name}' (${db.engine})?`)) return;
    const active = session;
    busy = true;
    msg("Đang xoá database " + db.name + "…");
    try {
      const res = await request("databases/delete", {
        active,
        body: { engine: db.engine, db_name: db.name, drop_user: db.owner || null },
      });
      if (session !== active) return;
      msg(res.message || "Đã xoá database.");
      await refreshDatabases();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("db-create-open").addEventListener("click", () => {
    notice("db-create-notice");
    byId("db-create-form").reset();
    createDialog.showModal();
    byId("db-name-input").focus();
  });

  byId("db-create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    busy = true;
    byId("db-create-submit").disabled = true;
    notice("db-create-notice", "Đang tạo database…");
    try {
      const res = await request("databases", {
        active,
        body: {
          engine: byId("db-engine-select").value,
          db_name: byId("db-name-input").value.trim(),
          username: byId("db-user-input").value.trim(),
          password: byId("db-pass-input").value.trim() || null,
        },
      });
      if (session !== active) return;
      createDialog.close();
      msg(res.message || "Đã tạo database.");
      showCredentials(`Engine: ${res.engine} | DB: ${res.db_name} | User: ${res.username} | Password: ${res.password}`);
      await refreshDatabases();
    } catch (err) {
      if (session === active) notice("db-create-notice", err.message, true);
    } finally {
      busy = false;
      byId("db-create-submit").disabled = false;
    }
  });

  const importInput = byId("db-import-input");
  let importTarget = null;

  function startImportSql(db) {
    if (!session || busy || !importInput) return;
    importTarget = db;
    importInput.value = "";
    importInput.click();
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || "");
        const comma = res.indexOf(",");
        resolve(comma >= 0 ? res.slice(comma + 1) : res);
      };
      reader.onerror = () => reject(new Error("Không đọc được tệp " + file.name));
      reader.readAsDataURL(file);
    });
  }

  importInput?.addEventListener("change", async () => {
    const file = importInput.files?.[0];
    const target = importTarget;
    importTarget = null;
    if (!file || !target || !session || busy) return;
    if (file.size > 24 * 1024 * 1024) {
      msg("Tệp SQL vượt quá giới hạn 24 MiB.", true);
      return;
    }
    if (!window.confirm(`Nhập tệp '${file.name}' vào database '${target.name}' (${target.engine})? Dữ liệu hiện có có thể bị ghi đè.`)) {
      return;
    }
    const active = session;
    busy = true;
    msg(`Đang nhập ${file.name} vào ${target.name}…`);
    try {
      const content_base64 = await fileToBase64(file);
      const res = await request("databases/import", {
        active,
        body: {
          engine: target.engine,
          db_name: target.name,
          content_base64,
          gzipped: file.name.toLowerCase().endsWith(".gz"),
        },
      });
      if (session !== active) return;
      msg(res.message || "Đã nhập tệp SQL thành công.");
      await refreshDatabases();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

  byId("db-open-adminer")?.addEventListener("click", () => {
    if (typeof window.rustpanelOpenAppInstall === "function") {
      window.rustpanelOpenAppInstall("adminer");
    } else if (typeof window.rustpanelShowView === "function") {
      window.rustpanelShowView("apps");
    }
  });

  byId("db-refresh-btn").addEventListener("click", refreshDatabases);

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!initialLoaded) {
      initialLoaded = true;
      refreshDatabases();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    enginesEl.replaceChildren();
    tbody.replaceChildren();
    showCredentials("");
    msg();
  });
})();
