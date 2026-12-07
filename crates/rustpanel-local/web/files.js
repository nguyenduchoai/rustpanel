"use strict";
(() => {
  const siteSelect = byId("files-site-select");
  const listEl = byId("files-list");
  const emptyEl = byId("files-empty");
  const breadcrumbsEl = byId("files-breadcrumbs");
  const pathInput = byId("files-path-input");
  const modeSelect = byId("files-mode-select");
  const contentInput = byId("files-content-input");
  const restartCheck = byId("files-restart-check");
  const saveBtn = byId("files-save-btn");
  const deleteBtn = byId("files-delete-btn");

  let currentDir = "";
  let loadedSite = "";
  let busy = false;
  let existingFile = false;

  const msg = (text = "", bad = false) => notice("files-notice", text, bad);

  function formatBytes(n) {
    if (!Number.isFinite(n)) return "—";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function renderBreadcrumbs() {
    breadcrumbsEl.replaceChildren();
    const rootBtn = document.createElement("button");
    rootBtn.type = "button";
    rootBtn.className = "button secondary btn-sm";
    rootBtn.textContent = "/";
    rootBtn.addEventListener("click", () => loadDir(""));
    breadcrumbsEl.append(rootBtn);
    if (!currentDir) return;
    const parts = currentDir.split("/");
    let accum = "";
    for (const part of parts) {
      accum = accum ? accum + "/" + part : part;
      const target = accum;
      const sep = document.createElement("span");
      sep.textContent = "/";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "button secondary btn-sm";
      btn.textContent = part;
      btn.addEventListener("click", () => loadDir(target));
      breadcrumbsEl.append(sep, btn);
    }
  }

  function syncSiteOptions() {
    const names = Array.from(sites.keys()).sort();
    const prev = siteSelect.value;
    if (siteSelect.options.length === names.length && names.every((n, i) => siteSelect.options[i].value === n)) {
      return;
    }
    siteSelect.replaceChildren(...names.map((n) => new Option(n, n)));
    if (names.includes(prev)) siteSelect.value = prev;
    if (!siteSelect.value && names.length) siteSelect.value = names[0];
  }

  function resetEditor(clearPath = true) {
    if (clearPath) pathInput.value = currentDir ? currentDir + "/new.txt" : "";
    contentInput.value = "";
    modeSelect.value = "0644";
    restartCheck.checked = false;
    existingFile = false;
    deleteBtn.disabled = true;
  }

  function setBusy(next) {
    busy = next;
    saveBtn.disabled = next;
    deleteBtn.disabled = next || !existingFile;
    byId("files-refresh-btn").disabled = next;
    byId("files-new-btn").disabled = next;
  }

  async function loadDir(dir) {
    if (!session || !siteSelect.value) {
      listEl.replaceChildren();
      emptyEl.hidden = false;
      emptyEl.textContent = "Chưa có website để duyệt tệp.";
      return;
    }
    const active = session;
    const site = siteSelect.value;
    currentDir = dir;
    loadedSite = site;
    renderBreadcrumbs();
    setBusy(true);
    msg();
    try {
      const url = "sites/" + encodeURIComponent(site) + "/files?dir=" + encodeURIComponent(dir);
      const data = await request(url, { active });
      if (session !== active || siteSelect.value !== site) return;
      const entries = Array.isArray(data.entries) ? data.entries : [];
      listEl.replaceChildren();
      if (dir) {
        const parent = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "";
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "file-item-btn";
        const label = document.createElement("span");
        label.textContent = "↩ .. (Thư mục cha)";
        btn.append(label);
        btn.addEventListener("click", () => loadDir(parent));
        li.append(btn);
        listEl.append(li);
      }
      for (const item of entries) {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "file-item-btn";
        if (!item.is_dir && pathInput.value === item.rel_path) btn.classList.add("active");
        const nameSpan = document.createElement("span");
        nameSpan.textContent = (item.is_dir ? "📁 " : "📄 ") + item.name;
        const metaSpan = document.createElement("span");
        metaSpan.className = "file-item-meta";
        metaSpan.textContent = item.is_dir ? item.mode : formatBytes(item.size) + " · " + item.mode;
        btn.append(nameSpan, metaSpan);
        btn.addEventListener("click", () => {
          if (item.is_dir) loadDir(item.rel_path);
          else openFile(item.rel_path, item.mode);
        });
        li.append(btn);
        listEl.append(li);
      }
      emptyEl.hidden = entries.length > 0 || Boolean(dir);
      if (emptyEl.hidden === false) emptyEl.textContent = "Thư mục này đang trống.";
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  async function openFile(relPath, modeHint) {
    if (!session || !siteSelect.value || busy) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang đọc tệp " + relPath + "…");
    try {
      const url = "sites/" + encodeURIComponent(site) + "/file?path=" + encodeURIComponent(relPath);
      const data = await request(url, { active });
      if (session !== active || siteSelect.value !== site) return;
      pathInput.value = data.rel_path || relPath;
      contentInput.value = typeof data.content === "string" ? data.content : "";
      if (modeHint && ["0644", "0640", "0600", "0755"].includes(modeHint)) modeSelect.value = modeHint;
      existingFile = true;
      msg();
      for (const b of listEl.querySelectorAll(".file-item-btn")) {
        b.classList.toggle("active", b.firstChild?.textContent === "📄 " + relPath.split("/").pop());
      }
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  byId("files-editor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || !siteSelect.value || busy) return;
    const active = session;
    const site = siteSelect.value;
    const rel_path = pathInput.value.trim();
    if (!rel_path) return;
    setBusy(true);
    msg("Đang lưu tệp " + rel_path + "…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/file", {
        active,
        body: {
          rel_path,
          content: contentInput.value,
          permissions: modeSelect.value,
          restart_service: restartCheck.checked,
        },
      });
      if (session !== active) return;
      existingFile = true;
      if (res.permissions) modeSelect.value = res.permissions;
      msg(res.message || "Đã lưu tệp.");
      await loadDir(currentDir);
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  });

  deleteBtn.addEventListener("click", async () => {
    if (!session || !siteSelect.value || busy || !existingFile) return;
    const rel_path = pathInput.value.trim();
    if (!rel_path || !window.confirm("Xoá tệp '" + rel_path + "'?")) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang xoá tệp…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/file/delete", {
        active,
        body: { rel_path },
      });
      if (session !== active) return;
      resetEditor(false);
      pathInput.value = "";
      msg(res.message || "Đã xoá tệp.");
      await loadDir(currentDir);
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  });

  siteSelect.addEventListener("change", () => {
    resetEditor(false);
    pathInput.value = "";
    loadDir("");
  });
  byId("files-refresh-btn").addEventListener("click", () => loadDir(currentDir));
  byId("files-new-btn").addEventListener("click", () => {
    resetEditor(true);
    pathInput.focus();
  });

  document.addEventListener("rustpanel-overview-loaded", () => {
    syncSiteOptions();
    if (siteSelect.value && siteSelect.value !== loadedSite) loadDir("");
  });
  document.addEventListener("rustpanel-open-files", (ev) => {
    const target = ev.detail?.site;
    syncSiteOptions();
    if (target && Array.from(siteSelect.options).some((o) => o.value === target)) {
      siteSelect.value = target;
      resetEditor(false);
      pathInput.value = "";
      loadDir("");
    }
    if (typeof window.rustpanelShowView === "function") {
      window.rustpanelShowView("files");
    } else {
      byId("files").scrollIntoView({ behavior: "smooth" });
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    loadedSite = "";
    currentDir = "";
    listEl.replaceChildren();
    breadcrumbsEl.replaceChildren();
    resetEditor(false);
    pathInput.value = "";
    msg();
  });
})();
