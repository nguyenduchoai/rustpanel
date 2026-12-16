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
  const uploadInput = byId("files-upload-input");
  const uploadBtn = byId("files-upload-btn");
  const mkdirBtn = byId("files-mkdir-btn");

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
    if (uploadBtn) uploadBtn.disabled = next || !siteSelect.value;
    if (mkdirBtn) mkdirBtn.disabled = next || !siteSelect.value;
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

  async function extractZip(relPath) {
    if (!session || !siteSelect.value || busy) return;
    const active = session;
    const site = siteSelect.value;
    const dest = currentDir || "";
    setBusy(true);
    msg("Đang giải nén " + relPath + "…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/files/extract", {
        active,
        body: { rel_path: relPath, dest_dir: dest },
      });
      if (session !== active) return;
      msg(res.message || "Đã giải nén tệp ZIP.");
      await loadDir(currentDir);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  async function renameEntry(item) {
    if (!session || !siteSelect.value || busy) return;
    const nextPath = window.prompt("Nhập đường dẫn / tên mới cho '" + item.rel_path + "':", item.rel_path);
    if (!nextPath || nextPath.trim() === item.rel_path) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang đổi tên…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/files/rename", {
        active,
        body: { from_path: item.rel_path, to_path: nextPath.trim() },
      });
      if (session !== active) return;
      msg(res.message || "Đã đổi tên.");
      await loadDir(currentDir);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  async function compressEntry(item) {
    if (!session || !siteSelect.value || busy) return;
    const base = item.name.replace(/\.zip$/i, "");
    const defaultArchive = currentDir ? `${currentDir}/${base}.zip` : `${base}.zip`;
    const archivePath = window.prompt("Nhập tên tệp .zip đầu ra:", defaultArchive);
    if (!archivePath || !archivePath.trim()) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang nén " + item.rel_path + "…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/files/compress", {
        active,
        body: { source_paths: [item.rel_path], archive_path: archivePath.trim() },
      });
      if (session !== active) return;
      msg(res.message || "Đã nén tệp ZIP.");
      await loadDir(currentDir);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  async function copyEntry(item) {
    if (!session || !siteSelect.value || busy) return;
    const suggested = item.rel_path + ".copy";
    const dest = window.prompt("Sao chép '" + item.rel_path + "' tới đường dẫn mới:", suggested);
    if (!dest || dest.trim() === item.rel_path) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang sao chép…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/files/copy", {
        active,
        body: { from_path: item.rel_path, to_path: dest.trim() },
      });
      if (session !== active) return;
      msg(res.message || "Đã sao chép.");
      await loadDir(currentDir);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  async function searchSiteFiles(query) {
    if (!session || !siteSelect.value || busy) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang tìm '" + query + "'…");
    try {
      const data = await request(
        "sites/" + encodeURIComponent(site) + "/files/search?q=" + encodeURIComponent(query),
        { active },
      );
      if (session !== active || siteSelect.value !== site) return;
      const entries = Array.isArray(data.entries) ? data.entries : [];
      renderEntryList(entries, false, true);
      const clearBtn = byId("files-search-clear");
      if (clearBtn) clearBtn.hidden = false;
      msg(`Tìm thấy ${entries.length} kết quả cho "${query}".`);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  }

  function renderEntryList(entries, showParent, showRelPath) {
    listEl.replaceChildren();
    if (showParent && currentDir) {
      const parent = currentDir.includes("/") ? currentDir.slice(0, currentDir.lastIndexOf("/")) : "";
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
      li.className = "file-row-wrap";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "file-item-btn";
      if (!item.is_dir && pathInput.value === item.rel_path) btn.classList.add("active");
      const nameSpan = document.createElement("span");
      nameSpan.textContent = (item.is_dir ? "📁 " : "📄 ") + (showRelPath ? item.rel_path : item.name);
      const metaSpan = document.createElement("span");
      metaSpan.className = "file-item-meta";
      metaSpan.textContent = item.is_dir ? item.mode : formatBytes(item.size) + " · " + item.mode;
      btn.append(nameSpan, metaSpan);
      btn.addEventListener("click", () => {
        if (item.is_dir) loadDir(item.rel_path);
        else openFile(item.rel_path, item.mode);
      });

      const acts = document.createElement("div");
      acts.className = "file-item-actions";
      if (!item.is_dir && item.name.toLowerCase().endsWith(".zip")) {
        const uz = document.createElement("button");
        uz.type = "button";
        uz.className = "button primary btn-sm";
        uz.textContent = "Giải nén";
        uz.addEventListener("click", () => extractZip(item.rel_path));
        acts.append(uz);
      } else {
        const zp = document.createElement("button");
        zp.type = "button";
        zp.className = "button secondary btn-sm";
        zp.textContent = "Nén ZIP";
        zp.addEventListener("click", () => compressEntry(item));
        acts.append(zp);
      }
      if (!item.is_dir) {
        const dl = document.createElement("button");
        dl.type = "button";
        dl.className = "button secondary btn-sm";
        dl.textContent = "Tải";
        dl.title = "Tải tệp xuống";
        dl.addEventListener("click", () => downloadEntry(item));
        acts.append(dl);
      }
      const cp = document.createElement("button");
      cp.type = "button";
      cp.className = "button secondary btn-sm";
      cp.textContent = "Chép";
      cp.addEventListener("click", () => copyEntry(item));
      const rn = document.createElement("button");
      rn.type = "button";
      rn.className = "button secondary btn-sm";
      rn.textContent = "Đổi tên";
      rn.addEventListener("click", () => renameEntry(item));
      acts.append(cp, rn);

      li.append(btn, acts);
      listEl.append(li);
    }
    emptyEl.hidden = entries.length > 0 || (showParent && Boolean(currentDir));
    if (!emptyEl.hidden) {
      emptyEl.textContent = showRelPath
        ? "Không tìm thấy tệp nào khớp từ khoá."
        : "Thư mục này đang trống. Bấm \"Upload tệp / ZIP\" để tải mã nguồn lên.";
    }
  }

  function downloadEntry(item) {
    if (!session || !siteSelect.value) return;
    const url = "/panel/api/sites/" + encodeURIComponent(siteSelect.value) + "/files/download?path=" + encodeURIComponent(item.rel_path);
    const a = document.createElement("a");
    a.href = url;
    a.download = item.name;
    document.body.append(a);
    a.click();
    a.remove();
  }

  async function loadDir(dir) {
    if (!session || !siteSelect.value) {
      listEl.replaceChildren();
      emptyEl.hidden = false;
      emptyEl.textContent = "Chưa có website để duyệt tệp.";
      setBusy(false);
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
      const clearBtn = byId("files-search-clear");
      if (clearBtn) clearBtn.hidden = true;
      renderEntryList(entries, true, false);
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

  uploadBtn?.addEventListener("click", () => {
    if (!siteSelect.value || busy) return;
    uploadInput.value = "";
    uploadInput.click();
  });

  uploadInput?.addEventListener("change", async () => {
    if (!session || !siteSelect.value || busy) return;
    const files = Array.from(uploadInput.files || []);
    if (!files.length) return;
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    let lastZip = "";
    try {
      for (const file of files) {
        if (file.size > 24 * 1024 * 1024) {
          throw new Error("Tệp '" + file.name + "' vượt quá 24 MiB.");
        }
        msg("Đang tải lên " + file.name + " (" + formatBytes(file.size) + ")…");
        const content_base64 = await fileToBase64(file);
        const rel_path = currentDir ? currentDir + "/" + file.name : file.name;
        await request("sites/" + encodeURIComponent(site) + "/files/upload", {
          active,
          body: { rel_path, content_base64, permissions: "0644" },
        });
        if (file.name.toLowerCase().endsWith(".zip")) lastZip = rel_path;
      }
      if (session !== active) return;
      msg("Đã tải lên " + files.length + " tệp thành công.");
      setBusy(false);
      await loadDir(currentDir);
      if (lastZip && window.confirm("Đã tải lên '" + lastZip + "'. Bạn có muốn giải nén ngay vào thư mục hiện tại không?")) {
        await extractZip(lastZip);
      }
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  });

  mkdirBtn?.addEventListener("click", async () => {
    if (!session || !siteSelect.value || busy) return;
    const name = window.prompt("Nhập tên thư mục mới (ví dụ: assets hoặc public/uploads):", "");
    if (!name || !name.trim()) return;
    const rel_path = currentDir ? currentDir + "/" + name.trim().replace(/^\/+/, "") : name.trim().replace(/^\/+/, "");
    const active = session;
    const site = siteSelect.value;
    setBusy(true);
    msg("Đang tạo thư mục " + rel_path + "…");
    try {
      const res = await request("sites/" + encodeURIComponent(site) + "/files/mkdir", {
        active,
        body: { rel_path },
      });
      if (session !== active) return;
      msg(res.message || "Đã tạo thư mục.");
      await loadDir(currentDir);
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      if (session === active) setBusy(false);
    }
  });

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
  byId("files-search-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const q = byId("files-search-input")?.value.trim();
    if (q) searchSiteFiles(q);
  });
  byId("files-search-clear")?.addEventListener("click", () => {
    if (byId("files-search-input")) byId("files-search-input").value = "";
    loadDir(currentDir);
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
