"use strict";
(() => {
  const stripEl = byId("apps-status-strip");
  const catsEl = byId("apps-categories");
  const gridEl = byId("apps-grid");
  const credsBox = byId("apps-creds-box");
  const credsText = byId("apps-creds-text");
  const dialog = byId("app-install-dialog");

  let catalog = [];
  let installedStacks = [];
  let activeCategory = "all";
  let selectedApp = null;
  let loaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("apps-notice", text, bad);

  function formatCreds(creds, hint) {
    const lines = [];
    if (creds && typeof creds === "object") {
      for (const [k, v] of Object.entries(creds)) lines.push(`${k}: ${v}`);
    }
    if (hint) lines.push("\nGợi ý gắn tên miền: " + hint);
    return lines.join("\n");
  }

  function renderCategories() {
    if (!catsEl) return;
    catsEl.replaceChildren();
    const cats = ["all", ...new Set(catalog.map((a) => a.category))];
    for (const cat of cats) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = cat === activeCategory ? "button primary btn-sm" : "button secondary btn-sm";
      btn.textContent = cat === "all" ? "Tất cả ứng dụng" : cat;
      btn.addEventListener("click", () => {
        activeCategory = cat;
        renderCategories();
        renderGrid();
      });
      catsEl.append(btn);
    }
  }

  function renderGrid() {
    if (!gridEl) return;
    gridEl.replaceChildren();
    const items = activeCategory === "all"
      ? catalog
      : catalog.filter((a) => a.category === activeCategory);
    const stackMap = new Map(installedStacks.map((s) => [s.name, s]));

    for (const app of items) {
      const card = document.createElement("article");
      card.className = "runtime-card";

      const head = document.createElement("div");
      head.className = "runtime-head";
      const title = document.createElement("strong");
      title.textContent = app.name;
      const badge = document.createElement("span");
      const existing = stackMap.get(app.default_stack);
      badge.className = "state";
      if (existing && existing.running_containers > 0) {
        badge.dataset.tone = "good";
        badge.textContent = `Đang chạy (${existing.running_containers})`;
      } else if (existing) {
        badge.dataset.tone = "busy";
        badge.textContent = "Đã cài (đang dừng)";
      } else {
        badge.dataset.tone = "neutral";
        badge.textContent = app.category;
      }
      head.append(title, badge);

      const desc = document.createElement("p");
      desc.className = "hint";
      desc.textContent = app.tagline;

      const meta = document.createElement("p");
      meta.className = "mono muted";
      meta.textContent = `127.0.0.1:${app.default_port} · stack: ${app.default_stack}`;

      const actions = document.createElement("div");
      actions.className = "heading-actions";
      const installBtn = document.createElement("button");
      installBtn.type = "button";
      installBtn.className = existing ? "button secondary btn-sm" : "button primary btn-sm";
      installBtn.textContent = existing ? "Cài bản mới / Cập nhật" : "Cài đặt 1-click";
      installBtn.disabled = busy;
      installBtn.addEventListener("click", () => openInstallDialog(app));
      actions.append(installBtn);

      card.append(head, desc, meta, actions);
      gridEl.append(card);
    }
  }

  function openInstallDialog(app) {
    selectedApp = app;
    byId("app-install-title").textContent = "Cài đặt " + app.name;
    byId("app-install-desc").textContent = app.tagline;
    byId("app-install-stack").value = app.default_stack;
    byId("app-install-port").value = String(app.default_port);
    byId("app-install-secret-wrap").hidden = !app.needs_secret;
    byId("app-install-secret-label").textContent = app.secret_label || "Mật khẩu / Khoá bí mật";
    byId("app-install-secret").value = "";
    byId("app-install-hint").textContent = app.access_hint || "";
    notice("app-install-notice");
    dialog.showModal();
  }

  async function refreshApps() {
    if (!session) return;
    const active = session;
    byId("apps-refresh-btn").disabled = true;
    try {
      const data = await request("apps", { active });
      if (session !== active) return;
      catalog = Array.isArray(data.catalog) ? data.catalog : [];
      installedStacks = Array.isArray(data.installed_stacks) ? data.installed_stacks : [];
      if (stripEl) {
        stripEl.replaceChildren();
        const chip = document.createElement("div");
        chip.className = "status-chip";
        const lbl = document.createElement("strong");
        lbl.textContent = "Trạng thái App Store";
        const st = document.createElement("span");
        st.className = "state";
        st.dataset.tone = data.docker_available ? "good" : "bad";
        st.textContent = data.docker_available
          ? `Docker sẵn sàng · ${installedStacks.length} Stack`
          : "Cần cài Docker ở mục Runtime & Dịch vụ";
        chip.append(lbl, st);
        stripEl.append(chip);
      }
      renderCategories();
      renderGrid();
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("apps-refresh-btn").disabled = false;
    }
  }

  byId("app-install-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || !selectedApp || busy) return;
    const active = session;
    busy = true;
    const submitBtn = byId("app-install-submit");
    submitBtn.disabled = true;
    notice("app-install-notice", "Đang tải image Docker và khởi chạy ứng dụng (có thể mất 15–90 giây)…");
    try {
      const body = {
        app_id: selectedApp.id,
        stack_name: byId("app-install-stack").value.trim(),
        port: Number(byId("app-install-port").value),
      };
      const secret = byId("app-install-secret").value.trim();
      if (selectedApp.needs_secret && secret) body.secret = secret;
      const res = await request("apps/install", { active, body });
      if (session !== active) return;
      dialog.close();
      msg(res.message || ("Đã cài đặt " + selectedApp.name + " thành công."));
      if (credsBox && credsText) {
        credsText.textContent = formatCreds(res.credentials, res.access_hint);
        credsBox.hidden = false;
      }
      await refreshApps();
    } catch (err) {
      if (session === active) notice("app-install-notice", err.message, true);
    } finally {
      busy = false;
      submitBtn.disabled = false;
    }
  });

  byId("apps-refresh-btn")?.addEventListener("click", refreshApps);

  window.rustpanelOpenAppInstall = async (appId) => {
    if (typeof window.rustpanelShowView === "function") window.rustpanelShowView("apps");
    if (!catalog.length) await refreshApps();
    const found = catalog.find((a) => a.id === appId);
    if (found) openInstallDialog(found);
  };

  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "apps" && session) {
      loaded = true;
      refreshApps();
    }
  });

  document.addEventListener("rustpanel-session-changed", () => {
    loaded = false;
    catalog = [];
    installedStacks = [];
    if (credsBox) credsBox.hidden = true;
    if (dialog?.open) dialog.close();
  });
})();
