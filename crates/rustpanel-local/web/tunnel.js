"use strict";
(() => {
  const stripEl = byId("tunnel-status-strip");
  const publicBox = byId("tunnel-public-box");
  const publicLink = byId("tunnel-public-link");
  const publicHint = byId("tunnel-public-hint");
  const installBtn = byId("tunnel-install-btn");
  const stopBtn = byId("tunnel-stop-btn");
  const refreshBtn = byId("tunnel-refresh-btn");
  const presetEl = byId("tunnel-quick-preset");
  const targetInput = byId("tunnel-quick-target");
  const logsOutput = byId("tunnel-logs-output");

  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("tunnel-notice", text, bad);

  function addChip(label, tone, text) {
    const chip = document.createElement("div");
    chip.className = "status-chip";
    const strong = document.createElement("strong");
    strong.textContent = label;
    const st = document.createElement("span");
    st.className = "state";
    st.dataset.tone = tone;
    st.textContent = text;
    chip.append(strong, st);
    stripEl.append(chip);
  }

  function renderStatus(data) {
    if (!stripEl) return;
    stripEl.replaceChildren();

    addChip(
      "cloudflared",
      data.installed ? "good" : "neutral",
      data.installed ? (data.version || "Đã cài") : "Chưa cài",
    );
    addChip(
      "Dịch vụ Tunnel",
      data.service_active ? "good" : "neutral",
      data.service_active ? "Đang chạy (" + (data.mode || "active") + ")" : (data.service_state || "Đã dừng"),
    );
    if (data.has_token) {
      addChip("Token", "good", "Đã lưu (0600)");
    }
    if (Array.isArray(data.allowed_origins) && data.allowed_origins.length) {
      addChip("Panel Origin", "good", data.allowed_origins.join(", "));
    }

    if (installBtn) installBtn.hidden = Boolean(data.installed);
    if (stopBtn) stopBtn.hidden = !data.service_active;

    if (data.panel_hostname && !byId("tunnel-panel-host").value) {
      byId("tunnel-panel-host").value = data.panel_hostname;
    }

    if (data.service_active && data.public_url) {
      const isPanelTarget =
        data.mode === "token" ||
        (data.mode === "quick" && typeof data.quick_target_url === "string" && data.quick_target_url.startsWith("https://127.0.0.1"));
      const fullUrl = isPanelTarget ? data.public_url.replace(/\/$/, "") + "/panel" : data.public_url;
      publicLink.href = fullUrl;
      publicLink.textContent = fullUrl;
      publicHint.textContent = isPanelTarget
        ? "Đã tự động cho phép Origin này đăng nhập RustPanel từ bên ngoài."
        : "Đang trỏ về " + (data.quick_target_url || "127.0.0.1");
      publicBox.hidden = false;
    } else {
      publicBox.hidden = true;
    }
  }

  async function refreshTunnel() {
    if (!session) return;
    const active = session;
    if (refreshBtn) refreshBtn.disabled = true;
    try {
      const data = await request("tunnel", { active });
      if (session !== active) return;
      renderStatus(data);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active && refreshBtn) refreshBtn.disabled = false;
    }
  }

  installBtn?.addEventListener("click", async () => {
    if (!session || busy) return;
    const active = session;
    busy = true;
    installBtn.disabled = true;
    msg("Đang tải và cài đặt binary cloudflared chính thức từ Cloudflare…");
    try {
      const res = await request("tunnel/install", { active, body: {} });
      if (session !== active) return;
      renderStatus(res);
      msg(res.message || "Đã cài đặt cloudflared.");
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
      installBtn.disabled = false;
    }
  });

  presetEl?.addEventListener("change", () => {
    if (presetEl.value !== "custom") {
      targetInput.value = presetEl.value;
    } else {
      targetInput.focus();
      targetInput.select();
    }
  });

  byId("tunnel-quick-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    const btn = byId("tunnel-quick-submit");
    busy = true;
    btn.disabled = true;
    msg("Đang khởi chạy Quick Tunnel và chờ Cloudflare cấp tên miền công khai…");
    try {
      const res = await request("tunnel/quick", {
        active,
        body: { target_url: targetInput.value.trim() },
      });
      if (session !== active) return;
      renderStatus(res);
      msg(res.message || "Đã bật Quick Tunnel.");
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
      btn.disabled = false;
    }
  });

  byId("tunnel-token-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    const btn = byId("tunnel-token-submit");
    const tokenInput = byId("tunnel-token-input");
    busy = true;
    btn.disabled = true;
    msg("Đang lưu Token (quyền 0600) và khởi chạy Cloudflare Named Tunnel…");
    try {
      const res = await request("tunnel/token", {
        active,
        body: {
          token: tokenInput.value.trim(),
          panel_hostname: byId("tunnel-panel-host").value.trim() || null,
        },
      });
      if (session !== active) return;
      tokenInput.value = "";
      renderStatus(res);
      msg(res.message || "Đã bật Cloudflare Named Tunnel.");
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
      btn.disabled = false;
    }
  });

  stopBtn?.addEventListener("click", async () => {
    if (!session || busy) return;
    const active = session;
    busy = true;
    stopBtn.disabled = true;
    msg("Đang dừng Cloudflare Tunnel…");
    try {
      const res = await request("tunnel/stop", { active, body: {} });
      if (session !== active) return;
      renderStatus(res);
      msg(res.message || "Đã dừng Cloudflare Tunnel.");
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
      stopBtn.disabled = false;
    }
  });

  byId("tunnel-logs-btn")?.addEventListener("click", async () => {
    if (!session) return;
    const active = session;
    try {
      const res = await request("tunnel/logs?tail=120", { active });
      if (session !== active) return;
      logsOutput.textContent = res.logs || "(Chưa có nhật ký cloudflared)";
      logsOutput.hidden = false;
    } catch (err) {
      if (session === active) msg(err.message, true);
    }
  });

  refreshBtn?.addEventListener("click", refreshTunnel);

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!session?.is_admin) return;
    if (!initialLoaded) {
      initialLoaded = true;
      refreshTunnel();
    }
  });

  document.addEventListener("rustpanel-tunnel-refresh", () => {
    if (session) refreshTunnel();
  });

  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    if (stripEl) stripEl.replaceChildren();
    if (publicBox) publicBox.hidden = true;
    if (logsOutput) {
      logsOutput.textContent = "";
      logsOutput.hidden = true;
    }
    msg();
  });
})();
