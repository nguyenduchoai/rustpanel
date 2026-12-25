"use strict";
(() => {
  const gridEl = byId("runtimes-grid");
  const logsDialog = byId("service-logs-dialog");
  const logsTitle = byId("service-logs-title");
  const logsOutput = byId("service-logs-output");
  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("runtimes-notice", text, bad);

  async function controlService(unit, label, action) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    const isLogs = action.op === "logs";
    msg(isLogs ? "Đang đọc nhật ký " + label + "…" : "Đang gửi lệnh '" + action.op + "' cho " + label + "…");
    try {
      const res = await request("runtimes/service", {
        active,
        body: { unit, action },
      });
      if (session !== active) return;
      if (isLogs && logsDialog) {
        logsTitle.textContent = "Nhật ký dịch vụ · " + label + " (" + unit + ")";
        logsOutput.textContent = res.logs || "(Chưa có nhật ký systemd cho dịch vụ này)";
        logsDialog.showModal();
        msg();
      } else {
        msg(res.message || "Đã thực hiện thao tác trên " + label + ".");
        await refreshRuntimes();
      }
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  function renderRuntimes(items) {
    gridEl.replaceChildren();
    for (const item of items || []) {
      const card = document.createElement("div");
      card.className = "runtime-card";

      const head = document.createElement("div");
      head.className = "runtime-card-head";
      const title = document.createElement("strong");
      title.textContent = item.label;
      const badge = document.createElement("span");
      badge.className = "state";
      if (item.service_active === true) {
        badge.dataset.tone = "good";
        badge.textContent = "Đang chạy";
      } else if (item.service_active === false) {
        badge.dataset.tone = "bad";
        badge.textContent = "Đã dừng";
      } else if (item.installed) {
        badge.dataset.tone = "good";
        badge.textContent = "Đã cài";
      } else {
        badge.dataset.tone = "neutral";
        badge.textContent = "Chưa cài";
      }
      head.append(title, badge);

      const ver = document.createElement("div");
      ver.className = "runtime-version";
      ver.textContent = item.version || "Chưa phát hiện trên VPS";

      card.append(head, ver);
      const actions = document.createElement("div");
      actions.className = "heading-actions";
      if (item.installable && !item.installed) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "button primary btn-sm";
        btn.textContent = "Cài đặt 1-click";
        btn.disabled = busy;
        btn.addEventListener("click", () => installRuntime(item.id, item.label));
        actions.append(btn);
      } else if (item.installed && item.service_unit) {
        const unit = item.service_unit;
        const restartBtn = document.createElement("button");
        restartBtn.type = "button";
        restartBtn.className = "button secondary btn-sm";
        restartBtn.textContent = "Khởi động lại";
        restartBtn.disabled = busy;
        restartBtn.addEventListener("click", () => controlService(unit, item.label, { op: "restart" }));
        actions.append(restartBtn);

        if (unit === "nginx") {
          const reloadBtn = document.createElement("button");
          reloadBtn.type = "button";
          reloadBtn.className = "button secondary btn-sm";
          reloadBtn.textContent = "Reload";
          reloadBtn.disabled = busy;
          reloadBtn.addEventListener("click", () => controlService(unit, item.label, { op: "reload" }));
          actions.append(reloadBtn);
        }

        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = item.service_active ? "button danger btn-sm" : "button primary btn-sm";
        toggleBtn.textContent = item.service_active ? "Dừng" : "Khởi chạy";
        toggleBtn.disabled = busy;
        toggleBtn.addEventListener("click", () => {
          if (item.service_active && unit === "nginx" && !window.confirm("Dừng Nginx sẽ tạm ngắt toàn bộ website và truy cập Panel cho đến khi bật lại. Tiếp tục?")) {
            return;
          }
          controlService(unit, item.label, { op: item.service_active ? "stop" : "start" });
        });
        actions.append(toggleBtn);

        const logBtn = document.createElement("button");
        logBtn.type = "button";
        logBtn.className = "button secondary btn-sm";
        logBtn.textContent = "Log";
        logBtn.disabled = busy;
        logBtn.addEventListener("click", () => controlService(unit, item.label, { op: "logs", tail: 150 }));
        actions.append(logBtn);
      }
      if (actions.childNodes.length) card.append(actions);
      gridEl.append(card);
    }
  }

  async function refreshRuntimes() {
    if (!session) return;
    const active = session;
    byId("runtimes-refresh-btn").disabled = true;
    try {
      const items = await request("runtimes", { active });
      if (session !== active) return;
      renderRuntimes(items);
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("runtimes-refresh-btn").disabled = false;
    }
  }

  async function installRuntime(id, label) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg("Đang cài đặt " + label + " trên VPS (có thể mất vài phút)…");
    try {
      const res = await request("runtimes/install", {
        active,
        body: { runtime_label: id },
      });
      if (session !== active) return;
      msg(res.message || "Đã cài đặt " + label);
      await refreshRuntimes();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("runtimes-refresh-btn").addEventListener("click", refreshRuntimes);
  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!session?.is_admin) return;
    if (!initialLoaded) {
      initialLoaded = true;
      refreshRuntimes();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    gridEl.replaceChildren();
    msg();
  });
})();
