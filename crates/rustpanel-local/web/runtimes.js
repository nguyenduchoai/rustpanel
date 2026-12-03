"use strict";
(() => {
  const gridEl = byId("runtimes-grid");
  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("runtimes-notice", text, bad);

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
      if (item.installable && !item.installed) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "button secondary btn-sm";
        btn.textContent = "Cài đặt";
        btn.disabled = busy;
        btn.addEventListener("click", () => installRuntime(item.id, item.label));
        card.append(btn);
      }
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
