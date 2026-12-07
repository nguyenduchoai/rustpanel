"use strict";
(() => {
  const stripEl = byId("docker-status-strip");
  const tbody = byId("docker-table-body");
  const emptyEl = byId("docker-empty");
  const logsDialog = byId("docker-logs-dialog");
  const logsOutput = byId("docker-logs-output");
  const logsTitle = byId("docker-logs-title");
  const stackDialog = byId("docker-stack-dialog");
  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("docker-notice", text, bad);

  function renderStrip(status) {
    stripEl.replaceChildren();
    const chip = document.createElement("div");
    chip.className = "status-chip";
    const strong = document.createElement("strong");
    strong.textContent = "Docker Engine";
    const state = document.createElement("span");
    state.className = "state";
    state.dataset.tone = status.available ? "good" : "neutral";
    state.textContent = status.available ? "Sẵn sàng" : "Chưa bật / chưa cài";
    chip.append(strong, state);
    if (status.engine_version) {
      const ver = document.createElement("span");
      ver.className = "muted";
      ver.textContent = "v" + status.engine_version;
      chip.append(ver);
    }
    stripEl.append(chip);

    if (Array.isArray(status.images)) {
      const imgChip = document.createElement("div");
      imgChip.className = "status-chip";
      const lbl = document.createElement("strong");
      lbl.textContent = "Images";
      const cnt = document.createElement("span");
      cnt.className = "muted";
      cnt.textContent = String(status.images.length);
      imgChip.append(lbl, cnt);
      stripEl.append(imgChip);
    }
  }

  function renderContainers(containers) {
    tbody.replaceChildren();
    for (const c of containers || []) {
      const tr = document.createElement("tr");

      const nameTd = document.createElement("td");
      const nm = document.createElement("strong");
      nm.textContent = c.name || c.id;
      nameTd.append(nm);
      if (c.compose_project) {
        const proj = document.createElement("div");
        proj.className = "mono muted";
        proj.textContent = "stack: " + c.compose_project;
        nameTd.append(proj);
      }

      const imgTd = document.createElement("td");
      imgTd.className = "mono";
      imgTd.textContent = c.image;

      const stTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "state";
      badge.dataset.tone = c.state === "running" ? "good" : "neutral";
      badge.textContent = c.status || c.state;
      stTd.append(badge);

      const portTd = document.createElement("td");
      portTd.className = "mono";
      portTd.textContent = c.ports || "—";

      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "heading-actions";
      const ops = c.state === "running"
        ? [["restart", "Khởi động lại"], ["stop", "Dừng"]]
        : [["start", "Khởi chạy"]];
      for (const [act, label] of ops) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = act === "stop" ? "button danger btn-sm" : "button secondary btn-sm";
        b.textContent = label;
        b.disabled = busy;
        b.addEventListener("click", () => controlContainer(c.id, c.name, act));
        wrap.append(b);
      }
      const logBtn = document.createElement("button");
      logBtn.type = "button";
      logBtn.className = "button secondary btn-sm";
      logBtn.textContent = "Nhật ký";
      logBtn.disabled = busy;
      logBtn.addEventListener("click", () => viewLogs(c.id, c.name));
      wrap.append(logBtn);
      actTd.append(wrap);

      tr.append(nameTd, imgTd, stTd, portTd, actTd);
      tbody.append(tr);
    }
    emptyEl.hidden = (containers || []).length > 0;
  }

  async function refreshDocker() {
    if (!session) return;
    const active = session;
    byId("docker-refresh-btn").disabled = true;
    try {
      const data = await request("docker", { active });
      if (session !== active) return;
      renderStrip(data);
      renderContainers(data.containers);
      const list = data.containers || [];
      const runningCount = list.filter((c) => c.state === "running").length;
      document.dispatchEvent(new CustomEvent("rustpanel-module-summary", {
        detail: {
          module: "docker",
          value: data.available ? runningCount + "/" + list.length : "Tắt",
          meta: data.available ? "Container chạy / tổng" : "Docker chưa bật",
        },
      }));
      msg(data.error || "", Boolean(data.error));
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("docker-refresh-btn").disabled = false;
    }
  }

  async function controlContainer(id, name, action) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg(`Đang thực hiện '${action}' trên container ${name || id}…`);
    try {
      const res = await request(`docker/containers/${encodeURIComponent(id)}/${action}`, { active, body: {} });
      if (session !== active) return;
      msg(res.message || "Đã thực hiện thao tác Docker.");
      await refreshDocker();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  async function viewLogs(id, name) {
    if (!session || busy) return;
    const active = session;
    logsTitle.textContent = "Nhật ký · " + (name || id);
    logsOutput.textContent = "Đang tải nhật ký…";
    logsDialog.showModal();
    try {
      const res = await request(`docker/containers/${encodeURIComponent(id)}/logs?tail=200`, { active });
      if (session !== active) return;
      logsOutput.textContent = res.logs || "(Không có nhật ký)";
    } catch (e) {
      if (session === active) logsOutput.textContent = "Lỗi: " + e.message;
    }
  }

  byId("docker-stack-open").addEventListener("click", () => {
    notice("docker-stack-notice");
    byId("docker-stack-form").reset();
    stackDialog.showModal();
    byId("docker-stack-name").focus();
  });

  byId("docker-stack-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    busy = true;
    byId("docker-stack-submit").disabled = true;
    notice("docker-stack-notice", "Đang kiểm tra bảo mật và triển khai Compose stack…");
    try {
      const res = await request("docker/stacks", {
        active,
        body: {
          stack_name: byId("docker-stack-name").value.trim(),
          compose_yaml: byId("docker-stack-yaml").value,
        },
      });
      if (session !== active) return;
      stackDialog.close();
      msg(res.message || "Đã triển khai Docker stack.");
      await refreshDocker();
    } catch (err) {
      if (session === active) notice("docker-stack-notice", err.message, true);
    } finally {
      busy = false;
      byId("docker-stack-submit").disabled = false;
    }
  });

  byId("docker-refresh-btn").addEventListener("click", refreshDocker);
  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!initialLoaded) {
      initialLoaded = true;
      refreshDocker();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    stripEl.replaceChildren();
    tbody.replaceChildren();
    msg();
  });
})();
