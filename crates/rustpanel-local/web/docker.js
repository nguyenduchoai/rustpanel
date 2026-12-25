"use strict";
(() => {
  const stripEl = byId("docker-status-strip");
  const tbody = byId("docker-table-body");
  const emptyEl = byId("docker-empty");
  const stacksBody = byId("docker-stacks-body");
  const stacksEmpty = byId("docker-stacks-empty");
  const imagesBody = byId("docker-images-body");
  const imagesEmpty = byId("docker-images-empty");
  const volumesBody = byId("docker-volumes-body");
  const volumesEmpty = byId("docker-volumes-empty");
  const networksBody = byId("docker-networks-body");
  const logsDialog = byId("docker-logs-dialog");
  const logsOutput = byId("docker-logs-output");
  const logsTitle = byId("docker-logs-title");
  const stackDialog = byId("docker-stack-dialog");

  let initialLoaded = false;
  let busy = false;
  let activeTab = "containers";
  let statsMap = new Map();

  const msg = (text = "", bad = false) => notice("docker-notice", text, bad);

  function setActiveTab(tab) {
    activeTab = tab;
    for (const btn of document.querySelectorAll("#docker-tabs [data-docker-tab]")) {
      const on = btn.dataset.dockerTab === tab;
      btn.className = on ? "button primary btn-sm" : "button secondary btn-sm";
    }
    for (const name of ["containers", "stacks", "images", "volumes"]) {
      const panel = byId("docker-panel-" + name);
      if (panel) panel.hidden = name !== tab;
    }
    if (session) {
      if (tab === "stacks") refreshStacks();
      else if (tab === "volumes") refreshVolumesAndNetworks();
    }
  }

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

      const statTd = document.createElement("td");
      statTd.className = "mono muted";
      const st = statsMap.get(c.id) || statsMap.get(c.name);
      statTd.textContent = st ? `${st.cpu_percent} · ${st.mem_usage}` : (c.state === "running" ? "…" : "—");

      const portTd = document.createElement("td");
      portTd.className = "mono";
      portTd.textContent = c.ports || "—";

      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "heading-actions";
      const ops = c.state === "running"
        ? [["restart", "Khởi động lại"], ["stop", "Dừng"]]
        : [["start", "Khởi chạy"], ["remove", "Xoá"]];
      for (const [act, label] of ops) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = (act === "stop" || act === "remove") ? "button danger btn-sm" : "button secondary btn-sm";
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

      tr.append(nameTd, imgTd, stTd, statTd, portTd, actTd);
      tbody.append(tr);
    }
    emptyEl.hidden = (containers || []).length > 0;
  }

  function renderImages(images) {
    if (!imagesBody) return;
    imagesBody.replaceChildren();
    const list = Array.isArray(images) ? images : [];
    for (const img of list) {
      const tr = document.createElement("tr");
      const idTd = document.createElement("td");
      idTd.className = "mono";
      idTd.textContent = img.id || "";
      const tagTd = document.createElement("td");
      tagTd.className = "mono";
      tagTd.textContent = (img.repo_tags && img.repo_tags.length) ? img.repo_tags.join(", ") : "<none>";
      const sizeTd = document.createElement("td");
      sizeTd.textContent = Number(img.size_mb || 0).toFixed(1) + " MB";
      const actTd = document.createElement("td");
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "button danger btn-sm";
      delBtn.textContent = "Xoá";
      delBtn.disabled = busy;
      delBtn.addEventListener("click", () => removeImage(img.id, tagTd.textContent));
      actTd.append(delBtn);
      tr.append(idTd, tagTd, sizeTd, actTd);
      imagesBody.append(tr);
    }
    if (imagesEmpty) imagesEmpty.hidden = list.length > 0;
  }

  function renderStacks(stacks) {
    if (!stacksBody) return;
    stacksBody.replaceChildren();
    const list = Array.isArray(stacks) ? stacks : [];
    for (const s of list) {
      const tr = document.createElement("tr");
      const nameTd = document.createElement("td");
      nameTd.className = "mono";
      nameTd.textContent = s.name;
      const runTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "state";
      badge.dataset.tone = s.running_containers > 0 ? "good" : "neutral";
      badge.textContent = `${s.running_containers}/${s.total_containers}`;
      runTd.append(badge);
      const pathTd = document.createElement("td");
      pathTd.className = "mono muted";
      pathTd.textContent = s.compose_path || "";
      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "heading-actions";
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "button secondary btn-sm";
      editBtn.textContent = "Sửa YAML";
      editBtn.addEventListener("click", () => editStack(s.name));
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "button danger btn-sm";
      rmBtn.textContent = "Gỡ Stack";
      rmBtn.addEventListener("click", () => removeStack(s.name));
      wrap.append(editBtn, rmBtn);
      actTd.append(wrap);
      tr.append(nameTd, runTd, pathTd, actTd);
      stacksBody.append(tr);
    }
    if (stacksEmpty) stacksEmpty.hidden = list.length > 0;
  }

  async function refreshStacks() {
    if (!session) return;
    const active = session;
    try {
      const res = await request("docker/stacks", { active });
      if (session !== active) return;
      renderStacks(res.stacks);
    } catch (e) {
      if (session === active) msg(e.message, true);
    }
  }

  async function refreshVolumesAndNetworks() {
    if (!session) return;
    const active = session;
    try {
      const [vRes, nRes] = await Promise.all([
        request("docker/volumes", { active }),
        request("docker/networks", { active }),
      ]);
      if (session !== active) return;
      const vols = Array.isArray(vRes.volumes) ? vRes.volumes : [];
      if (volumesBody) {
        volumesBody.replaceChildren();
        for (const v of vols) {
          const tr = document.createElement("tr");
          [v.name, v.driver, v.mountpoint].forEach((val, i) => {
            const td = document.createElement("td");
            td.textContent = val || "—";
            if (i !== 1) td.className = "mono";
            tr.append(td);
          });
          const actTd = document.createElement("td");
          const rmBtn = document.createElement("button");
          rmBtn.type = "button";
          rmBtn.className = "button danger btn-sm";
          rmBtn.textContent = "Xoá";
          rmBtn.addEventListener("click", () => removeVolume(v.name));
          actTd.append(rmBtn);
          tr.append(actTd);
          volumesBody.append(tr);
        }
      }
      if (volumesEmpty) volumesEmpty.hidden = vols.length > 0;

      const nets = Array.isArray(nRes.networks) ? nRes.networks : [];
      if (networksBody) {
        networksBody.replaceChildren();
        for (const n of nets) {
          const tr = document.createElement("tr");
          [n.id, n.name, n.driver, n.scope].forEach((val, i) => {
            const td = document.createElement("td");
            td.textContent = val || "—";
            if (i <= 1) td.className = "mono";
            tr.append(td);
          });
          networksBody.append(tr);
        }
      }
    } catch (e) {
      if (session === active) msg(e.message, true);
    }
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
      renderImages(data.images);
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
      if (data.available && runningCount > 0) {
        request("docker/stats", { active }).then((st) => {
          if (session !== active) return;
          statsMap = new Map();
          for (const item of st.stats || []) {
            if (item.id) statsMap.set(item.id.slice(0, 12), item);
            if (item.name) statsMap.set(item.name, item);
          }
          renderContainers(list);
        }).catch(() => {});
      }
      if (activeTab === "stacks") refreshStacks();
      if (activeTab === "volumes") refreshVolumesAndNetworks();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("docker-refresh-btn").disabled = false;
    }
  }

  async function controlContainer(id, name, action) {
    if (!session || busy) return;
    if (action === "remove" && !window.confirm(`Xoá vĩnh viễn container '${name || id}'?`)) return;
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

  async function editStack(name) {
    if (!session || busy) return;
    const active = session;
    try {
      const res = await request("docker/stacks/" + encodeURIComponent(name), { active });
      if (session !== active) return;
      notice("docker-stack-notice");
      byId("docker-stack-name").value = res.stack_name || name;
      byId("docker-stack-yaml").value = res.compose_yaml || "";
      stackDialog.showModal();
    } catch (e) {
      if (session === active) msg(e.message, true);
    }
  }

  async function removeStack(name) {
    if (!session || busy) return;
    if (!window.confirm(`Dừng và gỡ Compose stack '${name}'?`)) return;
    const active = session;
    busy = true;
    msg(`Đang gỡ Compose stack '${name}'…`);
    try {
      const res = await request(`docker/stacks/${encodeURIComponent(name)}/remove`, {
        active,
        body: { remove_volumes: false },
      });
      if (session !== active) return;
      msg(res.message || "Đã gỡ stack.");
      await refreshDocker();
      await refreshStacks();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  async function removeImage(imageId, label) {
    if (!session || busy) return;
    if (!window.confirm(`Xoá Docker image '${label || imageId}'?`)) return;
    const active = session;
    busy = true;
    try {
      const res = await request("docker/images/remove", { active, body: { image_id: imageId, force: false } });
      if (session !== active) return;
      msg(res.message || "Đã xoá image.");
      await refreshDocker();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  async function removeVolume(name) {
    if (!session || busy) return;
    if (!window.confirm(`Xoá vĩnh viễn Docker volume '${name}' (không thể khôi phục)?`)) return;
    const active = session;
    busy = true;
    try {
      const res = await request("docker/volumes/remove", { active, body: { name } });
      if (session !== active) return;
      msg(res.message || "Đã xoá volume.");
      await refreshVolumesAndNetworks();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("docker-tabs")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-docker-tab]");
    if (btn) setActiveTab(btn.dataset.dockerTab);
  });

  byId("docker-pull-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const image = byId("docker-pull-input").value.trim();
    if (!image) return;
    const active = session;
    busy = true;
    byId("docker-pull-btn").disabled = true;
    msg(`Đang kéo image '${image}' từ registry…`);
    try {
      const res = await request("docker/images/pull", { active, body: { image } });
      if (session !== active) return;
      byId("docker-pull-input").value = "";
      msg(res.message || "Đã tải image.");
      await refreshDocker();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
      byId("docker-pull-btn").disabled = false;
    }
  });

  byId("docker-prune-btn")?.addEventListener("click", async () => {
    if (!session || busy) return;
    if (!window.confirm("Dọn tất cả Docker images không còn sử dụng (dangling images)?")) return;
    const active = session;
    busy = true;
    msg("Đang dọn rác Docker images…");
    try {
      const res = await request("docker/images/prune", { active, body: {} });
      if (session !== active) return;
      msg(res.message || "Đã dọn rác images.");
      await refreshDocker();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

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
      const body = {
        stack_name: byId("docker-stack-name").value.trim(),
        compose_yaml: byId("docker-stack-yaml").value,
      };
      const res = await request("docker/stacks", { active, body });
      if (session !== active) return;
      stackDialog.close();
      msg(res.message || "Đã triển khai Compose stack.");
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
    if (!session?.is_admin) return;
    if (!initialLoaded && session) {
      initialLoaded = true;
      refreshDocker();
    }
  });

  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "docker" && session) {
      refreshDocker();
    }
  });

  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    statsMap = new Map();
    if (logsDialog.open) logsDialog.close();
    if (stackDialog.open) stackDialog.close();
  });
})();
