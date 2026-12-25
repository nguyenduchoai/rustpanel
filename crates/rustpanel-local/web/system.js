"use strict";
(() => {
  const stripEl = byId("sys-status-strip");
  const procBody = byId("sys-proc-body");
  const ovProcBody = byId("overview-proc-body");
  const procEmpty = byId("sys-proc-empty");
  const keysBody = byId("sys-ssh-keys-body");
  const keysEmpty = byId("sys-ssh-keys-empty");
  let busy = false;
  let lastOverviewProcFetch = 0;

  const msg = (text = "", bad = false) => notice("sys-notice", text, bad);

  function renderProcesses(processes) {
    if (procBody) procBody.replaceChildren();
    if (ovProcBody) ovProcBody.replaceChildren();
    const list = Array.isArray(processes) ? processes : [];

    list.forEach((proc, idx) => {
      if (procBody) {
        const tr = document.createElement("tr");
        [
          String(proc.pid),
          proc.user || "—",
          Number(proc.cpu_percent || 0).toFixed(1) + "%",
          `${Number(proc.mem_percent || 0).toFixed(1)}% (${Number(proc.rss_mb || 0).toFixed(1)} MB)`,
          proc.command || "",
        ].forEach((val, i) => {
          const td = document.createElement("td");
          td.textContent = val;
          if (i === 0 || i === 4) td.className = "mono";
          tr.append(td);
        });
        const actTd = document.createElement("td");
        if (proc.protected) {
          const tag = document.createElement("span");
          tag.className = "muted";
          tag.textContent = "Hệ thống";
          actTd.append(tag);
        } else {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "button danger btn-sm";
          btn.textContent = "Dừng";
          btn.disabled = busy;
          btn.addEventListener("click", () => killProcess(proc.pid, proc.command));
          actTd.append(btn);
        }
        tr.append(actTd);
        procBody.append(tr);
      }

      if (ovProcBody && idx < 5) {
        const tr = document.createElement("tr");
        [
          String(proc.pid),
          proc.user || "—",
          Number(proc.cpu_percent || 0).toFixed(1) + "%",
          Number(proc.rss_mb || 0).toFixed(1) + " MB",
          proc.command || "",
        ].forEach((val, i) => {
          const td = document.createElement("td");
          td.textContent = val;
          if (i === 0 || i === 4) td.className = "mono";
          tr.append(td);
        });
        ovProcBody.append(tr);
      }
    });

    if (procEmpty) procEmpty.hidden = list.length > 0;
  }

  function renderSshKeys(keys) {
    if (!keysBody) return;
    keysBody.replaceChildren();
    const list = Array.isArray(keys) ? keys : [];
    for (const k of list) {
      const tr = document.createElement("tr");
      [k.key_type || "", k.comment || "—", k.preview || ""].forEach((val, i) => {
        const td = document.createElement("td");
        td.textContent = val;
        if (i !== 1) td.className = "mono";
        tr.append(td);
      });
      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "button danger btn-sm";
      btn.textContent = "Xoá";
      btn.disabled = busy;
      btn.addEventListener("click", () => removeSshKey(k.index));
      tdAct.append(btn);
      tr.append(tdAct);
      keysBody.append(tr);
    }
    if (keysEmpty) keysEmpty.hidden = list.length > 0;
  }

  function renderSystem(data) {
    if (stripEl) {
      stripEl.replaceChildren();
      const load = data.load_avg || [0, 0, 0];
      const swap = data.swap || { total_mb: 0, used_mb: 0 };
      const ssh = data.ssh || { port: 22, password_auth: true, keys: [] };
      const chips = [
        ["Hostname", data.hostname || "—", "neutral"],
        ["Múi giờ", data.timezone || "UTC", "good"],
        ["Load (1/5/15m)", `${load[0]} / ${load[1]} / ${load[2]}`, "neutral"],
        [
          "Swap RAM",
          swap.total_mb > 0 ? `${swap.used_mb}/${swap.total_mb} MiB` : "Chưa bật",
          swap.total_mb > 0 ? "good" : "busy",
        ],
        [
          "SSH",
          `Port ${ssh.port} · ${ssh.password_auth ? "Mật khẩu: Bật" : "Chỉ SSH Key"}`,
          ssh.password_auth ? "busy" : "good",
        ],
      ];
      for (const [label, val, tone] of chips) {
        const chip = document.createElement("div");
        chip.className = "status-chip";
        const strong = document.createElement("strong");
        strong.textContent = label;
        const st = document.createElement("span");
        st.className = "state";
        st.dataset.tone = tone;
        st.textContent = val;
        chip.append(strong, st);
        stripEl.append(chip);
      }
    }

    const tzSel = byId("sys-tz-select");
    if (tzSel && data.timezone) {
      if (!Array.from(tzSel.options).some((o) => o.value === data.timezone)) {
        tzSel.prepend(new Option(data.timezone, data.timezone));
      }
      tzSel.value = data.timezone;
    }
    if (data.ssh) {
      if (byId("sys-ssh-port")) byId("sys-ssh-port").value = String(data.ssh.port || 22);
      if (byId("sys-ssh-pw")) byId("sys-ssh-pw").checked = Boolean(data.ssh.password_auth);
      renderSshKeys(data.ssh.keys);
    }
    renderProcesses(data.processes);
  }

  async function refreshSystem() {
    if (!session) return;
    const active = session;
    byId("sys-refresh-btn").disabled = true;
    try {
      const data = await request("system", { active });
      if (session !== active) return;
      renderSystem(data);
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("sys-refresh-btn").disabled = false;
    }
  }

  async function refreshProcesses() {
    if (!session) return;
    const active = session;
    try {
      const data = await request("system/processes", { active });
      if (session !== active) return;
      renderProcesses(data.processes);
    } catch {
      /* Non-fatal background refresh on overview */
    }
  }

  async function killProcess(pid, cmd) {
    if (!session || busy) return;
    if (!window.confirm(`Dừng tiến trình PID ${pid} (${cmd})?`)) return;
    const active = session;
    busy = true;
    msg(`Đang dừng tiến trình PID ${pid}…`);
    try {
      const res = await request("system/processes/kill", { active, body: { pid } });
      if (session !== active) return;
      msg(res.message || `Đã gửi tín hiệu dừng PID ${pid}.`);
      renderProcesses(res.processes);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  async function removeSshKey(index) {
    if (!session || busy) return;
    if (!window.confirm("Xoá khoá SSH này khỏi /root/.ssh/authorized_keys?")) return;
    const active = session;
    busy = true;
    try {
      const res = await request("system/ssh/keys/delete", { active, body: { index } });
      if (session !== active) return;
      msg(res.message || "Đã xoá khoá SSH.");
      await refreshSystem();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("sys-refresh-btn")?.addEventListener("click", refreshSystem);
  byId("sys-proc-refresh")?.addEventListener("click", refreshProcesses);

  let latestUpdateTag = "";
  const updateStatusEl = byId("sys-update-status");
  const updateCheckBtn = byId("sys-update-check-btn");
  const updateApplyBtn = byId("sys-update-apply-btn");

  async function checkPanelUpdate() {
    if (!session || busy) return;
    const active = session;
    if (updateCheckBtn) updateCheckBtn.disabled = true;
    if (updateStatusEl) updateStatusEl.textContent = "Đang kiểm tra bản phát hành mới trên GitHub…";
    try {
      const info = await request("system/panel-update", { active });
      if (session !== active) return;
      if (info.update_available && info.latest_version) {
        latestUpdateTag = info.latest_version;
        if (updateStatusEl) {
          updateStatusEl.textContent = `Hiện tại: ${info.current_version} → Đã có bản mới ${info.latest_version}${info.release_title ? " · " + info.release_title : ""}`;
        }
        if (updateApplyBtn) {
          updateApplyBtn.textContent = "Cập nhật lên " + info.latest_version;
          updateApplyBtn.hidden = false;
        }
      } else {
        latestUpdateTag = "";
        if (updateStatusEl) {
          updateStatusEl.textContent = `Bạn đang dùng phiên bản mới nhất (${info.current_version}).`;
        }
        if (updateApplyBtn) updateApplyBtn.hidden = true;
      }
    } catch (err) {
      if (session === active) {
        if (updateStatusEl) updateStatusEl.textContent = "Không kiểm tra được bản mới: " + err.message;
      }
    } finally {
      if (updateCheckBtn) updateCheckBtn.disabled = false;
    }
  }

  updateCheckBtn?.addEventListener("click", checkPanelUpdate);
  updateApplyBtn?.addEventListener("click", async () => {
    if (!session || busy || !latestUpdateTag) return;
    if (!window.confirm(`Cập nhật RustPanel lên ${latestUpdateTag}? Dịch vụ Panel sẽ tự khởi động lại trong khoảng 3–5 giây (website và dữ liệu giữ nguyên).`)) {
      return;
    }
    const active = session;
    busy = true;
    updateApplyBtn.disabled = true;
    msg(`Đang tải gói phát hành ${latestUpdateTag}, kiểm tra SHA-256 và cập nhật…`);
    try {
      const res = await request("system/panel-update", {
        active,
        body: { target_version: latestUpdateTag },
      });
      if (session !== active) return;
      msg(res.message || `Đã cập nhật lên ${latestUpdateTag}. Trang sẽ tự tải lại sau 5 giây…`);
      setTimeout(() => location.reload(), 5000);
    } catch (err) {
      if (session === active) {
        msg(err.message, true);
        updateApplyBtn.disabled = false;
      }
    } finally {
      busy = false;
    }
  });

  byId("sys-swap-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg("Đang cấu hình bộ nhớ ảo Swap RAM (/swapfile)…");
    try {
      const res = await request("system/swap", {
        active,
        body: { size_mb: Number(byId("sys-swap-size").value) },
      });
      if (session !== active) return;
      msg(res.message || "Đã cập nhật Swap RAM.");
      await refreshSystem();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

  byId("sys-tz-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    busy = true;
    try {
      const res = await request("system/timezone", {
        active,
        body: { timezone: byId("sys-tz-select").value.trim() },
      });
      if (session !== active) return;
      msg(res.message || "Đã đổi múi giờ hệ thống.");
      await refreshSystem();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

  byId("sys-ssh-config-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const active = session;
    busy = true;
    try {
      const res = await request("system/ssh/config", {
        active,
        body: {
          port: Number(byId("sys-ssh-port").value),
          password_auth: byId("sys-ssh-pw").checked,
        },
      });
      if (session !== active) return;
      msg(res.message || "Đã cập nhật cấu hình SSH.");
      await refreshSystem();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

  byId("sys-ssh-key-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || busy) return;
    const key = byId("sys-ssh-key-input").value.trim();
    if (!key) return;
    const active = session;
    busy = true;
    try {
      const res = await request("system/ssh/keys", { active, body: { public_key: key } });
      if (session !== active) return;
      byId("sys-ssh-key-input").value = "";
      msg(res.message || "Đã thêm khoá SSH.");
      await refreshSystem();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  });

  byId("overview-goto-system")?.addEventListener("click", () => {
    if (typeof window.rustpanelShowView === "function") window.rustpanelShowView("system");
  });

  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "system" && session) {
      refreshSystem();
    }
  });

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!session?.is_admin) return;
    if (!session) return;
    if (Date.now() - lastOverviewProcFetch < 15000) return;
    lastOverviewProcFetch = Date.now();
    refreshProcesses();
  });

  document.addEventListener("rustpanel-session-changed", () => {
    lastOverviewProcFetch = 0;
    if (procBody) procBody.replaceChildren();
    if (ovProcBody) ovProcBody.replaceChildren();
  });
})();
