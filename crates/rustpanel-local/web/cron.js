"use strict";
(() => {
  const tbody = byId("cron-table-body");
  const emptyEl = byId("cron-empty");
  const form = byId("cron-form");
  const runBox = byId("cron-run-box");
  const runTitle = byId("cron-run-title");
  const runOutput = byId("cron-run-output");
  let initialLoaded = false;
  let busy = false;
  let jobsCache = [];

  const msg = (text = "", bad = false) => notice("cron-notice", text, bad);

  function openForm(job) {
    if (job) {
      byId("cron-id").value = job.id;
      byId("cron-id").readOnly = true;
      byId("cron-name").value = job.name;
      byId("cron-schedule").value = job.schedule;
      byId("cron-user").value = job.user;
      byId("cron-command").value = job.command;
      byId("cron-enabled").checked = Boolean(job.enabled);
    } else {
      form.reset();
      byId("cron-id").readOnly = false;
      byId("cron-schedule").value = "*/5 * * * *";
      byId("cron-user").value = "root";
      byId("cron-enabled").checked = true;
    }
    form.hidden = false;
    byId(job ? "cron-name" : "cron-id").focus();
  }

  function renderJobs(jobs) {
    jobsCache = Array.isArray(jobs) ? jobs : [];
    tbody.replaceChildren();
    for (const job of jobsCache) {
      const tr = document.createElement("tr");

      const nameTd = document.createElement("td");
      const title = document.createElement("strong");
      title.textContent = job.name;
      const idLine = document.createElement("div");
      idLine.className = "mono muted";
      idLine.textContent = job.id;
      nameTd.append(title, idLine);

      const schedTd = document.createElement("td");
      schedTd.className = "mono";
      schedTd.textContent = job.schedule;

      const userTd = document.createElement("td");
      userTd.className = "mono";
      userTd.textContent = job.user;

      const cmdTd = document.createElement("td");
      cmdTd.className = "mono";
      cmdTd.textContent = job.command;

      const stateTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "state";
      badge.dataset.tone = job.enabled ? "good" : "neutral";
      badge.textContent = job.enabled ? "Đang bật" : "Tạm tắt";
      stateTd.append(badge);

      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "heading-actions";

      const runBtn = document.createElement("button");
      runBtn.type = "button";
      runBtn.className = "button secondary btn-sm";
      runBtn.textContent = "Chạy ngay";
      runBtn.disabled = busy;
      runBtn.addEventListener("click", () => runJob(job.id));

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "button secondary btn-sm";
      editBtn.textContent = "Sửa";
      editBtn.disabled = busy;
      editBtn.addEventListener("click", () => openForm(job));

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "button secondary btn-sm";
      toggleBtn.textContent = job.enabled ? "Tắt" : "Bật";
      toggleBtn.disabled = busy;
      toggleBtn.addEventListener("click", () => saveJob({ ...job, enabled: !job.enabled }));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "button danger btn-sm";
      delBtn.textContent = "Xoá";
      delBtn.disabled = busy;
      delBtn.addEventListener("click", () => deleteJob(job.id));

      wrap.append(runBtn, editBtn, toggleBtn, delBtn);
      actTd.append(wrap);
      tr.append(nameTd, schedTd, userTd, cmdTd, stateTd, actTd);
      tbody.append(tr);
    }
    emptyEl.hidden = jobsCache.length > 0;
  }

  async function refreshCron() {
    if (!session) return;
    const active = session;
    byId("cron-refresh-btn").disabled = true;
    try {
      const jobs = await request("cron", { active });
      if (session !== active) return;
      renderJobs(jobs);
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("cron-refresh-btn").disabled = false;
    }
  }

  async function saveJob(job) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    byId("cron-save-btn").disabled = true;
    msg("Đang lưu tác vụ cron…");
    try {
      const res = await request("cron", { active, body: job });
      if (session !== active) return;
      form.hidden = true;
      renderJobs(res.jobs || []);
      msg(res.message || "Đã lưu tác vụ cron.");
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
      byId("cron-save-btn").disabled = false;
    }
  }

  async function deleteJob(id) {
    if (!session || busy || !window.confirm("Xoá tác vụ cron '" + id + "'?")) return;
    const active = session;
    busy = true;
    msg("Đang xoá tác vụ…");
    try {
      const res = await request("cron/" + encodeURIComponent(id) + "/delete", { active, body: {} });
      if (session !== active) return;
      renderJobs(res.jobs || []);
      msg(res.message || "Đã xoá tác vụ cron.");
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  async function runJob(id) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg("Đang chạy thử tác vụ " + id + "…");
    try {
      const res = await request("cron/" + encodeURIComponent(id) + "/run", { active, body: {} });
      if (session !== active) return;
      runTitle.textContent = `Kết quả '${res.id}' · Mã thoát ${res.exit_code}`;
      runOutput.textContent = res.output || "(Không có dữ liệu xuất ra)";
      runBox.hidden = false;
      msg(res.exit_code === 0 ? "Chạy tác vụ thành công." : "Tác vụ kết thúc với mã lỗi " + res.exit_code, res.exit_code !== 0);
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("cron-new-btn").addEventListener("click", () => openForm(null));
  byId("cron-cancel-btn").addEventListener("click", () => { form.hidden = true; });
  byId("cron-refresh-btn").addEventListener("click", refreshCron);
  byId("cron-presets").addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-cron]");
    if (btn) byId("cron-schedule").value = btn.dataset.cron;
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    saveJob({
      id: byId("cron-id").value.trim(),
      name: byId("cron-name").value.trim(),
      schedule: byId("cron-schedule").value.trim(),
      user: byId("cron-user").value.trim(),
      command: byId("cron-command").value.trim(),
      enabled: byId("cron-enabled").checked,
    });
  });

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!session?.is_admin) return;
    if (!initialLoaded) {
      initialLoaded = true;
      refreshCron();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    form.hidden = true;
    runBox.hidden = true;
    tbody.replaceChildren();
    msg();
  });
})();
