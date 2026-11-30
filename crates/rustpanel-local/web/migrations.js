"use strict";
(() => {
  const dialog = byId("import-dialog");
  const form = byId("import-source-form");
  const choose = byId("import-choose");
  let survey = null, poll = null, revision = 0;
  const phases = { queued: "Đang chờ", copying: "Đang sao chép", staged: "Đã tải bản sao",
    restoring: "Đang khôi phục", verified: "Đã kiểm chứng", failed: "Chuyển lỗi", interrupted: "Bị gián đoạn" };
  function msg(value = "", bad = false) { notice("import-status", value, bad); }
  function reset() {
    survey = null; choose.reset(); choose.hidden = true; form.hidden = false;
    byId("import-password").value = ""; byId("import-domain").replaceChildren();
  }
  async function disconnect() {
    const old = survey;
    reset();
    if (old && session) await request("migrations/forget", { active: session, body: { scan_id: old.scan_id } }).catch(() => {});
  }
  function pick() {
    const site = survey?.sites.find(s => s.domain === byId("import-domain").value);
    if (!site) return;
    const details = [site.runtime, ...site.aliases, ...site.databases.map(db => "DB " + db), ...site.blockers];
    byId("import-summary").textContent = details.join(" · ");
    let name = site.domain.replace(/[^a-z0-9]+/g, "-").slice(0, 27).replace(/-+$/, "");
    byId("import-name").value = /^[a-z]/.test(name) ? name : ("site-" + name).slice(0, 27);
    byId("import-start").disabled = site.blockers.length > 0;
  }
  async function history() {
    const active = session, version = revision;
    if (!active || !dialog.open) return;
    try {
      const jobs = await request("migrations", { active });
      if (version !== revision || session !== active || !dialog.open) return;
      const list = byId("import-history");
      list.replaceChildren();
      for (const job of jobs) {
        const row = document.createElement("li"), title = document.createElement("strong");
        title.textContent = job.domain + " · " + (phases[job.phase] || job.phase);
        row.append(title);
        for (const str of [job.detail, job.files ? number.format(job.files) + " tệp · " + number.format(job.tables) + " bảng · " + number.format(job.rows) + " bản ghi trong bản sao" : ""]) {
          if (str) { const p = document.createElement("p"); p.textContent = str; row.append(p); }
        }
        list.append(row);
      }
      byId("import-empty").hidden = jobs.length > 0;
    } catch (e) { if (version === revision && session === active && dialog.open) msg(e.message, true); }
  }
  byId("open-import").addEventListener("click", () => {
    dialog.showModal(); msg(); byId("import-host").focus(); history();
    poll = setInterval(() => { if (!document.hidden) history(); }, 5000);
  });
  dialog.addEventListener("close", () => {
    revision++; clearInterval(poll); disconnect(); msg();
  });
  document.addEventListener("rustpanel-session-changed", () => {
    revision++; if (dialog.open) dialog.close(); else reset();
    byId("import-history").replaceChildren();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const active = session, version = revision, btn = form.querySelector("button");
    btn.disabled = true; msg("Đang đọc cấu hình của panel nguồn…");
    try {
      const result = await request("migrations/scan", { active, body: { panel: byId("import-panel").value,
        host: byId("import-host").value.trim(), port: Number(byId("import-port").value),
        password: byId("import-password").value, fingerprint: byId("import-fingerprint").value.trim() } });
      if (version !== revision || active !== session || !dialog.open) {
        if (active === session) request("migrations/forget",{active,body:{scan_id:result.scan_id}}).catch(() => {});
        return;
      }
      survey = result;
      if (result.sites.length === 0) { await disconnect(); msg("Panel nguồn chưa có website."); return; }
      for (const site of result.sites) byId("import-domain").add(new Option(site.domain + (site.blockers.length ? " · Cần xử lý" : ""), site.domain));
      choose.hidden = false; form.hidden = true; pick();
      msg("Đã đọc " + result.sites.length + " website từ VPS nguồn."); byId("import-domain").focus();
    } catch (e) { if (version === revision && active === session && dialog.open) msg(e.message, true); }
    finally { byId("import-password").value = ""; btn.disabled = false; }
  });
  byId("import-disconnect").addEventListener("click", async () => { await disconnect(); msg(); });
  byId("import-domain").addEventListener("change", pick);
  choose.addEventListener("submit", async event => {
    event.preventDefault();
    if (!survey) return;
    const active = session, version = revision;
    const btn = byId("import-start"); btn.disabled = true;
    try {
      const job = await request("migrations/start", { active, body: { scan_id: survey.scan_id, domain: byId("import-domain").value,
        name: byId("import-name").value.trim(), https: byId("import-https").checked } });
      if (version !== revision || active !== session) return;
      msg("Đã nhận " + job.domain + ". Có thể đóng cửa sổ này và xem lại trong lịch sử."); await history();
    } catch (e) {
      if (version !== revision || active !== session) return;
      if (e.status === 410) reset();
      msg(e.message, true);
    } finally {
      if (version === revision && survey) {
        const site = survey.sites.find(s => s.domain === byId("import-domain").value);
        btn.disabled = !site || site.blockers.length > 0;
      }
    }
  });
})();
