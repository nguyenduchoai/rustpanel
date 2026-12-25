"use strict";
(() => {
  const siteSelect = byId("obs-site-select");
  const refreshBtn = byId("obs-refresh-btn");
  const configBox = byId("obs-config-box");
  const enabledCheck = byId("obs-enabled");
  const alertCheck = byId("obs-alert-errors");
  const saveBtn = byId("obs-save-btn");
  const rotateBtn = byId("obs-rotate-btn");
  const snippetsEl = byId("obs-snippets");
  const chartSvg = byId("obs-chart-svg");
  const pathsBody = byId("obs-paths-body");
  const refsBody = byId("obs-refs-body");
  const errorFilter = byId("obs-error-filter");
  const errorsList = byId("obs-errors-list");
  const SVG_NS = "http://www.w3.org/2000/svg";
  const fmtTime = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" });

  let obsData = { sites: [], issues: [] };
  let activeSite = "";
  let busy = false;

  const msg = (text = "", bad = false) => notice("obs-notice", text, bad);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? "—" : fmtTime.format(d);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      msg("Đã sao chép " + label + ".");
    } catch {
      msg("Không tự sao chép được — hãy chọn và copy thủ công.", true);
    }
  }

  function buildCopyRow(labelText, value, masked = false) {
    const wrap = el("div", "webhook-field");
    wrap.append(el("span", "hint", labelText));
    const row = el("div", "webhook-field-row");
    const input = document.createElement("input");
    input.type = masked ? "password" : "text";
    input.readOnly = true;
    input.value = value || "";
    input.setAttribute("aria-label", labelText);
    row.append(input);
    if (masked) {
      const rev = el("button", "button secondary btn-sm", "Hiện");
      rev.type = "button";
      rev.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        rev.textContent = show ? "Ẩn" : "Hiện";
      });
      row.append(rev);
    }
    const copyBtn = el("button", "button secondary btn-sm", "Copy");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyText(value, labelText));
    row.append(copyBtn);
    wrap.append(row);
    return wrap;
  }

  function currentSiteObj() {
    return (obsData.sites || []).find((s) => s.name === activeSite) || null;
  }

  function renderSelector() {
    if (!siteSelect) return;
    const list = obsData.sites || [];
    if (!list.length) {
      activeSite = "";
      siteSelect.replaceChildren(new Option("Chưa có website", ""));
      return;
    }
    if (!activeSite || !list.some((s) => s.name === activeSite)) {
      activeSite = list[0].name;
    }
    siteSelect.replaceChildren(...list.map((s) => new Option(s.name + " (" + s.hostname + ")", s.name)));
    siteSelect.value = activeSite;
  }

  function renderConfigAndKpis() {
    const s = currentSiteObj();
    if (!s) {
      if (configBox) configBox.hidden = true;
      byId("obs-kpi-pv").textContent = "—";
      byId("obs-kpi-vis").textContent = "—";
      byId("obs-kpi-load").textContent = "—";
      byId("obs-kpi-err").textContent = "—";
      return;
    }
    if (configBox) configBox.hidden = false;
    enabledCheck.checked = Boolean(s.enabled);
    alertCheck.checked = s.alert_on_new_error !== false;
    snippetsEl.replaceChildren();
    if (s.snippet_html) {
      snippetsEl.append(buildCopyRow("Mã nhúng <script> (dán vào <head> của website)", s.snippet_html, false));
      if (s.tunnel_snippet_html) {
        snippetsEl.append(buildCopyRow("Mã nhúng qua Cloudflare Tunnel", s.tunnel_snippet_html, false));
      }
      snippetsEl.append(buildCopyRow("Ingest Key (cho API / Sentry-like POST)", s.ingest_key, true));
    } else {
      snippetsEl.append(el("p", "hint", "Bật thu thập rồi bấm \"Lưu cấu hình\" để tự sinh Ingest Key và thẻ <script>."));
    }

    byId("obs-kpi-pv").textContent = String(s.pageviews_24h ?? 0);
    byId("obs-kpi-total").textContent = "Tổng: " + (s.total_pageviews ?? 0);
    byId("obs-kpi-vis").textContent = String(s.visitors_24h ?? 0);
    byId("obs-kpi-load").textContent = s.avg_load_ms ? s.avg_load_ms + " ms" : "—";
    byId("obs-kpi-err").textContent = String(s.errors_24h ?? 0);
    byId("obs-kpi-open").textContent = "Đang mở: " + (s.open_errors ?? 0);
  }

  function renderChart() {
    if (!chartSvg) return;
    chartSvg.replaceChildren();
    const s = currentSiteObj();
    const buckets = Array.isArray(s?.hourly) ? s.hourly : [];
    const nowHour = Math.floor(Date.now() / 1000 / 3600) * 3600;
    const byHour = new Map(buckets.map((b) => [b.hour_epoch, b]));
    const series = [];
    for (let i = 23; i >= 0; i--) {
      const h = nowHour - i * 3600;
      series.push(byHour.get(h) || { hour_epoch: h, pageviews: 0, visitors: 0, errors: 0 });
    }
    const maxVal = Math.max(1, ...series.map((b) => Math.max(b.pageviews || 0, b.errors || 0)));
    const w = 600;
    const h = 140;
    const padX = 12;
    const padY = 14;
    const slot = (w - padX * 2) / series.length;
    const barW = Math.max(4, slot * 0.42);

    const line = document.createElementNS(SVG_NS, "line");
    line.setAttribute("x1", String(padX));
    line.setAttribute("x2", String(w - padX));
    line.setAttribute("y1", String(h - padY));
    line.setAttribute("y2", String(h - padY));
    line.setAttribute("class", "chart-gridline");
    chartSvg.append(line);

    series.forEach((b, idx) => {
      const x = padX + idx * slot;
      const pvH = ((b.pageviews || 0) / maxVal) * (h - padY * 2);
      const errH = ((b.errors || 0) / maxVal) * (h - padY * 2);
      if (pvH > 0) {
        const r = document.createElementNS(SVG_NS, "rect");
        r.setAttribute("x", String(x));
        r.setAttribute("y", String(h - padY - pvH));
        r.setAttribute("width", String(barW));
        r.setAttribute("height", String(pvH));
        r.setAttribute("rx", "2");
        r.setAttribute("class", "obs-bar-pv");
        const t = document.createElementNS(SVG_NS, "title");
        t.textContent = new Date(b.hour_epoch * 1000).getHours() + "h · " + b.pageviews + " lượt xem";
        r.append(t);
        chartSvg.append(r);
      }
      if (errH > 0) {
        const r = document.createElementNS(SVG_NS, "rect");
        r.setAttribute("x", String(x + barW + 1));
        r.setAttribute("y", String(h - padY - errH));
        r.setAttribute("width", String(barW));
        r.setAttribute("height", String(errH));
        r.setAttribute("rx", "2");
        r.setAttribute("class", "obs-bar-err");
        const t = document.createElementNS(SVG_NS, "title");
        t.textContent = new Date(b.hour_epoch * 1000).getHours() + "h · " + b.errors + " lỗi";
        r.append(t);
        chartSvg.append(r);
      }
    });
  }

  function renderTables() {
    const s = currentSiteObj();
    if (pathsBody) {
      pathsBody.replaceChildren();
      const paths = s?.top_paths || [];
      if (!paths.length) {
        const tr = document.createElement("tr");
        const td = el("td", "muted", "Chưa có dữ liệu.");
        td.colSpan = 2;
        tr.append(td);
        pathsBody.append(tr);
      } else {
        for (const row of paths) {
          const tr = document.createElement("tr");
          tr.append(el("td", "mono", row.path), el("td", "mono", String(row.count)));
          pathsBody.append(tr);
        }
      }
    }
    if (refsBody) {
      refsBody.replaceChildren();
      const refs = s?.top_referrers || [];
      if (!refs.length) {
        const tr = document.createElement("tr");
        const td = el("td", "muted", "Chưa có dữ liệu.");
        td.colSpan = 2;
        tr.append(td);
        refsBody.append(tr);
      } else {
        for (const row of refs) {
          const tr = document.createElement("tr");
          tr.append(el("td", "mono", row.referrer), el("td", "mono", String(row.count)));
          refsBody.append(tr);
        }
      }
    }
  }

  function renderErrors() {
    if (!errorsList) return;
    errorsList.replaceChildren();
    const statusFilter = errorFilter?.value || "open";
    const items = (obsData.issues || []).filter(
      (i) => (!activeSite || i.site === activeSite) && (statusFilter === "all" || i.status === statusFilter),
    );
    if (!items.length) {
      errorsList.append(el("p", "muted", "Không có lỗi nào khớp bộ lọc."));
      return;
    }

    for (const issue of items) {
      const card = el("article", "error-issue-card " + issue.status);
      const head = el("div", "error-issue-head");
      const left = el("div");
      const lvl = el("span", "state", issue.level.toUpperCase());
      lvl.dataset.tone = issue.level === "warning" ? "busy" : "bad";
      left.append(lvl, document.createTextNode(" "), el("span", "commit-chip", issue.fingerprint), document.createTextNode(" "), el("span", "muted mono", issue.count + " lần"));
      const right = el("span", "muted mono", "Cuối: " + formatDate(issue.last_seen));
      head.append(left, right);

      const message = el("strong", "", issue.message);
      const meta = el("div", "hint mono", (issue.url || "") + (issue.release ? " · release " + issue.release : ""));
      card.append(head, message);
      if (meta.textContent.trim()) card.append(meta);

      if (issue.stack) {
        const det = document.createElement("details");
        det.append(el("summary", "hint", "Xem stack trace"), el("pre", "stack-pre", issue.stack));
        card.append(det);
      }

      const actions = el("div", "heading-actions");
      if (issue.status !== "resolved") {
        const resBtn = el("button", "button primary btn-sm", "Đã sửa");
        resBtn.type = "button";
        resBtn.addEventListener("click", () => setIssueStatus(issue, "resolved"));
        actions.append(resBtn);
      } else {
        const reopenBtn = el("button", "button secondary btn-sm", "Mở lại");
        reopenBtn.type = "button";
        reopenBtn.addEventListener("click", () => setIssueStatus(issue, "open"));
        actions.append(reopenBtn);
      }
      if (issue.status !== "ignored") {
        const ignBtn = el("button", "button secondary btn-sm", "Bỏ qua");
        ignBtn.type = "button";
        ignBtn.addEventListener("click", () => setIssueStatus(issue, "ignored"));
        actions.append(ignBtn);
      }
      const aiBtn = el("button", "button secondary btn-sm", "Hỏi AI sửa lỗi");
      aiBtn.type = "button";
      aiBtn.addEventListener("click", () => {
        const prompt = `Website "${issue.site}" phát sinh lỗi [${issue.level}] (${issue.fingerprint}, ${issue.count} lần): "${issue.message}". URL: ${issue.url || "N/A"}. Hãy giúp mình phân tích nguyên nhân và đề xuất cách sửa.`;
        window.rustpanelAskAi?.(prompt);
      });
      actions.append(aiBtn);
      card.append(actions);
      errorsList.append(card);
    }
  }

  function renderAll() {
    renderSelector();
    renderConfigAndKpis();
    renderChart();
    renderTables();
    renderErrors();
  }

  async function refreshObs() {
    if (!session) return;
    const active = session;
    try {
      const data = await request("observability", { active });
      if (session !== active) return;
      obsData = data;
      renderAll();
    } catch (err) {
      if (session === active) msg(err.message, true);
    }
  }

  async function saveObsConfig(rotateKey = false) {
    if (!session || !activeSite || busy) return;
    const active = session;
    busy = true;
    try {
      const res = await request("observability/config", {
        active,
        body: {
          site: activeSite,
          enabled: enabledCheck.checked,
          alert_on_new_error: alertCheck.checked,
          rotate_key: rotateKey,
        },
      });
      if (session !== active) return;
      msg(res.message || "Đã lưu cấu hình.");
      await refreshObs();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function setIssueStatus(issue, status) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    try {
      await request("observability/errors/status", {
        active,
        body: { site: issue.site, fingerprint: issue.fingerprint, status },
      });
      if (session !== active) return;
      await refreshObs();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  siteSelect?.addEventListener("change", () => {
    activeSite = siteSelect.value;
    renderConfigAndKpis();
    renderChart();
    renderTables();
    renderErrors();
  });
  errorFilter?.addEventListener("change", renderErrors);
  refreshBtn?.addEventListener("click", refreshObs);
  saveBtn?.addEventListener("click", () => saveObsConfig(false));
  rotateBtn?.addEventListener("click", () => {
    if (!confirm("Tạo lại Ingest Key cho " + activeSite + "? Bạn cần cập nhật lại thẻ <script> trên website.")) return;
    saveObsConfig(true);
  });

  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "observability" && session) {
      refreshObs();
    }
  });

  document.addEventListener("rustpanel-session-changed", () => {
    obsData = { sites: [], issues: [] };
    activeSite = "";
    msg();
  });
})();
