"use strict";
(() => {
  const statsStrip = byId("deploy-stats-strip");
  const sitesList = byId("deploy-sites-list");
  const historyFilter = byId("deploy-history-filter");
  const historyBody = byId("deploy-history-body");
  const uptimeBody = byId("uptime-sites-body");
  const uptimeUpdatedAt = byId("uptime-updated-at");
  const refreshBtn = byId("deploy-refresh-btn");
  const checkNowBtn = byId("uptime-check-now-btn");
  const tabButtons = Array.from(document.querySelectorAll("button[data-deploy-tab]"));
  const fmtTime = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" });

  let activeTab = "git";
  let deployData = { sites: [], history: [], stats: {} };
  let uptimeData = { updated_at: null, sites: [] };
  let focusSite = "";
  let busy = false;
  let visible = false;
  let pollTimer = null;

  const msg = (text = "", bad = false) => notice("deployments-notice", text, bad);

  const triggerLabels = {
    manual: "Thủ công",
    github_webhook: "GitHub Webhook",
    gitlab_webhook: "GitLab Webhook",
    gitea_webhook: "Gitea Webhook",
    generic_webhook: "Generic Webhook",
    git_poll: "Git Auto-Poll",
    rollback: "Rollback",
    mcp: "MCP",
    ai: "AI Ops",
  };

  const deployStatusMeta = {
    success: ["Thành công", "good"],
    running: ["Đang chạy", "busy"],
    queued: ["Xếp hàng", "busy"],
    failed: ["Thất bại", "bad"],
    skipped: ["Bỏ qua", "neutral"],
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function formatDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return "—";
    if (ms < 1000) return ms + " ms";
    return (ms / 1000).toFixed(1) + "s";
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
      msg("Không tự sao chép được — hãy bôi đen và copy thủ công.", true);
    }
  }

  function switchTab(tab) {
    activeTab = tab;
    async function openBuildLogDialog(rec) {
    const dlg = byId("deploy-log-dialog");
    const pre = byId("deploy-log-content");
    const meta = byId("deploy-log-meta");
    const aiBtn = byId("deploy-log-ai");
    if (!dlg || !pre || !session) return;
    const active = session;
    byId("deploy-log-title").textContent = "Build Log · " + rec.site;
    meta.textContent = `${triggerLabels[rec.trigger] || rec.trigger} · nhánh ${rec.branch || "main"}${rec.commit_sha ? " @ " + rec.commit_sha.slice(0, 7) : ""}`;
    pre.textContent = "Đang tải nhật ký triển khai…";
    if (aiBtn) {
      aiBtn.hidden = !(session.is_admin && rec.status === "failed");
      aiBtn.onclick = () => {
        dlg.close();
        window.rustpanelAskAi?.(`Lượt deploy website "${rec.site}" bị lỗi. Dưới đây là tóm tắt: "${rec.summary}". Hãy giúp chẩn đoán nguyên nhân.`);
      };
    }
    dlg.showModal();
    try {
      const data = await request("deployments/" + encodeURIComponent(rec.id) + "/log", { active });
      if (session !== active) return;
      pre.textContent = data.build_log || (data.summary ? "Tóm tắt: " + data.summary + "\n(Chưa có log chi tiết từ root helper.)" : "Chưa có log chi tiết cho lượt triển khai này.");
    } catch (err) {
      if (session === active) pre.textContent = "Không tải được Build Log: " + err.message;
    }
  }

  byId("deploy-log-copy")?.addEventListener("click", () => {
    const text = byId("deploy-log-content")?.textContent || "";
    if (text) copyText(text, "Build Log");
  });

  async function openRollbackDialog(siteName) {
    const dlg = byId("deploy-rollback-dialog");
    const listEl = byId("deploy-rollback-list");
    if (!dlg || !listEl || !session) return;
    const active = session;
    byId("deploy-rollback-title").textContent = "Rollback · " + siteName;
    notice("deploy-rollback-notice");
    listEl.replaceChildren(el("p", "hint", "Đang tải danh sách bản phát hành đã lưu…"));
    dlg.showModal();
    try {
      const data = await request("deployments/releases/" + encodeURIComponent(siteName), { active });
      if (session !== active) return;
      const releases = Array.isArray(data.releases) ? data.releases : [];
      listEl.replaceChildren();
      if (!releases.length) {
        listEl.append(el("p", "muted", "Chưa có bản phát hành cũ nào được lưu trong .rustpanel-releases/. Hãy deploy từ Git ít nhất 1 lần."));
        return;
      }
      for (const r of releases) {
        const row = el("div", "release-row");
        const info = el("div", "form-stack");
        const top = el("div", "heading-actions");
        top.append(el("strong", "mono", r.generation.slice(0, 8)));
        if (r.commit_sha) top.append(el("span", "commit-chip", r.commit_sha));
        if (r.active) {
          const b = el("span", "state", "Đang chạy");
          b.dataset.tone = "good";
          top.append(b);
        }
        info.append(top);
        const dt = r.created_at_epoch ? formatDate(new Date(r.created_at_epoch * 1000).toISOString()) : "—";
        info.append(el("span", "muted mono", dt));
        row.append(info);
        if (!r.active && session.can_write) {
          const restoreBtn = el("button", "button primary btn-sm", "Khôi phục bản này");
          restoreBtn.type = "button";
          restoreBtn.addEventListener("click", async () => {
            if (!confirm(`Rollback website "${siteName}" về bản ${r.generation.slice(0, 8)}? Thao tác không rebuild và chuyển symlink ngay khi kiểm tra sẵn sàng.`)) return;
            restoreBtn.disabled = true;
            notice("deploy-rollback-notice", "Đang khôi phục bản phát hành…");
            try {
              const res = await request("deployments/rollback", {
                active,
                body: { site: siteName, generation: r.generation },
              });
              if (session !== active) return;
              msg(res.message || "Rollback thành công.");
              dlg.close();
              await refreshDeployments();
            } catch (err) {
              if (session === active) notice("deploy-rollback-notice", err.message, true);
              restoreBtn.disabled = false;
            }
          });
          row.append(restoreBtn);
        }
        listEl.append(row);
      }
    } catch (err) {
      if (session === active) {
        listEl.replaceChildren();
        notice("deploy-rollback-notice", err.message, true);
      }
    }
  }

  for (const btn of tabButtons) {
      const active = btn.dataset.deployTab === tab;
      btn.className = active ? "button primary btn-sm" : "button secondary btn-sm";
      btn.setAttribute("aria-selected", String(active));
    }
    byId("deploy-panel-git").hidden = tab !== "git";
    byId("deploy-panel-history").hidden = tab !== "history";
    byId("deploy-panel-uptime").hidden = tab !== "uptime";
    if (tab === "uptime" && session) refreshUptime();
  }

  function renderStats() {
    if (!statsStrip) return;
    statsStrip.replaceChildren();
    const st = deployData.stats || {};
    const items = [
      ["Tổng site: " + (st.total_sites ?? 0), "neutral"],
      ["Webhook bật: " + (st.webhook_enabled ?? 0), st.webhook_enabled > 0 ? "good" : "neutral"],
      ["Auto-Poll bật: " + (st.poll_enabled ?? 0), st.poll_enabled > 0 ? "good" : "neutral"],
      ["Đang deploy: " + (st.running ?? 0), st.running > 0 ? "busy" : "neutral"],
      ["Thành công: " + (st.success ?? 0), "good"],
      ["Thất bại: " + (st.failed ?? 0), st.failed > 0 ? "bad" : "neutral"],
    ];
    for (const [label, tone] of items) {
      const b = el("span", "state", label);
      b.dataset.tone = tone;
      statsStrip.append(b);
    }
  }

  function buildCopyRow(labelText, value, masked = false) {
    const wrap = el("div", "webhook-field");
    const lbl = el("span", "hint", labelText);
    const row = el("div", "webhook-field-row");
    const input = document.createElement("input");
    input.type = masked ? "password" : "text";
    input.readOnly = true;
    input.value = value || "";
    input.setAttribute("aria-label", labelText);
    row.append(input);
    if (masked) {
      const revealBtn = el("button", "button secondary btn-sm", "Hiện");
      revealBtn.type = "button";
      revealBtn.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        revealBtn.textContent = show ? "Ẩn" : "Hiện";
      });
      row.append(revealBtn);
    }
    const copyBtn = el("button", "button secondary btn-sm", "Copy");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyText(value, labelText));
    row.append(copyBtn);
    wrap.append(lbl, row);
    return wrap;
  }

  function renderSites() {
    if (!sitesList) return;
    sitesList.replaceChildren();
    const allSites = Array.isArray(deployData.sites) ? deployData.sites : [];
    const gitSites = allSites.filter((s) => Boolean(s.git_repo_url));
    if (!gitSites.length) {
      const empty = el("div", "empty");
      empty.append(
        el("strong", "", "Chưa có website nào gắn kho Git"),
        el("p", "", "Tạo website mới ở mục Website và chọn triển khai từ kho Git HTTPS để bật Push-to-Deploy & Auto-Poll."),
      );
      sitesList.append(empty);
      return;
    }

    for (const s of gitSites) {
      const card = el("article", "deploy-card");
      if (focusSite && focusSite === s.name) card.classList.add("focused");

      const head = el("div", "deploy-card-head");
      const titleWrap = el("div");
      titleWrap.append(
        el("strong", "", s.name),
        el("p", "muted mono", s.hostname + " · " + s.runtime),
      );
      const badge = el("span", "state");
      if (s.last_deploy) {
        const [lbl, tone] = deployStatusMeta[s.last_deploy.status] || ["—", "neutral"];
        badge.textContent = lbl;
        badge.dataset.tone = tone;
      } else {
        badge.textContent = s.webhook_enabled ? "Webhook bật" : "Chưa deploy qua hub";
        badge.dataset.tone = s.webhook_enabled ? "good" : "neutral";
      }
      head.append(titleWrap, badge);

      const meta = el("div", "deploy-card-meta");
      const repoLine = el("div", "mono muted", "Repo: " + (s.git_repo_url || "—"));
      const branchLine = el("div");
      branchLine.append(document.createTextNode("Nhánh: "));
      branchLine.append(el("span", "commit-chip", s.git_branch || "main"));
      if (s.last_polled_commit) {
        branchLine.append(document.createTextNode(" · Commit gần nhất: "));
        branchLine.append(el("span", "commit-chip", s.last_polled_commit.slice(0, 7)));
      }
      meta.append(repoLine, branchLine);

      card.append(head, meta);
      card.append(buildCopyRow("Webhook URL", s.webhook_url, false));
      if (s.tunnel_webhook_url) {
        card.append(buildCopyRow("Webhook URL (Cloudflare Tunnel)", s.tunnel_webhook_url, false));
      }
      if (s.webhook_secret) {
        card.append(buildCopyRow("Webhook Secret", s.webhook_secret, true));
      }

      const controls = el("div", "deploy-controls");
      const whLabel = el("label", "check");
      const whCheck = document.createElement("input");
      whCheck.type = "checkbox";
      whCheck.checked = Boolean(s.webhook_enabled);
      whLabel.append(whCheck, document.createTextNode("Bật Webhook Push-to-Deploy"));

      const notifyLabel = el("label", "check");
      const notifyCheck = document.createElement("input");
      notifyCheck.type = "checkbox";
      notifyCheck.checked = s.notify_on_deploy !== false;
      notifyLabel.append(notifyCheck, document.createTextNode("Báo Telegram/Webhook khi deploy"));

      const pollLabel = el("label", "inline-field");
      pollLabel.append(document.createTextNode("Git Auto-Poll"));
      const pollSelect = document.createElement("select");
      for (const [val, txt] of [
        ["0", "Tắt"],
        ["60", "Mỗi 1 phút"],
        ["300", "Mỗi 5 phút"],
        ["900", "Mỗi 15 phút"],
        ["1800", "Mỗi 30 phút"],
      ]) {
        const opt = new Option(txt, val);
        if (String(s.poll_interval_secs || 0) === val) opt.selected = true;
        pollSelect.append(opt);
      }
      pollLabel.append(pollSelect);
      controls.append(whLabel, pollLabel, notifyLabel);
      card.append(controls);

      const actions = el("div", "deploy-actions");
      const saveBtn = el("button", "button primary btn-sm", "Lưu cấu hình");
      saveBtn.type = "button";
      saveBtn.disabled = busy;
      saveBtn.addEventListener("click", () =>
        saveConfig(s.name, {
          webhook_enabled: whCheck.checked,
          poll_interval_secs: Number(pollSelect.value),
          notify_on_deploy: notifyCheck.checked,
          rotate_secret: false,
        }),
      );

      const rotateBtn = el("button", "button secondary btn-sm", "Tạo lại Secret");
      rotateBtn.type = "button";
      rotateBtn.disabled = busy;
      rotateBtn.addEventListener("click", () => {
        if (!confirm("Tạo lại Webhook Secret cho " + s.name + "? Bạn sẽ cần cập nhật lại Secret trên GitHub/GitLab/Gitea.")) return;
        saveConfig(s.name, { rotate_secret: true });
      });

      const deployBtn = el("button", "button secondary btn-sm", "Triển khai ngay");
      deployBtn.type = "button";
      deployBtn.disabled = busy;
      deployBtn.addEventListener("click", () => triggerDeploy(s.name));

      const rollbackBtn = el("button", "button secondary btn-sm", "Rollback");
      rollbackBtn.type = "button";
      rollbackBtn.disabled = busy;
      rollbackBtn.addEventListener("click", () => openRollbackDialog(s.name));

      const keyBox = el("div", "deploy-key-box");
      keyBox.hidden = true;
      const keyBtn = el("button", "button secondary btn-sm", "SSH Deploy Key");
      keyBtn.type = "button";
      keyBtn.addEventListener("click", async () => {
        if (!keyBox.hidden) {
          keyBox.hidden = true;
          return;
        }
        keyBox.hidden = false;
        await loadDeployKeyInto(s.name, keyBox, false, false);
      });

      actions.append(saveBtn, rotateBtn, keyBtn, rollbackBtn, deployBtn);
      card.append(actions, keyBox);
      sitesList.append(card);
    }
  }

  async function loadDeployKeyInto(siteName, box, generate, rotate) {
    if (!session) return;
    const active = session;
    box.replaceChildren(el("span", "hint", "Đang tải SSH Deploy Key…"));
    try {
      const data = generate
        ? await request("deployments/deploy-key/" + encodeURIComponent(siteName), { active, body: { rotate } })
        : await request("deployments/deploy-key/" + encodeURIComponent(siteName), { active });
      if (session !== active) return;
      box.replaceChildren();
      box.append(el("strong", "", "SSH Deploy Key (Private Repo · Ed25519)"));
      if (data.exists && data.public_key) {
        box.append(buildCopyRow("Public Key (chỉ quyền Read-only trên GitHub/GitLab)", data.public_key, false));
        if (data.fingerprint) {
          box.append(el("span", "hint mono", "Fingerprint: " + data.fingerprint));
        }
        box.append(el("p", "hint", "Gắn vào GitHub: Repo → Settings → Deploy keys → Add deploy key (không cần tick Write access)."));
        const regenBtn = el("button", "button secondary btn-sm", "Tạo lại Key mới");
        regenBtn.type = "button";
        regenBtn.addEventListener("click", () => {
          if (!confirm("Tạo lại SSH Deploy Key cho " + siteName + "? Key cũ trên GitHub/GitLab sẽ ngừng hoạt động.")) return;
          loadDeployKeyInto(siteName, box, true, true);
        });
        box.append(regenBtn);
      } else {
        box.append(el("p", "hint", "Chưa tạo Deploy Key cho website này. Tạo key Ed25519 riêng biệt để pull private repo an toàn."));
        const genBtn = el("button", "button primary btn-sm", "Tạo SSH Deploy Key");
        genBtn.type = "button";
        genBtn.addEventListener("click", () => loadDeployKeyInto(siteName, box, true, false));
        box.append(genBtn);
      }
    } catch (err) {
      if (session === active) {
        box.replaceChildren(el("p", "notice error", err.message));
      }
    }
  }

  function renderHistoryFilter() {
    if (!historyFilter) return;
    const prev = historyFilter.value;
    historyFilter.replaceChildren(new Option("Tất cả website", ""));
    for (const s of deployData.sites || []) {
      historyFilter.append(new Option(s.name, s.name));
    }
    historyFilter.value = focusSite || prev;
  }

  function renderHistory() {
    if (!historyBody) return;
    historyBody.replaceChildren();
    const filter = historyFilter?.value || "";
    const rows = (deployData.history || []).filter((r) => !filter || r.site === filter);
    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "Chưa có lượt triển khai nào.");
      td.colSpan = 7;
      tr.append(td);
      historyBody.append(tr);
      return;
    }

    for (const rec of rows) {
      const tr = document.createElement("tr");
      tr.append(el("td", "mono", rec.site));

      const stTd = document.createElement("td");
      const [lbl, tone] = deployStatusMeta[rec.status] || ["—", "neutral"];
      const badge = el("span", "state", lbl);
      badge.dataset.tone = tone;
      stTd.append(badge);
      tr.append(stTd);

      const commitTd = document.createElement("td");
      commitTd.append(el("span", "commit-chip", rec.branch || "main"));
      if (rec.commit_sha) {
        commitTd.append(document.createTextNode(" "));
        commitTd.append(el("span", "commit-chip", rec.commit_sha.slice(0, 7)));
      }
      if (rec.commit_message) {
        commitTd.append(el("div", "hint", rec.commit_message));
      }
      if (rec.commit_author) {
        commitTd.append(el("div", "muted", "bởi " + rec.commit_author));
      }
      tr.append(commitTd);

      tr.append(el("td", "", triggerLabels[rec.trigger] || rec.trigger));
      tr.append(el("td", "mono", formatDuration(rec.duration_ms)));
      tr.append(el("td", "mono muted", formatDate(rec.started_at)));

      const actTd = document.createElement("td");
      const wrap = el("div", "heading-actions");
      const buildLogBtn = el("button", "button secondary btn-sm", "Build Log");
      buildLogBtn.type = "button";
      buildLogBtn.addEventListener("click", () => openBuildLogDialog(rec));
      wrap.append(buildLogBtn);
      const logBtn = el("button", "button secondary btn-sm", "Runtime Log");
      logBtn.type = "button";
      logBtn.addEventListener("click", () => window.rustpanelOpenSiteLogs?.(rec.site));
      wrap.append(logBtn);
      if (rec.status === "failed") {
        const aiBtn = el("button", "button secondary btn-sm", "Hỏi AI sửa lỗi");
        aiBtn.type = "button";
        aiBtn.addEventListener("click", () => {
          const sha = rec.commit_sha ? rec.commit_sha.slice(0, 7) : "không rõ";
          const prompt = `Lượt deploy website "${rec.site}" (nhánh ${rec.branch}, commit ${sha}) bị thất bại với lỗi: "${rec.summary}". Hãy đọc log của site "${rec.site}" và giúp mình chẩn đoán + đề xuất cách sửa.`;
          window.rustpanelAskAi?.(prompt);
        });
        wrap.append(aiBtn);
      }
      actTd.append(wrap);
      tr.append(actTd);

      historyBody.append(tr);
    }
  }

  function renderUptime() {
    if (!uptimeBody) return;
    uptimeBody.replaceChildren();
    if (uptimeUpdatedAt) {
      uptimeUpdatedAt.textContent = uptimeData.updated_at
        ? "Cập nhật gần nhất: " + formatDate(uptimeData.updated_at)
        : "Chưa kiểm tra";
    }
    const items = Array.isArray(uptimeData.sites) ? uptimeData.sites : [];
    if (!items.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "Chưa có dữ liệu giám sát. Nhấn \"Kiểm tra ngay\" hoặc chờ chu kỳ 60 giây.");
      td.colSpan = 6;
      tr.append(td);
      uptimeBody.append(tr);
      return;
    }

    for (const s of items) {
      const tr = document.createElement("tr");
      const nameTd = document.createElement("td");
      nameTd.append(el("strong", "mono", s.site), el("div", "muted", s.hostname));
      tr.append(nameTd);

      const stTd = document.createElement("td");
      const badge = el("span", "state");
      if (s.state === "up") {
        badge.textContent = "UP";
        badge.dataset.tone = "good";
      } else if (s.state === "down") {
        badge.textContent = "DOWN";
        badge.dataset.tone = "bad";
      } else {
        badge.textContent = "Chưa kiểm tra";
        badge.dataset.tone = "neutral";
      }
      stTd.append(badge);
      tr.append(stTd);

      tr.append(el("td", "mono", (s.uptime_percent ?? 0).toFixed(1) + "%"));
      tr.append(el("td", "mono", (s.avg_latency_ms ?? 0) + " ms"));
      tr.append(el("td", "mono", s.last_status_code ? String(s.last_status_code) : (s.last_error || "—")));

      const barsTd = document.createElement("td");
      const bars = el("div", "uptime-bars");
      const recent = (s.checks || []).slice(-30);
      for (const c of recent) {
        const b = el("span", "uptime-bar " + (c.up ? "up" : "down"));
        b.title = `${formatDate(c.checked_at)} · ${c.up ? "HTTP " + (c.status_code ?? "OK") : (c.error || "DOWN")} · ${c.latency_ms} ms`;
        bars.append(b);
      }
      barsTd.append(bars);
      tr.append(barsTd);
      uptimeBody.append(tr);
    }
  }

  async function saveConfig(site, patch) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg("Đang lưu cấu hình Git Auto-Deploy cho " + site + "…");
    try {
      const res = await request("deployments/config", { active, body: { site, ...patch } });
      if (session !== active) return;
      msg(res.message || "Đã lưu cấu hình.");
      await refreshDeployments();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function triggerDeploy(site) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg("Đang gửi lệnh triển khai " + site + "…");
    try {
      const res = await request("deployments/trigger", { active, body: { site } });
      if (session !== active) return;
      msg(
        res.queued_after_current
          ? `Website ${site} đang có lượt deploy khác chạy — đã xếp hàng tự chạy tiếp.`
          : `Đã bắt đầu triển khai website ${site}.`,
      );
      await refreshDeployments();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function refreshDeployments() {
    if (!session) return;
    const active = session;
    try {
      const data = await request("deployments", { active });
      if (session !== active) return;
      deployData = data;
      renderStats();
      renderSites();
      renderHistoryFilter();
      renderHistory();
      schedulePoll();
    } catch (err) {
      if (session === active) msg(err.message, true);
    }
  }

  async function refreshUptime(forceCheck = false) {
    if (!session) return;
    const active = session;
    if (forceCheck && checkNowBtn) checkNowBtn.disabled = true;
    try {
      const data = forceCheck
        ? await request("uptime/check", { active, body: {} })
        : await request("uptime", { active });
      if (session !== active) return;
      uptimeData = data;
      renderUptime();
    } catch (err) {
      if (session === active) msg(err.message, true);
    } finally {
      if (checkNowBtn) checkNowBtn.disabled = false;
    }
  }

  function schedulePoll() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    const hasRunning = (deployData.history || []).some((r) => r.status === "running");
    if (visible && session && hasRunning) {
      pollTimer = setTimeout(() => {
        if (visible && session && !document.hidden) refreshDeployments();
      }, 5000);
    }
  }

  async function openBuildLogDialog(rec) {
    const dlg = byId("deploy-log-dialog");
    const pre = byId("deploy-log-content");
    const meta = byId("deploy-log-meta");
    const aiBtn = byId("deploy-log-ai");
    if (!dlg || !pre || !session) return;
    const active = session;
    byId("deploy-log-title").textContent = "Build Log · " + rec.site;
    meta.textContent = `${triggerLabels[rec.trigger] || rec.trigger} · nhánh ${rec.branch || "main"}${rec.commit_sha ? " @ " + rec.commit_sha.slice(0, 7) : ""}`;
    pre.textContent = "Đang tải nhật ký triển khai…";
    if (aiBtn) {
      aiBtn.hidden = !(session.is_admin && rec.status === "failed");
      aiBtn.onclick = () => {
        dlg.close();
        window.rustpanelAskAi?.(`Lượt deploy website "${rec.site}" bị lỗi. Dưới đây là tóm tắt: "${rec.summary}". Hãy giúp chẩn đoán nguyên nhân.`);
      };
    }
    dlg.showModal();
    try {
      const data = await request("deployments/" + encodeURIComponent(rec.id) + "/log", { active });
      if (session !== active) return;
      pre.textContent = data.build_log || (data.summary ? "Tóm tắt: " + data.summary + "\n(Chưa có log chi tiết từ root helper.)" : "Chưa có log chi tiết cho lượt triển khai này.");
    } catch (err) {
      if (session === active) pre.textContent = "Không tải được Build Log: " + err.message;
    }
  }

  byId("deploy-log-copy")?.addEventListener("click", () => {
    const text = byId("deploy-log-content")?.textContent || "";
    if (text) copyText(text, "Build Log");
  });

  async function openRollbackDialog(siteName) {
    const dlg = byId("deploy-rollback-dialog");
    const listEl = byId("deploy-rollback-list");
    if (!dlg || !listEl || !session) return;
    const active = session;
    byId("deploy-rollback-title").textContent = "Rollback · " + siteName;
    notice("deploy-rollback-notice");
    listEl.replaceChildren(el("p", "hint", "Đang tải danh sách bản phát hành đã lưu…"));
    dlg.showModal();
    try {
      const data = await request("deployments/releases/" + encodeURIComponent(siteName), { active });
      if (session !== active) return;
      const releases = Array.isArray(data.releases) ? data.releases : [];
      listEl.replaceChildren();
      if (!releases.length) {
        listEl.append(el("p", "muted", "Chưa có bản phát hành cũ nào được lưu trong .rustpanel-releases/. Hãy deploy từ Git ít nhất 1 lần."));
        return;
      }
      for (const r of releases) {
        const row = el("div", "release-row");
        const info = el("div", "form-stack");
        const top = el("div", "heading-actions");
        top.append(el("strong", "mono", r.generation.slice(0, 8)));
        if (r.commit_sha) top.append(el("span", "commit-chip", r.commit_sha));
        if (r.active) {
          const b = el("span", "state", "Đang chạy");
          b.dataset.tone = "good";
          top.append(b);
        }
        info.append(top);
        const dt = r.created_at_epoch ? formatDate(new Date(r.created_at_epoch * 1000).toISOString()) : "—";
        info.append(el("span", "muted mono", dt));
        row.append(info);
        if (!r.active && session.can_write) {
          const restoreBtn = el("button", "button primary btn-sm", "Khôi phục bản này");
          restoreBtn.type = "button";
          restoreBtn.addEventListener("click", async () => {
            if (!confirm(`Rollback website "${siteName}" về bản ${r.generation.slice(0, 8)}? Thao tác không rebuild và chuyển symlink ngay khi kiểm tra sẵn sàng.`)) return;
            restoreBtn.disabled = true;
            notice("deploy-rollback-notice", "Đang khôi phục bản phát hành…");
            try {
              const res = await request("deployments/rollback", {
                active,
                body: { site: siteName, generation: r.generation },
              });
              if (session !== active) return;
              msg(res.message || "Rollback thành công.");
              dlg.close();
              await refreshDeployments();
            } catch (err) {
              if (session === active) notice("deploy-rollback-notice", err.message, true);
              restoreBtn.disabled = false;
            }
          });
          row.append(restoreBtn);
        }
        listEl.append(row);
      }
    } catch (err) {
      if (session === active) {
        listEl.replaceChildren();
        notice("deploy-rollback-notice", err.message, true);
      }
    }
  }

  for (const btn of tabButtons) {
    btn.addEventListener("click", () => switchTab(btn.dataset.deployTab));
  }
  historyFilter?.addEventListener("change", () => {
    focusSite = historyFilter.value;
    renderHistory();
  });
  refreshBtn?.addEventListener("click", () => {
    refreshDeployments();
    if (activeTab === "uptime") refreshUptime();
  });
  checkNowBtn?.addEventListener("click", () => refreshUptime(true));

  window.rustpanelOpenDeployments = (siteName) => {
    focusSite = siteName || "";
    switchTab("git");
    if (typeof window.rustpanelShowView === "function") window.rustpanelShowView("deployments");
    if (session) refreshDeployments();
  };

  document.addEventListener("rustpanel-view-changed", (ev) => {
    visible = ev.detail?.view === "deployments";
    if (visible && session) {
      refreshDeployments();
      refreshUptime();
    } else if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  });

  document.addEventListener("rustpanel-session-changed", () => {
    deployData = { sites: [], history: [], stats: {} };
    uptimeData = { updated_at: null, sites: [] };
    focusSite = "";
    visible = false;
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    msg();
  });
})();
