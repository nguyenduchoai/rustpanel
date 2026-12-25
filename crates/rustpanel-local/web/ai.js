"use strict";
(() => {
  const drawer = byId("ai-drawer");
  const openBtn = byId("open-ai-drawer");
  const closeBtn = byId("close-ai-drawer");
  const messagesEl = byId("ai-chat-messages");
  const chatForm = byId("ai-chat-form");
  const chatInput = byId("ai-chat-input");
  const chatNotice = (text = "", bad = false) => notice("ai-drawer-notice", text, bad);

  const providersBody = byId("ai-providers-body");
  const providerForm = byId("ai-provider-form");
  const fastSelect = byId("ai-fast-select");
  const deepSelect = byId("ai-deep-select");
  const memoryList = byId("ai-memory-list");
  const auditBody = byId("ai-audit-body");
  const wdStrip = byId("wd-status-strip");
  const wdReportBox = byId("wd-report-box");
  const wdReportTitle = byId("wd-report-title");
  const wdReportText = byId("wd-report-text");
  const mcpCmdEl = byId("ai-mcp-commands");
  const auditTime = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" });
  const wdNotice = (text = "", bad = false) => notice("wd-notice", text, bad);

  let aiConfig = null;
  let chatHistory = [];
  let initialLoaded = false;
  let busy = false;

  const cfgNotice = (text = "", bad = false) => notice("ai-config-notice", text, bad);

  const presets = {
    anthropic: { id: "claude-sonnet", name: "Claude Sonnet", model: "claude-sonnet-4-5", base_url: "" },
    openai: { id: "gpt-main", name: "OpenAI GPT", model: "gpt-4o", base_url: "" },
    gemini: { id: "gemini-flash", name: "Gemini Flash", model: "gemini-2.5-flash", base_url: "" },
  };

  function openDrawer() {
    if (!session) return;
    drawer.hidden = false;
    drawer.classList.add("open");
    byId("ai-context-pill").textContent = "Đang xem: " + (location.hash.replace("#", "") || "overview");
    chatInput.focus();
  }

  function closeDrawer() {
    drawer.classList.remove("open");
    drawer.hidden = true;
  }

  function appendChatBubble(role, data) {
    const wrap = document.createElement("div");
    wrap.className = "ai-bubble ai-bubble-" + role;

    if (role === "assistant" && Array.isArray(data.tools_used) && data.tools_used.length) {
      const chips = document.createElement("div");
      chips.className = "ai-tool-chips";
      for (const tool of data.tools_used) {
        const chip = document.createElement("span");
        chip.className = "ai-tool-chip";
        chip.textContent = "✓ " + tool;
        chips.append(chip);
      }
      wrap.append(chips);
    }

    const body = document.createElement("div");
    body.className = "ai-bubble-text";
    body.textContent = typeof data === "string" ? data : (data.reply || "");
    wrap.append(body);

    if (role === "assistant" && (data.provider_name || data.severity)) {
      const meta = document.createElement("div");
      meta.className = "ai-bubble-meta";
      const parts = [];
      if (data.severity) parts.push("Mức độ: " + data.severity.toUpperCase());
      if (data.provider_name) parts.push(data.provider_name + " (" + data.model + ")");
      if (data.failover_used) parts.push("Auto-Failover");
      if (Number.isFinite(data.latency_ms)) parts.push(data.latency_ms + " ms");
      meta.textContent = parts.join(" · ");
      wrap.append(meta);
    }

    if (role === "assistant" && Array.isArray(data.auto_executed) && data.auto_executed.length) {
      const autoBox = document.createElement("div");
      autoBox.className = "ai-auto-box";
      const heading = document.createElement("strong");
      heading.textContent = "Đã tự động thực thi (Chế độ Auto · Tier-1):";
      autoBox.append(heading);
      for (const item of data.auto_executed) {
        const line = document.createElement("div");
        line.textContent = (item.ok ? "✓ " : "✗ ") + describeAction(item.action || {}) +
          (item.error ? " — " + item.error : "");
        autoBox.append(line);
      }
      wrap.append(autoBox);
    }

    if (role === "assistant" && Array.isArray(data.proposed_actions) && data.proposed_actions.length) {
      const bar = document.createElement("div");
      bar.className = "ai-actions-row";
      const tier1Actions = data.proposed_actions.filter((a) => !isDestructiveAction(a));
      if (tier1Actions.length >= 2) {
        const allBtn = document.createElement("button");
        allBtn.type = "button";
        allBtn.className = "button primary btn-sm";
        allBtn.textContent = "Duyệt & chạy tất cả (" + tier1Actions.length + " bước)";
        allBtn.addEventListener("click", () => runBatchActions(tier1Actions, allBtn, bar, wrap));
        bar.append(allBtn);
      }
      for (const act of data.proposed_actions) {
        const btn = document.createElement("button");
        btn.type = "button";
        const destructive = isDestructiveAction(act);
        btn.className = (destructive || act.action === "firewall_block_ip") ? "button danger btn-sm" : "button secondary btn-sm";
        btn.textContent = (destructive ? "⚠ Tier-2: " : "Duyệt: ") + describeAction(act);
        btn.title = act.reason || "";
        btn.addEventListener("click", () => runApprovedAction(act, btn, wrap));
        bar.append(btn);
      }
      wrap.append(bar);
    }

    messagesEl.append(wrap);
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  function isDestructiveAction(act) {
    return ["delete_site", "delete_site_file", "delete_database", "delete_cron_job"].includes(act?.action);
  }

  function describeAction(act) {
    switch (act?.action) {
      case "create_site": return "Tạo website " + (act.site?.name || "");
      case "update_site": return "Cập nhật site " + act.site;
      case "redeploy_site": return "Triển khai lại " + act.site;
      case "enable_https": return "Bật HTTPS " + act.site;
      case "restart_site": return "Restart " + act.site;
      case "start_site": return "Bật " + act.site;
      case "stop_site": return "Dừng " + act.site;
      case "delete_site": return "Xoá website " + act.site + (act.purge_files ? " (+mã nguồn)" : "");
      case "write_site_file": return "Lưu tệp " + act.site + ":" + act.rel_path;
      case "delete_site_file": return "Xoá tệp " + act.site + ":" + act.rel_path;
      case "create_database": return "Tạo DB " + act.engine + "/" + act.db_name;
      case "reset_database_password": return "Đổi mật khẩu DB " + act.username;
      case "delete_database": return "Xoá DB " + act.engine + "/" + act.db_name;
      case "upsert_cron_job": return "Lưu Cron " + (act.job?.id || "");
      case "run_cron_job": return "Chạy thử Cron " + act.id;
      case "delete_cron_job": return "Xoá Cron " + act.id;
      case "control_docker_container": return "Docker " + act.docker_action + " " + act.container_id;
      case "deploy_docker_stack": return "Triển khai stack " + act.stack_name;
      case "firewall_allow_port": return "Mở cổng " + act.port + "/" + act.proto;
      case "firewall_remove_port": return "Đóng cổng " + act.port + "/" + act.proto;
      case "firewall_block_ip": return "Chặn IP " + act.ip;
      case "firewall_unblock_ip": return "Bỏ chặn " + act.ip;
      case "fail2ban_unban": return "Mở khoá " + act.ip;
      case "malware_scan_start": return "Quét mã độc (" + act.scope + ")";
      case "install_runtime": return "Cài runtime " + act.runtime_label;
      case "backup_now": return "Sao lưu ngay " + act.site + " (" + act.profile + ")";
      case "set_backup_schedule": return "Lịch sao lưu " + act.site + (act.hour_utc === null ? " (tắt)" : " (" + act.hour_utc + ":00 UTC)");
      case "install_cloudflared": return "Cài Cloudflare Tunnel";
      case "start_quick_tunnel": return "Mở Quick Tunnel → " + act.target_url;
      case "stop_tunnel": return "Dừng Cloudflare Tunnel";
      case "save_incident_note": return "Lưu runbook: " + act.title;
      default: return act?.action || "Thao tác";
    }
  }

  function showActionResultDetails(res, wrap) {
    if (!wrap || !res) return;
    if (res.password) {
      const box = document.createElement("div");
      box.className = "ai-result-creds";
      box.textContent =
        "Thông tin kết nối (chỉ hiện 1 lần): Engine=" + (res.engine || "") +
        (res.db_name ? " | DB=" + res.db_name : "") +
        " | User=" + (res.username || "") +
        " | Password=" + res.password;
      wrap.append(box);
    }
    if (res.status?.public_url) {
      const box = document.createElement("div");
      box.className = "ai-result-creds";
      box.textContent = "Cloudflare Tunnel URL: " + res.status.public_url;
      wrap.append(box);
    }
  }

  function notifyPanelsAfterAction(actionName) {
    if (["backup_now", "set_backup_schedule"].includes(actionName)) {
      document.dispatchEvent(new Event("rustpanel-backups-updated"));
    }
    if (["install_cloudflared", "start_quick_tunnel", "stop_tunnel"].includes(actionName)) {
      document.dispatchEvent(new Event("rustpanel-tunnel-refresh"));
    }
    if (["create_site", "update_site", "redeploy_site", "enable_https", "restart_site", "start_site", "stop_site", "delete_site"].includes(actionName)) {
      if (typeof refresh === "function") refresh();
    }
  }

  async function runApprovedAction(act, btn, wrap) {
    if (!session || btn.disabled) return;
    let payload = act;
    if (isDestructiveAction(act)) {
      const ok = window.confirm(
        "CẢNH BÁO TIER-2 (PHÁ HUỶ):\nBạn có chắc chắn muốn thực hiện: " + describeAction(act) + "?\nLý do: " + (act.reason || ""),
      );
      if (!ok) return;
      payload = { ...act, confirm: true };
    }
    btn.disabled = true;
    chatNotice("Đang gửi lệnh đã duyệt tới mpn-root…");
    try {
      const res = await request("ai/execute", { active: session, body: payload });
      btn.textContent = "✓ Đã thực thi: " + describeAction(act);
      chatNotice(res.message || "Thao tác hoàn tất.");
      showActionResultDetails(res, wrap);
      notifyPanelsAfterAction(act.action);
      if (act.action === "save_incident_note") await refreshMemory();
      await refreshAudit();
    } catch (e) {
      btn.disabled = false;
      chatNotice(e.message, true);
    }
  }

  async function runBatchActions(actions, allBtn, bar, wrap) {
    if (!session || allBtn.disabled) return;
    allBtn.disabled = true;
    chatNotice("Đang thực thi kế hoạch " + actions.length + " bước…");
    try {
      const res = await request("ai/execute-batch", { active: session, body: { actions } });
      allBtn.textContent = res.ok
        ? "✓ Đã chạy xong " + res.completed + "/" + res.total + " bước"
        : "⚠ Hoàn thành " + res.completed + "/" + res.total + " bước";
      for (const b of bar.querySelectorAll("button")) {
        if (b !== allBtn && !b.textContent.startsWith("⚠ Tier-2:")) b.disabled = true;
      }
      for (const item of res.results || []) {
        if (item.ok && item.result) showActionResultDetails(item.result, wrap);
        if (item.ok) notifyPanelsAfterAction(item.action);
      }
      chatNotice(res.ok ? "Đã hoàn thành toàn bộ kế hoạch." : "Kế hoạch dừng do có bước lỗi — kiểm tra nhật ký AI Audit.", !res.ok);
      await refreshAudit();
    } catch (e) {
      allBtn.disabled = false;
      chatNotice(e.message, true);
    }
  }

  async function refreshAudit() {
    if (!session || !auditBody) return;
    const active = session;
    try {
      const items = await request("ai/audit", { active });
      if (session !== active) return;
      auditBody.replaceChildren();
      for (const entry of items || []) {
        const tr = document.createElement("tr");
        const tdTime = document.createElement("td");
        tdTime.className = "mono";
        const dt = new Date(entry.timestamp);
        tdTime.textContent = Number.isNaN(dt.valueOf()) ? entry.timestamp : auditTime.format(dt);

        const tdActor = document.createElement("td");
        tdActor.className = "mono";
        tdActor.textContent = (entry.actor || "ai") + " · " + (entry.tier || "tier1");

        const tdAction = document.createElement("td");
        tdAction.className = "mono";
        tdAction.textContent = entry.action || "";

        const tdTarget = document.createElement("td");
        tdTarget.className = "mono";
        tdTarget.textContent = entry.target || "—";

        const tdRes = document.createElement("td");
        const st = document.createElement("span");
        st.className = "state";
        st.dataset.tone = entry.ok ? "good" : "bad";
        st.textContent = (entry.ok ? "OK" : "Lỗi") + (entry.detail ? " · " + entry.detail : "");
        tdRes.append(st);

        tr.append(tdTime, tdActor, tdAction, tdTarget, tdRes);
        auditBody.append(tr);
      }
      const empty = byId("ai-audit-empty");
      if (empty) empty.hidden = (items || []).length > 0;
    } catch {}
  }

  async function sendChat(text, deep = false) {
    if (!session || busy) return;
    const msg = text.trim();
    if (!msg) return;
    const active = session;
    busy = true;
    byId("ai-chat-submit").disabled = true;
    chatNotice("Đang đọc ngữ cảnh VPS và hỏi AI…");
    appendChatBubble("user", msg);
    chatInput.value = "";
    try {
      const page = location.hash.replace("#", "") || "overview";
      const res = await request("ai/chat", {
        active,
        body: { message: msg, history: chatHistory.slice(-8), page, deep },
      });
      if (session !== active) return;
      chatNotice();
      appendChatBubble("assistant", res);
      chatHistory.push({ role: "user", content: msg }, { role: "assistant", content: res.reply || "" });
      await refreshAiConfig();
      if (Array.isArray(res.auto_executed) && res.auto_executed.length) await refreshAudit();
    } catch (e) {
      if (session === active) chatNotice(e.message, true);
    } finally {
      busy = false;
      byId("ai-chat-submit").disabled = false;
    }
  }

  function renderProviders() {
    const list = aiConfig?.providers || [];
    providersBody.replaceChildren();
    fastSelect.replaceChildren(new Option("Tự động theo ưu tiên", ""));
    deepSelect.replaceChildren(new Option("Tự động theo ưu tiên", ""));

    for (const p of list) {
      fastSelect.append(new Option(p.name + " (" + p.model + ")", p.id));
      deepSelect.append(new Option(p.name + " (" + p.model + ")", p.id));

      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = p.name + " ";
      const idSpan = document.createElement("span");
      idSpan.className = "muted mono";
      idSpan.textContent = "(" + p.kind + " · #" + p.priority + ")";
      tdName.append(idSpan);

      const tdModel = document.createElement("td");
      tdModel.className = "mono";
      tdModel.textContent = p.model + (p.base_url ? " @ " + p.base_url : "");

      const tdKey = document.createElement("td");
      tdKey.className = "mono";
      tdKey.textContent = p.has_api_key ? p.api_key_hint : "Chưa có key";

      const tdState = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "state";
      badge.dataset.tone = p.enabled ? "good" : "neutral";
      badge.textContent = p.enabled ? "Đang bật" : "Tắt";
      tdState.append(badge);

      const tdAct = document.createElement("td");
      tdAct.className = "heading-actions";
      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "button secondary btn-sm";
      testBtn.textContent = "Thử";
      testBtn.addEventListener("click", () => testSavedProvider(p, testBtn));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "button danger btn-sm";
      delBtn.textContent = "Xoá";
      delBtn.addEventListener("click", () => removeProvider(p.id));
      tdAct.append(testBtn, delBtn);

      tr.append(tdName, tdModel, tdKey, tdState, tdAct);
      providersBody.append(tr);
    }
    fastSelect.value = aiConfig?.fast_provider_id || "";
    deepSelect.value = aiConfig?.deep_provider_id || "";
    byId("ai-providers-empty").hidden = list.length > 0;
  }

  function renderConfig() {
    if (!aiConfig) return;
    byId("ai-enabled").checked = Boolean(aiConfig.enabled);
    byId("ai-mode").value = aiConfig.mode || "guarded";
    byId("ai-allow-logs").checked = Boolean(aiConfig.allow_log_reading);
    byId("ai-telegram-chat").value = aiConfig.telegram_chat_id || "";
    byId("ai-webhook-url").value = aiConfig.alert_webhook_url || "";
    byId("ai-telegram-token").placeholder = aiConfig.has_telegram_token ? "Đã lưu token (bỏ trống để giữ nguyên)" : "123456:ABC-DEF...";
    const u = aiConfig.usage || {};
    const usedTok = (u.input_tokens || 0) + (u.output_tokens || 0);
    const limitTok = Number(aiConfig.monthly_token_limit || 0);
    if (byId("ai-token-limit")) byId("ai-token-limit").value = String(limitTok);
    byId("ai-usage-badge").textContent =
      "Tháng " + (u.month || "hiện tại") + ": " + (u.requests || 0) + " lượt · " +
      usedTok + (limitTok > 0 ? " / " + limitTok : "") + " tokens";
    renderWatchdogConfig(aiConfig.watchdog || {});
    renderProviders();
  }

  function renderWatchdogConfig(w) {
    if (!byId("wd-enabled")) return;
    byId("wd-enabled").checked = Boolean(w.enabled);
    byId("wd-auto-block").checked = Boolean(w.auto_block_attackers);
    byId("wd-auto-heal").checked = Boolean(w.auto_heal_sites);
    byId("wd-interval").value = String(w.interval_secs || 180);
    byId("wd-risk").value = String(w.risk_threshold || 45);
    byId("wd-cpu").value = String(w.cpu_alert_percent || 90);
    byId("wd-ram").value = String(w.ram_alert_percent || 90);
    byId("wd-disk").value = String(w.disk_alert_percent || 85);
    byId("wd-digest-hour").value = typeof w.daily_digest_hour_utc === "number" ? String(w.daily_digest_hour_utc) : "";
  }

  function readWatchdogForm() {
    if (!byId("wd-enabled")) return null;
    const rawHour = byId("wd-digest-hour").value;
    return {
      enabled: byId("wd-enabled").checked,
      interval_secs: Number(byId("wd-interval").value || 180),
      risk_threshold: Number(byId("wd-risk").value || 45),
      auto_block_attackers: byId("wd-auto-block").checked,
      auto_heal_sites: byId("wd-auto-heal").checked,
      cpu_alert_percent: Number(byId("wd-cpu").value || 90),
      ram_alert_percent: Number(byId("wd-ram").value || 90),
      disk_alert_percent: Number(byId("wd-disk").value || 85),
      daily_digest_hour_utc: rawHour === "" ? null : Number(rawHour),
    };
  }

  function renderWatchdogStatus(cfg, st) {
    if (!wdStrip) return;
    wdStrip.replaceChildren();
    const add = (label, tone, text) => {
      const chip = document.createElement("div");
      chip.className = "status-chip";
      const s = document.createElement("strong");
      s.textContent = label;
      const b = document.createElement("span");
      b.className = "state";
      b.dataset.tone = tone;
      b.textContent = text;
      chip.append(s, b);
      wdStrip.append(chip);
    };
    add("Watchdog 24/7", cfg?.enabled ? "good" : "neutral", cfg?.enabled ? "Đang bật (" + (cfg.interval_secs || 180) + "s)" : "Đang tắt");
    const tone = st?.last_status === "healthy" ? "good" : st?.last_status === "alert" ? "bad" : st?.last_status === "mitigated" ? "busy" : "neutral";
    add("Trạng thái", tone, st?.last_summary || "Chưa chạy quét");
    add("Thống kê", "neutral",
      (st?.total_scans || 0) + " quét · " +
      (st?.total_ai_wakeups || 0) + " gọi AI · " +
      (st?.total_auto_blocks || 0) + " IP chặn · " +
      (st?.total_auto_heals || 0) + " site hồi sinh");
    if (st?.last_scan_at) {
      const dt = new Date(st.last_scan_at);
      add("Quét cuối", "neutral", Number.isNaN(dt.valueOf()) ? st.last_scan_at : auditTime.format(dt));
    }
    if (st?.last_ai_diagnosis || (Array.isArray(st?.recent_findings) && st.recent_findings.length)) {
      wdReportTitle.textContent = "Kết quả Watchdog gần nhất (Risk: " + (st.last_risk_score || 0) + "/100)";
      const parts = [];
      if (Array.isArray(st.recent_findings) && st.recent_findings.length) {
        parts.push("Phát hiện:\n- " + st.recent_findings.join("\n- "));
      }
      if (st.last_ai_diagnosis) parts.push("AI chẩn đoán:\n" + st.last_ai_diagnosis);
      wdReportText.textContent = parts.join("\n\n");
      wdReportBox.hidden = false;
    }
  }

  async function refreshWatchdog() {
    if (!session || !wdStrip) return;
    const active = session;
    try {
      const data = await request("ai/watchdog", { active });
      if (session !== active) return;
      renderWatchdogStatus(data.config, data.status);
    } catch {}
  }

  async function refreshAiConfig() {
    if (!session) return;
    const active = session;
    try {
      aiConfig = await request("ai/config", { active });
      if (session !== active) return;
      renderConfig();
    } catch (e) {
      if (session === active) cfgNotice(e.message, true);
    }
  }

  async function saveFullConfig(nextProviders, messageText) {
    if (!session) return;
    const active = session;
    const body = {
      enabled: byId("ai-enabled").checked,
      mode: byId("ai-mode").value,
      allow_log_reading: byId("ai-allow-logs").checked,
      fast_provider_id: fastSelect.value || null,
      deep_provider_id: deepSelect.value || null,
      providers: nextProviders,
      alert_webhook_url: byId("ai-webhook-url").value.trim() || null,
      telegram_bot_token: byId("ai-telegram-token").value.trim() || null,
      clear_telegram_token: false,
      telegram_chat_id: byId("ai-telegram-chat").value.trim(),
      monthly_token_limit: byId("ai-token-limit") ? Number(byId("ai-token-limit").value || 0) : null,
      watchdog: readWatchdogForm(),
    };
    cfgNotice("Đang lưu cấu hình AI…");
    try {
      aiConfig = await request("ai/config", { active, body });
      if (session !== active) return;
      byId("ai-telegram-token").value = "";
      renderConfig();
      await refreshWatchdog();
      cfgNotice(messageText || "Đã lưu cấu hình AI & cảnh báo.");
    } catch (e) {
      if (session === active) cfgNotice(e.message, true);
    }
  }

  function currentProvidersForUpdate(overrideProvider = null, removeId = null) {
    const out = [];
    for (const p of aiConfig?.providers || []) {
      if (p.id === removeId) continue;
      if (overrideProvider && p.id === overrideProvider.id) continue;
      out.push({
        id: p.id,
        name: p.name,
        kind: p.kind,
        model: p.model,
        base_url: p.base_url || null,
        api_key: null,
        clear_api_key: false,
        enabled: p.enabled,
        priority: p.priority,
      });
    }
    if (overrideProvider) out.push(overrideProvider);
    return out;
  }

  async function testSavedProvider(p, btn) {
    if (!session || btn.disabled) return;
    btn.disabled = true;
    cfgNotice("Đang kiểm tra kết nối tới " + p.name + " (" + p.model + ")…");
    try {
      const res = await request("ai/test", {
        active: session,
        body: {
          provider: {
            id: p.id,
            name: p.name,
            kind: p.kind,
            model: p.model,
            base_url: p.base_url || null,
            api_key: null,
            clear_api_key: false,
            enabled: true,
            priority: p.priority,
          },
        },
      });
      cfgNotice("✓ Kết nối thành công " + p.name + " (" + res.latency_ms + " ms): " + res.reply);
    } catch (e) {
      cfgNotice(e.message, true);
    } finally {
      btn.disabled = false;
    }
  }

  async function removeProvider(id) {
    const next = currentProvidersForUpdate(null, id);
    await saveFullConfig(next, "Đã xoá AI provider " + id + ".");
  }

  async function refreshMemory() {
    if (!session) return;
    const active = session;
    try {
      const notes = await request("ai/memory", { active });
      if (session !== active) return;
      memoryList.replaceChildren();
      for (const n of notes || []) {
        const li = document.createElement("li");
        const head = document.createElement("strong");
        head.textContent = "[" + String(n.severity || "info").toUpperCase() + "] " + n.title;
        const p = document.createElement("p");
        p.textContent = n.summary;
        const del = document.createElement("button");
        del.type = "button";
        del.className = "button secondary btn-sm";
        del.textContent = "Xoá ghi nhớ";
        del.addEventListener("click", async () => {
          await request("ai/memory/" + encodeURIComponent(n.id) + "/delete", { active: session, body: {} });
          await refreshMemory();
        });
        li.append(head, p, del);
        memoryList.append(li);
      }
      byId("ai-memory-empty").hidden = (notes || []).length > 0;
    } catch (e) {
      if (session === active) cfgNotice(e.message, true);
    }
  }

  function renderMcpSnippet() {
    const host = location.hostname || "IP-VPS";
    mcpCmdEl.textContent =
      "# Claude Code (SSH MCP)\n" +
      "claude mcp add rustpanel -- ssh root@" + host + " rustpanel-mcp\n\n" +
      "# Codex / LightCode / Cursor (command stdio)\n" +
      "ssh root@" + host + " rustpanel-mcp";
  }

  openBtn?.addEventListener("click", openDrawer);
  closeBtn?.addEventListener("click", closeDrawer);
  chatForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    sendChat(chatInput.value);
  });
  byId("ai-quick-prompts")?.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-prompt]");
    if (btn) sendChat(btn.dataset.prompt, btn.dataset.deep === "1");
  });

  byId("ai-settings-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    saveFullConfig(currentProvidersForUpdate(), "Đã lưu cấu hình Trợ lý AI.");
  });

  byId("ai-provider-kind")?.addEventListener("change", () => {
    const p = presets[byId("ai-provider-kind").value];
    if (!p) return;
    byId("ai-provider-id").value = p.id;
    byId("ai-provider-name").value = p.name;
    byId("ai-provider-model").value = p.model;
    byId("ai-provider-base").value = p.base_url;
  });

  providerForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const provider = {
      id: byId("ai-provider-id").value.trim().toLowerCase(),
      name: byId("ai-provider-name").value.trim(),
      kind: byId("ai-provider-kind").value,
      model: byId("ai-provider-model").value.trim(),
      base_url: byId("ai-provider-base").value.trim() || null,
      api_key: byId("ai-provider-key").value.trim() || null,
      clear_api_key: false,
      enabled: true,
      priority: Number(byId("ai-provider-priority").value || 10),
    };
    const next = currentProvidersForUpdate(provider);
    byId("ai-enabled").checked = true;
    await saveFullConfig(next, "Đã lưu provider " + provider.name + ".");
    byId("ai-provider-key").value = "";
  });

  byId("ai-memory-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session) return;
    try {
      await request("ai/memory", {
        active: session,
        body: {
          title: byId("ai-mem-title").value.trim(),
          summary: byId("ai-mem-summary").value.trim(),
          severity: byId("ai-mem-sev").value,
        },
      });
      byId("ai-memory-form").reset();
      await refreshMemory();
    } catch (err) {
      cfgNotice(err.message, true);
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "j") {
      if (!session?.is_admin) return;
      e.preventDefault();
      if (drawer.hidden) openDrawer();
      else closeDrawer();
    } else if (e.key === "Escape" && !drawer.hidden) {
      closeDrawer();
    }
  });

  document.addEventListener("rustpanel-view-changed", (ev) => {
    const view = ev.detail?.view || "overview";
    byId("ai-context-pill").textContent = "Đang xem: " + view;
  });

  byId("ai-audit-refresh")?.addEventListener("click", refreshAudit);

  byId("ai-watchdog-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    wdNotice("Đang lưu cấu hình AI Watchdog 24/7…");
    await saveFullConfig(currentProvidersForUpdate(), "Đã lưu cấu hình AI Watchdog 24/7.");
    wdNotice("Đã lưu cấu hình AI Watchdog 24/7.");
  });

  byId("wd-run-btn")?.addEventListener("click", async () => {
    if (!session) return;
    const active = session;
    const btn = byId("wd-run-btn");
    btn.disabled = true;
    wdNotice("Đang chạy chu kỳ quét Watchdog (0-token Rust + AI nếu có bất thường)…");
    try {
      const res = await request("ai/watchdog/run", { active, body: {} });
      if (session !== active) return;
      renderWatchdogStatus(aiConfig?.watchdog || {}, res.status);
      wdNotice(res.summary || "Đã hoàn tất quét Watchdog.");
      if (res.ai_diagnosis || (res.findings && res.findings.length)) {
        wdReportTitle.textContent = "Kết quả quét Watchdog vừa chạy (Risk: " + (res.risk_score || 0) + "/100)";
        const lines = [];
        if (res.findings?.length) lines.push("Phát hiện:\n- " + res.findings.join("\n- "));
        if (res.ai_diagnosis) lines.push("AI chẩn đoán:\n" + res.ai_diagnosis);
        wdReportText.textContent = lines.join("\n\n");
        wdReportBox.hidden = false;
      }
      await refreshAudit();
      await refreshMemory();
    } catch (err) {
      if (session === active) wdNotice(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  byId("wd-digest-btn")?.addEventListener("click", async () => {
    if (!session) return;
    const active = session;
    const btn = byId("wd-digest-btn");
    btn.disabled = true;
    wdNotice("Đang tổng hợp báo cáo sức khoẻ VPS hằng ngày…");
    try {
      const res = await request("ai/watchdog/digest", { active, body: {} });
      if (session !== active) return;
      renderWatchdogStatus(aiConfig?.watchdog || {}, res.status);
      wdReportTitle.textContent = "Báo cáo sức khoẻ VPS ngày " + (res.date || "");
      wdReportText.textContent = res.digest || "";
      wdReportBox.hidden = false;
      wdNotice(res.alert_channel_configured
        ? "Đã tổng hợp và gửi báo cáo tới Telegram / Webhook."
        : "Đã tổng hợp báo cáo (chưa cấu hình Telegram/Webhook để đẩy ra ngoài).");
    } catch (err) {
      if (session === active) wdNotice(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!session?.is_admin) return;
    renderMcpSnippet();
    if (!initialLoaded) {
      initialLoaded = true;
      refreshAiConfig();
      refreshMemory();
      refreshAudit();
      refreshWatchdog();
    }
  });

  window.rustpanelAskAi = (prompt) => {
    if (!session) return;
    openDrawer();
    chatInput.value = prompt || "";
    chatInput.focus();
  };

  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    chatHistory = [];
    messagesEl.replaceChildren();
    if (auditBody) auditBody.replaceChildren();
    if (wdStrip) wdStrip.replaceChildren();
    if (wdReportBox) wdReportBox.hidden = true;
    wdNotice();
    closeDrawer();
    cfgNotice();
  });
})();
