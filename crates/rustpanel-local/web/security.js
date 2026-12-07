"use strict";
(() => {
  const postureEl = byId("security-posture");
  const triageBox = byId("sec-triage-box");
  const riskBadge = byId("sec-risk-badge");
  const alertsList = byId("sec-triage-alerts");
  const portsBody = byId("sec-ports-body");
  const trafficBox = byId("sec-traffic-summary");
  const aiBox = byId("sec-triage-ai");
  const aiText = byId("sec-triage-ai-text");
  const aiActions = byId("sec-triage-actions");
  let initialLoaded = false;
  let busy = false;

  const msg = (text = "", bad = false) => notice("security-notice", text, bad);

  function addChip(labelText, active, activeText, inactiveText) {
    const chip = document.createElement("div");
    chip.className = "status-chip";
    const label = document.createElement("strong");
    label.textContent = labelText;
    const state = document.createElement("span");
    state.className = "state";
    state.dataset.tone = active ? "good" : "neutral";
    state.textContent = active ? activeText : inactiveText;
    chip.append(label, state);
    postureEl.append(chip);
  }

  function renderPosture(data) {
    const p = data?.posture || data || {};
    postureEl.replaceChildren();
    addChip(
      "Tường lửa (" + (p.firewall_backend || "none") + ")",
      Boolean(p.firewall_active),
      "Đang bật",
      "Chưa bật",
    );
    addChip("Fail2ban", Boolean(p.fail2ban_active), "Đang bảo vệ", "Chưa bật");
    addChip("WAF ModSecurity", Boolean(p.waf_available), "Sẵn sàng", "Chưa cài");
    addChip("ClamAV / Maldet", Boolean(p.clamav_installed || p.maldet_installed), "Đã cài", "Chưa cài");
    addChip("Rate Limit", Boolean(p.nginx_rate_limit_enabled), "Đang bật", "Chưa bật");
    const jails = data?.fail2ban?.jails || [];
    if (jails.length) {
      const banned = jails.reduce((sum, j) => sum + Number(j.currently_banned || 0), 0);
      addChip("Fail2ban Jails (" + jails.length + ")", true, banned + " IP đang cấm", "Sẵn sàng");
    }
  }

  function renderActionButtons(actions) {
    aiActions.replaceChildren();
    for (const act of actions || []) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = act.action === "firewall_block_ip" ? "button danger btn-sm" : "button secondary btn-sm";
      let label = "Thực thi";
      if (act.action === "firewall_block_ip") label = "Chặn IP " + act.ip;
      else if (act.action === "firewall_unblock_ip") label = "Bỏ chặn " + act.ip;
      else if (act.action === "malware_scan_start") label = "Quét mã độc (" + act.scope + ")";
      else if (act.action === "restart_site") label = "Restart " + act.site;
      else if (act.action === "fail2ban_unban") label = "Mở khoá " + act.ip;
      btn.textContent = "Duyệt: " + label;
      btn.title = act.reason || "";
      btn.addEventListener("click", async () => {
        if (!session || btn.disabled) return;
        btn.disabled = true;
        msg("Đang thực thi thao tác bảo mật đã duyệt…");
        try {
          const res = await request("ai/execute", { active: session, body: act });
          btn.textContent = "✓ Đã xong: " + label;
          msg(res.message || "Đã thực thi thành công.");
          await refreshSecurity();
        } catch (e) {
          btn.disabled = false;
          msg(e.message, true);
        }
      });
      aiActions.append(btn);
    }
  }

  function renderTriage(res) {
    const t = res?.triage || {};
    triageBox.hidden = false;
    const score = Number(t.risk_score || 0);
    riskBadge.textContent = "Điểm rủi ro: " + score + "/100";
    riskBadge.dataset.tone = score >= 50 ? "bad" : score >= 20 ? "busy" : "good";

    alertsList.replaceChildren();
    const alerts = Array.isArray(t.alerts) ? t.alerts : [];
    if (!alerts.length) {
      const li = document.createElement("li");
      li.textContent = "Chưa phát hiện dấu hiệu lộ cổng DB hoặc tấn công nghiêm trọng trong mẫu kiểm tra.";
      alertsList.append(li);
    } else {
      for (const a of alerts) {
        const li = document.createElement("li");
        li.textContent = a;
        alertsList.append(li);
      }
    }

    portsBody.replaceChildren();
    for (const p of t.listening_ports || []) {
      const tr = document.createElement("tr");
      const tdProto = document.createElement("td");
      tdProto.className = "mono";
      tdProto.textContent = p.proto + " :" + p.port;
      const tdAddr = document.createElement("td");
      tdAddr.className = "mono";
      tdAddr.textContent = p.address;
      const tdProc = document.createElement("td");
      tdProc.textContent = p.process;
      const tdState = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "state";
      if (p.warning) {
        badge.dataset.tone = "bad";
        badge.textContent = p.warning;
      } else if (p.exposed_public) {
        badge.dataset.tone = "neutral";
        badge.textContent = "Công khai";
      } else {
        badge.dataset.tone = "good";
        badge.textContent = "Nội bộ (127.0.0.1)";
      }
      tdState.append(badge);
      tr.append(tdProto, tdAddr, tdProc, tdState);
      portsBody.append(tr);
    }

    const trf = t.traffic || {};
    const probes = trf.attack_probes || {};
    const waf = t.waf_hits || {};
    const topIp = (trf.top_ips || [])[0];
    trafficBox.textContent =
      "Mẫu log: " + (trf.sampled_requests || 0) + " req (" +
      (trf.status_4xx || 0) + " lỗi 4xx, " + (trf.status_5xx || 0) + " lỗi 5xx) · " +
      "WAF chặn: " + (waf.total_hits || 0) + " · " +
      "Dò .env/git: " + (probes.env_or_git || 0) + ", wp-login: " + (probes.wp_login || 0) +
      (topIp ? " · IP nhiều nhất: " + topIp.ip + " (" + topIp.requests + " req)" : "");

    if (res?.ai?.reply) {
      aiBox.hidden = false;
      aiText.textContent =
        (res.ai.provider_name ? "[" + res.ai.provider_name + " · " + res.ai.model + "] " : "") +
        res.ai.reply;
    } else {
      aiBox.hidden = true;
      aiText.textContent = "";
    }
    renderActionButtons(res?.proposed_actions || []);
  }

  async function runTriage() {
    if (!session || busy) return;
    const active = session;
    busy = true;
    const btn = byId("sec-triage-btn");
    btn.disabled = true;
    msg("Đang kiểm tra cổng lắng nghe, log Nginx, WAF và Fail2ban…");
    try {
      const res = await request("ai/triage", { active, body: { auto_mitigate: false } });
      if (session !== active) return;
      renderTriage(res);
      msg(res.ai_configured
        ? "Đã hoàn tất phân tích tấn công với AI."
        : "Đã hoàn tất quét an ninh hệ thống (bật AI Provider nếu muốn nhận phân tích chuyên sâu).");
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
      btn.disabled = false;
    }
  }

  async function refreshSecurity() {
    if (!session) return;
    const active = session;
    byId("security-refresh-btn").disabled = true;
    try {
      const data = await request("security", { active });
      if (session !== active) return;
      renderPosture(data);
      const p = data?.posture || data || {};
      document.dispatchEvent(new CustomEvent("rustpanel-module-summary", {
        detail: {
          module: "sec",
          value: p.firewall_active ? "Đang bật" : "Chưa bật",
          meta: "Tường lửa (" + (p.firewall_backend || "none") + ") · Fail2ban " + (p.fail2ban_active ? "bật" : "tắt"),
        },
      }));
      msg();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      if (session === active) byId("security-refresh-btn").disabled = false;
    }
  }

  async function sendOp(op, statusText) {
    if (!session || busy) return;
    const active = session;
    busy = true;
    msg(statusText || "Đang áp dụng cấu hình bảo mật…");
    try {
      const res = await request("security", { active, body: op });
      if (session !== active) return;
      msg(res.message || "Đã áp dụng thao tác bảo mật.");
      await refreshSecurity();
    } catch (e) {
      if (session === active) msg(e.message, true);
    } finally {
      busy = false;
    }
  }

  byId("sec-port-form").addEventListener("submit", (e) => {
    e.preventDefault();
    sendOp({
      op: "firewall_allow_port",
      port: Number(byId("sec-port").value),
      proto: byId("sec-proto").value,
    }, "Đang mở cổng tường lửa…");
  });

  byId("sec-port-remove").addEventListener("click", () => {
    const port = Number(byId("sec-port").value);
    if (!port) return byId("sec-port").reportValidity();
    sendOp({
      op: "firewall_remove_port",
      port,
      proto: byId("sec-proto").value,
    }, "Đang đóng cổng tường lửa…");
  });

  byId("sec-ip-form").addEventListener("submit", (e) => {
    e.preventDefault();
    sendOp({ op: "firewall_block_ip", ip: byId("sec-ip").value.trim() }, "Đang chặn IP…");
  });

  byId("sec-ip-unblock").addEventListener("click", () => {
    const ip = byId("sec-ip").value.trim();
    if (!ip) return byId("sec-ip").reportValidity();
    sendOp({ op: "firewall_unblock_ip", ip }, "Đang bỏ chặn IP…");
  });

  byId("sec-f2b-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const ip = byId("sec-f2b-ip").value.trim();
    if (!ip) return byId("sec-f2b-ip").focus();
    sendOp({
      op: "fail2ban_unban",
      jail: byId("sec-jail").value.trim(),
      ip,
    }, "Đang mở khoá IP khỏi Fail2ban…");
  });

  byId("sec-scan-sites").addEventListener("click", () => {
    sendOp({ op: "malware_scan_start", scope: "sites" }, "Đang quét mã độc thư mục website…");
  });
  byId("sec-scan-full").addEventListener("click", () => {
    sendOp({ op: "malware_scan_start", scope: "full" }, "Đang quét mã độc toàn máy chủ…");
  });
  byId("security-refresh-btn").addEventListener("click", refreshSecurity);
  byId("sec-triage-btn")?.addEventListener("click", runTriage);

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!initialLoaded) {
      initialLoaded = true;
      refreshSecurity();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    postureEl.replaceChildren();
    triageBox.hidden = true;
    msg();
  });
})();
