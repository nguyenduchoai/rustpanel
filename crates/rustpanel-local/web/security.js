"use strict";
(() => {
  const postureEl = byId("security-posture");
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

  function renderPosture(p) {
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
  }

  async function refreshSecurity() {
    if (!session) return;
    const active = session;
    byId("security-refresh-btn").disabled = true;
    try {
      const data = await request("security", { active });
      if (session !== active) return;
      renderPosture(data);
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

  document.addEventListener("rustpanel-overview-loaded", () => {
    if (!initialLoaded) {
      initialLoaded = true;
      refreshSecurity();
    }
  });
  document.addEventListener("rustpanel-session-changed", () => {
    initialLoaded = false;
    postureEl.replaceChildren();
    msg();
  });
})();
