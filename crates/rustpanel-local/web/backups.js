"use strict";
(() => {
  const page = byId("backups");
  const site = byId("backup-site"), profile = byId("backup-profile"), snapshots = byId("backup-snapshot");
  const restore = byId("backup-restore-form"), keys = new Map();
  const when = new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" });
  const labels = { queued: "Đang chờ", offline: "Chờ dịch vụ", running: "Đang xử lý", succeeded: "Hoàn tất", failed: "Thất bại", interrupted: "Cần kiểm tra" };
  const kindLabels = { gdrive: "Google Drive", onedrive: "OneDrive", s3: "S3 / R2", rest: "REST HTTPS", local: "Cục bộ", rclone: "rclone" };

  const engineStrip = byId("backup-engine-strip");
  const installRusticBtn = byId("backup-install-rustic");
  const installRcloneBtn = byId("backup-install-rclone");
  const profilesBody = byId("backup-profiles-body");
  const profilesEmpty = byId("backup-profiles-empty");
  const pwReveal = byId("backup-pw-reveal");
  const profileForm = byId("backup-profile-form");
  const bpKind = byId("bp-kind");
  const storageSection = byId("backup-storage-section");

  let epoch = 0, listRevision = 0, timer, busy = false, storageBusy = false, reading = false;
  const alive = (view) => view === epoch && page && !page.hidden && session;
  const msg = (message = "", bad = false) => notice("backup-status", message, bad);
  const storageMsg = (message = "", bad = false) => notice("backup-storage-notice", message, bad);
  const scope = () => ({ site: site.value, profile: profile.value });
  function displayTime(value) { const t = new Date(value); return Number.isNaN(t.valueOf()) ? value : when.format(t); }

  function setControls() {
    const disabled = !site.value || !profile.value || busy;
    for (const id of ["backup-now", "backup-list", "backup-save-schedule"]) byId(id).disabled = disabled;
    restore.querySelector("button").disabled = disabled || !snapshots.value;
    site.disabled = busy || !site.options.length; profile.disabled = busy || !profile.options.length;
  }

  function updateStorageFormFields() {
    const kind = bpKind ? bpKind.value : "gdrive";
    for (const k of ["gdrive", "onedrive", "s3", "local"]) {
      const fs = byId("bp-fields-" + k);
      if (!fs) continue;
      const active = k === kind;
      fs.hidden = !active;
      fs.disabled = !active;
    }
    const nameInput = byId("bp-name");
    if (nameInput && !nameInput.value) {
      nameInput.placeholder = kind === "gdrive" ? "gdrive-main" : kind === "onedrive" ? "onedrive-main" : kind === "s3" ? "r2-offsite" : "local";
    }
  }

  function addChip(container, labelText, tone, stateText) {
    const chip = document.createElement("div");
    chip.className = "status-chip";
    const strong = document.createElement("strong");
    strong.textContent = labelText;
    const state = document.createElement("span");
    state.className = "state";
    state.dataset.tone = tone;
    state.textContent = stateText;
    chip.append(strong, state);
    container.append(chip);
  }

  function renderStorage(st) {
    if (!st || !engineStrip) return;
    engineStrip.replaceChildren();
    addChip(
      engineStrip,
      "Bộ máy rustic",
      st.rustic_installed ? "good" : "bad",
      st.rustic_installed ? (st.rustic_version || "Đã cài") : "Chưa cài",
    );
    addChip(
      engineStrip,
      "rclone (Google Drive / OneDrive)",
      st.rclone_installed ? "good" : "neutral",
      st.rclone_installed ? (st.rclone_version || "Đã cài") : "Chưa cài",
    );
    if (installRusticBtn) installRusticBtn.hidden = Boolean(st.rustic_installed);
    if (installRcloneBtn) installRcloneBtn.hidden = Boolean(st.rclone_installed);

    if (profilesBody) {
      profilesBody.replaceChildren();
      const list = Array.isArray(st.profiles) ? st.profiles : [];
      for (const item of list) {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        tdName.className = "mono";
        tdName.textContent = item.name;

        const tdKind = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = "state";
        badge.dataset.tone = (item.kind === "gdrive" || item.kind === "onedrive" || item.kind === "s3") ? "good" : "neutral";
        badge.textContent = kindLabels[item.kind] || item.kind;
        tdKind.append(badge);

        const tdTarget = document.createElement("td");
        tdTarget.className = "mono";
        tdTarget.textContent = item.target || "—";

        const tdAct = document.createElement("td");
        const wrap = document.createElement("div");
        wrap.className = "heading-actions";

        const testBtn = document.createElement("button");
        testBtn.type = "button";
        testBtn.className = "button secondary btn-sm";
        testBtn.textContent = "Kiểm tra";
        testBtn.disabled = storageBusy;
        testBtn.addEventListener("click", () => testStorageProfile(item.name, testBtn));

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "button danger btn-sm";
        delBtn.textContent = "Gỡ";
        delBtn.disabled = storageBusy;
        delBtn.addEventListener("click", () => deleteStorageProfile(item.name));

        wrap.append(testBtn, delBtn);
        tdAct.append(wrap);
        tr.append(tdName, tdKind, tdTarget, tdAct);
        profilesBody.append(tr);
      }
      if (profilesEmpty) profilesEmpty.hidden = list.length > 0;
      if (storageSection && !list.length) storageSection.open = true;
    }
  }

  async function refreshStorage(view) {
    if (!alive(view)) return;
    try {
      const st = await request("backups/storage", { active: session });
      if (!alive(view)) return;
      renderStorage(st);
    } catch {}
  }

  async function installEngine(kind, btn) {
    if (!session || storageBusy) return;
    const view = epoch;
    storageBusy = true;
    btn.disabled = true;
    storageMsg(kind === "rclone" ? "Đang tải và cài đặt rclone (Google Drive / OneDrive)…" : "Đang tải và xác minh SHA-256 cho rustic…");
    try {
      const res = await request("backups/storage/install-" + kind, { active: session, body: {} });
      if (!alive(view)) return;
      if (res.status) renderStorage(res.status);
      storageMsg(res.message || "Đã cài đặt thành công.");
      await refresh(view);
    } catch (e) {
      if (alive(view)) storageMsg(e.message, true);
    } finally {
      storageBusy = false;
      btn.disabled = false;
    }
  }

  async function testStorageProfile(name, btn) {
    if (!session || storageBusy) return;
    const view = epoch;
    storageBusy = true;
    btn.disabled = true;
    storageMsg("Đang kiểm tra kết nối & giải mã kho " + name + "…");
    try {
      const res = await request("backups/storage/profiles/" + encodeURIComponent(name) + "/test", { active: session, body: {} });
      if (!alive(view)) return;
      storageMsg(res.message || "Kết nối kho thành công.");
    } catch (e) {
      if (alive(view)) storageMsg(e.message, true);
    } finally {
      storageBusy = false;
      btn.disabled = false;
    }
  }

  async function deleteStorageProfile(name) {
    if (!session || storageBusy) return;
    if (!window.confirm("Gỡ cấu hình kho '" + name + "' khỏi VPS?\n(Các bản sao đã đẩy lên Google Drive / OneDrive / S3 vẫn được giữ nguyên trên cloud.)")) return;
    const view = epoch;
    storageBusy = true;
    storageMsg("Đang gỡ cấu hình kho " + name + "…");
    try {
      const res = await request("backups/storage/profiles/" + encodeURIComponent(name) + "/delete", { active: session, body: {} });
      if (!alive(view)) return;
      if (res.status) renderStorage(res.status);
      storageMsg(res.message || "Đã gỡ kho sao lưu.");
      await refresh(view);
      document.dispatchEvent(new Event("rustpanel-backups-updated"));
    } catch (e) {
      if (alive(view)) storageMsg(e.message, true);
    } finally {
      storageBusy = false;
    }
  }

  function buildStoragePayload() {
    const kind = bpKind.value;
    const name = byId("bp-name").value.trim().toLowerCase();
    const pw = byId("bp-password").value.trim();
    const init_repository = byId("bp-init").checked;
    let config;
    if (kind === "gdrive") {
      config = {
        kind: "gdrive",
        folder_path: byId("bp-gd-folder").value.trim(),
        token_json: byId("bp-gd-token").value.trim(),
        root_folder_id: byId("bp-gd-root-id").value.trim() || null,
        team_drive: byId("bp-gd-team-drive").value.trim() || null,
        client_id: byId("bp-gd-client-id")?.value.trim() || null,
        client_secret: byId("bp-gd-client-secret")?.value.trim() || null,
      };
    } else if (kind === "onedrive") {
      config = {
        kind: "onedrive",
        folder_path: byId("bp-od-folder").value.trim(),
        token_json: byId("bp-od-token").value.trim(),
        drive_id: byId("bp-od-drive-id").value.trim() || null,
        drive_type: byId("bp-od-drive-type").value || null,
        client_id: byId("bp-od-client-id")?.value.trim() || null,
        client_secret: byId("bp-od-client-secret")?.value.trim() || null,
      };
    } else if (kind === "s3") {
      config = {
        kind: "s3",
        endpoint: byId("bp-s3-endpoint").value.trim(),
        region: byId("bp-s3-region").value.trim(),
        bucket: byId("bp-s3-bucket").value.trim(),
        root: byId("bp-s3-root").value.trim() || null,
        access_key_id: byId("bp-s3-key").value.trim(),
        secret_access_key: byId("bp-s3-secret").value.trim(),
      };
    } else {
      config = {
        kind: "local",
        path: byId("bp-local-path").value.trim() || null,
      };
    }
    return {
      name,
      config,
      encryption_password: pw || null,
      init_repository,
    };
  }

  profileForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session || storageBusy) return;
    const view = epoch;
    const submitBtn = byId("bp-submit");
    storageBusy = true;
    submitBtn.disabled = true;
    if (pwReveal) pwReveal.hidden = true;
    storageMsg("Đang lưu cấu hình và xác minh kết nối tới kho sao lưu…");
    try {
      const payload = buildStoragePayload();
      const res = await request("backups/storage/profiles", { active: session, body: payload });
      if (!alive(view)) return;
      if (res.status) renderStorage(res.status);
      storageMsg(res.message || "Đã lưu kho sao lưu thành công.");
      if (res.generated_password && pwReveal) {
        pwReveal.textContent =
          "KHÓA GIẢI MÃ RUSTIC (CHỈ HIỆN 1 LẦN) — Hãy lưu lại ngoài VPS để khôi phục khi mất máy:\n" +
          "Kho: " + payload.name + " · Password: " + res.generated_password;
        pwReveal.hidden = false;
      }
      byId("bp-gd-token").value = "";
      byId("bp-od-token").value = "";
      byId("bp-s3-secret").value = "";
      byId("bp-password").value = "";
      await refresh(view);
      document.dispatchEvent(new Event("rustpanel-backups-updated"));
    } catch (err) {
      if (alive(view)) storageMsg(err.message, true);
    } finally {
      storageBusy = false;
      submitBtn.disabled = false;
    }
  });

  bpKind?.addEventListener("change", updateStorageFormFields);
  installRusticBtn?.addEventListener("click", () => installEngine("rustic", installRusticBtn));
  installRcloneBtn?.addEventListener("click", () => installEngine("rclone", installRcloneBtn));

  const oauthSessions = { gdrive: "", onedrive: "" };
  async function startOAuthFlow(provider, prefix) {
    if (!session || storageBusy) return;
    const cid = byId("bp-" + prefix + "-client-id")?.value.trim() || "";
    const csec = byId("bp-" + prefix + "-client-secret")?.value.trim() || "";
    if (!cid) {
      storageMsg("Hãy nhập OAuth Client ID trước khi tạo link cấp quyền.", true);
      byId("bp-" + prefix + "-client-id")?.focus();
      return;
    }
    const view = epoch;
    storageBusy = true;
    storageMsg("Đang tạo link cấp quyền OAuth PKCE…");
    try {
      const res = await request("backups/storage/oauth/start", {
        active: session,
        body: { provider, client_id: cid, client_secret: csec || null },
      });
      if (!alive(view)) return;
      oauthSessions[provider] = res.session_id || "";
      const linkEl = byId("bp-" + prefix + "-oauth-link");
      const step2 = byId("bp-" + prefix + "-oauth-step2");
      if (linkEl && res.auth_url) {
        linkEl.href = res.auth_url;
        linkEl.hidden = false;
      }
      if (step2) step2.hidden = false;
      storageMsg("Đã tạo link cấp quyền. Bấm nút \"2. Mở trang đăng nhập\", cho phép truy cập rồi dán URL trả về vào ô bước 3.");
    } catch (err) {
      if (alive(view)) storageMsg(err.message, true);
    } finally {
      storageBusy = false;
    }
  }

  async function exchangeOAuthFlow(provider, prefix) {
    if (!session || storageBusy) return;
    const sid = oauthSessions[provider];
    const codeInput = byId("bp-" + prefix + "-oauth-code");
    const code_or_url = codeInput?.value.trim() || "";
    if (!sid) {
      storageMsg("Hãy bấm \"1. Tạo link cấp quyền\" trước.", true);
      return;
    }
    if (!code_or_url) {
      storageMsg("Hãy dán đường dẫn trả về (http://127.0.0.1:53682/?code=...) hoặc mã code.", true);
      codeInput?.focus();
      return;
    }
    const view = epoch;
    storageBusy = true;
    storageMsg("Đang đổi mã cấp quyền sang OAuth Token…");
    try {
      const res = await request("backups/storage/oauth/exchange", {
        active: session,
        body: { session_id: sid, code_or_url },
      });
      if (!alive(view)) return;
      oauthSessions[provider] = "";
      byId("bp-" + prefix + "-token").value = res.token_json || "";
      if (codeInput) codeInput.value = "";
      storageMsg(res.message || "Đã lấy OAuth Token thành công! Bấm \"Lưu & Kết nối kho sao lưu\" để hoàn tất.");
    } catch (err) {
      if (alive(view)) storageMsg(err.message, true);
    } finally {
      storageBusy = false;
    }
  }

  byId("bp-gd-oauth-start")?.addEventListener("click", () => startOAuthFlow("gdrive", "gd"));
  byId("bp-gd-oauth-exchange")?.addEventListener("click", () => exchangeOAuthFlow("gdrive", "gd"));
  byId("bp-od-oauth-start")?.addEventListener("click", () => startOAuthFlow("onedrive", "od"));
  byId("bp-od-oauth-exchange")?.addEventListener("click", () => exchangeOAuthFlow("onedrive", "od"));

  function sourceHint() {
    const selected = sites.get(site.value);
    const hint = byId("backup-source-hint");
    const hints = [];
    if (profile.value === "local") hints.push("Kho local do trình cài tạo nằm trên VPS. Để dự phòng mất máy, hãy thêm kho Google Drive, OneDrive hoặc S3/R2 ở mục trên.");
    if (selected?.runtime === "proxy" && !selected.imported) hints.push(`Reverse proxy cần khai báo nguồn ứng dụng và PostgreSQL trong /etc/rustpanel/backup-sources/${site.value}.json trên VPS.`);
    hint.textContent = hints.join(" ");
    hint.hidden = !hint.textContent;
  }
  function clearSnapshots() { listRevision++; snapshots.replaceChildren(); restore.hidden = true; setControls(); }
  function choices(select, values) {
    if (select.options.length === values.length && values.every((s, i) => select.options[i].value === s)) return;
    const previous = select.value;
    select.replaceChildren(...values.map(v => new Option(v, v)));
    if (values.includes(previous)) select.value = previous;
    if (select.value !== previous) clearSnapshots();
  }
  function line(el, value) {
    const p = document.createElement("p"); p.textContent = value; el.append(p);
  }
  function history(jobs) {
    const list = byId("backup-history"); list.replaceChildren();
    for (const j of jobs) {
      const row = document.createElement("li"), title = document.createElement("strong");
      const action = j.action.kind === "restore" ? "Khôi phục" : j.scheduled_for ? "Sao lưu theo lịch" : "Sao lưu";
      title.textContent = `${j.site} · ${action} · ${labels[j.phase] || j.phase}`; row.append(title);
      line(row, `${j.profile} · ${displayTime(j.updated_at)} · ${j.detail}`);
      if (j.snapshot) line(row, `Snapshot ${j.snapshot}`);
      if (j.restore_path) line(row, j.restore_path);
      line(row, `Mã tác vụ ${j.id}`); list.append(row);
    }
    byId("backup-empty").hidden = jobs.length > 0;
  }
  function schedules(plans) {
    const ul = byId("backup-schedules"); ul.replaceChildren();
    for (const plan of plans) {
      const li = document.createElement("li"), b = document.createElement("button");
      line(li, `${plan.site} · ${plan.profile} · ${String(plan.hour_utc).padStart(2, "0")}:00 UTC hằng ngày`);
      line(li, `Lần tới ${displayTime(plan.next_run)} theo giờ trình duyệt`);
      b.type = "button"; b.className = "button secondary"; b.textContent = "Tắt lịch";
      b.addEventListener("click", () => updateSchedule({ site: plan.site, profile: plan.profile, hour_utc: null }));
      li.append(b); ul.append(li);
    }
  }
  async function refresh(view) {
    if (!alive(view) || reading) return;
    reading = true;
    try {
      const info = await request("backups", { active: session });
      if (!alive(view)) return;
      choices(site, info.sites); choices(profile, info.profiles);
      const setup = [];
      if (info.profiles_error) setup.push(info.profiles_error);
      else if (!info.profiles.length) setup.push("Chưa có kho sao lưu nào. Mở mục \"Quản lý kho sao lưu\" ở trên để thêm Google Drive, OneDrive, S3/R2 hoặc kho Cục bộ.");
      if (!info.sites.length) setup.push("Chưa có website phù hợp. Panel hỗ trợ website tĩnh, website đã nhập, và reverse proxy PostgreSQL đã cấu hình nguồn.");
      byId("backup-config-message").textContent = setup.join(" ");
      schedules(info.schedules); history(info.jobs); sourceHint(); setControls();
    } catch (e) { if (alive(view)) msg(e.message, true); }
    finally { if (view === epoch) reading = false; }
  }
  async function submitJob(action) {
    if (busy || !session || !site.value || !profile.value) return;
    const view = epoch, body = { ...scope(), action }, fingerprint = JSON.stringify(body);
    if (!keys.has(fingerprint)) keys.set(fingerprint, crypto.randomUUID());
    busy = true; setControls(); msg();
    try {
      const j = await request("backups/jobs", { body, active: session, key: keys.get(fingerprint) });
      if (!alive(view)) return;
      keys.delete(fingerprint); msg(`Đã ghi nhận tác vụ ${j.id}. Xem kết quả trong lịch sử.`);
      await refresh(view);
    } catch (e) {
      if (alive(view)) { if (e.status >= 400 && e.status < 500 && e.status !== 408) keys.delete(fingerprint); msg(e.message, true); }
    } finally { if (alive(view)) { busy = false; setControls(); } }
  }
  async function updateSchedule(body) {
    if (busy || !session) return;
    const view = epoch; busy = true; setControls(); msg();
    try {
      await request("backups/schedules", { active: session, body });
      if (alive(view)) { msg(body.hour_utc === null ? "Đã tắt lịch." : "Đã lưu lịch sao lưu."); await refresh(view); document.dispatchEvent(new Event("rustpanel-backups-updated")); }
    } catch (e) { if (alive(view)) msg(e.message, true); }
    finally { if (alive(view)) { busy = false; setControls(); } }
  }
  async function loadSnapshots() {
    clearSnapshots(); msg("Đang đọc kho sao lưu…");
    const view = epoch, version = listRevision;
    busy = true; setControls();
    try {
      const path = "backups/snapshots/" + encodeURIComponent(site.value) + "/" + encodeURIComponent(profile.value);
      const items = await request(path, { active: session });
      if (!alive(view) || version !== listRevision) return;
      for (const s of items) snapshots.add(new Option(`${displayTime(s.time)} · ${s.id.slice(0, 12)}`, s.id));
      restore.hidden = !items.length;
      msg(items.length ? "" : "Kho chưa có bản sao cho website này.");
    } catch (e) { if (alive(view) && version === listRevision) msg(e.message, true); }
    finally { if (alive(view)) { busy = false; setControls(); } }
  }
  for (const el of [site, profile]) el.addEventListener("change", () => { clearSnapshots(); sourceHint(); msg(); });
  byId("backup-now").addEventListener("click", () => submitJob({ kind: "backup" }));
  byId("backup-list").addEventListener("click", loadSnapshots);
  restore.addEventListener("submit", e => { e.preventDefault(); if (snapshots.value) submitJob({ kind: "restore", snapshot: snapshots.value }); });
  byId("backup-schedule-form").addEventListener("submit", e => { e.preventDefault(); updateSchedule({ ...scope(), hour_utc: Number(byId("backup-hour").value) }); });
  function openBackupsPage() {
    clearInterval(timer);
    const view = ++epoch;
    updateStorageFormFields();
    msg(); storageMsg();
    if (pwReveal) pwReveal.hidden = true;
    refresh(view);
    refreshStorage(view);
    timer = setInterval(() => { if (!document.hidden && page && !page.hidden) refresh(view); }, 5000);
  }
  function closeBackupsPage() {
    epoch++; clearInterval(timer); reading = busy = storageBusy = false; clearSnapshots();
    if (session) document.dispatchEvent(new Event("rustpanel-backups-updated"));
  }
  byId("open-backups")?.addEventListener("click", () => {
    if (typeof window.rustpanelShowView === "function") window.rustpanelShowView("backups");
  });
  document.addEventListener("rustpanel-view-changed", (ev) => {
    if (ev.detail?.view === "backups" && session) openBackupsPage();
    else closeBackupsPage();
  });
  document.addEventListener("rustpanel-session-changed", () => {
    keys.clear();
    closeBackupsPage();
    if (session && page && !page.hidden) openBackupsPage();
  });
})();
