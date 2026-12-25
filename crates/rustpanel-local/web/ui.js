"use strict";
(() => {
  const THEME_KEY = "rustpanel-theme";
  const themeBtn = byId("theme-toggle-btn");
  const cmdDialog = byId("cmd-palette-dialog");
  const cmdInput = byId("cmd-palette-input");
  const cmdList = byId("cmd-palette-list");
  const cmdOpenBtn = byId("open-cmd-palette");
  const toastStack = byId("toast-stack");
  const mediaDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  let themePref = "system";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") themePref = saved;
  } catch {}

  function resolveTheme(pref) {
    if (pref === "light" || pref === "dark") return pref;
    return mediaDark?.matches ? "dark" : "light";
  }

  function applyTheme(pref, persist = false) {
    themePref = pref;
    const resolved = resolveTheme(pref);
    document.documentElement.dataset.theme = resolved;
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute("content", resolved === "dark" ? "#0b0f0e" : "#121c19");
    if (themeBtn) {
      const labels = {
        light: "Giao diện Sáng (bấm đổi sang Tối)",
        dark: "Giao diện Tối (bấm đổi sang Tự động)",
        system: "Giao diện Tự động (bấm đổi sang Sáng)",
      };
      const shortLabels = { light: "Sáng", dark: "Tối", system: "Auto" };
      themeBtn.title = labels[pref];
      themeBtn.setAttribute("aria-label", labels[pref]);
      const lbl = themeBtn.querySelector(".theme-label");
      if (lbl) lbl.textContent = shortLabels[pref];
    }
    if (persist) {
      try { localStorage.setItem(THEME_KEY, pref); } catch {}
    }
  }

  function cycleTheme() {
    const order = ["light", "dark", "system"];
    const next = order[(order.indexOf(themePref) + 1) % order.length];
    applyTheme(next, true);
    const names = { light: "Sáng", dark: "Tối", system: "Tự động theo hệ thống" };
    toast("Đã chuyển giao diện: " + names[next], "info");
  }

  window.rustpanelToggleTheme = cycleTheme;
  applyTheme(themePref, false);
  mediaDark?.addEventListener?.("change", () => {
    if (themePref === "system") applyTheme("system", false);
  });
  themeBtn?.addEventListener("click", cycleTheme);

  // --- Floating Toast Notifications ---
  function toast(message, tone = "info") {
    if (!toastStack || !message) return;
    const text = String(message).trim();
    if (!text) return;
    // Cap stack cleanly at 4 visible toasts.
    while (toastStack.children.length >= 4) {
      toastStack.firstElementChild?.remove();
    }
    const item = document.createElement("div");
    item.className = "toast " + (tone === "error" ? "error" : tone === "success" ? "success" : "info");
    item.setAttribute("role", tone === "error" ? "alert" : "status");

    const body = document.createElement("span");
    body.className = "toast-text";
    body.textContent = text;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "toast-close";
    closeBtn.setAttribute("aria-label", "Đóng thông báo");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => item.remove());

    item.append(body, closeBtn);
    toastStack.append(item);
    const ttl = tone === "error" ? 7000 : 4200;
    setTimeout(() => {
      if (item.isConnected) item.remove();
    }, ttl);
  }
  window.rustpanelToast = toast;

  // --- Command Palette (Cmd+K / Ctrl+K) ---
  let paletteItems = [];
  let selectedIdx = 0;

  function buildPaletteItems() {
    const isAdmin = Boolean(session?.is_admin);
    const canWrite = Boolean(session?.can_write);
    const items = [];

    const navViews = [
      { id: "overview", label: "Tổng quan máy chủ", sub: "Overview · CPU, RAM, Disk", keywords: "overview home dashboard tong quan", admin: false },
      { id: "websites", label: "Website & Domain", sub: "Danh sách site, SSL, Deploy", keywords: "website domain site ssl", admin: false },
      { id: "deployments", label: "Triển khai Git & Uptime", sub: "Webhook, Auto-Poll, Lịch sử", keywords: "deploy git webhook uptime ci cd", admin: false },
      { id: "observability", label: "Phân tích Web & Lỗi", sub: "Analytics, Error tracking, SDK", keywords: "analytics error sentry tracking sdk", admin: false },
      { id: "files", label: "Quản lý Tệp", sub: "Duyệt, upload, giải nén ZIP, sửa code", keywords: "files manager upload zip edit", admin: false },
      { id: "databases", label: "Cơ sở dữ liệu", sub: "MariaDB, PostgreSQL, MongoDB, SQL", keywords: "database db sql mariadb postgres mongo", admin: false },
      { id: "apps", label: "App Store 1-Click", sub: "WordPress, n8n, Redis, Adminer", keywords: "app store wordpress n8n redis", admin: true },
      { id: "backups", label: "Sao lưu & Kho Cloud", sub: "Google Drive, OneDrive, S3/R2", keywords: "backup cloud gdrive onedrive s3 r2", admin: true },
      { id: "runtimes", label: "Runtime & Dịch vụ", sub: "PHP, Node.js, Python, Go, Rust", keywords: "runtime service php node python go rust", admin: true },
      { id: "docker", label: "Docker", sub: "Containers, Compose Stacks, Images", keywords: "docker container compose image", admin: true },
      { id: "tunnel", label: "Cloudflare Tunnel", sub: "Quick Tunnel & Named Tunnel", keywords: "cloudflare tunnel nat homelab", admin: true },
      { id: "cron", label: "Tác vụ Cron", sub: "Lịch chạy tự động", keywords: "cron schedule job", admin: true },
      { id: "system", label: "Hệ thống & Tiến trình", sub: "Swap, Processes, SSH, Múi giờ", keywords: "system process swap ssh timezone", admin: true },
      { id: "security", label: "Bảo mật & Tường lửa", sub: "UFW, Fail2ban, WAF, Malware", keywords: "security firewall ufw fail2ban waf", admin: true },
      { id: "users", label: "Tài khoản & Phân quyền", sub: "Phân quyền Domain & DB (RBAC)", keywords: "users rbac role permission account", admin: true },
      { id: "ai-center", label: "Trợ lý AI & MCP", sub: "AI Watchdog, Providers, 45 MCP tools", keywords: "ai mcp watchdog claude gpt gemini", admin: true },
    ];

    for (const v of navViews) {
      if (v.admin && !isAdmin) continue;
      items.push({
        group: "Điều hướng",
        title: v.label,
        sub: v.sub,
        keywords: v.keywords + " " + v.label,
        action: () => window.rustpanelShowView?.(v.id),
      });
    }

    const siteList = typeof window.rustpanelGetSites === "function" ? window.rustpanelGetSites() : [];
    for (const s of siteList) {
      items.push({
        group: "Website",
        title: s.name + " · Logs",
        sub: s.hostname + " — Xem nhật ký",
        keywords: s.name + " " + (s.hostname || "") + " log logs nhat ky",
        action: () => window.rustpanelOpenSiteLogs?.(s.name),
      });
      items.push({
        group: "Website",
        title: s.name + " · Tệp",
        sub: s.hostname + " — Mở Quản lý Tệp",
        keywords: s.name + " " + (s.hostname || "") + " files tep",
        action: () => document.dispatchEvent(new CustomEvent("rustpanel-open-files", { detail: { site: s.name } })),
      });
      if (s.git_branch && canWrite) {
        items.push({
          group: "Website",
          title: s.name + " · Git Auto-Deploy",
          sub: s.hostname + " — Nhánh " + s.git_branch,
          keywords: s.name + " " + (s.hostname || "") + " deploy git webhook",
          action: () => window.rustpanelOpenDeployments?.(s.name),
        });
      }
    }

    items.push({
      group: "Hành động nhanh",
      title: "Đổi giao diện Sáng / Tối / Tự động",
      sub: "Hiện tại: " + themePref,
      keywords: "theme dark light darkmode sang toi",
      action: cycleTheme,
    });
    if (isAdmin) {
      items.push({
        group: "Hành động nhanh",
        title: "Mở Trợ lý AI",
        sub: "Phím tắt ⌘J",
        keywords: "ai assistant tro ly chat",
        action: () => byId("open-ai-drawer")?.click(),
      });
      items.push({
        group: "Hành động nhanh",
        title: "Tạo Website mới",
        sub: "Mở form triển khai site",
        keywords: "create new site tao website",
        action: () => byId("new-site")?.click(),
      });
    }
    items.push({
      group: "Hành động nhanh",
      title: "Làm mới dữ liệu tổng quan",
      sub: "Cập nhật CPU, RAM, Website",
      keywords: "refresh reload lam moi",
      action: () => window.rustpanelRefresh?.(),
    });
    items.push({
      group: "Hành động nhanh",
      title: "Cài đặt tài khoản & Đổi mật khẩu",
      sub: "Mở hộp thoại Cài đặt",
      keywords: "settings password cai dat mat khau",
      action: () => byId("open-settings")?.click(),
    });

    return items;
  }

  function renderPalette() {
    if (!cmdList || !cmdInput) return;
    const q = cmdInput.value.trim().toLowerCase();
    const all = buildPaletteItems();
    paletteItems = q
      ? all.filter((it) => (it.title + " " + it.sub + " " + it.keywords).toLowerCase().includes(q))
      : all;
    if (selectedIdx >= paletteItems.length) selectedIdx = Math.max(0, paletteItems.length - 1);

    cmdList.replaceChildren();
    if (!paletteItems.length) {
      const empty = document.createElement("div");
      empty.className = "cmd-empty";
      empty.textContent = "Không tìm thấy kết quả phù hợp.";
      cmdList.append(empty);
      return;
    }

    let lastGroup = "";
    paletteItems.forEach((item, idx) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const gl = document.createElement("div");
        gl.className = "cmd-group-label";
        gl.textContent = lastGroup;
        cmdList.append(gl);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-item" + (idx === selectedIdx ? " selected" : "");
      btn.dataset.index = String(idx);

      const left = document.createElement("div");
      left.className = "cmd-item-left";
      const title = document.createElement("span");
      title.className = "cmd-item-title";
      title.textContent = item.title;
      const sub = document.createElement("span");
      sub.className = "cmd-item-sub";
      sub.textContent = item.sub;
      left.append(title, sub);

      const kbd = document.createElement("span");
      kbd.className = "cmd-kbd";
      kbd.textContent = "↵";

      btn.append(left, kbd);
      btn.addEventListener("mouseenter", () => {
        selectedIdx = idx;
        updateSelectedClass();
      });
      btn.addEventListener("click", () => executeItem(idx));
      cmdList.append(btn);
    });
  }

  function updateSelectedClass() {
    if (!cmdList) return;
    for (const el of cmdList.querySelectorAll(".cmd-item")) {
      const isSel = Number(el.dataset.index) === selectedIdx;
      el.classList.toggle("selected", isSel);
      if (isSel) el.scrollIntoView({ block: "nearest" });
    }
  }

  function executeItem(idx) {
    const item = paletteItems[idx];
    if (!item) return;
    if (cmdDialog?.open) cmdDialog.close();
    item.action();
  }

  function openPalette() {
    if (!session || !cmdDialog) return;
    cmdInput.value = "";
    selectedIdx = 0;
    renderPalette();
    cmdDialog.showModal();
    cmdInput.focus();
  }

  cmdOpenBtn?.addEventListener("click", openPalette);
  cmdInput?.addEventListener("input", () => {
    selectedIdx = 0;
    renderPalette();
  });
  cmdDialog?.addEventListener("click", (ev) => {
    if (ev.target === cmdDialog) cmdDialog.close();
  });

  document.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
      if (!session) return;
      ev.preventDefault();
      if (cmdDialog?.open) cmdDialog.close();
      else openPalette();
      return;
    }
    if (!cmdDialog?.open) return;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      selectedIdx = Math.min(paletteItems.length - 1, selectedIdx + 1);
      updateSelectedClass();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      selectedIdx = Math.max(0, selectedIdx - 1);
      updateSelectedClass();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      executeItem(selectedIdx);
    }
  });
})();
