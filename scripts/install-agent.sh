#!/usr/bin/env sh
# XGO Panel — Script cài đặt Agent + Docker + Lớp bảo mật trên VPS Linux
# Được Cloud chạy qua SSH (stdin). Các biến MPN_* được truyền qua stdin, KHÔNG qua dòng lệnh.
#
# Cài đặt & cấu hình:
#   - Docker Engine, Nginx, Git
#   - Tách quyền: user hệ thống `mpn-agent` (daemon) + `mpn-root` (root helper qua Unix socket 0660 root:mpn)
#   - Tường lửa: ufw (Debian/Ubuntu) | firewalld (RHEL/Alma/Rocky) | nftables (dự phòng) — chặn mọi chiều vào trừ SSH/80/443
#   - fail2ban: sshd, nginx-http-auth, nginx-botsearch, nginx-limit-req, recidive
#   - ClamAV (tự bỏ qua nếu RAM < 2GB, trừ khi MPN_ENABLE_CLAMAV=1) + quét hằng ngày + cách ly; maldet tuỳ chọn
#   - WAF ModSecurity + OWASP CRS cho Nginx (Debian/Ubuntu) + rate limit theo IP

set -eu

INSTALL_MODE="${MPN_INSTALL_MODE:-cloud}"
CLOUD_HTTP="${MPN_CLOUD_HTTP:-}"
CLOUD_WS="${MPN_CLOUD_WS:-}"
NODE_ID="${MPN_NODE_ID:-}"
ENROLL_TOKEN="${MPN_ENROLL_TOKEN:-}"
AGENT_SHA256="${MPN_AGENT_SHA256:-}"
MPN_AGENT_SHA256_X86_64="${MPN_AGENT_SHA256_X86_64:-}"
MPN_AGENT_SHA256_AARCH64="${MPN_AGENT_SHA256_AARCH64:-}"
SSH_PORT="${MPN_SSH_PORT:-22}"
ALLOW_INSECURE="${MPN_ALLOW_INSECURE:-0}"
ENABLE_FIREWALL="${MPN_ENABLE_FIREWALL:-1}"
ENABLE_FAIL2BAN="${MPN_ENABLE_FAIL2BAN:-1}"
ENABLE_CLAMAV="${MPN_ENABLE_CLAMAV:-auto}"
ENABLE_MALDET="${MPN_ENABLE_MALDET:-0}"
ENABLE_WAF="${MPN_ENABLE_WAF:-1}"
HARDEN_SSH="${MPN_HARDEN_SSH:-0}"

log() { echo "==> $*"; }
warn() { echo "[CẢNH BÁO] $*" >&2; }
die() { echo "[LỖI] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Cần quyền root để cài đặt XGO Panel Rust Agent."
case "$INSTALL_MODE" in local|cloud) ;; *) die "MPN_INSTALL_MODE không hợp lệ";; esac
[ "${#AGENT_SHA256}" -eq 64 ] || die "Thiếu SHA-256 của binary Agent"
case "$SSH_PORT" in ''|*[!0-9]*) die "MPN_SSH_PORT không hợp lệ";; esac
if [ "$INSTALL_MODE" = local ]; then
  [ -f "${MPN_LOCAL_AGENT_BIN:-}" ] || die "Thiếu binary Agent cục bộ"
else
[ -n "$NODE_ID" ] || die "Thiếu MPN_NODE_ID"
[ "${#ENROLL_TOKEN}" -ge 32 ] || die "Thiếu hoặc sai MPN_ENROLL_TOKEN"
case "$CLOUD_HTTP" in
  https://*) ;;
  http://*) [ "$ALLOW_INSECURE" = "1" ] || die "Từ chối tải Agent qua HTTP không mã hoá";;
  *) die "MPN_CLOUD_HTTP không hợp lệ";;
esac
case "$CLOUD_WS" in
  wss://*) ;;
  ws://*) [ "$ALLOW_INSECURE" = "1" ] || die "Từ chối Reverse Tunnel không mã hoá (ws://)";;
  *) die "MPN_CLOUD_WS không hợp lệ";;
esac
fi

# ---------------------------------------------------------------------------
log "[1/10] Kiểm tra hệ điều hành & trình quản lý gói..."
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) NORM_ARCH=x86_64; ARCH_SHA="${MPN_AGENT_SHA256_X86_64:-}" ;;
  aarch64|arm64) NORM_ARCH=aarch64; ARCH_SHA="${MPN_AGENT_SHA256_AARCH64:-}" ;;
  *) die "Kiến trúc Agent chưa được hỗ trợ: $ARCH" ;;
esac
if [ "${MPN_REQUIRE_ARCH_SHA:-0}" = 1 ] && [ "${#ARCH_SHA}" -ne 64 ]; then
  die "Cloud chưa có binary Linux dành cho ${NORM_ARCH}"
fi
EXPECTED_SHA="${ARCH_SHA:-$AGENT_SHA256}"
OS_ID="unknown"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-unknown}"
fi
PKG=""
if command -v apt-get >/dev/null 2>&1; then PKG=apt
elif command -v dnf >/dev/null 2>&1; then PKG=dnf
elif command -v yum >/dev/null 2>&1; then PKG=yum
fi
[ -n "$PKG" ] || die "Không hỗ trợ hệ điều hành này (cần apt hoặc dnf/yum)"
echo "    OS=${OS_ID}, ARCH=${ARCH}, PKG=${PKG}"

pkg_install() {
  case "$PKG" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" >/dev/null 2>&1 ;;
    dnf) dnf install -y -q "$@" >/dev/null 2>&1 ;;
    yum) yum install -y -q "$@" >/dev/null 2>&1 ;;
  esac
}
if [ "$PKG" = "apt" ]; then
  DEBIAN_FRONTEND=noninteractive apt-get update -y -q >/dev/null 2>&1 || warn "apt-get update lỗi"
else
  pkg_install epel-release || warn "Không cài được EPEL (fail2ban/ClamAV có thể không có)"
fi
MEM_MB="$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"

# Port SSH đang dùng (luôn được mở trên tường lửa để không tự khoá máy)
SSH_PORTS="$SSH_PORT"
if command -v sshd >/dev/null 2>&1; then
  for p in $(sshd -T 2>/dev/null | awk '/^port /{print $2}'); do
    case " $SSH_PORTS " in *" $p "*) ;; *) SSH_PORTS="$SSH_PORTS $p";; esac
  done
fi
echo "    RAM=${MEM_MB}MB, SSH ports: ${SSH_PORTS}"

# ---------------------------------------------------------------------------
log "[2/10] Cài gói nền: Nginx, Git, curl, unzip..."
pkg_install ca-certificates curl git python3 unzip tar nginx || warn "Một số gói nền cài lỗi"
command -v nginx >/dev/null 2>&1 || die "Không cài được Nginx"

# Certbot creates the HTTP-01 challenge before the production vhost is enabled.
pkg_install certbot python3-certbot-nginx || warn "Certbot/Nginx plugin unavailable; Let's Encrypt deploys will fail until installed"
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/50-mpn-nginx <<'HOOK'
#!/bin/sh
set -eu
case "$RENEWED_LINEAGE" in
  /etc/letsencrypt/live/mpn-*) nginx -t && systemctl reload nginx ;;
esac
HOOK
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/50-mpn-nginx
install -d -m 0755 /usr/local/lib/xgo
cat > /usr/local/lib/xgo/renew-site-certs <<'HOOK'
#!/bin/sh
set -eu
status=0
for lineage in /etc/letsencrypt/renewal/mpn-*.conf; do
  [ -f "$lineage" ] || continue
  name=${lineage##*/}
  certbot renew --quiet --cert-name "${name%.conf}" || status=1
done
exit "$status"
HOOK
chmod 0755 /usr/local/lib/xgo/renew-site-certs
cat > /etc/systemd/system/mpn-cert-renew.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/local/lib/xgo/renew-site-certs
UNIT
cat > /etc/systemd/system/mpn-cert-renew.timer <<'UNIT'
[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
if command -v certbot >/dev/null 2>&1; then
  if ! systemctl is-enabled certbot.timer >/dev/null 2>&1 && ! systemctl is-enabled certbot-renew.timer >/dev/null 2>&1; then
    systemctl enable --now mpn-cert-renew.timer
  fi
fi

log "[3/10] Cài Docker Engine & Docker Compose plugin..."
if ! command -v docker >/dev/null 2>&1; then
  DOCKER_SH="$(mktemp)"
  curl -fsSL --proto '=https' --tlsv1.2 https://get.docker.com -o "$DOCKER_SH" && sh "$DOCKER_SH" >/dev/null 2>&1 || warn "Cài Docker lỗi"
  rm -f "$DOCKER_SH"
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
log "[4/10] Tạo user tách quyền mpn-agent & thư mục dữ liệu..."
NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
getent group mpn >/dev/null 2>&1 || groupadd -r mpn
id -u mpn-agent >/dev/null 2>&1 || useradd -r -g mpn -M -d /var/lib/mpn/agent -s "$NOLOGIN" mpn-agent
install -d -m 0750 -o root -g mpn /etc/mpn
install -d -m 0700 -o root -g root /etc/mpn/service-env /etc/mpn/compose /etc/mpn/firewall /etc/mpn/certs /etc/mpn/custom-vhosts /etc/mpn/site-identities
install -d -m 0750 -o root -g mpn /var/lib/mpn
install -d -m 0700 -o mpn-agent -g mpn /var/lib/mpn/agent
install -d -m 0700 -o root -g root /var/lib/mpn/quarantine
install -d -m 0755 /var/lib/mpn/acme /var/log/mpn /var/log/mpn/sites /var/log/mpn/sites/_xgo /run/php /opt/mpn /opt/mpn/sites
install -d -m 0755 /etc/nginx/xgo-waf /etc/nginx/xgo-snippets /usr/local/lib/xgo
touch /var/log/mpn/sites/_xgo/access.log /var/log/mpn/sites/_xgo/error.log

# ---------------------------------------------------------------------------
log "[5/10] Cài mpn-agent (${ARCH}) & kiểm tra SHA-256..."
TMP_BIN="$(mktemp)"
BIN_URL="${CLOUD_HTTP}/api/agent/binary?arch=${NORM_ARCH}"
if [ "$INSTALL_MODE" = local ]; then
  cp "$MPN_LOCAL_AGENT_BIN" "$TMP_BIN"
elif [ "$ALLOW_INSECURE" = "1" ]; then
  curl -fsSL "$BIN_URL" -o "$TMP_BIN" || die "Không tải được binary agent"
else
  curl -fsSL --proto '=https' --tlsv1.2 "$BIN_URL" -o "$TMP_BIN" || die "Không tải được binary agent qua HTTPS"
fi
ACTUAL_SHA="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  rm -f "$TMP_BIN"
  die "SHA-256 của binary KHÔNG KHỚP cho ${NORM_ARCH} (mong đợi ${EXPECTED_SHA}, nhận ${ACTUAL_SHA}) — huỷ cài đặt"
fi
install_binary() {
  stage_bin=$(mktemp "${1}.XXXXXX")
  install -m 0755 -o root -g root "$TMP_BIN" "$stage_bin"
  mv -f "$stage_bin" "$1"
}
if [ "$INSTALL_MODE" = local ]; then
  install -d -m 0755 /usr/local/lib/rustpanel /etc/systemd/system/mpn-root.service.d
  install_binary /usr/local/lib/rustpanel/mpn-agent
  cat >/etc/systemd/system/mpn-root.service.d/30-rustpanel-local.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/lib/rustpanel/mpn-agent root
UNIT
fi
if [ "$INSTALL_MODE" = cloud ] || [ ! -s /etc/mpn/agent.env ] || [ ! -x /usr/local/bin/mpn-agent ]; then
  install_binary /usr/local/bin/mpn-agent
fi
rm -f "$TMP_BIN"
echo "    SHA-256 hợp lệ: ${ACTUAL_SHA}"

# ---------------------------------------------------------------------------
log "[6/10] Gia cố Nginx: ẩn phiên bản, rate limit theo IP..."
policy_agent=/usr/local/bin/mpn-agent
if [ "$INSTALL_MODE" = local ]; then policy_agent=/usr/local/lib/rustpanel/mpn-agent; fi
if "$policy_agent" help | grep -q 'install-wordpress-rate-policy'; then
  "$policy_agent" install-wordpress-rate-policy || die "Nginx từ chối chính sách rate limit"
elif [ "$INSTALL_MODE" = cloud ]; then
  # Older Cloud installations supply their own agent binary. Preserve their site limits.
  if [ ! -e /etc/nginx/conf.d/00-xgo-security.conf ] && [ ! -L /etc/nginx/conf.d/00-xgo-security.conf ]; then
    cat >/etc/nginx/conf.d/00-xgo-security.conf <<'EOF'
server_tokens off;
limit_req_zone $binary_remote_addr zone=xgo_per_ip:10m rate=20r/s;
limit_conn_zone $binary_remote_addr zone=xgo_conn_per_ip:10m;
limit_req_status 429;
limit_conn_status 429;
EOF
  fi
  if [ ! -e /etc/nginx/xgo-snippets/ratelimit.conf ] && [ ! -L /etc/nginx/xgo-snippets/ratelimit.conf ]; then
    cat >/etc/nginx/xgo-snippets/ratelimit.conf <<'EOF'
limit_req zone=xgo_per_ip burst=80 nodelay;
limit_conn xgo_conn_per_ip 60;
EOF
  fi
  nginx -t || die "Nginx từ chối cấu hình giới hạn của Cloud Agent"
else
  die "Binary Agent không hỗ trợ chính sách Nginx của bản cài cục bộ này"
fi

WAF_STATUS="off"
if [ "$ENABLE_WAF" = "1" ]; then
  log "[7/10] Cài WAF ModSecurity + OWASP CRS..."
  if [ "$PKG" = "apt" ] && pkg_install libnginx-mod-http-modsecurity modsecurity-crs; then
    ENGINE_SOURCE=""
    for candidate in /etc/modsecurity/modsecurity.conf /etc/modsecurity/modsecurity.conf-recommended /etc/nginx/modsecurity.conf; do
      if [ -f "$candidate" ]; then ENGINE_SOURCE="$candidate"; break; fi
    done
    if [ -n "$ENGINE_SOURCE" ]; then
      # Keep relative package includes (including unicode.mapping) resolvable.
      ENGINE_CONF="$(dirname "$ENGINE_SOURCE")/xgo-panel-modsecurity.conf"
      ENGINE_TEST="$(mktemp "$(dirname "$ENGINE_SOURCE")/.xgo-engine.XXXXXX")"
      sed -e 's/^SecRuleEngine .*/SecRuleEngine On/' \
          -e 's#^SecAuditLog .*#SecAuditLog /var/log/mpn/modsec_audit.log#' \
          "$ENGINE_SOURCE" >"$ENGINE_TEST"
      install -d -m 0755 /etc/nginx/modsec
      MAIN_TEST="$(mktemp /etc/nginx/modsec/.xgo-rules.XXXXXX)"
      write_waf_rules() {
        echo "# XGO Panel — ModSecurity + OWASP CRS"
        echo "Include $1"
        echo "Include /etc/modsecurity/crs/crs-setup.conf"
        echo "Include /usr/share/modsecurity-crs/rules/*.conf"
      }
      write_waf_rules "$ENGINE_TEST" >"$MAIN_TEST"
      SELFTEST="$(mktemp /etc/nginx/conf.d/xgo-waf-test-XXXXXX.conf)"
      cat >"$SELFTEST" <<EOF
server { listen 127.0.0.1:65080; server_name xgo-waf-selftest.invalid; modsecurity on; modsecurity_rules_file $MAIN_TEST; return 204; }
EOF
      if nginx -t >/dev/null 2>&1; then
        rm -f "$SELFTEST"
        write_waf_rules "$ENGINE_CONF" >"$MAIN_TEST"
        chmod 0644 "$ENGINE_TEST" "$MAIN_TEST"
        mv -f "$ENGINE_TEST" "$ENGINE_CONF"
        mv -f "$MAIN_TEST" /etc/nginx/modsec/main.conf
        WAF_STATUS="on"
      else
        warn "Cấu hình ModSecurity/CRS mới không vượt qua nginx -t"
        if [ -f /etc/nginx/modsec/main.conf ]; then WAF_STATUS="retained"; fi
      fi
      rm -f "$SELFTEST" "$MAIN_TEST" "$ENGINE_TEST"
    else
      warn "Không tìm thấy cấu hình engine ModSecurity của hệ thống"
    fi
  else
    warn "WAF ModSecurity chỉ cài tự động trên Debian/Ubuntu — bỏ qua trên ${OS_ID}"
  fi
else
  log "[7/10] Bỏ qua WAF (MPN_ENABLE_WAF=0)"
fi

# ---------------------------------------------------------------------------
FW_BACKEND="none"
if [ "$ENABLE_FIREWALL" = "1" ]; then
  log "[8/10] Bật tường lửa: chặn mọi chiều vào trừ SSH (${SSH_PORTS}), 80, 443..."
  if [ "$PKG" = "apt" ]; then
    pkg_install ufw || true
  fi
  if command -v ufw >/dev/null 2>&1; then
    FW_BACKEND="ufw"
    for p in $SSH_PORTS; do ufw allow "${p}/tcp" >/dev/null; done
    ufw allow 80/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw --force enable >/dev/null
    systemctl enable --now ufw >/dev/null 2>&1 || warn "Không thể khởi động ufw.service. Kiểm tra bằng systemctl status ufw."
  elif command -v firewall-cmd >/dev/null 2>&1 || pkg_install firewalld; then
    FW_BACKEND="firewalld"
    systemctl enable --now firewalld >/dev/null 2>&1 || true
    for p in $SSH_PORTS; do firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null; done
    firewall-cmd --permanent --add-service=http >/dev/null
    firewall-cmd --permanent --add-service=https >/dev/null
    firewall-cmd --reload >/dev/null
  elif command -v nft >/dev/null 2>&1 || pkg_install nftables; then
    FW_BACKEND="nftables"
    TCP_JSON=""
    for p in $SSH_PORTS 80 443; do TCP_JSON="${TCP_JSON:+$TCP_JSON,}$p"; done
    printf '{"tcp":[%s],"udp":[],"blocked":[]}\n' "$TCP_JSON" >/etc/mpn/firewall/state.json
    chmod 600 /etc/mpn/firewall/state.json
    MPN_SSH_PORT="$SSH_PORT" /usr/local/bin/mpn-agent firewall-apply
    cat >/etc/systemd/system/xgo-firewall.service <<'EOF'
[Unit]
Description=XGO Panel nftables firewall (bảng inet xgo)
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/mpn-agent firewall-apply

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable xgo-firewall >/dev/null 2>&1 || true
  else
    warn "Không cài được ufw/firewalld/nftables — VPS chưa có tường lửa!"
  fi
  echo "    Tường lửa: ${FW_BACKEND}"
else
  log "[8/10] Bỏ qua tường lửa (MPN_ENABLE_FIREWALL=0)"
fi

# ---------------------------------------------------------------------------
F2B_STATUS="off"
if [ "$ENABLE_FAIL2BAN" = "1" ]; then
  log "[9/10] Cài fail2ban chống dò mật khẩu (SSH + Nginx)..."
  if pkg_install fail2ban; then
    SSHD_BACKEND="auto"
    if [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ]; then
      SSHD_BACKEND="systemd"
      pkg_install python3-systemd || true
    fi
    case "$FW_BACKEND" in
      ufw) BANACTION="ufw" ;;
      firewalld) BANACTION="firewallcmd-ipset" ;;
      *) BANACTION="nftables-multiport" ;;
    esac
    F2B_PORTS="$(echo "$SSH_PORTS" | tr ' ' ',')"
    install -d -m 0755 /etc/fail2ban/jail.d
    cat >/etc/fail2ban/jail.d/xgo.local <<EOF
# XGO Panel — fail2ban
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
bantime.increment = true
banaction = ${BANACTION}
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = ${F2B_PORTS}
backend = ${SSHD_BACKEND}

[nginx-http-auth]
enabled = true
port = http,https
logpath = /var/log/mpn/sites/*/error.log

[nginx-botsearch]
enabled = true
port = http,https
logpath = /var/log/mpn/sites/*/access.log

[nginx-limit-req]
enabled = true
port = http,https
logpath = /var/log/mpn/sites/*/error.log

[recidive]
enabled = true
bantime = 1w
findtime = 1d
EOF
    if fail2ban-client -t >/dev/null 2>&1; then
      systemctl enable fail2ban >/dev/null 2>&1 || true
      systemctl restart fail2ban >/dev/null 2>&1 && F2B_STATUS="on" || warn "fail2ban không khởi động được"
    else
      warn "Cấu hình fail2ban lỗi — gỡ jail XGO"
      rm -f /etc/fail2ban/jail.d/xgo.local
    fi
  else
    warn "Không cài được fail2ban"
  fi
fi

# ---------------------------------------------------------------------------
AV_STATUS="off"
INSTALL_CLAMAV=0
case "$ENABLE_CLAMAV" in
  1) INSTALL_CLAMAV=1 ;;
  auto) if [ "$MEM_MB" -ge 1900 ]; then INSTALL_CLAMAV=1; else warn "RAM ${MEM_MB}MB < 2GB — bỏ qua ClamAV (đặt MPN_ENABLE_CLAMAV=1 để ép cài)"; fi ;;
esac
if [ "$INSTALL_CLAMAV" = "1" ]; then
  log "[10/10] Cài ClamAV + lịch quét mã độc hằng ngày..."
  if [ "$PKG" = "apt" ]; then
    pkg_install clamav clamav-freshclam || warn "Cài ClamAV lỗi"
  else
    pkg_install clamav clamav-update || warn "Cài ClamAV lỗi"
  fi
  if command -v clamscan >/dev/null 2>&1; then
    systemctl stop clamav-freshclam >/dev/null 2>&1 || true
    freshclam --quiet >/dev/null 2>&1 || warn "freshclam chưa cập nhật được CSDL virus (sẽ tự thử lại)"
    systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
    AV_STATUS="clamav"
  fi
fi
if [ "$ENABLE_MALDET" = "1" ]; then
  log "      Cài Linux Malware Detect (maldet)..."
  MD_DIR="$(mktemp -d)"
  if curl -fsSL --proto '=https' https://www.rfxn.com/downloads/maldetect-current.tar.gz -o "$MD_DIR/md.tgz" \
     && curl -fsSL --proto '=https' https://www.rfxn.com/downloads/maldetect-current.tar.gz.md5 -o "$MD_DIR/md.md5" \
     && [ "$(md5sum "$MD_DIR/md.tgz" | awk '{print $1}')" = "$(awk '{print $1}' "$MD_DIR/md.md5")" ]; then
    tar -xzf "$MD_DIR/md.tgz" -C "$MD_DIR" && (cd "$MD_DIR"/maldetect-* && ./install.sh >/dev/null 2>&1) && AV_STATUS="${AV_STATUS}+maldet"
  else
    warn "Không tải/kiểm tra được maldet"
  fi
  rm -rf "$MD_DIR"
fi

cat >/usr/local/lib/xgo/malware-scan.sh <<'SCAN'
#!/bin/sh
# XGO Panel — quét mã độc (ClamAV / maldet), cách ly file nhiễm vào /var/lib/mpn/quarantine
set -u
SCOPE="${1:-sites}"
LOG=/var/log/mpn/malware-scan.log
JSON=/var/log/mpn/malware-scan.json
Q=/var/lib/mpn/quarantine
mkdir -p "$Q" && chmod 700 "$Q"
case "$SCOPE" in
  full) TARGETS="/home /opt/mpn /var/www /tmp /var/tmp /dev/shm" ;;
  *) TARGETS="/home /opt/mpn/sites /var/www" ;;
esac
EXIST=""
for t in $TARGETS; do [ -e "$t" ] && EXIST="$EXIST $t"; done
echo "[$(date -Iseconds)] Bắt đầu quét ($SCOPE):$EXIST" >>"$LOG"
TMP="$(mktemp)"
ENGINE=""
SCANNED=0
INFECTED=0
if command -v clamscan >/dev/null 2>&1; then
  ENGINE="clamav"
  # shellcheck disable=SC2086
  clamscan -r -i --move="$Q" --max-filesize=50M --max-scansize=200M $EXIST >"$TMP" 2>&1 || true
  cat "$TMP" >>"$LOG"
  SCANNED="$(awk -F': ' '/^Scanned files/{print $2}' "$TMP")"
  INFECTED="$(awk -F': ' '/^Infected files/{print $2}' "$TMP")"
fi
if [ -x /usr/local/sbin/maldet ]; then
  ENGINE="${ENGINE:+$ENGINE+}maldet"
  for t in $EXIST; do /usr/local/sbin/maldet -a "$t" >>"$LOG" 2>&1 || true; done
fi
case "$SCANNED" in ''|*[!0-9]*) SCANNED=0;; esac
case "$INFECTED" in ''|*[!0-9]*) INFECTED=0;; esac
{
  printf '{"finished_at":"%s","scanned_files":%s,"infected_files":%s,"engine":"%s","quarantined":[' "$(date -Iseconds)" "$SCANNED" "$INFECTED" "$ENGINE"
  grep ' FOUND$' "$TMP" | sed 's/: [^:]* FOUND$//' | head -100 | {
    first=1
    while IFS= read -r f; do
      esc="$(printf '%s' "$f" | sed 's/\\/\\\\/g; s/"/\\"/g')"
      if [ "$first" -eq 1 ]; then first=0; else printf ','; fi
      printf '"%s"' "$esc"
    done
  }
  printf ']}\n'
} >"$JSON.tmp" && mv "$JSON.tmp" "$JSON"
chmod 644 "$JSON"
rm -f "$TMP"
echo "[$(date -Iseconds)] Hoàn tất: quét ${SCANNED} file, phát hiện ${INFECTED} file nhiễm" >>"$LOG"
SCAN
chmod 0750 /usr/local/lib/xgo/malware-scan.sh

if [ "$AV_STATUS" != "off" ]; then
  cat >/etc/systemd/system/xgo-malware-scan@.service <<'EOF'
[Unit]
Description=XGO Panel quét mã độc (%i)

[Service]
Type=oneshot
ExecStart=/usr/local/lib/xgo/malware-scan.sh %i
Nice=19
IOSchedulingClass=idle
CPUQuota=50%
EOF
  cat >/etc/systemd/system/xgo-malware-scan.timer <<'EOF'
[Unit]
Description=XGO Panel quét mã độc hằng ngày

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=1h
Persistent=true
Unit=xgo-malware-scan@sites.service

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now xgo-malware-scan.timer >/dev/null 2>&1 || true
fi

# Tuỳ chọn: tắt đăng nhập SSH bằng mật khẩu (chỉ khi đã có SSH key cho root)
if [ "$HARDEN_SSH" = "1" ]; then
  if [ -s /root/.ssh/authorized_keys ]; then
    install -d -m 0755 /etc/ssh/sshd_config.d
    printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' >/etc/ssh/sshd_config.d/99-xgo-hardening.conf
    if sshd -t >/dev/null 2>&1; then
      systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
    else
      rm -f /etc/ssh/sshd_config.d/99-xgo-hardening.conf
      warn "Không áp dụng được gia cố SSH"
    fi
  else
    warn "Bỏ qua tắt mật khẩu SSH vì root chưa có SSH key (tránh tự khoá)"
  fi
fi

# ---------------------------------------------------------------------------
log "Thiết lập dịch vụ systemd (${INSTALL_MODE})..."
umask 077
if [ "$INSTALL_MODE" = cloud ]; then
cat >/etc/mpn/agent.env <<EOF
MPN_CLOUD_WS=${CLOUD_WS}
MPN_NODE_ID=${NODE_ID}
MPN_ENROLL_TOKEN=${ENROLL_TOKEN}
MPN_ROOT_SOCKET=/run/mpn/root.sock
MPN_DATA_DIR=/var/lib/mpn/agent
EOF
if [ "$ALLOW_INSECURE" = "1" ]; then echo "MPN_ALLOW_INSECURE_WS=1" >>/etc/mpn/agent.env; fi
chown root:mpn /etc/mpn/agent.env
chmod 0640 /etc/mpn/agent.env
fi
cat >/etc/mpn/root.env <<EOF
MPN_ROOT_SOCKET=/run/mpn/root.sock
MPN_APPLY_SYSTEM=1
MPN_SSH_PORT=${SSH_PORT}
MPN_AGENT_USER=mpn-agent
MPN_AGENT_GROUP=mpn
EOF
chmod 0600 /etc/mpn/root.env
umask 022

cat >/etc/systemd/system/mpn-root.service <<'EOF'
[Unit]
Description=XGO Panel Rust Privileged Root Helper (Unix Socket)
After=network.target docker.service

[Service]
Type=simple
User=root
EnvironmentFile=/etc/mpn/root.env
ExecStartPre=/usr/bin/install -d -m 0750 -o root -g mpn /run/mpn
ExecStart=/usr/local/bin/mpn-agent root
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

if [ "$INSTALL_MODE" = cloud ]; then
cat >/etc/systemd/system/mpn-agent.service <<'EOF'
[Unit]
Description=XGO Panel Rust Outbound Reverse Tunnel Agent (Zero Open Port, user mpn-agent)
After=network-online.target mpn-root.service
Wants=network-online.target mpn-root.service

[Service]
Type=simple
User=mpn-agent
Group=mpn
EnvironmentFile=/etc/mpn/agent.env
ExecStart=/usr/local/bin/mpn-agent daemon
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/mpn/agent

[Install]
WantedBy=multi-user.target
EOF
fi

systemctl daemon-reload
systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl enable mpn-root >/dev/null 2>&1
systemctl restart mpn-root
if [ "$INSTALL_MODE" = cloud ]; then
  systemctl enable mpn-agent >/dev/null 2>&1
  sleep 1
  systemctl restart mpn-agent
  echo "MPN_DOCKER_AGENT_INSTALLED node_id=${NODE_ID} firewall=${FW_BACKEND} fail2ban=${F2B_STATUS} antivirus=${AV_STATUS} waf=${WAF_STATUS}"
fi
