#!/usr/bin/env bash
# One-line installer for RustPanel (supports quick mode via sslip.io HTTPS).
# Example:
#   curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash
set -euo pipefail

repo="nguyenduchoai/rustpanel"
branch="main"
mode="quick"
ip=""
domain=""
user="admin"
generate_password=1
with_backups=0
use_letsencrypt=1
extra_args=()

usage() {
  cat <<'EOF'
Usage: curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash -s -- [options]

Options:
  --quick              Quick mode using console.<ip-with-dashes>.sslip.io (default)
  --domain DOMAIN      Bind panel to a custom HTTPS domain
  --ip IP              Bind panel directly to a VPS IP address
  --user NAME          Admin username (default: admin)
  --branch REF         Git branch or tag to download (default: main)
  --with-backups       Also install rustic + rclone backup engines
  --no-letsencrypt     Skip Let's Encrypt issuance and use a self-signed certificate
  --interactive-pass   Prompt for password instead of generating a strong one
  -h, --help           Show this help
EOF
}

while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --quick) mode="quick"; shift ;;
    --domain) (($# >= 2)) || { usage >&2; exit 2; }; domain=$2; mode="domain"; shift 2 ;;
    --ip) (($# >= 2)) || { usage >&2; exit 2; }; ip=$2; mode="ip"; shift 2 ;;
    --user) (($# >= 2)) || { usage >&2; exit 2; }; user=$2; shift 2 ;;
    --branch) (($# >= 2)) || { usage >&2; exit 2; }; branch=$2; shift 2 ;;
    --with-backups) with_backups=1; shift ;;
    --no-letsencrypt) use_letsencrypt=0; shift ;;
    --interactive-pass) generate_password=0; shift ;;
    *) extra_args+=("$1"); shift ;;
  esac
done

fail() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'Vui lòng chạy với quyền root (sudo).'
[[ -f /etc/debian_version && -d /run/systemd/system ]] || fail 'RustPanel yêu cầu Debian hoặc Ubuntu với systemd.'

detect_ip() {
  local detected=""
  if command -v curl >/dev/null 2>&1; then
    detected=$(curl -4fsSL --max-time 5 https://api.ipify.org 2>/dev/null || true)
  fi
  if [[ -z $detected ]] && command -v ip >/dev/null 2>&1; then
    detected=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}' || true)
  fi
  echo "$detected"
}

if [[ $mode == "quick" && -z $domain ]]; then
  if [[ -z $ip ]]; then
    ip=$(detect_ip)
  fi
  [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Không tự dò được IPv4 công khai. Hãy truyền --ip <IP> hoặc --domain <DOMAIN>.'
  dashed=${ip//./-}
  domain="console.${dashed}.sslip.io"
  echo "Quick mode: dùng tên miền tự động https://${domain}/panel"
fi

script_dir=""
if [[ -n ${BASH_SOURCE[0]:-} && -f ${BASH_SOURCE[0]} ]]; then
  candidate=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  if [[ -f $candidate/install-local.sh ]]; then
    script_dir=$candidate
  fi
fi

tmp=""
cleanup() { [[ -n $tmp && -d $tmp ]] && rm -rf -- "$tmp"; }
trap cleanup EXIT

if [[ -z $script_dir ]]; then
  command -v curl >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y curl ca-certificates tar; }
  tmp=$(mktemp -d)
  tarball_url="https://codeload.github.com/${repo}/tar.gz/${branch}"
  echo "Đang tải RustPanel (${branch})..."
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$tarball_url" | tar -xz -C "$tmp" --strip-components=1
  script_dir="$tmp/scripts"
  [[ -f $script_dir/install-local.sh ]] || fail 'Không tìm thấy scripts/install-local.sh trong gói tải về.'
fi

install_args=(--user "$user")
if [[ -n $domain ]]; then
  install_args+=(--domain "$domain")
  if [[ -n $ip ]]; then
    install_args+=(--ip "$ip")
  fi
  if ((use_letsencrypt)); then
    install_args+=(--letsencrypt)
  fi
else
  [[ -n $ip ]] || fail 'Cần truyền --ip hoặc --domain.'
  install_args+=(--ip "$ip")
fi
if ((generate_password)); then
  install_args+=(--generate-password)
fi
if ((with_backups)); then
  install_args+=(--with-backups)
fi
if ((${#extra_args[@]})); then
  install_args+=("${extra_args[@]}")
fi

exec bash "$script_dir/install-local.sh" "${install_args[@]}"
