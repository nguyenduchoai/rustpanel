#!/usr/bin/env bash
# Install the standalone IP dashboard, or upgrade an existing local installation.
set -euo pipefail
umask 077
release=v1.6.0
base=$(cd -- "$(dirname -- "$0")" && pwd -P)
ip= domain= user=admin cert= key= bin_dir= password_stdin=0 generate_password=0 with_backups=0 use_letsencrypt=0
usage() {
  echo 'Usage: sudo scripts/install-local.sh (--ip IP | --domain DOMAIN) [--user admin] [--cert fullchain.pem --key privkey.pem] [--letsencrypt] [--bin-dir DIRECTORY] [--password-stdin] [--generate-password] [--with-backups]'
}
while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --ip|--domain|--user|--cert|--key|--bin-dir)
      (($# >= 2)) || { usage >&2; exit 2; }
      case "$1" in --ip) ip=$2 ;; --domain) domain=$2 ;; --user) user=$2 ;; --cert) cert=$2 ;; --key) key=$2 ;; --bin-dir) bin_dir=$2 ;; esac
      shift 2 ;;
    --password-stdin) password_stdin=1; shift ;;
    --generate-password) generate_password=1; shift ;;
    --with-backups) with_backups=1; shift ;;
    --letsencrypt) use_letsencrypt=1; shift ;;
    *) usage >&2; exit 2 ;;
  esac
done
fail() { echo "$*" >&2; exit 1; }
target=${domain:-$ip}
[[ $EUID == 0 && -n $target ]] || { usage >&2; exit 2; }
[[ -f /etc/debian_version && -d /run/systemd/system ]] || fail 'Panel cục bộ cần Debian/Ubuntu với systemd.'
[[ ($cert == '' && $key == '') || (-f $cert && -f $key) ]] || fail 'Cần cung cấp cả --cert và --key.'
[[ $user =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || fail 'Tên tài khoản không hợp lệ.'
exec 9>/run/lock/rustpanel-local-install.lock
flock -n 9 || fail 'Một lần cài RustPanel khác đang chạy.'
command -v python3 >/dev/null || { apt-get update -qq && apt-get install -y python3; }
origin=$(python3 "$base/local/configure-https.py" origin "$target")
python3 "$base/local/configure-https.py" check "$target"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
case "$(uname -m)" in x86_64|aarch64) arch=$(uname -m) ;; *) fail 'Kiến trúc CPU cần x86_64 hoặc aarch64.' ;; esac

if [[ -z $bin_dir ]]; then
  command -v curl >/dev/null || { apt-get update -qq && apt-get install -y curl ca-certificates; }
  url="https://github.com/nguyenduchoai/rustpanel/releases/download/$release"
  fetch() { curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 "$url/$1" -o "$tmp/$1"; }
  fetch SHA256SUMS
  for bin in mpn-agent rustpanel-local; do
    asset="$bin-linux-$arch"
    expected=$(awk -v target="$asset" '$2 == target { print $1 }' "$tmp/SHA256SUMS")
    [[ $expected =~ ^[[:xdigit:]]{64}$ ]] || fail "Thiếu SHA-256 hợp lệ cho $asset"
    fetch "$asset"
    actual=$(sha256sum "$tmp/$asset"); [[ ${actual%% *} == "$expected" ]] || fail "Sai SHA-256 của $asset"
    mv "$tmp/$asset" "$tmp/$bin"
  done
else
  for bin in mpn-agent rustpanel-local; do
    [[ -f $bin_dir/$bin ]] || fail "Thiếu $bin_dir/$bin"
    cp -- "$bin_dir/$bin" "$tmp/$bin"
  done
fi
python3 - "$arch" "$tmp/mpn-agent" "$tmp/rustpanel-local" <<'PY'
import sys
machine = {'x86_64': 62, 'aarch64': 183}[sys.argv[1]]
for name in sys.argv[2:]:
    with open(name, 'rb') as f:
        header = f.read(20)
    if header[:7] != b'\x7fELF\x02\x01\x01' or int.from_bytes(header[18:20], 'little') != machine:
        sys.exit(f'Binary không đúng kiến trúc Linux: {name}')
PY
chmod 0755 "$tmp/mpn-agent" "$tmp/rustpanel-local"
if ((with_backups)); then
  for bin in mpn-agent rustpanel-local; do
    [[ $("$tmp/$bin" --backup-format-version) == 1 ]] || fail 'Hai binary cần hỗ trợ Sao lưu. Với nhánh phát triển, hãy build rồi truyền --bin-dir.'
  done
  bash "$base/install-backup-engine.sh"
fi
getent group rustpanel-account >/dev/null || groupadd --system rustpanel-account
# Only this service unit receives the supplementary group. Parent traversal does
# not grant access to the TLS private key or the root-only environment file.
install -d -o root -g rustpanel-account -m 0710 /etc/rustpanel
install -d -o root -g rustpanel-account -m 2770 /etc/rustpanel/account.d
install -d -m 0755 /usr/local/lib/rustpanel /usr/local/sbin
stage=$(mktemp /usr/local/lib/rustpanel/.local-bin.XXXXXXXX)
install -m 0755 "$tmp/rustpanel-local" "$stage"
mv -f "$stage" /usr/local/lib/rustpanel/rustpanel-local
install -m 0755 "$base/local/rustpanel-password" /usr/local/sbin/rustpanel-password
install -m 0755 "$base/local/rustpanel-mcp" /usr/local/sbin/rustpanel-mcp
account=/etc/rustpanel/account.d/account.json
legacy=/etc/rustpanel/account.json
if [[ -L $account || ( -e $account && ! -f $account ) ]]; then
  fail 'Tệp tài khoản hiện tại không hợp lệ.'
fi
if [[ -L $legacy && $(readlink -- "$legacy") != account.d/account.json ]]; then
  fail 'Đường dẫn tài khoản cũ không hợp lệ.'
fi
account_state=existing
generated_pw_file="$tmp/generated.pw"
if [[ ! -e $account ]]; then
  if [[ -L $legacy ]]; then
    fail 'Thiếu tệp tài khoản đang dùng. Hãy khôi phục từ bản sao hoặc đặt lại bằng rustpanel-password.'
  elif [[ -f $legacy ]]; then
    [[ $(stat -c '%u:%a:%h' -- "$legacy") == 0:600:1 ]] || fail 'Quyền tệp tài khoản cũ không an toàn.'
    stage=$(mktemp /etc/rustpanel/.account-upgrade.XXXXXXXX)
    install -o root -g rustpanel-account -m 0640 "$legacy" "$stage"
    ln -T -- "$stage" "$account"
    rm -- "$stage"
  else
    password_args=("$user")
    if ((password_stdin)); then
      password_args+=(--stdin)
      account_state=created
    elif ((generate_password)); then
      password_args+=(--generate --write-generated "$generated_pw_file")
      account_state=generated
    else
      password_args+=(--allow-empty-generate --write-generated "$generated_pw_file")
      account_state=created
    fi
    /usr/local/sbin/rustpanel-password "${password_args[@]}"
    if [[ -s $generated_pw_file ]]; then
      account_state=generated
    fi
  fi
fi
# Preserve the administrator's existing backup path and prevent stale-password fallback.
if [[ ! -L $legacy ]]; then
  if [[ -e $legacy ]] && ! cmp -s -- "$legacy" "$account"; then
    fail 'Hai tệp tài khoản khác nhau. Hãy đối chiếu chúng trước khi nâng cấp.'
  fi
  linkdir=$(mktemp -d /etc/rustpanel/.account-link.XXXXXXXX)
  ln -s account.d/account.json "$linkdir/account.json"
  mv -Tf -- "$linkdir/account.json" "$legacy"
  rmdir -- "$linkdir"
fi

hash=$(sha256sum "$tmp/mpn-agent")
( umask 022; MPN_INSTALL_MODE=local MPN_LOCAL_AGENT_BIN="$tmp/mpn-agent" MPN_AGENT_SHA256="${hash%% *}" \
  sh "$base/install-agent.sh" )
install -d -o mpn-agent -g mpn -m 0700 /var/lib/rustpanel-local
install -m 0644 "$base/local/rustpanel-local.service" /etc/systemd/system/rustpanel-local.service
https_args=(configure "$target" "$cert" "$key")
if ((use_letsencrypt)); then https_args+=(--letsencrypt); fi
python3 "$base/local/configure-https.py" "${https_args[@]}"
systemctl daemon-reload
systemctl enable rustpanel-local >/dev/null
systemctl restart rustpanel-local
host=${origin#https://}
case "$target" in *:*) probe_host='[::1]' ;; *) probe_host=127.0.0.1 ;; esac
cert_file=$(python3 -c 'import json; print("/etc/rustpanel/tls/" + json.load(open("/etc/rustpanel/tls.json"))["id"] + "/fullchain.pem")')
for attempt in {1..20}; do
  if systemctl is-active --quiet mpn-root && systemctl is-active --quiet rustpanel-local && [[ -S /run/mpn/root.sock ]] && \
      curl -fsSL --max-redirs 1 --proto-redir '=https' --noproxy '*' --connect-to "$host:443:$probe_host:443" \
        --cacert "$cert_file" "$origin/panel" -o "$tmp/login.html" 2>/dev/null && grep -qi 'RustPanel' "$tmp/login.html"; then
    actual_user=$(python3 -c 'import json; print(json.load(open("/etc/rustpanel/account.d/account.json")).get("username", "admin"))' 2>/dev/null || echo "$user")
    tls_fp=$(openssl x509 -in "$cert_file" -noout -sha256 -fingerprint 2>/dev/null | sed 's/^[^=]*=//' || true)
    echo ""
    echo "================================================================"
    echo "  RustPanel đã cài đặt thành công!"
    echo "----------------------------------------------------------------"
    echo "  URL đăng nhập : $origin/panel"
    echo "  Tài khoản     : $actual_user"
    case "$account_state" in
      generated)
        echo "  Mật khẩu      : $(cat "$generated_pw_file")"
        echo "  Lưu ý         : Mật khẩu ngẫu nhiên chỉ hiển thị 1 lần này — hãy lưu lại ngay."
        rm -f -- "$generated_pw_file"
        ;;
      created)
        echo "  Mật khẩu      : (mật khẩu bạn vừa nhập)"
        ;;
      *)
        echo "  Mật khẩu      : (giữ nguyên mật khẩu từ bản cài trước)"
        ;;
    esac
    if [[ -n $tls_fp ]]; then
      echo "  TLS SHA-256   : $tls_fp"
    fi
    echo "  Đổi mật khẩu  : sudo rustpanel-password $actual_user"
    echo "  MCP (SSH)     : ssh root@${ip:-$target} rustpanel-mcp"
    echo "================================================================"
    echo "RustPanel local: $origin/panel"
    exit 0
  fi
  sleep 1
done
fail 'Panel chưa phục vụ qua HTTPS. Kiểm tra journalctl -u rustpanel-local -u mpn-root và nginx -t.'
