#!/usr/bin/env bash
# Install the pinned Rust backup CLI. Default: also provision the first private local repository.
set -euo pipefail
umask 077
usage() { echo 'Usage: sudo scripts/install-backup-engine.sh [--engine-only]'; }
fail() { echo "$*" >&2; exit 1; }
case "${1:-}" in --help|-h) usage; exit 0;; --engine-only|'') ;; *) usage >&2; exit 2;; esac
(( $# <= 1 )) || { usage >&2; exit 2; }
[[ $EUID == 0 && $(uname -s) == Linux ]] || fail 'Cần chạy bằng root trên Linux.'
exec 9>/run/rustpanel-backup-install.lock
flock -n 9 || fail 'Một lượt cài chức năng sao lưu đang chạy.'
version=v0.12.0
case "$(uname -m)" in
  x86_64) target=x86_64-unknown-linux-musl
    archive_sha=c7dc0772bb6e81f9acdcd7c2642c076c99455b20e3a57b2dfc1b7caee0035184
    binary_sha=ab2998f1b3ca85ce94a814ab353b8d084535f68485125fd0095433ecd039d5e5 ;;
  aarch64) target=aarch64-unknown-linux-musl
    archive_sha=192d0701216edecba4d523b5ce0e1183b3904140791789ee4974bf70b41b483b
    binary_sha=2150b8b3f2ca73a859f32fae090f2dce136daee31084323dfc97b46befeace5c ;;
  *) fail 'Cần CPU Linux x86_64 hoặc aarch64.' ;;
esac
trusted_dir() {
  local p=$1 perms
  while :; do
    [[ -d $p && ! -L $p && $(stat -c '%u' -- "$p") == 0 ]] || fail "Thư mục cần do root quản lý: $p"
    perms=$(stat -c '%a' -- "$p"); (( (8#$perms & 022) == 0 )) || fail "Quyền ghi không an toàn: $p"
    [[ $p == / ]] && break
    p=${p%/*}; [[ -n $p ]] || p=/
  done
}
ensure_dir() {
  local p=$1 mode=$2
  trusted_dir "${p%/*}"
  [[ -e $p || -L $p ]] || mkdir -m "$mode" -- "$p"
  trusted_dir "$p"
}
private_dir() { trusted_dir "$1"; [[ $(stat -c '%a' -- "$1") == 700 ]] || fail "Cần quyền 0700: $1"; }
private_file() {
  [[ -s $1 && -f $1 && ! -L $1 && $(stat -c '%u:%h:%a' -- "$1") =~ ^0:1:(400|600)$ ]] || fail "Thiếu tệp sao lưu riêng của root: $1"
}
hash_of() { local result; result=$(sha256sum -- "$1"); echo "${result%% *}"; }
lib=/usr/local/lib/rustpanel
ensure_dir /usr/local/lib 0755
ensure_dir "$lib" 0755
bin=$lib/rustic
stage= engine_stage= profile_stage=
cleanup() { [[ -z $stage ]] || rm -rf -- "$stage"; [[ -z $engine_stage ]] || rm -f -- "$engine_stage"; [[ -z $profile_stage ]] || rm -rf -- "$profile_stage"; }
trap cleanup EXIT
if [[ -e $bin || -L $bin ]]; then
  [[ -f $bin && ! -L $bin && $(stat -c '%u:%h:%a' -- "$bin") == 0:1:755 ]] || fail 'Đường dẫn binary rustic hiện tại không an toàn.'
fi
if [[ ! -f $bin || $(hash_of "$bin") != "$binary_sha" ]]; then
  stage=$(mktemp -d)
  asset="rustic-${version}-${target}.tar.gz"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 2 --connect-timeout 15 --max-time 300 -o "$stage/archive" "https://github.com/rustic-rs/rustic/releases/download/$version/$asset"
  [[ $(hash_of "$stage/archive") == "$archive_sha" ]] || fail 'SHA-256 của gói rustic không khớp.'
  engine_stage=$(mktemp "$lib/.rustic.XXXXXXXX")
  tar -xOzf "$stage/archive" rustic > "$engine_stage"
  [[ $(hash_of "$engine_stage") == "$binary_sha" ]] || fail 'SHA-256 của binary rustic không khớp.'
  chmod 0755 "$engine_stage"
  # Upstream's static ARM64 build reports "rustic 0.12.0"; x86-64 reports "rustic v0.12.0".
  reported=$("$engine_stage" --version) || fail 'Không chạy được binary rustic trên kiến trúc này.'
  [[ $reported == "rustic $version" || $reported == "rustic ${version#v}" ]] || fail 'Binary rustic không đúng phiên bản.'
  mv -Tf -- "$engine_stage" "$bin"; engine_stage=
fi
if [[ ${1:-} == --engine-only ]]; then echo "Đã cài rustic $version tại $bin"; exit 0; fi

profiles=/etc/rustpanel/backups
dir=$profiles/local
storage=/var/backups/rustpanel
repo=$storage/repository
ensure_dir /etc/rustpanel 0700
ensure_dir "$profiles" 0700
private_dir "$profiles"
run_engine() {
  env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/var/empty LANG=C TZ=UTC "$bin" \
    --no-progress --no-cache -P "$dir/profile.toml" -p "$dir/password" "$@" >/dev/null 2>&1
}
if [[ -e $dir || -L $dir ]]; then
  private_dir "$dir"
  private_file "$dir/profile.toml"; private_file "$dir/password"
  run_engine cat config || fail 'Kho hiện tại không đọc được. Kiểm tra mount, vị trí kho và khóa đã lưu ngoài VPS.'
else
  ensure_dir /var/backups 0755
  ensure_dir "$storage" 0700
  private_dir "$storage"
  [[ ! -e $repo && ! -L $repo ]] || fail 'Đã có đường dẫn kho. Khôi phục profile và khóa gốc để dùng lại dữ liệu.'
  profile_stage=$(mktemp -d "$profiles/.local.XXXXXXXX")
  openssl rand -hex 32 > "$profile_stage/password"
  printf '[repository]\nrepository = "%s"\n' "$repo" > "$profile_stage/profile.toml"
  # Make the key durable first. A failed/interrupted init must keep this key for recovery.
  sync -f "$profile_stage/password"
  mv -T -- "$profile_stage" "$dir"; profile_stage=
  sync -f "$profiles"
  (cd / && run_engine init) || fail 'Chưa khởi tạo xong kho local. Khóa gốc của lần tạo vẫn ở thư mục profile.'
  run_engine cat config || fail 'Chưa đọc lại được cấu hình kho local vừa tạo.'
fi
echo "Kho local đã sẵn sàng. Cất bản riêng của $dir/profile.toml và $dir/password ngoài VPS."
