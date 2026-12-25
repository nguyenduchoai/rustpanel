"""Configure the IP-specific Nginx vhost while preserving existing site configurations."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

CONFIG = Path('/etc/nginx/conf.d/00-rustpanel-local.conf')
ETC = Path('/etc/rustpanel')
MARKER = '# Managed by RustPanel local installer.\n'


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def replace(path, content, mode):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def conflicting_https_listener(ip, directive):
    endpoint, *options = [value.strip('"\'') for value in directive.split()]
    if endpoint.startswith('unix:') or 'quic' in options or 'udp' in options:
        return False
    address, sep, port = endpoint.rpartition(':')
    if not sep:
        address = '*'
    limits = re.fullmatch(r'(\d+)(?:-(\d+))?', port)
    if not limits or not int(limits[1]) <= 443 <= int(limits[2] or limits[1]):
        return False
    address = '0.0.0.0' if address == '*' else address.strip('[]')
    try:
        addresses = [ipaddress.ip_address(address)]
    except ValueError:
        # Nginx also permits hostnames in listen directives.
        addresses = [ipaddress.ip_address(row[4][0]) for row in
                     socket.getaddrinfo(address, 443, type=socket.SOCK_STREAM)]
    for listener in addresses:
        # Address-specific listeners take precedence over the wildcard group,
        # even when the other vhost does not explicitly specify default_server.
        if listener == ip:
            return True
        if not listener.is_unspecified:
            continue
        if 'ipv6only=off' in options or (listener.version == ip.version and
                ('default_server' in options or 'default' in options)):
            return True
    return False


def is_valid_domain(value):
    clean = value.strip().rstrip('.').lower()
    if not clean or len(clean) > 253 or '.' not in clean:
        return False
    if clean.endswith('.localhost') or clean == 'localhost.localdomain':
        return False
    try:
        ipaddress.ip_address(clean)
        return False
    except ValueError:
        pass
    labels = clean.split('.')
    return all(
        1 <= len(label) <= 63
        and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label)
        for label in labels
    )


def parse_target(addr):
    if '%' in addr:
        sys.exit('Hãy nhập địa chỉ IP hoặc tên miền hợp lệ của VPS.')
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        clean = addr.strip().rstrip('.').lower()
        if not is_valid_domain(clean):
            sys.exit('Hãy nhập địa chỉ IP cụ thể hoặc tên miền hợp lệ của VPS.')
        return 'domain', clean, None
    if ip.is_unspecified or ip.is_multicast:
        sys.exit('Hãy nhập địa chỉ IP cụ thể của VPS.')
    host = str(ip) if ip.version == 4 else f'[{ip}]'
    return 'ip', host, ip


def preflight(host):
    is_ip = True
    try:
        ip = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        is_ip = False
        ip = None
    if CONFIG.is_symlink() or (CONFIG.exists() and not CONFIG.read_text().startswith(MARKER)):
        sys.exit(f'Đã có cấu hình Nginx khác tại {CONFIG}.')
    if not shutil.which('nginx'):
        return
    config = run('nginx', '-T', stderr=subprocess.PIPE).decode()
    for chunk in re.split(r'(?m)^# configuration file ', config):
        filename, sep, body = chunk.partition(':\n')
        if sep and Path(filename) != CONFIG:
            body = re.sub(r'(?m)#.*$', '', body)
            for group in re.findall(r'\bserver_name\s+([^;{}]+);', body):
                if host.strip('[]') in {v.strip('\"\'[]').lower() for v in group.split()}:
                    sys.exit(f'Địa chỉ đã có virtual host tại {filename}. Hãy chọn IP hoặc tên miền dành riêng cho Panel.')
            if is_ip:
                for directive in re.findall(r'(?:^|(?<=[;{}]))\s*listen\s+([^;{}]+);', body, re.M):
                    if conflicting_https_listener(ip, directive):
                        sys.exit(f'Listen HTTPS xung đột tại {filename}. '
                                 'Hãy cấu hình chứng chỉ IP trên virtual host đang quản lý listener này.')


def validate_pair(target, cert, key, is_domain=False):
    verify_flag = '-verify_hostname' if is_domain else '-verify_ip'
    run('openssl', 'verify', '-partial_chain', '-trusted', cert, '-purpose', 'sslserver',
        verify_flag, str(target), cert)
    pub = run('openssl', 'x509', '-in', cert, '-noout', '-pubkey')
    if run('openssl', 'pkey', '-pubin', '-outform', 'DER', input=pub) != run(
            'openssl', 'pkey', '-in', key, '-passin', 'pass:', '-pubout', '-outform', 'DER'):
        sys.exit('Chứng chỉ và khóa TLS không khớp.')


def try_issue_letsencrypt(domain):
    if not shutil.which('certbot'):
        print(f'Lưu ý: chưa có certbot để cấp Let\'s Encrypt cho {domain}; dùng chứng chỉ tự ký tạm thời.',
              file=sys.stderr)
        return None
    live_dir = Path('/etc/letsencrypt/live') / domain
    fullchain = live_dir / 'fullchain.pem'
    privkey = live_dir / 'privkey.pem'
    if not (fullchain.is_file() and privkey.is_file()):
        try:
            subprocess.run(
                ['certbot', 'certonly', '--standalone', '--non-interactive', '--agree-tos',
                 '--register-unsafely-without-email', '-d', domain],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except Exception:
            print(f'Lưu ý: không cấp được Let\'s Encrypt cho {domain} (kiểm tra DNS / cổng 80); '
                  'chuyển sang chứng chỉ tự ký.', file=sys.stderr)
            return None
    if fullchain.is_file() and privkey.is_file():
        return fullchain, privkey
    return None


def configure(ip, host, pem, private_key, is_domain=False, use_letsencrypt=False):
    origin = f'https://{host}'
    tls = ETC / 'tls'
    tls.mkdir(mode=0o700, exist_ok=True)
    state_path = ETC / 'tls.json'
    previous = json.loads(state_path.read_text()) if state_path.exists() else {}
    with tempfile.TemporaryDirectory(dir=tls) as temp:
        cert, key = Path(temp)/'fullchain.pem', Path(temp)/'key.pem'
        if pem:
            cert.write_bytes(Path(pem).read_bytes())
            key.write_bytes(Path(private_key).read_bytes())
            supplied = True
        elif previous.get('ip') == str(ip):
            cert, key = tls/previous['id']/'fullchain.pem', tls/previous['id']/'key.pem'
            supplied = previous['supplied']
            if not supplied and subprocess.run(['openssl', 'x509', '-in', cert, '-noout', '-checkend', '86400'],
                                               stdout=subprocess.DEVNULL).returncode:
                cert, key = Path(temp)/'fullchain.pem', Path(temp)/'key.pem'
        else:
            supplied = False
        if not cert.exists():
            if supplied:
                sys.exit('Thiếu chứng chỉ đã cấu hình. Cung cấp lại --cert và --key.')
            le_pair = try_issue_letsencrypt(host) if (is_domain and use_letsencrypt) else None
            if le_pair:
                cert.write_bytes(le_pair[0].read_bytes())
                key.write_bytes(le_pair[1].read_bytes())
            else:
                san = f'subjectAltName=DNS:{host}' if is_domain else f'subjectAltName=IP:{ip}'
                cn = host if is_domain else str(ip)
                run('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '365',
                    '-subj', f'/CN={cn}', '-addext', san, '-addext', 'basicConstraints=critical,CA:FALSE',
                    '-addext', 'extendedKeyUsage=serverAuth', '-keyout', key, '-out', cert, stderr=subprocess.PIPE)
        validate_pair(ip, cert, key, is_domain=is_domain)
        cert_id = hashlib.sha256(cert.read_bytes()).hexdigest()
        dest = tls/cert_id
        dest.mkdir(mode=0o700, exist_ok=True)
        replace(dest/'fullchain.pem', cert.read_bytes(), 0o644)
        replace(dest/'key.pem', key.read_bytes(), 0o600)
    text = (Path(__file__).parent/'nginx.conf.in').read_text().replace('@HOST@', host).replace('@ORIGIN@', origin)
    if is_domain:
        text = text.replace('@IPV4_DEFAULT@', '').replace('@IPV6_DEFAULT@', '')
    else:
        # Browsers connecting to an IP generally omit SNI. Select the certificate on
        # that address family before the HTTP Host header or any location is available.
        text = text.replace('@IPV4_DEFAULT@', ' default_server' if ip.version == 4 else '')
        text = text.replace('@IPV6_DEFAULT@', ' default_server' if ip.version == 6 else '')
    text = text.replace('@CERT@', str(dest/'fullchain.pem')).replace('@KEY@', str(dest/'key.pem'))
    previous_conf = CONFIG.read_bytes() if CONFIG.exists() else None
    replace(CONFIG, text.encode(), 0o644)
    reload_attempted = False
    try:
        run('nginx', '-t')
        reload_attempted = True
        run('systemctl', 'reload-or-restart', 'nginx')
    except Exception:
        if previous_conf is None:
            CONFIG.unlink(missing_ok=True)
        else:
            replace(CONFIG, previous_conf, 0o644)
        if reload_attempted:
            subprocess.run(['systemctl', 'reload-or-restart', 'nginx'], check=False)
        raise
    replace(state_path, json.dumps(dict(ip=str(ip), id=cert_id, supplied=supplied)).encode(), 0o600)
    replace(ETC/'local.env', f'RUSTPANEL_ORIGIN={origin}\n'.encode(), 0o600)
    print(run('openssl', 'x509', '-in', dest/'fullchain.pem', '-noout', '-sha256', '-fingerprint').decode().strip())


if __name__ == '__main__':
    action, addr, *rest = sys.argv[1:]
    use_letsencrypt = '--letsencrypt' in rest
    files = [arg for arg in rest if arg != '--letsencrypt']
    kind, host, ip = parse_target(addr)
    is_domain = kind == 'domain'
    target = host if is_domain else ip
    if action == 'origin':
        print(f'https://{host}')
    elif action == 'check':
        preflight(host)
    elif action == 'configure':
        preflight(host)
        pem = files[0] if len(files) >= 1 else ''
        private_key = files[1] if len(files) >= 2 else ''
        configure(target, host, pem, private_key, is_domain=is_domain, use_letsencrypt=use_letsencrypt)
    else:
        sys.exit('Unknown action')
