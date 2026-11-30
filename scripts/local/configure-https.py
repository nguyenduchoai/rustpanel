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


def preflight(host):
    ip = ipaddress.ip_address(host.strip('[]'))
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
                if host.strip('[]') in {v.strip('\"\'[]') for v in group.split()}:
                    sys.exit(f'IP đã có virtual host tại {filename}. Hãy chọn IP dành riêng cho Panel.')
            for directive in re.findall(r'(?:^|(?<=[;{}]))\s*listen\s+([^;{}]+);', body, re.M):
                if conflicting_https_listener(ip, directive):
                    sys.exit(f'Listen HTTPS xung đột tại {filename}. '
                             'Hãy cấu hình chứng chỉ IP trên virtual host đang quản lý listener này.')


def validate_pair(ip, cert, key):
    run('openssl', 'verify', '-partial_chain', '-trusted', cert, '-purpose', 'sslserver',
        '-verify_ip', str(ip), cert)
    pub = run('openssl', 'x509', '-in', cert, '-noout', '-pubkey')
    if run('openssl', 'pkey', '-pubin', '-outform', 'DER', input=pub) != run(
            'openssl', 'pkey', '-in', key, '-passin', 'pass:', '-pubout', '-outform', 'DER'):
        sys.exit('Chứng chỉ và khóa TLS không khớp.')


def configure(ip, host, pem, private_key):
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
            run('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '365',
                '-subj', f'/CN={ip}', '-addext', f'subjectAltName=IP:{ip}', '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'extendedKeyUsage=serverAuth', '-keyout', key, '-out', cert, stderr=subprocess.PIPE)
        validate_pair(ip, cert, key)
        cert_id = hashlib.sha256(cert.read_bytes()).hexdigest()
        dest = tls/cert_id
        dest.mkdir(mode=0o700, exist_ok=True)
        replace(dest/'fullchain.pem', cert.read_bytes(), 0o644)
        replace(dest/'key.pem', key.read_bytes(), 0o600)
    text = (Path(__file__).parent/'nginx.conf.in').read_text().replace('@HOST@', host).replace('@ORIGIN@', origin)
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
    action, addr, *files = sys.argv[1:]
    ip = ipaddress.ip_address(addr)
    if ip.is_unspecified or ip.is_multicast or '%' in addr:
        sys.exit('Hãy nhập địa chỉ IP cụ thể của VPS.')
    host = str(ip) if ip.version == 4 else f'[{ip}]'
    if action == 'origin':
        print(f'https://{host}')
    elif action == 'check':
        preflight(host)
    elif action == 'configure':
        preflight(host)
        configure(ip, host, *files)
    else:
        sys.exit('Unknown action')
