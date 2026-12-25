"""Run with python3. Live handshake tests use Nginx and OpenSSL on private loopback ports."""
import importlib.util
import ipaddress
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('configure_https', Path(__file__).with_name('configure-https.py'))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class HttpsConfigTest(unittest.TestCase):
    def test_preflight_preserves_other_listeners(self):
        cases = [
            ('127.0.0.1', 'listen 443 ssl default_server;', True),
            ('127.0.0.1', 'listen *:443 default;', True),
            ('127.0.0.1', 'listen 0.0.0.0:443 default_server;', True),
            ('127.0.0.1', 'listen 440-445 ssl default_server;', True),
            ('127.0.0.1', 'listen 127.0.0.1:443 ssl;', True),
            ('[::1]', 'listen [::]:443 ssl default_server;', True),
            ('[::1]', 'listen [0:0:0:0:0:0:0:1]:443 ssl;', True),
            ('127.0.0.1', 'listen [::]:443 ssl ipv6only=off;', True),
            ('127.0.0.1', 'listen [::]:443 ssl default_server;', False),
            ('[::1]', 'listen 443 ssl default_server;', False),
            ('127.0.0.1', 'listen 127.0.0.2:443 ssl default_server;', False),
            ('127.0.0.1', 'listen 443 quic default_server;', False),
            ('127.0.0.1', 'listen unix:/tmp/site:443 ssl;', False),
            ('127.0.0.1', 'listen 80 default_server; listen 443 ssl;', False),
            ('127.0.0.1', 'listen 443 ssl; server_name 127.0.0.1;', True),
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(shutil, 'which', return_value='nginx'):
            own = Path(tmp)/'00-rustpanel-local.conf'
            other = Path(tmp)/'site.conf'
            for host, directive, conflict in cases:
                with self.subTest(host=host, directive=directive):
                    other.write_text('server { ' + directive + ' }')
                    original = other.read_bytes()
                    dump = f'# configuration file {other}:\n'.encode() + original
                    with patch.object(installer, 'CONFIG', own), patch.object(installer, 'run', return_value=dump):
                        if conflict:
                            with self.assertRaises(SystemExit) as result:
                                installer.preflight(host)
                            self.assertIn(str(other), str(result.exception))
                        else:
                            installer.preflight(host)
                    self.assertEqual(other.read_bytes(), original)
                    self.assertFalse(own.exists())

    @unittest.skipUnless(shutil.which('nginx') and shutil.which('openssl'), 'requires Nginx and OpenSSL')
    def test_handshakes_before_and_after_site_and_upgrade(self):
        def free_port():
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0))
                return s.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root/'00-rustpanel-local.conf'
            site = root/'00-app-first.conf'
            main = root/'nginx.conf'
            port = free_port()
            http_port = free_port()
            while http_port == port:
                http_port = free_port()
            main.write_text(f'pid {root}/nginx.pid; error_log {root}/nginx.log; events {{}} '
                            f'http {{ access_log off; include {root}/*.vhost; }}')

            def certificate(name, san):
                cert, key = root/(name+'.crt'), root/(name+'.key')
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                                '-subj','/CN='+name,'-addext','subjectAltName='+san,
                                '-keyout',key,'-out',cert], check=True, capture_output=True)
                return cert, key

            app_cert, app_key = certificate('app.test', 'DNS:app.test')
            def nginx_option(*args):
                result = subprocess.run(['nginx','-p',root,'-c',main,*args], capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())

            pid = root/'nginx.pid'
            def running():
                return pid.is_file() and pid.read_text().strip().isdigit()

            def activate():
                # Keep the generated listen options, changing only addresses/ports for isolation.
                for path in (site, conf):
                    if path.exists():
                        text = path.read_text()
                        for old, new in [('443', f'127.0.0.1:{port}'), ('[::]:443', f'[::1]:{port}'),
                                         ('80', f'127.0.0.1:{http_port}'), ('[::]:80', f'[::1]:{http_port}')]:
                            text = text.replace('listen '+old, 'listen '+new)
                        path.with_suffix('.vhost').write_text(text)
                nginx_option('-t')
                if running():
                    nginx_option('-s','reload')
                else:
                    nginx_option()

            real_run = installer.run
            def isolated_run(*args, **kwargs):
                if args == ('nginx', '-t'):
                    return b''  # activate() validates the complete, port-remapped configuration.
                if args == ('systemctl', 'reload-or-restart', 'nginx'):
                    activate()
                    return b''
                return real_run(*args, **kwargs)

            def check(host, name, cert, expected_status):
                context = ssl.create_default_context(cafile=str(cert))
                context.check_hostname = name is not None
                wanted = ssl.PEM_cert_to_DER_cert(cert.read_text())
                deadline = time.monotonic()+5
                while True:
                    try:
                        with socket.create_connection((host, port), timeout=1) as raw:
                            with context.wrap_socket(raw, server_hostname=name) as tls:
                                self.assertEqual(tls.getpeercert(binary_form=True), wanted)
                                header = name or (f'[{host}]' if ':' in host else host)
                                tls.sendall(f'GET / HTTP/1.1\r\nHost: {header}\r\nConnection: close\r\n\r\n'.encode())
                                self.assertEqual(tls.recv(256).split()[1], str(expected_status).encode())
                        return
                    except (OSError, AssertionError):
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)

            try:
                for addr in ('127.0.0.1', '::1'):
                    with self.subTest(addr=addr):
                        ip = ipaddress.ip_address(addr)
                        host = addr if ip.version == 4 else f'[{addr}]'
                        cert, key = certificate('panel'+str(ip.version), 'IP:'+addr)
                        site.unlink(missing_ok=True)
                        site.with_suffix('.vhost').unlink(missing_ok=True)
                        with patch.object(installer, 'CONFIG', conf), patch.object(installer, 'ETC', root), \
                             patch.object(installer, 'run', side_effect=isolated_run):
                            installer.configure(ip, host, cert, key)
                            check(addr, None, cert, 302)
                            site.write_text(f'server {{ listen 443 ssl; listen [::]:443 ssl; server_name app.test; '
                                            f'ssl_certificate {app_cert}; ssl_certificate_key {app_key}; return 200; }}')
                            activate()
                            check(addr, 'app.test', app_cert, 200)
                            check(addr, None, cert, 302)
                            # Recreate the earlier installer and its actual wrong certificate, then upgrade in place.
                            conf.write_text(conf.read_text().replace(' default_server',''))
                            activate()
                            check(addr, None, app_cert, 302)
                            installer.configure(ip, host, '', '')
                            check(addr, None, cert, 302)
                            check(addr, 'app.test', app_cert, 200)
            finally:
                if running():
                    nginx_option('-s','quit')

    @unittest.skipUnless(shutil.which('openssl'), 'requires OpenSSL')
    def test_domain_sslip_origin_preflight_and_self_signed_cert(self):
        domain = 'console.203-0-113-7.sslip.io'
        kind, host, ip_obj = installer.parse_target(domain)
        self.assertEqual((kind, host, ip_obj), ('domain', domain, None))
        with self.assertRaises(SystemExit):
            installer.parse_target('localhost')
        with self.assertRaises(SystemExit):
            installer.parse_target('bad domain!')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / '00-rustpanel-local.conf'
            fake_run = lambda *args, **kwargs: (
                b'' if args in (('nginx', '-t'), ('systemctl', 'reload-or-restart', 'nginx'))
                else subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout
            )
            with patch.object(installer, 'CONFIG', conf), patch.object(installer, 'ETC', root), \
                 patch.object(installer, 'run', side_effect=fake_run):
                installer.configure(domain, domain, '', '', is_domain=True, use_letsencrypt=False)
            rendered = conf.read_text()
            self.assertIn(f'server_name {domain};', rendered)
            self.assertNotIn('default_server', rendered)
            self.assertIn(f'RUSTPANEL_ORIGIN=https://{domain}', (root / 'local.env').read_text())


if __name__ == '__main__':
    unittest.main()
