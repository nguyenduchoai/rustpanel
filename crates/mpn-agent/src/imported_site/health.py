import http.client
import sys
import time
from urllib.parse import urljoin, urlsplit

port, scheme, *hosts = sys.argv[1:]
deadline = time.monotonic() + 55
for host in hosts:
    while True:
        try:
            url = scheme + "://" + host + "/"
            for hop in range(6):
                target = urlsplit(url)
                if (target.scheme not in ("http", "https") or (scheme == "https" and target.scheme != "https")
                        or target.hostname not in hosts
                        or target.username or target.password
                        or target.port not in (None, {"http": 80, "https": 443}[target.scheme])
                        or target.path.endswith(("/wp-admin/install.php", "/wp-admin/setup-config.php"))):
                    raise ValueError("external redirect or installer")
                conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=4)
                try:
                    path = (target.path or "/") + ("?" + target.query if target.query else "")
                    conn.request("GET", path, headers={"Host": target.hostname, "X-Forwarded-Proto": target.scheme,
                                                       "Connection": "close"})
                    reply = conn.getresponse()
                    status, location = reply.status, reply.getheader("Location")
                finally:
                    conn.close()
                if 200 <= status < 300:
                    break
                if status not in (301,302,303,307,308) or not location:
                    raise ValueError("unhealthy status")
                url = urljoin(url, location)
            else:
                raise ValueError("redirect loop")
            break
        except (OSError, ValueError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                sys.exit(1)
            time.sleep(1)
