"""Isolated Docker regression for the production Nginx renderer and WordPress Apache image."""
import pathlib
import subprocess
import sys
import uuid

data = pathlib.Path(sys.argv[1])
origin = "rp-core-origin-" + uuid.uuid4().hex
front = "rp-core-nginx-" + uuid.uuid4().hex
image = "wordpress:php8.3-apache@sha256:5514072bf6fadd563e98959724880fbc0afb99455a8644e878d373aabf7706d5"


def docker(*args):
    return subprocess.check_output(["docker", *map(str, args)], text=True)


def upload(name, local, remote):
    docker("cp", data / local, name + ":" + remote)


def fixture(file, content):
    (data / file).write_text(content)


try:
    # Copy fixtures through the Docker API so a VM-backed Docker context also works.
    docker("create", "--name", origin, "--entrypoint", "sh", image, "-ec",
           "cp -a /usr/src/wordpress/. /var/www/html/; "
           "cp /tmp/test-index.php /var/www/html/index.php; "
           "ln -s /var/www/html/index.php /var/www/html/wp-includes/js/symbolic.js; "
           "mkdir /var/www/html/wp-includes/js/directory.js; exec apache2-foreground")
    fixture("index.php", '<?php echo "DYNAMIC:", $_SERVER["REQUEST_METHOD"];')
    fixture("ports.conf", "Listen 8080\n")
    fixture("vhost.conf", "<VirtualHost *:8080>\nDocumentRoot /var/www/html\n</VirtualHost>\n")
    for source, dest in [
        ("index.php", "/tmp/test-index.php"), ("ports.conf", "/etc/apache2/ports.conf"),
        ("vhost.conf", "/etc/apache2/sites-available/000-default.conf"),
        ("apache-site.conf", "/etc/apache2/conf-enabled/zz-rustpanel.conf"),
        ("apache-core.conf", "/etc/apache2/conf-enabled/zzz-rustpanel-wordpress-core.conf"),
    ]:
        upload(origin, source, dest)
    docker("start", origin)
    docker("create", "--name", front, "--network", "container:" + origin, "--entrypoint",
           "sh", "nginx:1.27-alpine", "-ec",
           "mkdir -p /var/log/mpn/sites/editor /etc/nginx/xgo-waf /etc/nginx/xgo-snippets /home/site_editor/www/wp-includes/js; "
           "cp /tmp/asset-limit.conf /etc/nginx/xgo-snippets/wordpress-core-read.conf; "
           "cp /tmp/dynamic-limit.conf /etc/nginx/xgo-snippets/ratelimit.conf; "
           "echo 'native' >/home/site_editor/www/wp-includes/js/native.min.js; "
           "nginx -t; exec nginx -g 'daemon off;'")
    fixture("dynamic-zone.conf", "limit_req_zone $binary_remote_addr zone=dynamic:1m rate=20r/s;\n"
                                "limit_conn_zone $binary_remote_addr zone=connections:1m;\n"
                                "limit_req_status 429; limit_conn_status 429;\n")
    fixture("dynamic-limit.conf", "limit_req zone=dynamic burst=80 nodelay; limit_conn connections 60;\n")
    for file, port in (("site.conf",8011),("native.conf",8012)):
        cfg = (data / file).read_text().replace("listen 80;", f"listen {port};").replace("listen [::]:80;", f"listen [::]:{port};")
        fixture(file, cfg)
        upload(front, file, "/etc/nginx/conf.d/" + file)
    # Replace the image's default vhost with shared zones to avoid binding Apache's port.
    for source, dest in [("dynamic-zone.conf", "/etc/nginx/conf.d/default.conf"),
                         ("zone.conf", "/etc/nginx/conf.d/00-core.conf"),
                         ("dynamic-limit.conf", "/tmp/dynamic-limit.conf"),
                         ("limit.conf", "/tmp/asset-limit.conf")]:
        upload(front, source, dest)
    docker("start", front)
    check = r"""function req($path,$method="GET",$port=8011) {
    $c = curl_init("http://127.0.0.1:$port".$path);
    curl_setopt_array($c,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CUSTOMREQUEST=>$method,CURLOPT_NOBODY=>$method==="HEAD",CURLOPT_TIMEOUT=>3]);
    $body=curl_exec($c); return [curl_getinfo($c,CURLINFO_HTTP_CODE),$body];
}
function need($ok, $msg) { if (!$ok) { fwrite(STDERR,$msg."\n"); exit(1); } }
$asset="/wp-includes/js/dist/block-directory.min.js";
for($i=0;$i<100 && req($asset)[0]!==200;$i++){usleep(100000);}
[$s,$assetBody]=req($asset);
need($s===200 && strlen($assetBody)>100, "real Gutenberg JS");
need(req($asset."?rest_route=/posts")===[200,$assetBody], "static query stays on the file");
need(req($asset,"HEAD")===[200,""], "HEAD");
need(req("/wp-includes/build/absent.min.js")===[404,"RustPanel core file not found."], "missing file executed a fallback");
need(req("/wp-includes/js/symbolic.js")[0]===403, "core symlink must stay private");
need(req("/wp-includes/js/directory.js")===[404,"RustPanel core file not found."], "directory matching a file suffix");
need(req("/wp-json/wp/v2/posts/9") === [200,"DYNAMIC:GET"], "REST front controller");
need(req("/wp-includes/js/native.min.js","GET",8012) === [200,"native\n"], "native file");
need(req("/wp-includes/js/missing.js","GET",8012)[0]===404, "native missing");
for ($i=0;$i<140;$i++) { need(req($asset)[0]===200, "cold core burst"); }
$codes=[];
for ($i=0;$i<160;$i++) { [$s,$body]=req("/wp-includes/js/missing.js","POST"); $codes[$s]=1;
    if($s===200) { need($body==="DYNAMIC:POST", "original POST handler or verb lost"); } }
need(isset($codes[429]) && isset($codes[200]), "writes must count against the dynamic bucket");
need(req($asset)[0]===200, "dynamic traffic consumed core quota");
echo "140 cold core reads succeeded, writes used the dynamic rate limit, PHP and REST remained separate.\n";"""
    print(docker("exec", origin, "php", "-r", check), end="")
except Exception:
    for name in (origin, front):
        subprocess.run(["docker","logs","--tail","6",name], check=False)
    raise
finally:
    for name in (front, origin):
        subprocess.run(["docker","rm","-fv",name],stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
