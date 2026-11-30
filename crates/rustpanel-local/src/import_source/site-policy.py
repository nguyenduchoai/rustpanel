def web_config(path, cap=512*1024):
    if not os.path.isfile(path):
        return None
    with open(path,'rb') as f:
        content=f.read(cap+1)
    if len(content)>cap:
        raise SourceError(34)
    return re.sub(rb'(?m)^[ \t]*#[^\n]*',b'',content)


# Detect configuration that would change how the target serves these files.
def check_site_layout(site, panel):
    domain=site['domain']
    if panel=='aapanel':
        file='/www/server/panel/vhost/nginx/'+domain+'.conf'
        data=web_config(file)
        if data is not None:
            roots=re.findall(rb'(?m)^\s*root\s+["\']?([^;"\'\s]+)["\']?\s*;',data)
            path=site['path'].rstrip('/').encode()
            if any(root.rstrip(b'/')!=path for root in roots) or re.search(rb'(?m)^\s*(?:proxy_pass|uwsgi_pass|alias)\s+',data):
                site['blockers'].append('Proxy hoặc thư mục gốc tùy chỉnh của Nginx cần cấu hình thủ công.')
        else:
            apache=web_config('/www/server/panel/vhost/apache/'+domain+'.conf')
            if apache is not None:
                roots=re.findall(rb'(?im)^\s*DocumentRoot\s+["\x27]?([^"\'\s]+)',apache)
                if any(p.rstrip(b'/')!=site['path'].encode() for p in roots) or re.search(rb'(?im)^\s*(?:ProxyPass|Alias)\s+',apache):
                    site['blockers'].append('Proxy hoặc thư mục gốc tùy chỉnh của Apache cần cấu hình thủ công.')
    else:
        global_cfg=web_config('/usr/local/lsws/conf/httpd_config.conf',4*1024*1024)
        owner=site['owner'].encode()
        if global_cfg is not None:
            section=re.search(rb'(?im)^\s*virtualhost\s+'+re.escape(domain.encode())+rb'\s*\{([^}]+)\}',global_cfg)
            if section:
                roots=re.findall(rb'(?im)^\s*vhRoot\s+(\S+)',section[1])
                allowed=[b'/home/'+owner]
                if site['owner']==domain:
                    allowed.append(b'/home/$VH_NAME')
                if any(root.strip(b'"\x27').rstrip(b'/') not in allowed for root in roots):
                    site['blockers'].append('Website OpenLiteSpeed dùng thư mục riêng khác với khai báo của CyberPanel.')
                configs=re.findall(rb'(?im)^\s*configFile\s+(\S+)',section[1])
                standard=('/usr/local/lsws/conf/vhosts/'+domain+'/vhost.conf').encode()
                if any(conf.strip(b'"\x27').replace(b'$SERVER_ROOT',b'/usr/local/lsws').replace(b'$VH_NAME',domain.encode())
                       not in (standard,standard[len(b'/usr/local/lsws/'):]) for conf in configs):
                    site['blockers'].append('OpenLiteSpeed dùng tệp cấu hình website riêng, cần kiểm tra thủ công.')
        file='/usr/local/lsws/conf/vhosts/'+domain+'/vhost.conf'
        data=web_config(file)
        if data is not None:
            docroots=re.findall(rb'(?im)^\s*docRoot\s+(\S+)',data)
            default=site['owner']==domain
            canonical=[site['path'].rstrip('/').encode()]
            if default:
                canonical+= [b'$VH_ROOT/public_html']
            if any(doc.strip(b'"\x27').rstrip(b'/') not in canonical for doc in docroots) or re.search(rb'(?im)^\s*type\s+proxy\b',data):
                site['blockers'].append('Proxy hoặc thư mục gốc tùy chỉnh của OpenLiteSpeed cần cấu hình thủ công.')
            for value in re.findall(rb'(?im)^\s*vhAliases[ \t]+([^\r\n#]+)',data):
                for alias in re.split(rb'[\s,]+',value.strip()):
                    if alias:
                        add_domain(site,alias.replace(b'$VH_NAME',domain.encode()).decode('utf-8'))


# Never present server-side source as a static download. Refuse ambiguous
# credentials, backup/DB files and host-specific services instead of copying
# them into the public webroot of a new server.
def check_web_member(runtime, rel, name):
    lower=name.lower()
    if lower in ('.git','.svn','.hg','.ssh','.aws','.gnupg','.my.cnf','authorized_keys',
                 'id_rsa','id_dsa','id_ecdsa','id_ed25519','.htpasswd','.npmrc') or re.search(
            r'\.(?:key|pem|p8|p12|pfx|jks|keystore|ppk|ovpn|wpress)(?:[.~]|$)',lower):
        raise SourceError(37)
    if re.search(r'\.(?:php|ini|conf|env)(?:~$|\.(?:bak|old|orig|save|swp|backup)(?:[.~]|$))',lower):
        raise SourceError(37)
    if lower=='.env' or lower.startswith('.env.') or lower.endswith(('.sql','.sql.gz','.sql.zip','.sqlite','.sqlite3','.db')):
        raise SourceError(37)
    if runtime!='wordpress' and not rel and lower in (
            'artisan','go.mod','cargo.toml','package.json','dockerfile','gemfile','requirements.txt',
            'pyproject.toml','composer.json','wp-load.php','web-inf','manage.py'):
        raise SourceError(37)
    if runtime=='static' and (lower in ('.htaccess','.user.ini') or re.search(
            r'\.(?:php[0-9]*|phtml|phar|py|go|rs|pl|rb|cgi|fcgi|asp[x]?|jsp|war|jar|sh|bash|conf|ini|inc|bak|old)(?:[.~]|$)',lower)):
        # aaPanel's standard per-site open_basedir file is handled by target
        # dotfile policy; it is not interpreted by a static web server.
        if lower!='.user.ini':
            raise SourceError(37)
