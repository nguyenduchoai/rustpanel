AA_DB = '/www/server/panel/data/default.db'

def aa_files():
    data=os.path.dirname(AA_DB)
    split=[os.path.join(data,'db',name) for name in ('site.db','database.db','panel.db')]
    routing=os.path.join(os.path.dirname(data),'config','databases.json')
    assigned=False
    if os.path.isfile(routing):
        with open(routing,'rb') as f:
            raw=f.read(4*1024*1024+1)
        if len(raw)>4*1024*1024:
            raise SourceError(34)
        tables=json.loads(raw)
        assigned='sites' in tables.get('site.db',{}) and 'databases' in tables.get('database.db',{})
    have=[os.path.isfile(p) for p in split[:2]]
    if assigned or any(have):
        # A partially missing split DB must not silently fall back to a stale
        # default.db left from before the source panel's schema upgrade.
        if not all(have) or (not assigned and os.path.isfile(AA_DB)):
            raise SourceError(31)
        return split
    return AA_DB,AA_DB,AA_DB


def inventory_row(domain, path, active=True, supported=True, owner=None):
    if not isinstance(domain,str) or not re.fullmatch(r'[a-z0-9*_.:-]{1,253}', domain):
        raise SourceError(31)
    blockers = []
    if not domain_name(domain):
        blockers.append('Website cần một tên miền hợp lệ để nhập vào RustPanel.')
    if not active:
        blockers.append('Website đang bị tạm dừng trên máy nguồn.')
    if not supported:
        blockers.append('Môi trường chạy ứng dụng này cần được chuyển thủ công.')
    return {'domain': domain, 'path': path, 'owner': owner, 'aliases': [],
            'databases': [], 'blockers': blockers, 'runtime': 'php'}


def add_domain(site, raw):
    alias = raw.lower()
    if not domain_name(alias):
        site['blockers'].append('Tên miền đại diện (*) hoặc tên miền đặc biệt cần cấu hình thủ công.')
    elif alias != site['domain'] and alias not in site['aliases']:
        site['aliases'].append(alias)


def add_db(site, name, local=True):
    if not db_name(name) or not local:
        site['blockers'].append('Cơ sở dữ liệu nằm ngoài VPS nguồn hoặc dùng hệ quản trị cần chuyển riêng.')
    elif name not in site['databases']:
        site['databases'].append(name)


def aa_records():
    website_db, database_db, _ = aa_files()
    with sqlite3.connect('file:'+website_db+'?mode=ro', uri=True, timeout=3.0) as db:
        schema='main'
        if website_db!=database_db:
            db.execute('attach database ? as dbmeta',('file:'+database_db+'?mode=ro',))
            schema='dbmeta'
        db.execute('pragma query_only=on')
        db.execute('begin')
        columns = lambda t: {row[1] for row in db.execute('pragma table_info('+t+')')}
        sc = columns('sites')
        dc = {r[1] for r in db.execute('pragma '+schema+'.table_info(databases)')}
        if not {'id','name','path'} <= sc or not {'pid','name'} <= dc:
            raise SourceError(31)
        def field(cols, key, fallback):
            return key if key in cols else fallback
        query = 'select id,name,path,'+field(sc,'status',"'1'")+','+field(sc,'project_type',"'PHP'")+' from sites limit 1001'
        sites = {sid: inventory_row(name.lower(), path, str(state)=='1',
                    str(kind).lower() in ('php','wp','wordpress','static',''))
                 for sid,name,path,state,kind in db.execute(query)}
        if len(sites)>MAX_SITES:
            raise SourceError(34)
        for pid,alias,port in db.execute('select pid,name,port from domain'):
            if pid in sites:
                add_domain(sites[pid],alias)
                if str(port) not in ('80','443'):
                    sites[pid]['blockers'].append('Website đang dùng cổng HTTP tùy chỉnh trên VPS nguồn.')
        query = 'select pid,name,'+','.join([field(dc,'type',"'mysql'"),field(dc,'db_type','0'),field(dc,'sid','0')])+' from '+schema+'.databases'
        for pid,name,engine,kind,sid in db.execute(query):
            if pid in sites:
                add_db(sites[pid],name, str(engine or 'mysql').lower()=='mysql'
                       and str(kind or 0)=='0' and str(sid or 0)=='0')
        if 'pid' in columns('binding'):
            for (pid,) in db.execute('select distinct pid from binding'):
                if pid in sites:
                    sites[pid]['blockers'].append('Tên miền trỏ vào thư mục con cần cấu hình thủ công.')
        return list(sites.values())


def cyber_records():
    # Fixed vendor metadata tables. No SQL identifiers or service endpoints
    # come from a website or the browser.
    def query(sql):
        return mysql_rows('cyberpanel', sql, admin_credentials('cyberpanel'), 31)
    def plain(field):
        return bytes.fromhex(field).decode('utf-8')
    sites = {}
    for sid,domain,state in query('SELECT id,HEX(domain),state FROM websiteFunctions_websites LIMIT 1001'):
        domain=plain(domain).lower()
        sites[sid]=inventory_row(domain, '/home/'+domain+'/public_html', state=='1', owner=domain)
    if len(sites)>MAX_SITES:
        raise SourceError(34)
    children = []
    child_state=query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='websiteFunctions_childdomains' AND COLUMN_NAME='state'")
    field='state' if child_state else '1'
    for parent,name,path,state in query('SELECT master_id,HEX(domain),HEX(path),'+field+' FROM websiteFunctions_childdomains LIMIT 1001'):
        if parent not in sites:
            raise SourceError(31)
        master=sites[parent]
        child=inventory_row(plain(name).lower(),plain(path),state=='1' and not master['blockers'],owner=master['domain'])
        children.append(child)
    for parent,alias in query('SELECT master_id,HEX(aliasDomain) FROM websiteFunctions_aliasdomains'):
        if parent in sites:
            add_domain(sites[parent], plain(alias))
    for owner,name in query('SELECT website_id,HEX(dbName) FROM databases_databases'):
        if owner in sites:
            add_db(sites[owner], plain(name))
    return list(sites.values()) + children


def inspect_site(site, panel):
    domain=site['domain']
    path=site['path']
    allowed = '/www/wwwroot/' if panel=='aapanel' else '/home/'+site['owner']+'/'
    if not isinstance(path, str) or not path.startswith(allowed) or path == allowed or os.path.normpath(path)!=path:
        site['blockers'].append('Thư mục gốc của website nằm ngoài thư mục mà RustPanel hỗ trợ nhập.')
        return
    fd=open_directory(path)
    try:
        if has_file(fd, 'wp-config.php'):
            site['runtime']='wordpress'
            config=wp_config(small_file(fd,'wp-config.php'))
            db=config['DB_NAME']
            if site['databases'] and db not in site['databases']:
                site['blockers'].append('Tên cơ sở dữ liệu trong wp-config.php khác với tên panel nguồn đã gắn cho website.')
            elif not site['databases']:
                # An independently created DB needs a working, scoped application
                # login. Never use source root privileges for this inferred binding.
                if config['DB_USER'].lower() in ('root','mysql','cyberpanel','debian-sys-maint') or not config['DB_PASSWORD']:
                    site['blockers'].append('WordPress dùng cơ sở dữ liệu chưa đăng ký trong panel nguồn. Cần tài khoản riêng của website.')
                site['wp_only']=True
            add_db(site,db)
            if not has_file(fd,'index.php'):
                site['blockers'].append('Thiếu tệp index.php của WordPress trong thư mục gốc.')
        elif has_file(fd,'index.php'):
            site['runtime']='php'
            if any(has_file(fd,name) for name in ('.env','artisan','composer.json','wp-load.php')):
                site['blockers'].append('Cần kiểm tra các thư viện hoặc cấu hình bên ngoài của ứng dụng trước khi chuyển.')
        elif has_file(fd,'index.html') or has_file(fd,'index.htm'):
            site['runtime']='static'
        else:
            site['blockers'].append('Thư mục gốc thiếu tệp index.html, index.htm hoặc index.php.')
        if site['databases'] and (site['runtime']!='wordpress' or len(site['databases'])!=1):
            site['blockers'].append('RustPanel hỗ trợ tự cấu hình một cơ sở dữ liệu cục bộ cho mỗi website WordPress.')
    finally:
        os.close(fd)
    check_site_layout(site,panel)
    if site['runtime']=='static':
        try:
            visit_tree(path,'static')
        except SourceError as e:
            if e.code!=37:
                raise
            site['blockers'].append('Thư mục web tĩnh có mã chạy trên máy chủ, thông tin đăng nhập hoặc một bản sao lưu.')


def public_site(site):
    return {key:site[key] for key in ('domain','aliases','runtime','databases','blockers')}


def records(panel):
    if panel=='aapanel':
        sites=aa_records()
    elif panel=='cyberpanel':
        sites=cyber_records()
    else:
        raise SourceError(31)
    if len(sites)>MAX_SITES or len({s['domain'] for s in sites})!=len(sites):
        raise SourceError(31)
    roots=sorted(s['path'] for s in sites if isinstance(s['path'],str))
    for site in sites:
        try:
            if domain_name(site['domain']):
                inspect_site(site,panel)
            path=site['path']
            if roots.count(path)>1 or any(p.startswith(path+'/') for p in roots if p!=path):
                site['blockers'].append('Thư mục gốc trùng hoặc chứa một website khác đã đăng ký ở máy nguồn.')
        except (ValueError, TypeError, UnicodeError, OSError, SourceError):
            site['blockers'].append('Cần kiểm tra thư mục gốc, liên kết tệp và các hằng số kết nối cơ sở dữ liệu trong wp-config.php.')
        site['databases'].sort()
        site['aliases'].sort()
        if len(site['aliases'])>128 or len(site['databases'])>128:
            raise SourceError(34)
        site['blockers']=list(dict.fromkeys(site['blockers']))
    return sites
