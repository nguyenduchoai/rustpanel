import pwd
from contextlib import contextmanager


def admin_credentials(panel):
    user, password = 'root', ''
    if panel == 'aapanel':
        _,_,config_db=aa_files()
        if not os.path.isfile(config_db):
            return user,password
        with sqlite3.connect('file:'+config_db+'?mode=ro',uri=True,timeout=3) as db:
            if 'mysql_root' in {r[1] for r in db.execute('pragma table_info(config)')}:
                row=db.execute('select mysql_root from config where id=1').fetchone()
                password=(row[0] if row else '') or ''
    else:
        path='/etc/cyberpanel/mysqlPassword'
        if os.path.isfile(path):
            with open(path,'rb') as f:
                raw=f.read(8193)
            if len(raw)>8192:
                raise SourceError(31)
            value=raw.decode('utf-8').rstrip('\r\n')
            if value.lstrip().startswith('{'):
                cfg=json.loads(value)
                if cfg.get('mysqlhost') not in ('localhost','127.0.0.1','::1'):
                    raise SourceError(31)
                user,password=cfg['mysqluser'],cfg['mysqlpassword']
            else:
                password=value
        elif os.path.isfile('/home/cyberpanel/.my.cnf'):
            # Only recognize user/password. Do not execute arbitrary client
            # options from a vendor file or source website.
            cfg=configparser.RawConfigParser()
            with open('/home/cyberpanel/.my.cnf',encoding='utf-8') as f:
                cfg.read_file(io.StringIO(f.read(8192)))
            user=cfg.get('client','user',fallback='root').strip('"\'')
            password=cfg.get('client','password',fallback='').strip('"\'')
    return user,password


def local_socket():
    owners={0}
    for username in ('mysql','mariadb','mysqld'):
        try:
            owners.add(pwd.getpwnam(username).pw_uid)
        except KeyError:
            pass
    for path in ('/run/mysqld/mysqld.sock','/tmp/mysql.sock','/var/lib/mysql/mysql.sock'):
        try:
            s=os.lstat(path)
            if stat.S_ISSOCK(s.st_mode) and s.st_uid in owners:
                return path
        except FileNotFoundError:
            pass
    raise SourceError(33)


def binary(dump):
    names=('mariadb-dump','mysqldump') if dump else ('mariadb','mysql')
    for folder in ('/usr/bin/','/www/server/mysql/bin/'):
        for name in names:
            if os.access(folder+name,os.X_OK):
                return folder+name
    raise SourceError(33)


@contextmanager
def mysql_process(dump,credentials,args,code=33):
    user,pw=credentials
    if not isinstance(user,str) or not isinstance(pw,str) or len(user)>128 or len(pw)>4096 or any(
            ord(c)<32 or ord(c)==127 for c in user+pw):
        raise SourceError(code)
    def quoted(value):
        return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'
    # The client sees an anonymous FD. No SQL credentials in argv, environment,
    # a world-readable file, or a persisted source-side configuration file.
    fd=os.memfd_create('rustpanel-db-options',os.MFD_CLOEXEC)
    try:
        # MySQL and MariaDB ignore world-writable defaults files, including memfd files.
        os.fchmod(fd,0o600)
        os.write(fd,('[client]\nuser='+quoted(user)+'\npassword='+quoted(pw)+'\n').encode())
        os.lseek(fd,0,os.SEEK_SET)
        command=[binary(dump),'--defaults-file=/proc/self/fd/'+str(fd),'--protocol=SOCKET',
                 '--socket='+local_socket()]+args
        proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,pass_fds=(fd,),
                              env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':'/nonexistent'})
    finally:
        os.close(fd)
    try:
        yield proc.stdout
        if proc.wait()!=0:
            raise SourceError(code)
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def mysql_rows(db,sql,auth,code=33):
    with mysql_process(False,auth,['--batch','--raw','--skip-column-names','--database='+db,'--execute',sql],code) as stream:
        data=stream.read(1024*1024+1)
        if len(data)>1024*1024:
            raise SourceError(34)
    return [line.split('\t') for line in data.decode('utf-8').splitlines()]


def table_list(name,admin):
    schema=mysql_rows(name,'SELECT TABLE_NAME,TABLE_TYPE,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()',admin)
    if not schema or len(schema)>MAX_TABLES or any(
            not DB_ID.fullmatch(table) or kind!='BASE TABLE' or engine.lower()!='innodb' for table,kind,engine in schema):
        raise SourceError(36)
    filters=(('TRIGGERS','TRIGGER_SCHEMA'),('EVENTS','EVENT_SCHEMA'),('ROUTINES','ROUTINE_SCHEMA'))
    query='SELECT '+','.join('(SELECT COUNT(*) FROM information_schema.'+tab+' WHERE '+col+'=DATABASE())' for tab,col in filters)
    if mysql_rows(name,query,admin)!=[['0','0','0']]:
        raise SourceError(36)
    return {table:0 for table,_,_ in schema}


def stream_database(site,panel,limit):
    name=site['databases'][0]
    admin=admin_credentials(panel)
    auth=admin
    if site.get('wp_only'):
        fd=open_directory(site['path'])
        try:
            config=wp_config(small_file(fd,'wp-config.php'))
        finally:
            os.close(fd)
        if config['DB_NAME']!=name or config['DB_USER'].lower() in ('root','mysql','cyberpanel','debian-sys-maint') or not config['DB_PASSWORD']:
            raise SourceError(35)
        auth=(config['DB_USER'],config['DB_PASSWORD'])
        visible={row[0] for row in mysql_rows(name,'SHOW TABLES',auth)}
    tables=table_list(name,admin)
    if site.get('wp_only') and visible!=set(tables):
        raise SourceError(36)
    args=['--single-transaction','--quick','--hex-blob','--skip-extended-insert',
          '--skip-lock-tables','--skip-add-locks','--no-tablespaces','--skip-add-drop-table',
          '--skip-triggers','--skip-comments','--default-character-set=utf8mb4']
    ver=subprocess.check_output([binary(True),'--no-defaults','--version'],stderr=subprocess.DEVNULL)
    if b'mariadb' not in ver.lower():
        args.append('--set-gtid-purged=OFF')
    args.append(name)
    sink=Payload(limit)
    line=bytearray()
    created=set()
    with mysql_process(True,auth,args) as source:
        while True:
            block=source.read(65536)
            if not block:
                break
            sink.write(block)
            pieces=block.split(b'\n')
            for i,part in enumerate(pieces):
                line.extend(part[:256-len(line)])
                if i==len(pieces)-1:
                    continue
                prefix=bytes(line)
                line.clear()
                if prefix.startswith((b'CREATE TABLE ',b'INSERT ')):
                    token=bytes([96])
                    pattern=rb'(CREATE TABLE|INSERT INTO) '+token+rb'([A-Za-z0-9_]{1,64})'+token+rb'(?: |\()'
                    matched=re.match(pattern,prefix)
                    if not matched or matched[2].decode('ascii') not in tables:
                        raise SourceError(36)
                    table=matched[2].decode('ascii')
                    if matched[1]==b'CREATE TABLE':
                        created.add(table)
                    else:
                        tables[table]+=1
    if created!=set(tables) or set(table_list(name,admin))!=set(tables):
        raise SourceError(36)
    metadata({'sha256':sink.finish(),'tables':tables})
