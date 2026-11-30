
# Synthetic panel schemas, no live panel, SSH identity or application password required.
import tempfile
from pathlib import Path
original_mounts=mount_points
mount_points=lambda: set()  # proc mountinfo is Linux-only, this also exercises CI on macOS.
with tempfile.TemporaryDirectory() as fixture:
    source=Path(fixture).resolve()
    root=source/'site'
    root.mkdir()
    (root/'index.html').write_bytes(b'Sample')
    marks, summary = visit_tree(str(root),'static')
    assert summary['files']==1 and summary['bytes']==6
    (root/'uploads').mkdir()
    (root/'uploads'/'item.txt').write_bytes(bytes(range(256)))
    assert visit_tree(str(root),'static')[0]!=marks
    (root/'uploads'/'worker.php').touch()
    try:
        visit_tree(str(root),'static')
        raise AssertionError('server-side code exposed in a static root')
    except SourceError as err:
        assert err.code==37
    (root/'uploads'/'worker.php').unlink()
    (root/'uploads'/'shortcut').symlink_to(root/'index.html')
    try:
        visit_tree(str(root),'wordpress')
        raise AssertionError('symlink accepted')
    except SourceError as err:
        assert err.code==32
    (root/'uploads'/'shortcut').unlink()
    for name in ('service.pem','client.p12.bak','wp-config.php.old'):
        try:
            check_web_member('wordpress','',name)
            raise AssertionError('credential artifact accepted')
        except SourceError as err:
            assert err.code==37
    (root/'.env').touch()
    try:
        visit_tree(str(root),'wordpress')
        raise AssertionError('unexpected external configuration exported')
    except SourceError as err:
        assert err.code==37

    aa_data=source/'panel'/'data'
    aa_data.mkdir(parents=True)
    AA_DB=str(aa_data/'default.db')
    with sqlite3.connect(AA_DB) as db:
        db.executescript("""CREATE TABLE sites(id INTEGER,name TEXT,path TEXT,status TEXT,project_type TEXT);
        CREATE TABLE domain(pid INTEGER,name TEXT,port INTEGER);
        CREATE TABLE databases(pid INTEGER,name TEXT,type TEXT,db_type INTEGER,sid INTEGER);
        INSERT INTO sites VALUES (1,'a.example','/www/wwwroot/a.example','1','PHP'), (2,'b.example','/www/wwwroot/b.example','0','Java');
        INSERT INTO domain VALUES (1,'www.a.example',80);
        INSERT INTO databases VALUES (1,'a_data','MySQL',0,0),(2,'external','MySQL',2,1);""")
    registered=aa_records()
    assert registered[0]['aliases']==['www.a.example'] and registered[0]['databases']==['a_data']
    assert not registered[1]['databases'] and registered[1]['blockers']
    split=aa_data/'db'
    split.mkdir()
    with sqlite3.connect(AA_DB) as db:
        db.execute('attach database ? as s',(str(split/'site.db'),))
        db.execute('attach database ? as d',(str(split/'database.db'),))
        for t in ('sites','domain'):
            db.execute('create table s.'+t+' as select * from main.'+t)
        db.execute('create table d.databases as select * from main.databases')
        db.execute("update s.sites set name='split.example' where id=1")
    config=source/'panel'/'config'
    config.mkdir()
    (config/'databases.json').write_text('{"site.db":{"sites":{}},"database.db":{"databases":{}}}')
    assert aa_records()[0]['domain']=='split.example'
    def reject_incomplete_catalog():
        try:
            aa_records()
        except SourceError as err:
            assert err.code==31
        else:
            raise AssertionError('ambiguous or missing active aaPanel catalog was accepted')
    (split/'database.db').unlink()
    reject_incomplete_catalog()
    (split/'site.db').unlink()
    reject_incomplete_catalog()

    # Exercise the same digest and path checks with a tiny synthetic driver.
    vendor_hashes = AA_LEGACY_READERS
    AA_LEGACY_READERS = {}
    for rel in vendor_hashes:
        reader = aa_data.parent/rel
        reader.parent.mkdir(parents=True, exist_ok=True)
        reader.write_bytes(rel.encode())
        AA_LEGACY_READERS[rel] = hashlib.sha256(reader.read_bytes()).hexdigest()
    assert aa_records()[0]['domain']=='a.example'
    assert aa_files()==(AA_DB,AA_DB,AA_DB)
    for missing_peer in ('site.db','database.db','panel.db'):
        (split/missing_peer).touch()
        reject_incomplete_catalog()
        (split/missing_peer).unlink()
    reader.write_bytes(b'unrecognized driver')
    reject_incomplete_catalog()
    (split/'panel.db').touch()
    (config/'databases.json').write_text('{"site.db":{"sites":{}}}')
    reject_incomplete_catalog()
    (config/'databases.json').unlink()
    reject_incomplete_catalog()
    AA_LEGACY_READERS = vendor_hashes
    def fake_mysql(db,sql,auth,code=33):
        assert db=='cyberpanel'
        if 'information_schema.COLUMNS' in sql:
            return [['state']]
        if 'websiteFunctions_websites' in sql:
            return [['7',b'blog.test'.hex(),'1']]
        if 'websiteFunctions_childdomains' in sql:
            return [['7',b'child.blog.test'.hex(),b'/home/blog.test/sub'.hex(),'1']]
        if 'websiteFunctions_aliasdomains' in sql:
            return [['7',b'www.blog.test'.hex()]]
        if 'databases_databases' in sql:
            return [['7',b'blog_data'.hex()]]
        raise AssertionError(sql)
    mysql_rows=fake_mysql
    admin_credentials=lambda panel: ('unused','')
    main,child=cyber_records()
    assert main['path']=='/home/blog.test/public_html' and main['databases']==['blog_data']
    assert child['owner']=='blog.test' and child['path']=='/home/blog.test/sub'
    read_web_config=web_config
    def source_vhost(path,cap=0):
        if path.endswith('httpd_config.conf'):
            return b'virtualhost blog.test {\n vhRoot /home/custom\n}\n'
        if path.endswith('vhost.conf'):
            return b'docRoot $VH_ROOT/public_html/alt\nvhAliases www.$VH_NAME\n'
        return None
    web_config=source_vhost
    check_site_layout(main,'cyberpanel')
    assert len(main['blockers'])==2 and main['aliases']==['www.blog.test']
    web_config=read_web_config
    for unsupported in ('MyISAM','view','trigger'):
        def schema_query(db,sql,auth):
            if 'TABLE_TYPE' in sql:
                return [['posts','VIEW' if unsupported=='view' else 'BASE TABLE',
                         'MyISAM' if unsupported=='MyISAM' else 'InnoDB']]
            return [['1','0','0']]
        mysql_rows=schema_query
        try:
            table_list('blog_data',('demo',''))
            raise AssertionError('unsupported DB object would have been omitted')
        except SourceError as e:
            assert e.code==36
    config = b"""<?php
define('DB_NAME', 'blog_data');
define("DB_USER", "blog");
define('DB_PASSWORD', 'demo');
define('DB_HOST', 'localhost');
"""
    assert wp_config(config)['DB_NAME']=='blog_data'
    for value in [config.replace(b"'localhost'", b"'db.other.test'"),
                  config.replace(b"'blog_data'", b"getenv('SITE_DB')")]:
        try:
            wp_config(value)
            raise AssertionError('expected literal local binding')
        except SourceError:
            pass
mount_points=original_mounts
