WITH db AS (SELECT * FROM pg_database WHERE datname=current_database()),
used AS (
 SELECT DISTINCT refobjid AS oid FROM pg_shdepend, db
 WHERE refclassid='pg_authid'::regclass AND (dbid=db.oid OR
 (dbid=0 AND classid='pg_database'::regclass AND objid=db.oid))
 UNION SELECT datdba FROM db
 UNION SELECT oid FROM pg_roles WHERE rolname=:'app' OR oid=10
), relevant AS (
 SELECT r.* FROM pg_roles r JOIN used ON used.oid=r.oid
 WHERE r.rolname !~ '^pg_' AND r.rolname <> 'rp_recovery_admin'
), namespaces AS (
 SELECT oid FROM pg_namespace WHERE nspname <> 'information_schema' AND nspname !~ '^pg_'
), facts(row) AS (
 SELECT jsonb_build_array('db',datname,datdba,datacl) FROM db
 UNION ALL SELECT jsonb_build_array('role',rolname,oid,rolcanlogin,rolconnlimit,rolvaliduntil,rolinherit,rolsuper,rolbypassrls,rolcreatedb,rolcreaterole,rolreplication) FROM relevant
 UNION ALL SELECT jsonb_build_array('schema',oid,nspname,nspowner,nspacl) FROM pg_namespace WHERE oid IN (SELECT oid FROM namespaces)
 UNION ALL SELECT jsonb_build_array('relation',oid,relname,relkind,relowner,relacl,relrowsecurity,relforcerowsecurity) FROM pg_class WHERE relnamespace IN (SELECT oid FROM namespaces)
 UNION ALL SELECT jsonb_build_array('column',attrelid,attnum,attname,atttypid,attnotnull,attacl)
 FROM pg_attribute JOIN pg_class ON attrelid=pg_class.oid WHERE relnamespace IN (SELECT oid FROM namespaces) AND attnum>0 AND NOT attisdropped
 UNION ALL SELECT jsonb_build_array('function',oid,proowner,proacl,prosecdef) FROM pg_proc WHERE pronamespace IN (SELECT oid FROM namespaces)
 UNION ALL SELECT jsonb_build_array('type',oid,typowner,typacl) FROM pg_type WHERE typnamespace IN (SELECT oid FROM namespaces)
 UNION ALL SELECT jsonb_build_array('policy',polrelid,polname,polroles,polcmd,polpermissive,polqual::text,polwithcheck::text) FROM pg_policy
 UNION ALL SELECT jsonb_build_array('defaults',defaclrole,defaclnamespace,defaclobjtype,defaclacl) FROM pg_default_acl
 UNION ALL SELECT jsonb_build_array('shared',d.dbid,d.classid,d.objid,d.objsubid,d.refobjid,d.deptype) FROM pg_shdepend d,db WHERE d.refclassid='pg_authid'::regclass AND
 (d.dbid=db.oid OR (d.dbid=0 AND d.classid='pg_database'::regclass AND d.objid=db.oid))
)
SELECT json_build_object('roles',coalesce((SELECT json_agg(rolname ORDER BY rolname) FROM relevant),'[]'::json),
 'issue',CASE
 WHEN EXISTS(SELECT 1 FROM used JOIN pg_roles ON used.oid=pg_roles.oid WHERE rolname='rp_recovery_admin' AND pg_roles.oid<>10) THEN 'reserved'
 WHEN EXISTS(SELECT 1 FROM pg_proc JOIN pg_roles ON proowner=pg_roles.oid WHERE pronamespace IN (SELECT oid FROM namespaces) AND prosecdef AND (pg_roles.oid=10 OR pg_roles.rolsuper OR pg_roles.rolbypassrls)) THEN 'elevated_definer'
 WHEN NOT EXISTS(SELECT 1 FROM relevant WHERE rolname=:'app' AND rolcanlogin) THEN 'missing_login'
 WHEN EXISTS(SELECT 1 FROM relevant WHERE rolname=:'app' AND (oid=10 OR rolsuper OR rolbypassrls OR NOT rolinherit OR rolreplication OR rolcreaterole OR rolcreatedb OR rolconnlimit <> -1 OR rolvaliduntil IS NOT NULL)) THEN 'special_app'
 WHEN EXISTS(SELECT 1 FROM relevant WHERE rolname<>:'app' AND oid<>10 AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolreplication OR rolcreaterole OR rolcreatedb)) THEN 'other_role'
 WHEN EXISTS(SELECT 1 FROM pg_auth_members JOIN relevant r ON member=r.oid OR roleid=r.oid) THEN 'membership'
 WHEN EXISTS(SELECT 1 FROM pg_db_role_setting s,db WHERE s.setdatabase IN (0,db.oid) AND (s.setrole IN (SELECT oid FROM relevant) OR s.setrole=0) AND cardinality(s.setconfig)>0) THEN 'setting'
 WHEN NOT has_database_privilege(:'app',current_database(),'CONNECT') THEN 'connect'
 ELSE '' END,
 'stamp',(SELECT encode(sha256(convert_to(string_agg(row::text,E'\n' ORDER BY row::text COLLATE "C"),'UTF8')),'hex') FROM facts),
 'bytes',pg_database_size(current_database()),'pgdata',current_setting('data_directory'));
