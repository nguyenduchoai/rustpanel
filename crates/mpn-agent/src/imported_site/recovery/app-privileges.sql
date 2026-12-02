WITH ns AS (
 SELECT oid,nspname FROM pg_namespace WHERE nspname <> 'information_schema' AND nspname !~ '^pg_'
 ), objects(kind,identity,owner,acl) AS (
 SELECT 'database', to_jsonb(datname), datdba, datacl FROM pg_database WHERE datname=current_database()
 UNION ALL SELECT 'schema',to_jsonb(nspname),nspowner,nspacl FROM pg_namespace WHERE oid IN (SELECT oid FROM ns)
 UNION ALL SELECT 'relation',jsonb_build_array(nspname,relname),relowner,relacl FROM pg_class JOIN ns ON ns.oid=relnamespace
 WHERE relkind IN ('r','p','v','m','f','S')
 UNION ALL SELECT 'column',jsonb_build_array(nspname,relname,attname),relowner,attacl FROM pg_attribute
 JOIN pg_class c ON c.oid=attrelid JOIN ns ON ns.oid=relnamespace WHERE attacl IS NOT NULL AND attnum>0 AND NOT attisdropped
 UNION ALL SELECT 'function',jsonb_build_array(nspname,proname,pg_get_function_identity_arguments(p.oid)),proowner,proacl
 FROM pg_proc p JOIN ns ON ns.oid=pronamespace
 UNION ALL SELECT 'type',jsonb_build_array(nspname,typname),typowner,typacl FROM pg_type JOIN ns ON ns.oid=typnamespace
 UNION ALL SELECT 'defaults',jsonb_build_array(coalesce(ns.nspname,''),pg_get_userbyid(defaclrole),defaclobjtype),
 defaclrole,defaclacl FROM pg_default_acl LEFT JOIN ns ON ns.oid=defaclnamespace WHERE defaclnamespace=0 OR ns.oid IS NOT NULL
), rights(row) AS (
 SELECT jsonb_build_array('owner',kind,identity,pg_get_userbyid(owner)) FROM objects
 UNION ALL SELECT jsonb_build_array('acl',kind,identity,pg_get_userbyid(grantor),
 CASE WHEN grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee)::text END,privilege_type,is_grantable)
 FROM objects CROSS JOIN LATERAL aclexplode(acl)
 UNION ALL SELECT jsonb_build_array('policy',schemaname,tablename,policyname,permissive,
 ARRAY(SELECT unnest(roles) ORDER BY 1),cmd,qual,with_check)
 FROM pg_policies WHERE schemaname IN (SELECT nspname FROM ns)
 UNION ALL SELECT jsonb_build_array('db',priv,has_database_privilege(:'app',current_database(),priv))
 FROM unnest(ARRAY['CONNECT','CREATE','TEMPORARY']) priv
 UNION ALL SELECT jsonb_build_array('schema',nspname,priv,has_schema_privilege(:'app',ns.oid,priv))
 FROM ns CROSS JOIN unnest(ARRAY['USAGE','CREATE']) priv
 UNION ALL SELECT jsonb_build_array('relation',nspname,relname,relkind,priv,has_table_privilege(:'app',c.oid,priv),relrowsecurity,relforcerowsecurity)
 FROM pg_class c JOIN ns ON ns.oid=relnamespace CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) priv
 WHERE relkind IN ('r','p','v','m','f')
 UNION ALL SELECT jsonb_build_array('sequence',nspname,relname,priv,has_sequence_privilege(:'app',c.oid,priv))
 FROM pg_class c JOIN ns ON ns.oid=relnamespace CROSS JOIN unnest(ARRAY['SELECT','UPDATE','USAGE']) priv WHERE relkind='S'
 UNION ALL SELECT jsonb_build_array('column',nspname,relname,attname,priv,has_column_privilege(:'app',c.oid,attnum,priv))
 FROM pg_attribute a JOIN pg_class c ON a.attrelid=c.oid JOIN ns ON ns.oid=c.relnamespace
 CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) priv WHERE a.attacl IS NOT NULL AND NOT attisdropped AND attnum>0
 UNION ALL SELECT jsonb_build_array('function',nspname,proname,pg_get_function_identity_arguments(p.oid),has_function_privilege(:'app',p.oid,'EXECUTE'))
 FROM pg_proc p JOIN ns ON ns.oid=pronamespace
)
SELECT encode(sha256(convert_to(string_agg(row::text,E'\n' ORDER BY row::text COLLATE "C"),'UTF8')),'hex') FROM rights;
