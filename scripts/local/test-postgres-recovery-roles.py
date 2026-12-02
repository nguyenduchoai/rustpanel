#!/usr/bin/env python3
"""Check whole-site PostgreSQL role recovery using a cached postgres:16-alpine image."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest


SQL = Path(__file__).resolve().parents[2] / "crates/mpn-agent/src/imported_site/recovery"
POLICY = (SQL / "role-policy.sql").read_text()
PRIVILEGES = (SQL / "app-privileges.sql").read_text()


class PostgresRoleRecovery(unittest.TestCase):
    def setUp(self):
        self.password = secrets.token_hex(32)
        directory = tempfile.TemporaryDirectory(prefix="rp-pg-roles-")
        self.addCleanup(directory.cleanup)
        env = dict(os.environ, POSTGRES_PASSWORD=self.password, PGPASSWORD=self.password)
        spec = {}
        for service, admin in [("source", "postgres"), ("target", "rp_recovery_admin")]:
            spec[service] = {
                "image": "postgres:16-alpine", "pull_policy": "never", "network_mode": "none",
                "environment": ["POSTGRES_PASSWORD", "POSTGRES_USER=" + admin],
                "tmpfs": ["/var/lib/postgresql/data"],
                "healthcheck": {"test": ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", admin, "-d", "template1"],
                                "interval": "1s", "timeout": "2s", "retries": 40},
            }
        path = Path(directory.name) / "compose.json"
        path.write_text(json.dumps({"services": spec}))
        self.command = ["docker", "compose", "-p", "rp-roles-" + secrets.token_hex(6), "-f", str(path)]
        self.env = env
        self.addCleanup(subprocess.run, self.command + ["down", "--volumes"],
                        capture_output=True, env=env)
        self.compose("up", "-d", "--wait", "--wait-timeout", "75")

    def compose(self, *args, data=b""):
        result = subprocess.run(self.command + list(args), input=data,
                                capture_output=True, env=self.env, timeout=95)
        if result.returncode:
            message = result.stderr.decode(errors="replace").replace(self.password, "[fixture]")
            self.fail(message)
        return result.stdout

    def sql(self, service, statement, *, app=False, database="ledger"):
        admin = "postgres" if service == "source" else "rp_recovery_admin"
        host = "127.0.0.1" if app else "/var/run/postgresql"
        args = ["exec", "-T", "--user", "postgres"]
        if app:
            args += ["-e", "PGPASSWORD"]
        args += [service, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                 "-v", "app=ledgerweb", "-U", "ledgerweb" if app else admin,
                 "--no-password", "-h", host, "-d", database]
        return self.compose(*args, data=statement.encode()).decode().strip()

    def inspect(self):
        return json.loads(self.sql("source", "SET search_path TO pg_catalog;\n" + POLICY))

    def rights(self, service, app=False):
        return self.sql(service, "SET search_path TO pg_catalog;\n" + PRIVILEGES, app=app)

    def test_real_ownership_grants_and_login(self):
        self.sql("source", f"CREATE ROLE ledgerweb LOGIN PASSWORD '{self.password}'; CREATE DATABASE ledger;",
                 database="template1")
        self.sql("source", """
          CREATE TABLE public.ledger_entries(id bigint PRIMARY KEY, body text);
          GRANT SELECT, INSERT ON public.ledger_entries TO ledgerweb;
          INSERT INTO public.ledger_entries VALUES (1,'snapshot row'),(-1,'private row');
          ALTER TABLE public.ledger_entries ENABLE ROW LEVEL SECURITY;
          CREATE POLICY app_items ON public.ledger_entries TO ledgerweb USING (id>0) WITH CHECK (id>0);
          ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO ledgerweb;
        """)
        original = self.inspect()
        self.assertEqual(original["issue"], "")
        self.assertEqual(original["roles"], ["ledgerweb", "postgres"])
        access = self.rights("source")
        self.assertEqual(access, self.rights("source", app=True))

        self.sql("source", "REVOKE INSERT ON public.ledger_entries FROM ledgerweb;")
        self.assertNotEqual(original["stamp"], self.inspect()["stamp"])
        self.assertNotEqual(access, self.rights("source"))
        self.sql("source", "GRANT INSERT ON public.ledger_entries TO ledgerweb;")
        self.sql("source", "ALTER TABLE public.ledger_entries ADD COLUMN new_col text;")
        self.assertNotEqual(original["stamp"], self.inspect()["stamp"])
        self.sql("source", "ALTER TABLE public.ledger_entries DROP COLUMN new_col;")

        for change, undo, issue in [
            ("ALTER ROLE ledgerweb BYPASSRLS", "ALTER ROLE ledgerweb NOBYPASSRLS", "special_app"),
            ("ALTER ROLE ledgerweb SET search_path TO pg_catalog", "ALTER ROLE ledgerweb RESET search_path", "setting"),
            ("ALTER DATABASE ledger SET search_path TO pg_catalog", "ALTER DATABASE ledger RESET search_path", "setting"),
            ("CREATE ROLE reporter LOGIN; GRANT SELECT ON public.ledger_entries TO reporter",
             "REVOKE SELECT ON public.ledger_entries FROM reporter; DROP ROLE reporter", "other_role"),
            ("CREATE ROLE staff; GRANT staff TO ledgerweb", "REVOKE staff FROM ledgerweb; DROP ROLE staff", "membership"),
            ("CREATE FUNCTION public.admin_func() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'select 1'",
             "DROP FUNCTION public.admin_func()", "elevated_definer"),
            ("CREATE ROLE rp_recovery_admin; GRANT INSERT ON public.ledger_entries TO rp_recovery_admin",
             "REVOKE INSERT ON public.ledger_entries FROM rp_recovery_admin; DROP ROLE rp_recovery_admin", "reserved"),
        ]:
            with self.subTest(issue=issue):
                self.sql("source", change + ";")
                self.assertEqual(self.inspect()["issue"], issue)
                self.sql("source", undo + ";")

        self.sql("target", f"CREATE ROLE postgres NOLOGIN; CREATE ROLE ledgerweb LOGIN PASSWORD '{self.password}';",
                 database="template1")
        dump = self.compose("exec", "-T", "source", "pg_dump", "-Fc", "-U", "postgres", "ledger")
        self.compose("exec", "-T", "target", "pg_restore", "--exit-on-error", "--create",
                     "--username", "rp_recovery_admin", "--dbname", "template1", data=dump)
        self.assertEqual(self.rights("target", app=True), access)
        self.assertEqual(self.sql("target", "SELECT body FROM public.ledger_entries WHERE id=1;", app=True), "snapshot row")
        self.assertEqual(self.sql("target", "SELECT count(*) FROM public.ledger_entries;", app=True), "1")
        self.assertEqual(self.sql("target", "INSERT INTO public.ledger_entries VALUES (2,'restored write') RETURNING id;", app=True), "2")
        self.assertEqual(self.sql("target", "SELECT has_table_privilege(current_user,'public.ledger_entries','DELETE');", app=True), "f")
        self.assertEqual(self.sql("target", "SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='ledger_entries';"), "postgres")
        self.sql("target", "ALTER POLICY app_items ON public.ledger_entries USING (id>=0);")
        self.assertNotEqual(self.rights("target", app=True), access)
        self.sql("target", "ALTER POLICY app_items ON public.ledger_entries USING (id>0);")
        self.sql("target", "REVOKE INSERT ON public.ledger_entries FROM ledgerweb;")
        self.assertNotEqual(self.rights("target", app=True), access)


if __name__ == "__main__":
    unittest.main()
