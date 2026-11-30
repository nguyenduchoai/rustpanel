use super::containers::{safe_output, Project};
use mpn_protocol::ImportManifest;
use std::fs::File;
use std::io::Write;
use std::process::{Command, Stdio};
use uuid::Uuid;

impl Project<'_> {
    pub fn restore_wp(&self, manifest: &ImportManifest, dump: File) -> Result<(), String> {
        let secret = || format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let password = secret();
        let cnf = format!("[client]\nuser=rustpanel\npassword={password}\nprotocol=socket\n");
        for (name, value) in [
            ("root-password", secret()),
            ("app-password", password.clone()),
            ("client.cnf", cnf),
        ] {
            // The parent directory is root:root 0700. The MariaDB bootstrap drops to mysql,
            // so its explicitly mapped read-only secret files must be readable in that container.
            crate::atomic_file::replace(&self.dir.join(name), value.as_bytes(), 0o444)
                .map_err(|e| e.to_string())?;
        }
        self.run(
            &["up", "-d", "--wait", "--wait-timeout", "150", "db"],
            "Isolated MariaDB failed to initialize",
        )?;
        let mut import = self.db_cmd(&[]);
        import
            .stdin(dump)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !import.status().is_ok_and(|s| s.success()) {
            return Err(
                "Logical database restore failed under the destination application account".into(),
            );
        }
        self.verify_tables(manifest)?;
        let input = serde_json::to_vec(
            &serde_json::json!({"source_db":manifest.databases[0],"password":password}),
        )
        .map_err(|e| e.to_string())?;
        let mut cmd = self.cmd(&[
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "--user",
            "33:33",
            "--entrypoint",
            "php",
            "web",
            "-r",
            include_str!("wordpress.php"),
        ]);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let wrote = child.stdin.take().unwrap().write_all(&input).is_ok();
        if !child.wait().is_ok_and(|s| s.success()) || !wrote {
            return Err("Cannot safely map the literal WordPress database configuration".into());
        }
        Ok(())
    }

    fn db_cmd(&self, extra: &[&str]) -> Command {
        let mut cmd = self.cmd(&[
            "exec",
            "-T",
            "--user",
            "mysql",
            "db",
            "mariadb",
            "--defaults-file=/run/secrets/client.cnf",
            "--binary-mode",
            "--local-infile=0",
            "--skip-reconnect",
            "--batch",
            "--skip-column-names",
            "--raw",
            "app",
        ]);
        cmd.args(extra);
        cmd
    }

    fn verify_tables(&self, manifest: &ImportManifest) -> Result<(), String> {
        let expected = &manifest.database_tables[0];
        let sql = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()";
        let out = safe_output(
            self.db_cmd(&["-e", sql]),
            "Could not inspect restored database",
        )?;
        let names: std::collections::BTreeSet<_> = String::from_utf8(out.stdout)
            .map_err(|_| "Invalid table name")?
            .lines()
            .map(str::to_owned)
            .collect();
        if names != expected.keys().cloned().collect() {
            return Err("Restored database table set differs from export".into());
        }
        let entries: Vec<_> = expected.iter().collect();
        for chunk in entries.chunks(60) {
            let sql = chunk
                .iter()
                .map(|(table, _)| format!("SELECT COUNT(*) FROM `{table}`"))
                .collect::<Vec<_>>()
                .join(";");
            let out = safe_output(self.db_cmd(&["-e", &sql]), "Could not count restored rows")?;
            let rows = String::from_utf8(out.stdout).map_err(|_| "Invalid row count")?;
            if !rows
                .lines()
                .map(|v| v.parse::<u64>().ok())
                .eq(chunk.iter().map(|(_, value)| Some(**value)))
            {
                return Err("Restored database row inventory differs from exported records".into());
            }
        }
        Ok(())
    }
}
