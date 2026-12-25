---
name: rustpanel
description: Operate a self-hosted RustPanel VPS safely through its 45-tool MCP server (`rustpanel-mcp`) — one-line `sslip.io` install, private Git SSH deploy keys, zero-downtime Git Push-to-Deploy, web analytics, error tracking, uptime monitoring, logs, and security triage without unrestricted SSH shell access.
---

# RustPanel Agent Skill

Use this skill when installing, deploying applications, inspecting analytics/errors/logs, checking uptime, or managing a VPS running **RustPanel** (PaaS Expansion Phase 2).

## 1. One-Line Install (Quick Mode with `sslip.io` HTTPS)

On a fresh Debian/Ubuntu VPS (or homelab):

```sh
curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash
```

- Quick mode auto-detects the server IPv4 and configures `https://console.<ip-with-dashes>.sslip.io/panel`.
- Options: `--domain <custom.example.com>`, `--ip <IP>`, `--with-backups`, `--no-letsencrypt`, `--branch <ref>`.

## 2. Connect via MCP (Recommended — Zero Raw Shell)

Add RustPanel as an MCP server in Claude Code, Cursor, or Codex:

```sh
claude mcp add rustpanel -- ssh root@<VPS-IP> rustpanel-mcp
```

Every write tool executed through MCP is automatically recorded in RustPanel's AI Audit Log, and destructive Tier-2 tools require explicit `confirm: true`.

## 3. Private Git Repos (SSH Deploy Keys) & Deployments

1. **Private Git URL**: create sites using `git@github.com:org/private-repo.git` (or HTTPS for public repos).
2. **SSH Deploy Key**: call `site_deploy_key` with `{ "site": "<name>", "generate": true }` to generate a per-site Ed25519 key pair inside `/home/site_<name>/.ssh/`.
   - Only the **public key** and fingerprint are returned (never the private key).
   - Add the public key as a **read-only Deploy Key** on GitHub/GitLab/Gitea.
3. **List sites & deploy config**: call `list_sites` and `get_deploy_config` (webhook enabled status, `/panel/hooks/deploy/<site>`, Auto-Poll interval, last polled commit, masked secret prefix).
4. **Zero-downtime deploy**: call `deploy_site` with `{ "site": "<name>", "reason": "short summary" }`.
5. **Deployment history**: call `list_deployments` with optional `{ "site": "<name>", "limit": 20 }`.
6. **Diagnose a failed deploy**: call `get_site_logs` with `{ "site": "<name>", "kind": "service", "tail": 200 }` (or `nginx_error` / `php_fpm`).

## 4. Set Up Git Push-to-Deploy

In the RustPanel Web UI (**Triển khai Git → Git Auto-Deploy**):

1. Enable **Bật Webhook Push-to-Deploy** and save config.
2. Copy **Webhook URL** (`https://<panel-host>/panel/hooks/deploy/<site>`) — or the **Cloudflare Tunnel** webhook URL when behind NAT/CGNAT.
3. Configure your Git host with `application/json`, the **Webhook Secret**, and *Push* events (GitHub, GitLab, Gitea/Forgejo, or Generic Bearer/HMAC).
4. Optional fallback: enable **Git Auto-Poll** (1, 5, 15, or 30 minutes).

## 5. Observability, Analytics, Error Tracking & Uptime

- **Web Analytics**: `site_analytics` (24h pageviews, unique visitors using hourly-salted RAM hashes — no raw IPs stored, avg load time, top paths, top referrers).
- **Error Tracking**: `list_site_errors` (grouped by fingerprint, secret-redacted, filterable by `open`/`resolved`/`ignored`/`all`).
  - Websites integrate via the single `<script defer src="https://<panel>/panel/ingest/sdk.js" data-site="..." data-key="..."></script>` snippet (or Sentry-compatible JSON POST to `/panel/ingest/errors/<site>`).
- **Uptime & latency**: `uptime_status` (UP/DOWN state, uptime %, avg latency, last HTTP status code, check history).
- **Server overview & security**: `server_overview`, `security_triage`, `security_overview`, `watchdog_status`.

## 6. Safety Rules

- Never ask for or print full webhook secrets, ingest keys, private SSH keys, database passwords, or `.env` secrets in chat.
- Always check `get_site_logs` and `list_site_errors` before retrying a failed deploy.
- Do not bypass RustPanel's MCP guards with raw SSH commands when an MCP tool exists.
