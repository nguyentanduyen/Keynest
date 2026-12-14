<p align="center">
  <img src="web/public/favicon.svg" width="72" alt="Keynest logo">
</p>

<h1 align="center">Keynest</h1>

<p align="center">
  <b>A self-hosted secret vault, credential-injecting proxy and MCP gateway for AI agents.</b><br>
  Agents hold a Keynest token. The real API keys, passwords and OAuth tokens stay in the vault.
</p>

<p align="center">
  <a href="https://github.com/nguyentanduyen/Keynest/actions/workflows/ci.yml"><img src="https://github.com/nguyentanduyen/Keynest/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A522.13-339933?logo=node.js&logoColor=white" alt="Node.js 22.13 or newer">
  <img src="https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white" alt="Docker amd64 and arm64">
</p>

<p align="center">
  <b>English</b> · <a href="README.vi.md">Tiếng Việt</a>
</p>

---

![Keynest overview dashboard](docs/images/overview.png)

## Why Keynest

AI agents like Claude Code, Cursor or a CI job need to call GitHub, GitLab, Jira, Confluence and your internal APIs. Giving them a personal access token is risky: the token can leak through prompts, logs or a compromised machine, and it usually grants far more than the agent needs.

Keynest sits between the agent and those services:

```
Agent (Claude Code, Cursor, CI…) ── kn_ token ──► Keynest :9443 ──(injects secret)──► real API / MCP server / git
Admin (browser) ─────────────────────────────────► Keynest :8443 (web UI)
```

- The agent only ever sees a `kn_…` token. Keynest swaps it for the real credential on each request.
- Every connection is **deny by default**. You open exactly the paths, MCP tools or repositories the agent needs.
- Every call is written to a tamper-evident audit log. You can revoke a token, or block a single request pattern, without touching the upstream credential.

## Features

| | |
|---|---|
| **Projects** | Each project has its own secrets, connections, agent tokens and activity log. Roles: Owner, Admin, Viewer, scoped per project. |
| **Secrets** | AES-256-GCM envelope encryption (master key → per-project key → secret). Write-only: values are never shown again. Versioned, with rotation and rollback (last 5 kept). |
| **HTTP connections** | Reverse proxy that injects Bearer, Basic, custom header/query or OAuth2 client-credentials auth. Rules like `GET /repos/**`; deny rules (`!METHOD /path`) always win. Templates open the whole API but pre-block credential-minting endpoints. |
| **OAuth sign-in** | An admin signs in once to Atlassian, GitHub, Google… Keynest discovers endpoints, registers a client (MCP authorization), stores and refreshes the tokens. Agents never see them. |
| **MCP gateway** | Merges tools from several remote MCP servers (Streamable HTTP / SSE) into **one** MCP endpoint per project, with a tool allowlist. The built-in `keynest__http_request` tool lets MCP-only agents use the HTTP connections too. |
| **Git over HTTPS** | `git clone`, `fetch`, `pull` and (optionally) `push` through Keynest with the connection's credential, limited to repository patterns. |
| **Agent tokens** | Stored as a hash only. Scoped to connections, with expiry, IP allowlist and rate limit. Change scope without re-issuing; revocation is immediate. |
| **Protection** | Secrets are redacted from responses (also base64 / URL-encoded forms), upstream cookies are dropped, SSRF is blocked after DNS resolution, redirects are not followed. |
| **Audit log** | Hash-chained, so edited or deleted entries are detected (`verify-audit`). Optional JSON lines on stdout for off-host shipping. |
| **Admin security** | One-time setup token, scrypt password hashes, TOTP 2FA, `HttpOnly; SameSite=Strict` cookies, CSRF token, strict CSP. |
| **Web UI** | React 19. Light / dark / system theme. English and Vietnamese. |

<table>
  <tr>
    <td width="50%"><img src="docs/images/connections-dark.png" alt="Connections with the inspector panel, dark theme"></td>
    <td width="50%"><img src="docs/images/secrets.png" alt="Write-only secrets with version history"></td>
  </tr>
  <tr>
    <td align="center"><sub>Connections: agent endpoint, git URL, allow and deny rules</sub></td>
    <td align="center"><sub>Secrets: write-only, versioned, rotate and roll back</sub></td>
  </tr>
</table>

## Installation

Keynest is a Node.js app with no native dependencies (it uses the built-in `node:sqlite`), so it runs the same way on Linux, macOS and Windows. Two ways to run it:

| | Docker (recommended) | Native Node.js |
|---|---|---|
| Needs | Docker Engine or Docker Desktop with Compose v2 | Node.js **22.13 or newer**, npm, git |
| Good for | Servers, anything long-running | Development, hosts without Docker |
| Hardening | Read-only filesystem, no capabilities, memory and PID limits | Up to you (see the systemd unit below) |

Start by getting the code:

```bash
git clone https://github.com/nguyentanduyen/Keynest.git
cd Keynest
```

Keynest needs a way to unlock its vault. Pick one:

- **Master key file** (default, auto-unseal): a random 32-byte key on disk. Keynest starts unlocked.
- **Passphrase** (manual unseal): nothing on disk. An admin unlocks Keynest in the web UI after every restart.

### Linux (Docker)

```bash
docker compose build

# Create the master key. -T keeps the output clean; the shell creates master.key first,
# so the Compose secret already exists when the container starts.
docker compose run --rm --no-deps -T keynest gen-key > master.key
chmod 600 master.key
sudo chown 1000:1000 master.key   # the container runs as uid 1000 ("node")

docker compose up -d
docker compose logs keynest       # copy the one-time setup token
```

Open <http://localhost:8443> and continue with [First steps](#first-steps).

Images built by CI are published for `linux/amd64` and `linux/arm64`. To use one instead of building, replace `build: .` in `docker-compose.yml` with `image: ghcr.io/nguyentanduyen/keynest:<version>`.

### macOS (Docker)

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or OrbStack / Colima), then:

```bash
docker compose build
docker compose run --rm --no-deps -T keynest gen-key > master.key
chmod 600 master.key
docker compose up -d
docker compose logs keynest
```

Docker Desktop's file sharing handles ownership, so the `chown` step from Linux is not needed. If the logs show that the key file cannot be read, run `chmod 644 master.key`, or use passphrase mode instead.

Apple Silicon works out of the box: the image is built for your architecture.

### Windows (Docker Desktop, PowerShell)

Windows PowerShell 5.1 writes UTF-16 when you use `>`, which Keynest cannot read as a key. Write the file as ASCII instead:

```powershell
docker compose build
New-Item -ItemType File master.key -Force | Out-Null
$key = docker compose run --rm --no-deps -T keynest gen-key
Set-Content -Path master.key -Value $key -Encoding ascii
docker compose up -d
docker compose logs keynest
```

In Git Bash you can use the Linux commands without `chown`.

### Passphrase mode (any OS, Docker)

Remove the `secrets:` entries from `docker-compose.yml`, skip the `gen-key` step, and run `docker compose up -d`. During setup you choose a passphrase (12 characters or more). The master key is derived from it with scrypt and is never written to disk. After every restart, open the web UI and unseal. You can change the passphrase in **Settings → Change passphrase**.

### Native Node.js (Linux, macOS, Windows)

Install Node.js 22.13 or newer:

- **macOS:** `brew install node`, or a version manager such as [nvm](https://github.com/nvm-sh/nvm) / [fnm](https://github.com/Schniz/fnm).
- **Linux:** distribution packages are often too old. Use [NodeSource](https://github.com/nodesource/distributions), nvm or fnm.
- **Windows:** the installer from [nodejs.org](https://nodejs.org/), or `winget install OpenJS.NodeJS.LTS`.

Check with `node --version`, then build:

```bash
npm ci
npm run build          # builds the web UI into server/public and the server into server/dist
```

Run it (Linux / macOS):

```bash
mkdir -p data
node server/dist/index.js gen-key > master.key && chmod 600 master.key

KEYNEST_DATA_DIR=./data \
KEYNEST_MASTER_KEY_FILE=./master.key \
KEYNEST_ADMIN_HOST=127.0.0.1 \
KEYNEST_PROXY_HOST=127.0.0.1 \
KEYNEST_PUBLIC_PROXY_URL=http://localhost:9443 \
node --disable-warning=ExperimentalWarning server/dist/index.js serve
```

Run it (Windows PowerShell):

```powershell
New-Item -ItemType Directory data -Force | Out-Null
node server/dist/index.js gen-key | Set-Content -Encoding ascii master.key
$env:KEYNEST_DATA_DIR = "./data"
$env:KEYNEST_MASTER_KEY_FILE = "./master.key"
$env:KEYNEST_ADMIN_HOST = "127.0.0.1"
$env:KEYNEST_PROXY_HOST = "127.0.0.1"
$env:KEYNEST_PUBLIC_PROXY_URL = "http://localhost:9443"
node --disable-warning=ExperimentalWarning server/dist/index.js serve
```

The setup token is printed in the terminal. Leave out `KEYNEST_MASTER_KEY_FILE` to use passphrase mode. Without the two `*_HOST` variables Keynest listens on every interface (`0.0.0.0`).

<details>
<summary><b>Linux: run as a systemd service</b></summary>

```bash
sudo useradd --system --home /var/lib/keynest --shell /usr/sbin/nologin keynest
sudo mkdir -p /opt/keynest /var/lib/keynest /etc/keynest
sudo cp -r package.json node_modules server /opt/keynest/   # after npm ci && npm run build
node server/dist/index.js gen-key | sudo tee /etc/keynest/master.key > /dev/null
sudo chown -R keynest:keynest /var/lib/keynest /etc/keynest
sudo chmod 700 /var/lib/keynest && sudo chmod 600 /etc/keynest/master.key
```

`/etc/systemd/system/keynest.service`:

```ini
[Unit]
Description=Keynest secret gateway
After=network-online.target
Wants=network-online.target

[Service]
User=keynest
Group=keynest
Environment=KEYNEST_DATA_DIR=/var/lib/keynest
Environment=KEYNEST_MASTER_KEY_FILE=/etc/keynest/master.key
Environment=KEYNEST_ADMIN_HOST=127.0.0.1
Environment=KEYNEST_PROXY_HOST=127.0.0.1
Environment=KEYNEST_PUBLIC_PROXY_URL=https://keynest-agent.example.com
ExecStart=/usr/bin/node --disable-warning=ExperimentalWarning /opt/keynest/server/dist/index.js serve
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/keynest

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now keynest
journalctl -u keynest -n 50      # setup token
```

Adjust `/usr/bin/node` to the output of `which node`.
</details>

### HTTPS and exposing Keynest

Out of the box both ports listen on `127.0.0.1` over plain HTTP. Before agents on other machines use Keynest, put it behind HTTPS. [docs/DEPLOY.md](docs/DEPLOY.md) covers Caddy (automatic certificates), TLS directly in Keynest, Nginx/Traefik, and a deployment checklist.

## First steps

1. **Set up.** Open <http://localhost:8443>, enter the setup token from the logs and create the owner account. In passphrase mode you also choose the passphrase here. A new setup token is printed on every restart until setup is done.
2. **Turn on 2FA** in **Account & 2FA**. Add teammates in **Users** with the Owner, Admin or Viewer role.
3. **Create a project** with **New project** in the sidebar, for example `payments`. Split projects by agent group or permission level.
4. **Add a secret** in **Secrets**, for example `GITHUB_TOKEN`. The value is encrypted and never shown again.
5. **Add a connection** in **Connections → Add connection**. Paste the service URL and click **Detect**: Keynest picks the right template (GitHub, GitLab, Jira, Confluence, Plane…). Choose the secret, review the allow and deny rules, and set a test path such as `/user`. To let agents use git, turn on **Git over HTTPS** and list the repositories.

   ![Connection dialog with git settings](docs/images/connection-git.png)

6. **Issue an agent token** in **Agent tokens → Issue token**. Limit it to the connections it needs, add an expiry and an IP allowlist if you can. Copy the token now: it is shown only once. The dialog gives ready-made snippets for Claude Code, `.mcp.json`, curl and git.

   ![Token created, with the Claude Code snippet](docs/images/agent-token.png)

7. **Connect the agent** (see [Connect your AI agent](#connect-your-ai-agent)), then watch **Overview** and **Activity log**. From the activity log you can block specific requests: agents then get `403 blocked` for them even if the connection rules allow them. Blocked requests are listed under **Blocklist**, where you can unblock them.

## Connect your AI agent

Every project exposes three endpoints on the agent port. All of them take the same token, `Authorization: Bearer kn_…`:

| Endpoint | URL | Use it for |
|---|---|---|
| MCP | `<proxy>/p/<project>/mcp` | Any MCP client. Shows the tools of the project's MCP connections plus `keynest__list_apis` and `keynest__http_request`, which reach the HTTP connections. |
| HTTP | `<proxy>/p/<project>/http/<connection>/<path>` | curl, scripts, SDKs, CI. `<path>` is relative to the connection URL. |
| Git | `<proxy>/p/<project>/git/<connection>/<group>/<repo>.git` | `git clone/fetch/pull/push` (only if the connection has Git over HTTPS turned on) |

`<proxy>` is your `KEYNEST_PUBLIC_PROXY_URL`, for example `http://localhost:9443` or `https://keynest-agent.example.com`. The examples below use project `myproject`.

> [!TIP]
> Keep the token out of files you commit. Most clients can read it from an environment variable: `export KEYNEST_TOKEN=kn_…` (PowerShell: `$env:KEYNEST_TOKEN = "kn_…"`). Give each agent or machine its own token so you can revoke it alone.

### Claude Code

The token dialog generates this command; the server name must be unique per token.

```bash
claude mcp add --scope user --transport http keynest-myproject \
  http://localhost:9443/p/myproject/mcp \
  --header "Authorization: Bearer kn_…"

claude mcp list                                   # should show keynest-myproject as connected
claude mcp remove --scope user keynest-myproject  # to disconnect
```

To share the setup with a team, commit a `.mcp.json` at the repository root. Claude Code expands `${VAR}`, so each person keeps their own token in the environment:

```json
{
  "mcpServers": {
    "keynest-myproject": {
      "type": "http",
      "url": "http://localhost:9443/p/myproject/mcp",
      "headers": { "Authorization": "Bearer ${KEYNEST_TOKEN}" }
    }
  }
}
```

Inside Claude Code, `/mcp` shows the server and its tools. Ask, for example, "list my open merge requests on GitLab": Claude calls the tools through Keynest and never sees the GitLab token.

### Claude Desktop

Claude Desktop starts local (stdio) MCP servers from its config file, so use the [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) bridge (needs Node.js). Open **Settings → Developer → Edit Config** (`claude_desktop_config.json`) and add:

```json
{
  "mcpServers": {
    "keynest-myproject": {
      "command": "npx",
      "args": [
        "-y", "mcp-remote",
        "http://localhost:9443/p/myproject/mcp",
        "--header", "Authorization:${KEYNEST_AUTH}"
      ],
      "env": { "KEYNEST_AUTH": "Bearer kn_…" }
    }
  }
}
```

Restart Claude Desktop. Write `Authorization:${KEYNEST_AUTH}` without a space after the colon: some platforms split arguments on spaces. For a plain-HTTP URL other than `localhost`, add `"--allow-http"` to `args`, or better, use HTTPS.

Custom connectors added in claude.ai (web) are reached from Anthropic's servers and sign in with OAuth. Keynest agent tokens are bearer tokens, so use Claude Code or Claude Desktop instead.

### OpenAI Codex (CLI, IDE extension, app)

Codex reads MCP servers from `~/.codex/config.toml` (or `.codex/config.toml` in a trusted project):

```toml
[mcp_servers.keynest-myproject]
url = "http://localhost:9443/p/myproject/mcp"
bearer_token_env_var = "KEYNEST_TOKEN"     # Codex sends "Authorization: Bearer <value>"
```

Set `KEYNEST_TOKEN` in the environment that starts Codex, then check with `/mcp` in the Codex TUI.

Codex runs shell commands in a sandbox that blocks the network by default. MCP calls are not affected. If you also want Codex to use curl or git through Keynest, allow network access:

```toml
[sandbox_workspace_write]
network_access = true
```

### Cursor

`~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project):

```json
{
  "mcpServers": {
    "keynest-myproject": {
      "url": "http://localhost:9443/p/myproject/mcp",
      "headers": { "Authorization": "Bearer ${env:KEYNEST_TOKEN}" }
    }
  }
}
```

Enable the server in **Cursor Settings → MCP**.

### VS Code (GitHub Copilot agent mode)

`.vscode/mcp.json`. VS Code asks for the token once and stores it securely:

```json
{
  "inputs": [
    { "type": "promptString", "id": "keynest-token", "description": "Keynest agent token (kn_…)", "password": true }
  ],
  "servers": {
    "keynest-myproject": {
      "type": "http",
      "url": "http://localhost:9443/p/myproject/mcp",
      "headers": { "Authorization": "Bearer ${input:keynest-token}" }
    }
  }
}
```

### Gemini CLI

`~/.gemini/settings.json` (or `.gemini/settings.json` in a project). Gemini CLI uses `httpUrl`, not `url`, for Streamable HTTP:

```json
{
  "mcpServers": {
    "keynest-myproject": {
      "httpUrl": "http://localhost:9443/p/myproject/mcp",
      "headers": { "Authorization": "Bearer ${KEYNEST_TOKEN}" }
    }
  }
}
```

Check with `/mcp` inside Gemini CLI.

### Other MCP clients

Windsurf, Cline, Continue, Zed and others all need the same two things: the MCP URL with **Streamable HTTP** transport, and the header `Authorization: Bearer kn_…`. If a client only supports local (stdio) servers, wrap Keynest with `mcp-remote` as in the Claude Desktop example.

### Without MCP: HTTP and git

Any agent that can run shell commands, and any script or CI job, can call the HTTP endpoint directly:

```bash
curl -H "Authorization: Bearer $KEYNEST_TOKEN" http://localhost:9443/p/myproject/http/github/repos/acme/api/pulls
curl -H "Authorization: Bearer $KEYNEST_TOKEN" "http://localhost:9443/p/myproject/http/gitlab/projects/42/merge_requests?state=opened"
```

Git (the connection must have **Git over HTTPS** turned on; push needs its own switch):

```bash
git config --global http.http://localhost:9443/p/myproject/git/github/.extraHeader "Authorization: Bearer kn_…"
git clone http://localhost:9443/p/myproject/git/github/acme/api.git
# or repoint an existing clone:
git remote set-url origin http://localhost:9443/p/myproject/git/github/acme/api.git
```

The extra header applies only to URLs under `/p/myproject/git/github/`, so it is never sent to other git hosts, and each connection can use its own token. Run the first command once per connection. If your git config still has a header for the whole project (`…/p/myproject/`), remove it, otherwise git sends both tokens. Tools that prompt for a password also accept the Keynest token as the HTTP Basic password.

It helps to tell the agent how to reach Keynest in its instruction file (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules`…), for example:

```markdown
## External APIs
- Call GitHub and GitLab only through Keynest: http://localhost:9443/p/myproject/http/<connection>/…
  with the header "Authorization: Bearer $KEYNEST_TOKEN". Never ask for or store real API tokens.
- Git remotes use http://localhost:9443/p/myproject/git/<connection>/<group>/<repo>.git
```

In CI, store the `kn_…` token as a CI secret (for example `KEYNEST_TOKEN` in GitHub Actions) and give that token a short expiry and an IP allowlist for the runners.

## GitHub and GitLab

The **Add connection** dialog has templates for both cloud and self-hosted servers. Paste the server URL and click **Detect** (or leave the URL field): Keynest sends one request without credentials to identify the product, applies the matching template and rewrites the URL to the API root (for example adding `/api/v4`).

| Template | For | Connection URL | Credential |
| --- | --- | --- | --- |
| GitHub REST API | GitHub.com, Enterprise Cloud | `https://api.github.com` (data residency: `https://api.SUBDOMAIN.ghe.com`) | Fine-grained PAT (`GITHUB_TOKEN`) |
| GitHub Enterprise Server REST API | Self-hosted GitHub | `https://github.example.com/api/v3` | PAT (`GHE_TOKEN`) |
| GitHub MCP server (remote) | GitHub.com, Enterprise Cloud | `https://api.githubcopilot.com/mcp/` | Fine-grained PAT |
| GitLab.com REST API | GitLab.com | `https://gitlab.com/api/v4` | Personal/project/group access token, scope `api` or `read_api` (`GITLAB_TOKEN`) |
| GitLab Self-Managed REST API | Self-hosted GitLab (CE/EE), GitLab Dedicated | `https://gitlab.example.com/api/v4` | Same as above |
| GitLab MCP server | GitLab 18.6+, cloud or self-hosted | `https://gitlab.com/api/v4/mcp` | OAuth sign-in (scope `mcp`), self-registered client |

Notes:

- **Self-hosted servers on a private network:** tick "Allow private / internal addresses" on the connection (also while detecting), or the SSRF rules block it. If the server uses an internal CA, make Keynest trust it (for example `NODE_EXTRA_CA_CERTS`).
- **Servers on plain `http://`:** a connection with a credential is refused if its URL, git URL or OAuth token URL uses `http://` to another host, since the credential and the data would cross the network unencrypted. Prefer `https://`; on a network you trust, tick "Allow unencrypted HTTP" under *Network and limits*. Addresses on the Keynest machine itself (`localhost`, `127.0.0.1`, `::1`) need no opt-in. Connections that already used `http://` before this rule got the option set when upgrading, so they keep working.
- **Secrets in headers rather than the query string:** URLs, query string included, often end up in the access logs of the service and of proxies on the way, even over HTTPS.
- **Paths are relative to the connection URL:** `/p/<project>/http/gitlab/projects/42/issues` maps to `GET /api/v4/projects/42/issues`. GitLab GraphQL (`/api/graphql`) is outside that URL and cannot be called.
- **GitLab: use numeric IDs** for projects and groups. `group%2Fproject` is rejected because Keynest refuses encoded `/` in paths.
- **Pre-blocked by the templates:** creating tokens (PAT, impersonation, project/group/deploy tokens), SSH/GPG/deploy keys, runner and trigger tokens, CI/CD variables, OAuth applications, service accounts, adding members or sharing, creating users, changing email, webhooks, integrations and push mirrors. GitHub Enterprise Server also blocks the site admin API (`/admin/**`).
- **Git over HTTPS** is off by default per connection, and push has its own switch. For GitLab the token needs `read_repository` (and `write_repository` to push) or `api`.

Step-by-step guides for GitLab, GitHub, Jira, Confluence and Plane: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Backup, restore and rekey

The commands below use Docker. For a native install, run `node server/dist/index.js <command>` with the same environment variables as the server.

**Backup** (safe while Keynest runs; uses `VACUUM INTO`, so the copy is consistent):

```bash
docker compose exec keynest node /app/server/dist/index.js backup /data/backups/keynest-$(date +%F).db
docker compose cp keynest:/data/backups/keynest-$(date +%F).db ./
```

The copy is still encrypted. Keep it **separate** from `master.key`. Losing the key (or passphrase) means the data cannot be decrypted.

**Restore:** stop Keynest, copy the backup to `keynest.db` in the data volume (delete `keynest.db-wal` and `keynest.db-shm` if present), and start Keynest with the **same** master key or passphrase that was in use when the backup was taken.

**Rekey** re-wraps every project key under a new master key; the secrets themselves are not re-encrypted. **Stop Keynest first** (if you forget, the running server seals itself rather than write with the old key).

```bash
docker compose stop keynest

# Rotate the key file: create a new key, re-wrap, then replace master.key
docker compose run --rm --no-deps -T keynest gen-key > new-master.key
docker compose run --rm --no-deps -v "$PWD/new-master.key:/run/new.key:ro" keynest rekey --to file --new-key-file /run/new.key
mv new-master.key master.key && chmod 600 master.key && sudo chown 1000:1000 master.key

# Or switch from a key file to a passphrase (then remove secrets: from the compose file)
docker compose run --rm --no-deps -e KEYNEST_NEW_PASSPHRASE keynest rekey --to passphrase

docker compose up -d
```

The other direction (passphrase → key file): pass the current passphrase with `KEYNEST_PASSPHRASE` or `--passphrase-file`, together with `--to file --new-key-file …`.

Check the audit log chain at any time with `verify-audit`. All commands: `keynest help`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `KEYNEST_DATA_DIR` | `/data` (Docker), `./data` (native) | Directory holding the SQLite database |
| `KEYNEST_MASTER_KEY_FILE` | `/run/secrets/keynest_master_key` if it exists | 32-byte master key (base64 or hex) → auto-unseal |
| `KEYNEST_MASTER_KEY` | — | Same, from the environment (not recommended) |
| `KEYNEST_ADMIN_PORT` / `KEYNEST_PROXY_PORT` | `8443` / `9443` | Admin UI port / agent gateway port |
| `KEYNEST_ADMIN_HOST` / `KEYNEST_PROXY_HOST` | `0.0.0.0` | Listen address of each port |
| `KEYNEST_PUBLIC_PROXY_URL` | — | URL agents use; shown in the UI snippets |
| `KEYNEST_TLS_CERT_FILE` / `KEYNEST_TLS_KEY_FILE` | — | Serve HTTPS directly |
| `KEYNEST_TRUST_PROXY` | `false` | Trust `X-Forwarded-*` (only behind a reverse proxy you control) |
| `KEYNEST_SESSION_TTL_HOURS` / `KEYNEST_SESSION_IDLE_MINUTES` | `12` / `120` | Admin session lifetime |
| `KEYNEST_MAX_BODY_MB` | `10` | Maximum agent request body size |
| `KEYNEST_AUDIT_STDOUT` | `false` | Also write each audit entry to stdout as JSON |
| `KEYNEST_LOG_LEVEL` | `info` | Server log level |
| `KEYNEST_WEB_DIR` | `server/public` | Location of the built web UI |

## Development

```bash
npm install
npm test               # unit + integration tests (proxy, MCP gateway, git, redaction, SSRF…)
npm run dev:server     # API: admin :8443, proxy :9443 (set KEYNEST_MASTER_KEY or use a passphrase)
npm run dev:web        # UI: http://localhost:5173 (proxies /api → :8443)

npm run build                  # needed before the E2E tests
npm run test:e2e -w web        # Playwright against a throwaway Keynest (data deleted afterwards)
                               # E2E_CHANNEL=msedge to use Edge; screenshots in web/e2e/screenshots/
```

The git proxy tests drive the real `git` client, so `git` must be on your `PATH`.

- **CI** (`.github/workflows/ci.yml`, every push and PR): typecheck, tests, build, `npm audit` (runtime), Playwright on Chromium, Docker build and smoke test.
- **Release** (`.github/workflows/release.yml`, tags `v*`): multi-arch image `linux/amd64` + `linux/arm64` on `ghcr.io/nguyentanduyen/keynest`, with SBOM and provenance attestation.
- **Dependabot** updates npm packages, the Docker base image and GitHub Actions weekly.
- **Adding a UI language:** create `web/src/i18n/locales/<code>.ts` typed `Record<MessageKey, string>` (TypeScript reports any missing key) and register it in `web/src/i18n/index.tsx`.

## Documentation

- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md): creating tokens and connecting GitLab, GitHub, Jira, Confluence and Plane
- [docs/SECURITY.md](docs/SECURITY.md): threat model and security design
- [docs/DEPLOY.md](docs/DEPLOY.md): HTTPS (Caddy, direct TLS, Nginx), off-host audit logs, deployment checklist

The documents in `docs/` are written in Vietnamese.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately as described in the [security policy](.github/SECURITY.md), not in a public issue.

## License

[MIT](LICENSE) © 2026 Nguyễn Tấn Duyên. The key icon comes from [Lucide](https://lucide.dev) (ISC License).
