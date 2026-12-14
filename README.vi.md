<p align="center">
  <img src="web/public/favicon.svg" width="72" alt="Logo Keynest">
</p>

<h1 align="center">Keynest</h1>

<p align="center">
  <b>Kho bí mật tự host, proxy chèn credential và MCP gateway cho AI agent.</b><br>
  Agent chỉ cầm token Keynest. API key, mật khẩu, OAuth token thật nằm trong kho.
</p>

<p align="center">
  <a href="https://github.com/nguyentanduyen/Keynest/actions/workflows/ci.yml"><img src="https://github.com/nguyentanduyen/Keynest/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="Giấy phép MIT"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A522.13-339933?logo=node.js&logoColor=white" alt="Node.js 22.13 trở lên">
  <img src="https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white" alt="Docker amd64 và arm64">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Tiếng Việt</b>
</p>

---

![Trang tổng quan của Keynest](docs/images/overview.png)

## Vì sao cần Keynest

AI agent như Claude Code, Cursor hay job CI cần gọi GitHub, GitLab, Jira, Confluence và API nội bộ. Đưa thẳng token cá nhân cho agent thì rủi ro: token có thể lộ qua prompt, log hoặc máy bị chiếm, và thường có quyền rộng hơn nhiều so với việc agent cần làm.

Keynest đứng giữa agent và các dịch vụ đó:

```
Agent (Claude Code, Cursor, CI…) ── kn_ token ──► Keynest :9443 ──(chèn secret)──► API / MCP server / git thật
Admin (trình duyệt) ─────────────────────────────► Keynest :8443 (Web UI)
```

- Agent chỉ thấy token `kn_…`. Keynest đổi nó thành credential thật ở từng request.
- Mọi connection **mặc định chặn tất cả**. Bạn chỉ mở đúng đường dẫn, tool MCP hoặc repository agent cần.
- Mọi lệnh gọi được ghi vào nhật ký chống sửa. Thu hồi token, hay chặn riêng một kiểu request, mà không phải đụng tới credential gốc.

## Tính năng

| | |
|---|---|
| **Dự án** | Mỗi dự án có bí mật, kết nối, token agent và nhật ký riêng. Vai trò Owner, Admin, Viewer, giới hạn theo dự án. |
| **Bí mật** | Mã hóa AES-256-GCM theo mô hình phong bì (master key → khóa riêng từng dự án → bí mật). Chỉ ghi, không bao giờ hiện lại. Có phiên bản, xoay vòng, khôi phục bản cũ (giữ 5 bản gần nhất). |
| **Kết nối HTTP** | Reverse proxy chèn credential: Bearer, Basic, header/query tùy chỉnh, OAuth2 client credentials. Quy tắc dạng `GET /repos/**`; quy tắc chặn (`!METHOD /path`) luôn thắng. Mẫu mở toàn bộ API nhưng chặn sẵn các endpoint tạo credential. |
| **Đăng nhập OAuth** | Admin đăng nhập một lần với Atlassian, GitHub, Google… Keynest tự khám phá endpoint, tự đăng ký client (MCP authorization), lưu và tự làm mới token. Agent không bao giờ thấy token. |
| **MCP gateway** | Gộp tool của nhiều MCP server từ xa (Streamable HTTP / SSE) vào **một** endpoint MCP cho mỗi dự án, kèm allowlist tool. Tool có sẵn `keynest__http_request` giúp agent chỉ dùng MCP cũng gọi được các kết nối HTTP. |
| **Git qua HTTPS** | `git clone`, `fetch`, `pull` và (tùy chọn) `push` qua Keynest bằng credential của kết nối, giới hạn theo mẫu repository. |
| **Token agent** | Chỉ lưu hash. Phạm vi theo kết nối, hạn dùng, IP allowlist, rate limit. Sửa phạm vi mà không cấp lại token; thu hồi có hiệu lực ngay. |
| **Bảo vệ** | Lọc secret khỏi response (cả dạng base64, URL-encoded), bỏ cookie của upstream, chặn SSRF sau khi phân giải DNS, không theo redirect. |
| **Nhật ký** | Chuỗi hash, phát hiện được dòng bị sửa hoặc xóa (`verify-audit`). Tùy chọn ghi JSON ra stdout để đẩy sang hệ thống log khác. |
| **Bảo mật admin** | Setup token dùng một lần, mật khẩu băm scrypt, TOTP 2FA, cookie `HttpOnly; SameSite=Strict`, CSRF token, CSP nghiêm ngặt. |
| **Giao diện web** | React 19. Theme Sáng / Tối / Theo hệ thống. Tiếng Anh và tiếng Việt. |

<table>
  <tr>
    <td width="50%"><img src="docs/images/connections-dark.png" alt="Danh sách kết nối và panel chi tiết, theme tối"></td>
    <td width="50%"><img src="docs/images/settings-vi.png" alt="Trang cài đặt bằng tiếng Việt"></td>
  </tr>
  <tr>
    <td align="center"><sub>Kết nối: endpoint cho agent, URL git, quy tắc cho phép và chặn</sub></td>
    <td align="center"><sub>Giao diện tiếng Việt</sub></td>
  </tr>
</table>

## Cài đặt

Keynest là ứng dụng Node.js không có phụ thuộc native (dùng `node:sqlite` có sẵn), nên chạy giống nhau trên Linux, macOS và Windows. Có hai cách chạy:

| | Docker (khuyến nghị) | Node.js trực tiếp |
|---|---|---|
| Cần | Docker Engine hoặc Docker Desktop có Compose v2 | Node.js **22.13 trở lên**, npm, git |
| Phù hợp | Máy chủ, chạy lâu dài | Phát triển, máy không có Docker |
| Gia cố | Hệ thống tệp chỉ đọc, bỏ mọi capability, giới hạn RAM và số tiến trình | Tự lo (xem mẫu systemd bên dưới) |

Lấy mã nguồn:

```bash
git clone https://github.com/nguyentanduyen/Keynest.git
cd Keynest
```

Keynest cần một cách mở khóa kho. Chọn một trong hai:

- **Tệp master key** (mặc định, tự mở khóa): khóa ngẫu nhiên 32 byte nằm trên đĩa. Keynest khởi động là đã mở khóa.
- **Passphrase** (mở khóa thủ công): không có gì trên đĩa. Sau mỗi lần khởi động lại, admin mở khóa trên Web UI.

### Linux (Docker)

```bash
docker compose build

# Tạo master key. -T để đầu ra sạch; shell tạo master.key trước,
# nên secret của Compose đã tồn tại khi container chạy.
docker compose run --rm --no-deps -T keynest gen-key > master.key
chmod 600 master.key
sudo chown 1000:1000 master.key   # container chạy với uid 1000 ("node")

docker compose up -d
docker compose logs keynest       # lấy setup token dùng một lần
```

Mở <http://localhost:8443> rồi làm tiếp theo [Bắt đầu sử dụng](#bắt-đầu-sử-dụng).

CI phát hành image cho `linux/amd64` và `linux/arm64`. Muốn dùng image có sẵn thay vì tự build: đổi `build: .` trong `docker-compose.yml` thành `image: ghcr.io/nguyentanduyen/keynest:<phiên bản>`.

### macOS (Docker)

Cài [Docker Desktop](https://www.docker.com/products/docker-desktop/) (hoặc OrbStack / Colima), rồi:

```bash
docker compose build
docker compose run --rm --no-deps -T keynest gen-key > master.key
chmod 600 master.key
docker compose up -d
docker compose logs keynest
```

Cơ chế chia sẻ tệp của Docker Desktop tự xử lý quyền sở hữu, nên không cần bước `chown` như Linux. Nếu log báo không đọc được tệp khóa, chạy `chmod 644 master.key` hoặc chuyển sang chế độ passphrase.

Máy Apple Silicon chạy được ngay: image được build theo kiến trúc của máy.

### Windows (Docker Desktop, PowerShell)

Windows PowerShell 5.1 ghi UTF-16 khi dùng `>`, Keynest không đọc được khóa dạng này. Hãy ghi tệp dạng ASCII:

```powershell
docker compose build
New-Item -ItemType File master.key -Force | Out-Null
$key = docker compose run --rm --no-deps -T keynest gen-key
Set-Content -Path master.key -Value $key -Encoding ascii
docker compose up -d
docker compose logs keynest
```

Trong Git Bash có thể dùng lệnh của Linux, bỏ bước `chown`.

### Chế độ passphrase (mọi hệ điều hành, Docker)

Bỏ phần `secrets:` trong `docker-compose.yml`, bỏ bước `gen-key`, chạy `docker compose up -d`. Lúc setup bạn đặt passphrase (từ 12 ký tự). Master key được suy ra từ passphrase bằng scrypt và không bao giờ ghi xuống đĩa. Sau mỗi lần khởi động lại, mở Web UI để mở khóa (unseal). Đổi passphrase tại **Cài đặt → Đổi passphrase**.

### Node.js trực tiếp (Linux, macOS, Windows)

Cài Node.js 22.13 trở lên:

- **macOS:** `brew install node`, hoặc trình quản lý phiên bản như [nvm](https://github.com/nvm-sh/nvm) / [fnm](https://github.com/Schniz/fnm).
- **Linux:** gói của bản phân phối thường quá cũ. Dùng [NodeSource](https://github.com/nodesource/distributions), nvm hoặc fnm.
- **Windows:** bộ cài từ [nodejs.org](https://nodejs.org/), hoặc `winget install OpenJS.NodeJS.LTS`.

Kiểm tra bằng `node --version`, rồi build:

```bash
npm ci
npm run build          # build Web UI vào server/public và server vào server/dist
```

Chạy (Linux / macOS):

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

Chạy (Windows PowerShell):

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

Setup token in ra ngay trong terminal. Bỏ `KEYNEST_MASTER_KEY_FILE` để dùng chế độ passphrase. Không đặt hai biến `*_HOST` thì Keynest nghe trên mọi địa chỉ (`0.0.0.0`).

<details>
<summary><b>Linux: chạy như dịch vụ systemd</b></summary>

```bash
sudo useradd --system --home /var/lib/keynest --shell /usr/sbin/nologin keynest
sudo mkdir -p /opt/keynest /var/lib/keynest /etc/keynest
sudo cp -r package.json node_modules server /opt/keynest/   # sau khi npm ci && npm run build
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

Sửa `/usr/bin/node` theo kết quả của `which node`.
</details>

### HTTPS và mở Keynest ra ngoài

Mặc định cả hai cổng chỉ nghe trên `127.0.0.1`, dùng HTTP thường. Trước khi cho agent ở máy khác dùng, hãy đặt Keynest sau HTTPS. [docs/DEPLOY.md](docs/DEPLOY.md) hướng dẫn Caddy (tự lấy chứng chỉ), TLS trực tiếp trong Keynest, Nginx/Traefik và danh sách kiểm tra khi triển khai.

## Bắt đầu sử dụng

1. **Thiết lập.** Mở <http://localhost:8443>, nhập setup token trong log và tạo tài khoản owner. Ở chế độ passphrase, bạn đặt passphrase luôn tại đây. Mỗi lần khởi động lại sẽ in setup token mới cho tới khi setup xong.
2. **Bật 2FA** ở **Tài khoản & 2FA**. Thêm đồng nghiệp ở **Người dùng** với vai trò Owner, Admin hoặc Viewer.
3. **Tạo dự án** bằng **Dự án mới** ở thanh bên, ví dụ `payments`. Nên tách dự án theo nhóm agent hoặc theo mức quyền.
4. **Thêm bí mật** ở **Bí mật**, ví dụ `GITHUB_TOKEN`. Giá trị được mã hóa và không bao giờ hiện lại.

   ![Bí mật chỉ ghi, có lịch sử phiên bản](docs/images/secrets.png)

5. **Thêm kết nối** ở **Kết nối → Thêm kết nối**. Dán URL dịch vụ và bấm **Nhận diện**: Keynest chọn đúng mẫu (GitHub, GitLab, Jira, Confluence, Plane…). Chọn bí mật, xem lại quy tắc cho phép và chặn, đặt đường dẫn kiểm tra như `/user`. Muốn agent dùng git thì bật **Git qua HTTPS** và liệt kê các repository.

   ![Hộp thoại kết nối với phần cấu hình git](docs/images/connection-git.png)

6. **Cấp token agent** ở **Token agent → Cấp token**. Chỉ cho phép những kết nối cần thiết, đặt hạn dùng và IP allowlist nếu được. Sao chép token ngay: token chỉ hiện một lần. Hộp thoại có sẵn đoạn cấu hình cho Claude Code, `.mcp.json`, curl và git.

   ![Token đã tạo, kèm lệnh cho Claude Code](docs/images/agent-token.png)

7. **Kết nối agent** (xem [Kết nối AI agent](#kết-nối-ai-agent)), rồi theo dõi **Tổng quan** và **Nhật ký hoạt động**. Từ nhật ký bạn có thể chặn riêng một số request: agent sẽ nhận `403 blocked` cho đúng các request đó dù quy tắc của kết nối cho phép. Các request bị chặn nằm trong **Danh sách chặn**, bỏ chặn tại đó.

## Kết nối AI agent

Mỗi dự án có ba endpoint trên cổng agent. Cả ba dùng chung một token, `Authorization: Bearer kn_…`:

| Endpoint | URL | Dùng cho |
|---|---|---|
| MCP | `<proxy>/p/<dự án>/mcp` | Mọi MCP client. Có tool của các kết nối MCP trong dự án, cùng `keynest__list_apis` và `keynest__http_request` để gọi các kết nối HTTP. |
| HTTP | `<proxy>/p/<dự án>/http/<kết nối>/<đường dẫn>` | curl, script, SDK, CI. `<đường dẫn>` tính từ URL của kết nối. |
| Git | `<proxy>/p/<dự án>/git/<kết nối>/<group>/<repo>.git` | `git clone/fetch/pull/push` (chỉ khi kết nối đã bật Git qua HTTPS) |

`<proxy>` là `KEYNEST_PUBLIC_PROXY_URL` của bạn, ví dụ `http://localhost:9443` hoặc `https://keynest-agent.example.com`. Các ví dụ dưới đây dùng dự án `myproject`.

> [!TIP]
> Đừng để token trong tệp được commit. Hầu hết client đọc được token từ biến môi trường: `export KEYNEST_TOKEN=kn_…` (PowerShell: `$env:KEYNEST_TOKEN = "kn_…"`). Mỗi agent hoặc mỗi máy một token riêng để có thể thu hồi riêng lẻ.

### Claude Code

Hộp thoại token sinh sẵn lệnh này; tên server phải khác nhau cho mỗi token.

```bash
claude mcp add --scope user --transport http keynest-myproject \
  http://localhost:9443/p/myproject/mcp \
  --header "Authorization: Bearer kn_…"

claude mcp list                                   # keynest-myproject phải ở trạng thái connected
claude mcp remove --scope user keynest-myproject  # ngắt kết nối
```

Muốn dùng chung cấu hình cho cả nhóm thì commit tệp `.mcp.json` ở gốc repository. Claude Code tự thay `${VAR}`, nên mỗi người giữ token riêng trong biến môi trường:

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

Trong Claude Code, `/mcp` hiện server và các tool. Thử hỏi "liệt kê các merge request đang mở trên GitLab": Claude gọi tool qua Keynest và không bao giờ thấy token GitLab.

### Claude Desktop

Claude Desktop chạy MCP server cục bộ (stdio) từ tệp cấu hình, nên cần cầu nối [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) (cần Node.js). Mở **Settings → Developer → Edit Config** (`claude_desktop_config.json`) và thêm:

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

Khởi động lại Claude Desktop. Viết `Authorization:${KEYNEST_AUTH}` không có dấu cách sau dấu hai chấm, vì một số nền tảng tách tham số theo dấu cách. Với URL HTTP thường mà không phải `localhost`, thêm `"--allow-http"` vào `args`, hoặc tốt hơn là dùng HTTPS.

Custom connector thêm trên claude.ai (web) được gọi từ máy chủ của Anthropic và đăng nhập bằng OAuth. Token agent của Keynest là bearer token, nên hãy dùng Claude Code hoặc Claude Desktop.

### OpenAI Codex (CLI, tiện ích IDE, ứng dụng)

Codex đọc MCP server từ `~/.codex/config.toml` (hoặc `.codex/config.toml` trong dự án đã tin cậy):

```toml
[mcp_servers.keynest-myproject]
url = "http://localhost:9443/p/myproject/mcp"
bearer_token_env_var = "KEYNEST_TOKEN"     # Codex gửi "Authorization: Bearer <giá trị>"
```

Đặt `KEYNEST_TOKEN` trong môi trường khởi chạy Codex, rồi kiểm tra bằng `/mcp` trong Codex.

Codex chạy lệnh shell trong sandbox mặc định chặn mạng. Lệnh gọi MCP không bị ảnh hưởng. Nếu muốn Codex dùng cả curl hoặc git qua Keynest, cho phép truy cập mạng:

```toml
[sandbox_workspace_write]
network_access = true
```

### Cursor

`~/.cursor/mcp.json` (mọi dự án) hoặc `.cursor/mcp.json` (một dự án):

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

Bật server trong **Cursor Settings → MCP**.

### VS Code (GitHub Copilot, agent mode)

`.vscode/mcp.json`. VS Code hỏi token một lần và lưu an toàn:

```json
{
  "inputs": [
    { "type": "promptString", "id": "keynest-token", "description": "Token agent Keynest (kn_…)", "password": true }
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

`~/.gemini/settings.json` (hoặc `.gemini/settings.json` trong dự án). Gemini CLI dùng `httpUrl` chứ không phải `url` cho Streamable HTTP:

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

Kiểm tra bằng `/mcp` trong Gemini CLI.

### MCP client khác

Windsurf, Cline, Continue, Zed… đều cần đúng hai thứ: URL MCP với transport **Streamable HTTP**, và header `Authorization: Bearer kn_…`. Client nào chỉ hỗ trợ server cục bộ (stdio) thì bọc Keynest bằng `mcp-remote` như ví dụ Claude Desktop.

### Không dùng MCP: HTTP và git

Agent nào chạy được lệnh shell, cũng như script hay job CI, đều gọi thẳng endpoint HTTP được:

```bash
curl -H "Authorization: Bearer $KEYNEST_TOKEN" http://localhost:9443/p/myproject/http/github/repos/acme/api/pulls
curl -H "Authorization: Bearer $KEYNEST_TOKEN" "http://localhost:9443/p/myproject/http/gitlab/projects/42/merge_requests?state=opened"
```

Git (kết nối phải bật **Git qua HTTPS**; push có công tắc riêng):

```bash
git config --global http.http://localhost:9443/p/myproject/git/github/.extraHeader "Authorization: Bearer kn_…"
git clone http://localhost:9443/p/myproject/git/github/acme/api.git
# hoặc đổi remote của bản clone có sẵn:
git remote set-url origin http://localhost:9443/p/myproject/git/github/acme/api.git
```

Header bổ sung chỉ áp dụng cho URL nằm dưới `/p/myproject/git/github/`, nên không bị gửi tới máy chủ git khác, và mỗi kết nối dùng được token riêng. Chạy lệnh đầu một lần cho mỗi kết nối. Nếu git config còn header cho cả dự án (`…/p/myproject/`) thì hãy xóa, nếu không git sẽ gửi cả hai token. Công cụ nào hỏi mật khẩu cũng chấp nhận token Keynest làm mật khẩu HTTP Basic.

Nên ghi hướng dẫn dùng Keynest vào tệp chỉ dẫn của agent (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules`…), ví dụ:

```markdown
## API bên ngoài
- Chỉ gọi GitHub, GitLab qua Keynest: http://localhost:9443/p/myproject/http/<kết nối>/…
  với header "Authorization: Bearer $KEYNEST_TOKEN". Không bao giờ hỏi hay lưu token API thật.
- Remote git dùng http://localhost:9443/p/myproject/git/<kết nối>/<group>/<repo>.git
```

Trong CI, lưu token `kn_…` thành secret của CI (ví dụ `KEYNEST_TOKEN` trong GitHub Actions), đặt hạn dùng ngắn và IP allowlist cho các runner.

## GitHub và GitLab

Hộp thoại **Thêm kết nối** có sẵn mẫu cho cả bản cloud lẫn bản tự host. Dán URL máy chủ rồi bấm **Nhận diện** (hoặc rời ô URL): Keynest gửi một request không kèm credential để nhận ra sản phẩm, áp đúng mẫu và tự đổi URL về địa chỉ gốc của API (ví dụ thêm `/api/v4`).

| Mẫu | Dùng cho | URL kết nối | Credential |
| --- | --- | --- | --- |
| GitHub REST API | GitHub.com, Enterprise Cloud | `https://api.github.com` (data residency: `https://api.SUBDOMAIN.ghe.com`) | Fine-grained PAT (`GITHUB_TOKEN`) |
| GitHub Enterprise Server REST API | GitHub tự host | `https://github.example.com/api/v3` | PAT (`GHE_TOKEN`) |
| GitHub MCP server (remote) | GitHub.com, Enterprise Cloud | `https://api.githubcopilot.com/mcp/` | Fine-grained PAT |
| GitLab.com REST API | GitLab.com | `https://gitlab.com/api/v4` | PAT/Project/Group access token, scope `api` hoặc `read_api` (`GITLAB_TOKEN`) |
| GitLab Self-Managed REST API | GitLab tự host (CE/EE), GitLab Dedicated | `https://gitlab.example.com/api/v4` | Như trên |
| GitLab MCP server | GitLab ≥ 18.6, cloud hoặc tự host | `https://gitlab.com/api/v4/mcp` | Đăng nhập OAuth (scope `mcp`), client tự đăng ký |

Lưu ý:

- **Máy chủ tự host trong mạng nội bộ:** đánh dấu "Cho phép địa chỉ nội bộ / riêng" cho kết nối (cả lúc nhận diện), nếu không Keynest chặn theo quy tắc SSRF. Máy chủ dùng CA nội bộ thì Keynest phải tin CA đó (ví dụ `NODE_EXTRA_CA_CERTS`).
- **Máy chủ dùng `http://`:** kết nối có credential sẽ bị từ chối nếu URL, URL git hoặc URL lấy token OAuth dùng `http://` tới máy khác, vì credential và dữ liệu sẽ đi qua mạng không mã hóa. Nên dùng `https://`; trong mạng tin cậy, đánh dấu "Cho phép HTTP không mã hóa" ở mục *Mạng và giới hạn*. Địa chỉ trên chính máy chạy Keynest (`localhost`, `127.0.0.1`, `::1`) không cần bật. Kết nối đã dùng `http://` từ trước được tự bật tùy chọn này khi nâng cấp, nên vẫn chạy như cũ.
- **Đặt secret trong header thay vì query string:** URL, kể cả query string, thường bị ghi vào access log của dịch vụ và các proxy trên đường đi, kể cả khi dùng HTTPS.
- **Đường dẫn tính từ URL kết nối:** `/p/<dự án>/http/gitlab/projects/42/issues` tương ứng `GET /api/v4/projects/42/issues`. GitLab GraphQL (`/api/graphql`) nằm ngoài URL này nên không gọi được.
- **GitLab: dùng ID số** cho project và group. Dạng `group%2Fproject` bị từ chối vì Keynest chặn `/` đã mã hóa trong đường dẫn.
- **Quy tắc chặn sẵn trong mẫu:** tạo token (PAT, impersonation, project/group/deploy token), SSH/GPG/deploy key, runner và trigger token, CI/CD variables, OAuth application, service account, thêm thành viên/chia sẻ, tạo user, đổi email, webhook, integration và push mirror. GitHub Enterprise Server chặn thêm site admin API (`/admin/**`).
- **Git qua HTTPS** mặc định tắt cho từng kết nối, push có công tắc riêng. Với GitLab, token cần `read_repository` (thêm `write_repository` để push) hoặc `api`.

Hướng dẫn từng bước cho GitLab, GitHub, Jira, Confluence và Plane: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Sao lưu, khôi phục và đổi khóa chủ

Các lệnh dưới đây dùng Docker. Với cài đặt Node.js trực tiếp, chạy `node server/dist/index.js <lệnh>` với cùng biến môi trường như server.

**Sao lưu** (chạy được khi Keynest đang chạy; dùng `VACUUM INTO` nên bản sao luôn nhất quán):

```bash
docker compose exec keynest node /app/server/dist/index.js backup /data/backups/keynest-$(date +%F).db
docker compose cp keynest:/data/backups/keynest-$(date +%F).db ./
```

Bản sao vẫn được mã hóa. Cất **tách riêng** với `master.key`. Mất khóa (hoặc passphrase) thì không giải mã lại được dữ liệu.

**Khôi phục:** dừng Keynest, chép bản sao thành `keynest.db` trong volume dữ liệu (xóa `keynest.db-wal`, `keynest.db-shm` nếu có), khởi động lại với **cùng** master key hoặc passphrase của lúc sao lưu.

**Đổi khóa chủ** (`rekey`): bọc lại khóa của từng dự án bằng khóa mới; bản thân các bí mật không phải mã hóa lại. **Phải dừng Keynest trước** (nếu quên, server đang chạy sẽ tự khóa kho thay vì ghi dữ liệu bằng khóa cũ).

```bash
docker compose stop keynest

# Xoay vòng tệp khóa: tạo khóa mới, bọc lại, rồi thay master.key
docker compose run --rm --no-deps -T keynest gen-key > new-master.key
docker compose run --rm --no-deps -v "$PWD/new-master.key:/run/new.key:ro" keynest rekey --to file --new-key-file /run/new.key
mv new-master.key master.key && chmod 600 master.key && sudo chown 1000:1000 master.key

# Hoặc chuyển từ tệp khóa sang passphrase (sau đó bỏ phần secrets: trong compose)
docker compose run --rm --no-deps -e KEYNEST_NEW_PASSPHRASE keynest rekey --to passphrase

docker compose up -d
```

Chiều ngược lại (passphrase → tệp khóa): truyền passphrase hiện tại qua `KEYNEST_PASSPHRASE` hoặc `--passphrase-file`, cùng `--to file --new-key-file …`.

Kiểm tra chuỗi nhật ký bất cứ lúc nào bằng `verify-audit`. Danh sách lệnh: `keynest help`.

## Cấu hình (biến môi trường)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `KEYNEST_DATA_DIR` | `/data` (Docker), `./data` (chạy trực tiếp) | Thư mục chứa database SQLite |
| `KEYNEST_MASTER_KEY_FILE` | `/run/secrets/keynest_master_key` nếu có | Master key 32 byte (base64 hoặc hex) → tự mở khóa |
| `KEYNEST_MASTER_KEY` | — | Như trên nhưng qua biến môi trường (không khuyến nghị) |
| `KEYNEST_ADMIN_PORT` / `KEYNEST_PROXY_PORT` | `8443` / `9443` | Cổng UI quản trị / cổng agent |
| `KEYNEST_ADMIN_HOST` / `KEYNEST_PROXY_HOST` | `0.0.0.0` | Địa chỉ lắng nghe của từng cổng |
| `KEYNEST_PUBLIC_PROXY_URL` | — | URL agent dùng, hiển thị trong các đoạn cấu hình mẫu |
| `KEYNEST_TLS_CERT_FILE` / `KEYNEST_TLS_KEY_FILE` | — | Bật HTTPS trực tiếp |
| `KEYNEST_TRUST_PROXY` | `false` | Tin `X-Forwarded-*` (chỉ bật khi đứng sau reverse proxy của bạn) |
| `KEYNEST_SESSION_TTL_HOURS` / `KEYNEST_SESSION_IDLE_MINUTES` | `12` / `120` | Thời hạn phiên đăng nhập admin |
| `KEYNEST_MAX_BODY_MB` | `10` | Giới hạn kích thước body request của agent |
| `KEYNEST_AUDIT_STDOUT` | `false` | Ghi thêm mỗi dòng nhật ký ra stdout dạng JSON |
| `KEYNEST_LOG_LEVEL` | `info` | Mức log của server |
| `KEYNEST_WEB_DIR` | `server/public` | Thư mục chứa Web UI đã build |

## Phát triển

```bash
npm install
npm test               # unit + integration (proxy, MCP gateway, git, lọc secret, SSRF…)
npm run dev:server     # API: admin :8443, proxy :9443 (đặt KEYNEST_MASTER_KEY hoặc dùng passphrase)
npm run dev:web        # UI: http://localhost:5173 (proxy /api → :8443)

npm run build                  # cần trước khi chạy E2E
npm run test:e2e -w web        # Playwright trên một Keynest tạm (dữ liệu xóa khi xong)
                               # E2E_CHANNEL=msedge để dùng Edge; ảnh chụp ở web/e2e/screenshots/
```

Test của git proxy chạy `git` thật, nên `git` phải có trong `PATH`.

- **CI** (`.github/workflows/ci.yml`, mỗi push/PR): typecheck, test, build, `npm audit` (runtime), Playwright trên Chromium, build Docker image và smoke test.
- **Phát hành** (`.github/workflows/release.yml`, tag `v*`): image đa kiến trúc `linux/amd64` + `linux/arm64` lên `ghcr.io/nguyentanduyen/keynest`, kèm SBOM và provenance (attestation).
- **Dependabot** cập nhật npm, Docker base image và GitHub Actions hằng tuần.
- **Thêm ngôn ngữ giao diện:** tạo `web/src/i18n/locales/<mã>.ts` kiểu `Record<MessageKey, string>` (TypeScript báo mọi khóa còn thiếu) rồi đăng ký trong `web/src/i18n/index.tsx`.

## Tài liệu

- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md): tạo token và kết nối GitLab, GitHub, Jira, Confluence, Plane
- [docs/SECURITY.md](docs/SECURITY.md): mô hình đe dọa và thiết kế bảo mật
- [docs/DEPLOY.md](docs/DEPLOY.md): HTTPS (Caddy, TLS trực tiếp, Nginx), đẩy nhật ký ra ngoài, danh sách kiểm tra khi triển khai

## Đóng góp và bảo mật

Mọi đóng góp đều được hoan nghênh: xem [CONTRIBUTING.md](CONTRIBUTING.md) (tiếng Anh). Lỗ hổng bảo mật xin báo riêng theo [chính sách bảo mật](.github/SECURITY.md), không mở issue công khai.

## Giấy phép

[MIT](LICENSE) © 2026 Nguyễn Tấn Duyên. Biểu tượng chìa khóa lấy từ [Lucide](https://lucide.dev) (giấy phép ISC).
