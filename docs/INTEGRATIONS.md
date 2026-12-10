# Hướng dẫn tích hợp dịch vụ vào Keynest

Tài liệu cho người quản trị Keynest: tạo token ở từng dịch vụ (GitLab, GitHub, Jira, Confluence, Plane), đưa vào Keynest, rồi cấp quyền cho agent (Claude Code, Cursor, script…).

Nguyên tắc chung: **token thật chỉ nằm trong Keynest**. Agent chỉ cầm token Keynest dạng `kn_…`. Thu hồi `kn_…` là agent mất quyền ngay, không cần đổi token ở dịch vụ gốc.

```
Agent ── kn_… ──► Keynest :9443 ──(chèn token thật)──► GitLab / Jira / Confluence / Plane / GitHub
Admin ──────────► Keynest :8443 (giao diện quản trị)
```

Trong tài liệu, thay các giá trị mẫu cho đúng môi trường của bạn:

| Giá trị mẫu | Ý nghĩa |
| --- | --- |
| `http://keynest.lan:8443` | Giao diện quản trị Keynest |
| `http://keynest.lan:9443` | Cổng agent của Keynest |
| `https://gitlab.example.com` | GitLab tự host |
| `myproject` | Slug của dự án trong Keynest |

---

## 1. Chuẩn bị

1. Mở giao diện quản trị và đăng nhập. Nếu Keynest dùng chế độ passphrase, sau mỗi lần khởi động lại phải nhập passphrase để **mở khóa** trước khi làm gì khác (agent cũng nhận lỗi cho đến khi mở khóa).
2. Chọn hoặc tạo dự án (**Dự án mới** ở thanh bên). Mỗi dự án có bí mật, kết nối, token agent và nhật ký riêng. Nên tách dự án theo nhóm agent hoặc theo mức quyền, ví dụ `gitlab-team-a`, `jira`.

## 2. Quy trình chung để thêm một kết nối

Áp dụng cho mọi dịch vụ ở các phần sau.

1. Vào dự án → **Kết nối** → **Thêm kết nối**.
2. Dán URL máy chủ vào ô **Base URL** rồi bấm **Nhận diện** (hoặc rời khỏi ô URL). Keynest gửi một request **không kèm token** để nhận ra sản phẩm, tự chọn mẫu phù hợp, tự sửa URL về địa chỉ gốc của API (ví dụ thêm `/api/v4` cho GitLab) và điền sẵn xác thực, quy tắc cho phép, đường dẫn kiểm tra.
   - Nếu máy chủ nằm trong mạng nội bộ (10.x, 172.16–31.x, 192.168.x, localhost), Keynest báo và yêu cầu đánh dấu **Cho phép địa chỉ nội bộ / riêng** ở mục **Mạng nội bộ**. Đánh dấu rồi bấm **Nhận diện** lại.
   - Nếu báo chuyển hướng (HTTP 3xx): URL sai giao thức (http/https), sai tên miền hoặc thiếu đường dẫn gốc.
3. Ở phần **Xác thực**, chọn **Bí mật mới…** rồi dán token vừa tạo ở dịch vụ. Bí mật được mã hóa khi bấm lưu và không bao giờ hiển thị lại.
4. Giữ nguyên **Quy tắc cho phép** của mẫu trừ khi muốn thu hẹp thêm (xem [mục 8](#8-quy-tắc-cho-phép-và-chặn)).
5. Bấm **Tạo kết nối**. Keynest chạy ngay **Đường dẫn kiểm tra** (một lệnh GET chỉ đọc) bằng token vừa nhập. Sau này có thể bấm **Kiểm tra** ở panel bên phải bất cứ lúc nào.
   - 2xx: token đúng.
   - 401/403: token sai, hết hạn hoặc thiếu quyền.
   - 3xx: base URL sai (Keynest không theo chuyển hướng).

---

## 3. GitLab tự host (Self-Managed)

### 3.1. Chọn loại token

| Loại token | Thuộc về | Khi nào dùng |
| --- | --- | --- |
| **Project access token** (khuyến nghị) | Một bot user của **một** project | Agent chỉ làm việc trên một repo. Quyền giới hạn trong project đó. |
| **Group access token** | Bot user của một group | Agent làm việc trên nhiều repo trong cùng group. |
| **Personal access token** | Tài khoản của bạn | Cần thao tác trên nhiều group, hoặc GitLab không cho tạo token project/group. Agent có mọi quyền của tài khoản bạn. |

Chọn scope:

- `api`: đọc và ghi (tạo issue, merge request, comment, sửa file…).
- `read_api`: chỉ đọc. Dùng khi agent chỉ cần tra cứu.
- `read_repository` / `write_repository`: chỉ cần khi bật **Git qua HTTPS** cho kết nối (agent `git clone`/`fetch`/`pull`, thêm `write_repository` nếu cho phép push). Scope `api` đã bao gồm cả hai.

Với project/group access token, chọn **vai trò** thấp nhất đủ dùng: `Reporter` để đọc, `Developer` để tạo nhánh, merge request, issue. Tránh `Maintainer`/`Owner`.

### 3.2. Tạo token trên GitLab

**Project access token** (cần vai trò Maintainer trở lên trong project):

1. Mở project → **Settings → Access tokens** → **Add new token**.
2. **Token name**: ví dụ `keynest-agent`. **Expiration date**: đặt hạn (GitLab bắt buộc có hạn; mặc định tối đa 365 ngày, tùy cấu hình máy chủ).
3. **Select a role**: `Developer` (hoặc `Reporter` nếu chỉ đọc).
4. **Select scopes**: `api` (hoặc `read_api`).
5. **Create project access token** → sao chép token (`glpat-…`) ngay. GitLab chỉ hiển thị một lần.

**Group access token**: giống trên, ở group → **Settings → Access tokens** (cần vai trò Owner của group).

**Personal access token**: ảnh đại diện → **Edit profile** → **Access tokens** → **Add new token**, đặt tên, hạn dùng, scope `api` hoặc `read_api`.

Kiểm tra nhanh token trước khi đưa vào Keynest (tùy chọn, chạy trên máy có quyền truy cập GitLab):

```bash
curl -s -H "Authorization: Bearer glpat-…" https://gitlab.example.com/api/v4/user
```

Phải trả về JSON thông tin user (với token project/group là bot user `project_…_bot…`).

### 3.3. Tạo kết nối GitLab trong Keynest

1. **Kết nối** → **Thêm kết nối** → dán `https://gitlab.example.com` vào **Base URL** → **Nhận diện**.
   - Keynest nhận ra GitLab, áp mẫu **GitLab Self-Managed REST API** và đổi URL thành `https://gitlab.example.com/api/v4`.
   - GitLab cài dưới đường dẫn con (ví dụ `https://git.example.com/gitlab`) vẫn được nhận ra; URL thành `https://git.example.com/gitlab/api/v4`.
2. GitLab trong mạng nội bộ: đánh dấu **Cho phép địa chỉ nội bộ / riêng**.
3. **Slug**: để `gitlab` (agent sẽ gọi `/p/myproject/http/gitlab/...`). Nếu có nhiều GitLab, đặt slug khác nhau, ví dụ `gitlab-noibo`.
4. **Xác thực**: `Bearer token` → **Bí mật mới…** → tên `GITLAB_TOKEN`, dán `glpat-…`.
5. **Đường dẫn kiểm tra**: `/user` (đã điền sẵn).
6. **Tạo kết nối** → kết quả kiểm tra phải là 2xx.

### 3.4. Trường hợp đặc biệt về mạng

- **GitLab chạy trên cùng máy với Keynest (Docker Desktop):** trong container, `localhost` là chính container. Dùng `http://host.docker.internal:<cổng>` làm Base URL và đánh dấu **Cho phép địa chỉ nội bộ / riêng**.
- **GitLab dùng chứng chỉ do CA nội bộ cấp:** Keynest phải tin CA đó, nếu không sẽ báo lỗi chứng chỉ khi nhận diện hoặc kiểm tra. Thêm vào `docker-compose.override.yml` (cạnh `docker-compose.yml`):

  ```yaml
  services:
    keynest:
      environment:
        NODE_EXTRA_CA_CERTS: /run/certs/internal-ca.crt
      volumes:
        - ./internal-ca.crt:/run/certs/internal-ca.crt:ro
  ```

  Rồi chạy `docker compose up -d` (Keynest khởi động lại; chế độ passphrase thì phải mở khóa lại).

### 3.5. Giới hạn cần biết khi agent dùng GitLab qua Keynest

- **Dùng ID số** cho project và group: `/projects/42/issues`. Dạng `group%2Fproject` bị từ chối vì Keynest chặn dấu `/` đã mã hóa trong đường dẫn. Lấy ID: trang chủ project → menu **⋮** → **Copy project ID**, hoặc gọi `GET /projects?search=<tên>`.
- **Không có GraphQL**: `/api/graphql` nằm ngoài URL `/api/v4` nên không gọi được.
- **Git qua HTTPS mặc định tắt**: bật ở mục **Git** của kết nối thì agent mới `git clone`/`fetch`/`pull` qua Keynest được; push có công tắc riêng. Chỉ các repository khớp danh sách **Repository** mới truy cập được. Xem [Git qua Keynest](#git-qua-keynest).
- **Các thao tác bị chặn sẵn** (dù token có quyền): tạo token (personal, project, group, deploy, impersonation), SSH/GPG/deploy key, runner và trigger token, đọc/sửa biến CI/CD, OAuth application, service account, thêm thành viên/mời/chia sẻ project, tạo hoặc sửa user, đổi email, webhook, integration, push mirror. Lý do: agent không được tự tạo một credential khác để dùng tiếp sau khi bị thu hồi.

Ví dụ agent gọi qua HTTP:

```bash
# Các project mà token được truy cập
curl -H "Authorization: Bearer kn_…" "http://keynest.lan:9443/p/myproject/http/gitlab/projects?membership=true&simple=true"
# Merge request đang mở của project 42
curl -H "Authorization: Bearer kn_…" "http://keynest.lan:9443/p/myproject/http/gitlab/projects/42/merge_requests?state=opened"
```

### 3.6. (Tùy chọn) GitLab MCP server

GitLab 18.6 trở lên có MCP server tích hợp. Dùng mẫu **GitLab MCP server**, URL `https://gitlab.example.com/api/v4/mcp`. Kết nối này đăng nhập bằng OAuth (scope `mcp`): bấm đăng nhập trên Keynest, Keynest tự đăng ký client với GitLab và tự làm mới token. Nếu GitLab không cho tự đăng ký client, tạo OAuth application trên GitLab với redirect URL `<URL quản trị Keynest>/api/oauth/callback` rồi chọn **Dùng OAuth app riêng**. Sau khi lưu, khám phá danh sách tool và chỉ cho phép những tool cần thiết.

---

## 4. GitHub

| Mẫu | URL | Token |
| --- | --- | --- |
| GitHub REST API | `https://api.github.com` | Fine-grained PAT, bí mật `GITHUB_TOKEN` |
| GitHub Enterprise Server REST API | `https://github.example.com/api/v3` | PAT, bí mật `GHE_TOKEN` |

Tạo fine-grained PAT: **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**. Chọn **Resource owner**, chỉ chọn những repo cần dùng, cấp quyền tối thiểu (thường là *Contents*, *Issues*, *Pull requests*: Read and write; *Metadata*: Read).

Bị chặn sẵn: SSH/GPG/deploy key, OAuth authorization, runner, Actions secrets; thêm collaborator, mời thành viên, đổi email, webhook. Enterprise Server chặn thêm `/admin/**`.

Muốn agent `git clone`/`push` qua Keynest: bật **Git qua HTTPS** trong kết nối. PAT cần quyền *Contents* (Read để clone/fetch, Read and write để push). URL git tự suy ra từ URL API (`https://api.github.com` → `https://github.com`; Enterprise Server bỏ `/api/v3`). Xem [Git qua Keynest](#git-qua-keynest).

## 5. Jira

| Bản | Mẫu | URL | Xác thực |
| --- | --- | --- | --- |
| Server / Data Center | Jira Server / Data Center REST API | `https://jira.example.com` (không có `/rest`) | PAT, bí mật `JIRA_PAT` |
| Cloud | Jira Cloud REST API | `https://<site>.atlassian.net` | Email + API token: `JIRA_EMAIL`, `JIRA_API_TOKEN` |

- **PAT (Server/DC, Jira 8.14+):** ảnh đại diện → **Profile** → **Personal Access Tokens** → **Create token**, đặt tên và hạn dùng.
- **API token (Cloud):** https://id.atlassian.com/manage-profile/security/api-tokens → **Create API token**.
- Đường dẫn kiểm tra: `/rest/api/2/myself` (Server) hoặc `/rest/api/3/myself` (Cloud).
- Bị chặn sẵn: `/rest/pat/**`, `/rest/oauth2/**`, `/rest/applinks/**`; ghi vào webhook, user, myself (đổi email/mật khẩu), group.

## 6. Confluence

| Bản | Mẫu | URL | Xác thực |
| --- | --- | --- | --- |
| Server / Data Center | Confluence Server / Data Center REST API | `https://confluence.example.com` (kèm context path nếu có, không có `/rest`) | PAT, bí mật `CONFLUENCE_PAT` |
| Cloud | Confluence Cloud REST API | `https://<site>.atlassian.net/wiki` | Email + API token: `CONFLUENCE_EMAIL`, `CONFLUENCE_API_TOKEN` |

- **PAT (Server/DC, Confluence 7.9+):** ảnh đại diện → **Settings** → **Personal Access Tokens** → **Create token**.
- Đường dẫn kiểm tra: `/rest/api/user/current`.
- Bị chặn sẵn: PAT, OAuth2, applinks; ghi vào webhook, `/rest/api/admin/**`, `/rest/api/group/**`.

## 7. Plane

- Mẫu **Plane REST API**. URL: `https://api.plane.so` (Cloud) hoặc URL Plane tự host, **không** có `/api`.
- Token: Plane → **Profile settings → Personal access tokens** → tạo token, lưu vào bí mật `PLANE_API_KEY`. Keynest gửi token trong header `X-API-Key`.
- Quy tắc: chỉ mở public API `/api/v1/**`. Đường dẫn kiểm tra `/api/v1/users/me/`.

---

## 8. Quy tắc cho phép và chặn

Ô **Quy tắc cho phép**: mỗi dòng một quy tắc `METHOD /đường-dẫn`.

- `*` ở vị trí method nghĩa là mọi method; nhiều method cách nhau bằng dấu phẩy: `GET,POST /projects/**`.
- Trong đường dẫn, `*` khớp một đoạn, `**` khớp mọi cấp.
- Dòng bắt đầu bằng `!` là **quy tắc chặn**, luôn thắng quy tắc cho phép, bất kể thứ tự.
- Không khớp quy tắc cho phép nào là bị chặn. Để trống là chặn tất cả.
- Đường dẫn tính từ Base URL của kết nối (với GitLab là sau `/api/v4`).

Ví dụ thu hẹp GitLab để agent chỉ đọc và chỉ được ghi vào issue, merge request:

```
GET /**
POST,PUT /projects/*/issues/**
POST,PUT /projects/*/merge_requests/**
!* /projects/*/variables/**
```

Cách đơn giản và chắc chắn hơn để giới hạn quyền là dùng token có scope/vai trò hẹp ngay từ GitLab (mục 3.1). Quy tắc của Keynest là lớp chặn thứ hai.

**Kết nối tạo từ trước khi có quy tắc chặn** (chỉ có `* /**`): mở kết nối → **Sửa** → bấm **Lấy quy tắc** (Keynest nhận diện lại dịch vụ và bổ sung quy tắc của mẫu, giữ nguyên quy tắc đang có) → xem lại → **Lưu**.

## 9. Header được chuyển tiếp

Keynest chỉ chuyển tiếp các header thông dụng mà agent gửi lên (`Accept`, `Content-Type`, `If-Match`, `Range`, `User-Agent`, `X-GitHub-Api-Version`, `X-Atlassian-Token`…). Header khác bị bỏ.

Nếu agent cần một header riêng mà dịch vụ yêu cầu, thêm tên header vào ô **Header được chuyển tiếp** của kết nối (cách nhau bằng dấu phẩy). Các header xác thực, cookie, `Host`, `X-Forwarded-*` và header đổi method/đường dẫn (`X-HTTP-Method-Override`, `X-Original-URL`…) không bao giờ được chuyển tiếp, kể cả khi thêm vào.

---

## 10. Cấp token cho agent

1. Vào dự án → **Token agent** → **Cấp token**.
2. Điền:
   - **Tên**: ai/máy nào dùng, ví dụ `claude-code-an`.
   - **Kết nối**: chỉ chọn những kết nối agent cần.
   - **Hết hạn**: nên đặt hạn.
   - **IP được phép** (tùy chọn): IP hoặc dải CIDR của máy agent.
   - **Giới hạn tần suất**: số request mỗi phút.
3. **Tạo token** → sao chép `kn_…` ngay. Token dạng rõ chỉ hiện một lần.

Sửa tên, kết nối, IP, giới hạn tần suất hoặc hạn dùng sau này không làm đổi token. **Thu hồi** có hiệu lực ngay.

### Cấu hình Claude Code (MCP)

```bash
claude mcp add --scope user --transport http keynest-myproject \
  http://keynest.lan:9443/p/myproject/mcp \
  --header "Authorization: Bearer kn_…"
```

`--scope user` thêm server cho mọi thư mục của bạn. Bỏ cờ này thì Claude Code dùng scope `local`, chỉ có hiệu lực trong thư mục đang đứng khi chạy lệnh. Không dùng `--scope project`, vì token sẽ bị ghi vào `.mcp.json` trong repo.

Tên server (`keynest-myproject` ở trên) phải là duy nhất trong Claude Code. Token chỉ cấp cho một vài kết nối sẽ được gợi ý tên kèm slug kết nối, ví dụ `keynest-myproject-jira`; hộp thoại cấp token cho phép sửa tên này. Nếu đã có server trùng tên, hoặc muốn ngắt kết nối agent, xóa trước rồi thêm lại:

```bash
claude mcp remove --scope user keynest-myproject
```

Endpoint MCP của dự án gộp:

- Tool của các kết nối MCP (tên dạng `<slug>__<tool>`).
- `keynest__list_apis`: liệt kê các kết nối HTTP agent được dùng.
- `keynest__http_request`: gọi một kết nối HTTP (ví dụ GitLab) qua MCP.

### Gọi HTTP trực tiếp (script, CI)

```
http://keynest.lan:9443/p/<dự án>/http/<slug kết nối>/<đường dẫn API>
```

```bash
curl -H "Authorization: Bearer kn_…" http://keynest.lan:9443/p/myproject/http/gitlab/user
```

### Git qua Keynest

Agent clone, fetch, pull và (nếu được phép) push bằng token `kn_…`; Keynest gửi credential của kết nối tới máy chủ git dạng HTTP Basic. Máy agent không giữ token GitLab/GitHub nào.

1. Trong kết nối (GitLab, GitHub…), mục **Git**:
   - **Cho phép clone, fetch, pull**; thêm **Cho phép cả push** nếu agent cần đẩy code.
   - **Repository**: mỗi dòng một mẫu đường dẫn trên máy chủ git: `group/repo`, `group/*` (một cấp), `group/**` (mọi cấp), `**` (mọi repo credential truy cập được).
   - **URL máy chủ git**: để trống thì lấy từ URL API (bỏ `/api/v4`, `/api/v3`; `api.github.com` → `github.com`). Chỉ điền khi git nằm ở địa chỉ khác.
   - **Username git** gửi kèm token: mặc định `oauth2` (GitLab dùng tên này; GitHub nhận tên bất kỳ).
2. Token agent phải được cấp kết nối đó.
3. Trên máy agent (hộp thoại cấp token có sẵn đoạn này ở tab **git**):

   ```bash
   git config --global http.http://keynest.lan:9443/p/myproject/.extraHeader "Authorization: Bearer kn_…"
   git clone http://keynest.lan:9443/p/myproject/git/gitlab/nhom/du-an.git
   # hoặc đổi remote của bản clone có sẵn:
   git remote set-url origin http://keynest.lan:9443/p/myproject/git/gitlab/nhom/du-an.git
   ```

   Header chỉ áp dụng cho URL dưới `/p/myproject/`, không bị gửi tới máy chủ git khác. Công cụ hỏi mật khẩu thì dùng token `kn_…` làm mật khẩu (tên đăng nhập bất kỳ).

Lưu ý:

- Chỉ hỗ trợ giao thức smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`). Không có SSH, không có Git LFS.
- Mỗi lần fetch/push được ghi nhật ký `proxy.git`, kèm dung lượng và các ref được push.
- Máy chủ git trả 401 (credential của kết nối sai hoặc hết hạn) thì agent nhận 502, để git không xóa token Keynest đã lưu. Cập nhật bí mật của kết nối rồi thử lại.

### Agent ở máy khác

Mặc định `docker-compose.yml` chỉ mở cổng 9443 cho chính máy chạy Keynest (`127.0.0.1:9443`). Để agent ở máy khác dùng được, đặt reverse proxy có HTTPS phía trước (xem [DEPLOY.md](DEPLOY.md)), hoặc đổi thành `"9443:9443"` (khi đó với Docker Desktop, **IP được phép** của token chỉ thấy IP gateway của Docker).

---

## 11. Vận hành

- **Xoay vòng token dịch vụ** (ví dụ token GitLab sắp hết hạn): tạo token mới trên GitLab → Keynest → **Bí mật** → chọn `GITLAB_TOKEN` → cập nhật giá trị mới → bấm **Kiểm tra** ở kết nối → thu hồi token cũ trên GitLab. Agent không phải đổi gì.
- **Agent rời dự án hoặc lộ token `kn_…`:** thu hồi token agent đó. Token dịch vụ không bị lộ nên không cần đổi.
- **Theo dõi:** **Hoạt động dự án** và **Nhật ký hoạt động** ghi mọi request của agent (cho phép/bị chặn/lỗi) và mọi thay đổi cấu hình.

## 12. Xử lý sự cố

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
| --- | --- | --- |
| Nhận diện báo "nằm trong mạng nội bộ" | Máy chủ có IP riêng | Đánh dấu **Cho phép địa chỉ nội bộ / riêng**, nhận diện lại |
| Nhận diện hoặc kiểm tra báo chuyển hướng (3xx) | Sai http/https, sai tên miền, thiếu context path, hoặc bị chuyển tới trang đăng nhập SSO | Sửa Base URL cho đúng địa chỉ API |
| Lỗi chứng chỉ | CA nội bộ | Cấu hình `NODE_EXTRA_CA_CERTS` (mục 3.4) |
| Kiểm tra trả về 401/403 | Token sai, hết hạn, thiếu scope (`api`/`read_api`) hoặc vai trò quá thấp | Tạo lại token, cập nhật bí mật |
| Agent nhận 403 `policy_denied` | Request không khớp quy tắc cho phép hoặc trúng quy tắc chặn | Xem **Hoạt động dự án**; nếu hợp lệ thì thêm quy tắc |
| Agent nhận 401 `unauthorized` | Token `kn_…` sai, hết hạn, đã thu hồi, không thuộc dự án này, hoặc IP không nằm trong danh sách | Kiểm tra token agent và URL `/p/<dự án>/…` |
| Agent nhận 404 "No HTTP connection" | Sai slug kết nối, kết nối đang tắt, hoặc token không được cấp kết nối này | Sửa slug hoặc thêm kết nối vào token |
| Agent nhận 400 khi gọi `group%2Fproject` | Keynest chặn `/` đã mã hóa trong đường dẫn | Dùng ID số của project |
| Agent nhận 429 | Vượt giới hạn tần suất của token, hoặc quá nhiều lần xác thực sai từ một IP | Tăng **Giới hạn tần suất** hoặc sửa token |
| Agent nhận 503 `sealed` sau khi Keynest khởi động lại | Kho đang khóa (chế độ passphrase) | Mở giao diện quản trị và mở khóa |
