# Mô hình bảo mật của Keynest

## Đối tượng cần bảo vệ

Giá trị secret (token, password, client secret…) mà admin nhập vào. Mục tiêu: **agent dùng được quyền mà secret đó mang lại, nhưng không bao giờ biết giá trị của nó.**

## Ai được tin

| Chủ thể | Mức tin cậy |
|---|---|
| Admin (đăng nhập UI) | Tin cậy. Admin có thể cấu hình connection trỏ tới bất kỳ đâu, nên giữ quyền admin cho ít người và bật 2FA. |
| Agent (cầm token `kn_`) | **Không tin.** Agent có thể bị prompt injection, nên mọi dữ liệu agent gửi lên đều được coi là có thể đến từ kẻ tấn công. |
| Upstream (API/MCP thật) | Tin một phần. Có thể vô tình phản hồi lại secret (endpoint echo, thông báo lỗi). |
| Máy chủ chạy Docker | Tin cậy. Ai có root trên host thì đọc được bộ nhớ tiến trình. |

## Các lớp phòng vệ

1. **Đích đến cố định.** Host và base path của connection do admin đặt. Agent chỉ thêm path phía sau, và path này bị kiểm tra trước khi ghép:
   - Từ chối `..`, `.`, `//`, `\`, `%2e`, `%2f`, `%5c`, `%00`, ký tự điều khiển.
   - Từ chối `;` và `%3b`: Tomcat/Jetty (Jira, Confluence…) bỏ phần `;tham-số` của từng đoạn rồi mới xử lý `..`, nên `/được-phép/..;/admin` sẽ tới `/admin`.
   - Sau khi ghép, URL được kiểm tra lại để chắc chắn không thoát khỏi base URL.
2. **Không chèn template từ dữ liệu của agent.** `{{secret.NAME}}` chỉ được xử lý trong cấu hình do admin lưu. Agent gửi `{{secret.X}}` thì Keynest chuyển đi nguyên chữ, không thay giá trị.
3. **Policy mặc định chặn tất cả.**
   - HTTP: quy tắc `METHOD /path`; `*` khớp một đoạn, `**` khớp nhiều đoạn. Không có quy tắc nào thì chặn tất cả.
   - Quy tắc chặn (`!METHOD /path`) luôn thắng quy tắc cho phép, bất kể thứ tự.
   - MCP: allowlist theo tên tool.
   - Cách viết path kiểu mã hóa khác (encoded) không khớp quy tắc nào nên bị chặn.
   - Template HTTP có sẵn mở toàn bộ API (quyền thực tế do credential quyết định) nhưng kèm quy tắc chặn cho các endpoint giúp agent thoát khỏi Keynest: tạo token, API key, SSH/deploy key, OAuth client, runner token, đọc CI/CD variables; thêm người hoặc đổi email/mật khẩu; tạo webhook, integration (GitLab) hay push mirror. GitLab GraphQL nằm ngoài URL connection (`/api/v4`) nên không gọi được, vì không lọc được mutation theo đường dẫn. Nếu không chặn, agent có thể tự lấy một credential tương đương, vẫn dùng được sau khi token `kn_` bị thu hồi (lỗi "confused deputy").
4. **Header.**
   - Header của agent chỉ được chuyển tiếp nếu nằm trong danh sách cho phép (`Accept`, `Content-Type`, `If-Match`…, cộng các tên admin thêm vào connection). Mọi header khác bị bỏ, để header như `X-HTTP-Method-Override` hay `X-Original-URL` không đổi được method hoặc đường dẫn mà policy đã kiểm tra.
   - `Authorization`, `Cookie`, `Host`, `Proxy-*`, `X-Forwarded-*`, header hop-by-hop và header đổi method/đường dẫn không bao giờ được chuyển tiếp, kể cả khi admin thêm vào.
   - Header xác thực do Keynest đặt luôn ghi đè lên header trùng tên.
5. **Lọc response.**
   - Bỏ `Set-Cookie` và `WWW-Authenticate`. Giải nén gzip/deflate/br trước khi lọc.
   - Thay mọi dạng của secret (gốc, base64, base64url, URL-encoded, JSON-escaped) bằng `[REDACTED by Keynest]`. Áp dụng cho cả body, header, kết quả tool MCP và thông báo lỗi.
   - Không lọc các giá trị ngắn hơn 6 ký tự.
6. **Mạng ra ngoài (SSRF).**
   - Kiểm tra IP **sau khi phân giải DNS**, ngay lúc mở kết nối, nên chống được DNS rebinding.
   - Dải nội bộ (10/8, 172.16/12, 192.168/16, loopback, ULA…) bị chặn trừ khi connection bật `allowPrivateNetwork`.
   - Link-local và metadata cloud (169.254.0.0/16, fe80::/10, fd00:ec2::/32) **luôn** bị chặn.
   - Không theo redirect.
7. **Token agent.**
   - 256 bit ngẫu nhiên, tiền tố `kn_` để công cụ quét secret nhận diện được. Chỉ lưu SHA-256.
   - Có phạm vi theo connection, hạn dùng, IP allowlist và rate limit riêng. Thu hồi có hiệu lực ngay.
   - Mọi lỗi xác thực trả cùng một thông báo, nên không dò được project nào tồn tại.

## Lưu trữ

- **Mã hóa phong bì:**
  - KEK (master key) bọc DEK của từng project.
  - DEK mã hóa từng phiên bản secret bằng AES-256-GCM.
  - AAD gắn ciphertext với `project/secret/phiên bản`, nên chép ciphertext sang hàng khác thì giải mã thất bại.
- **Nguồn KEK:**
  - File: Docker secret, tự mở khóa khi khởi động.
  - Passphrase: suy ra bằng scrypt N=2^17, không bao giờ ghi xuống đĩa; phải mở khóa thủ công sau mỗi lần restart.
- SQLite bật `secure_delete`. File DB có quyền `600`, thư mục dữ liệu có quyền `700`.
- Token OAuth (access, refresh) và client secret do Keynest tự đăng ký được mã hóa bằng DEK của project, AAD `keynest:oauth:{project}:{connection}`. Bảng chỉ để lộ metadata: trạng thái, hạn, scope.
- Secret TOTP của admin được mã hóa bằng KEK. Mật khẩu admin băm scrypt (N=2^15, r=8, p=3).

## Giao diện quản trị

- **Setup token** dùng một lần, chỉ in ra log container, để chặn trường hợp người khác chiếm instance trước khi admin kịp cài đặt.
- **Phiên đăng nhập:**
  - Cookie ngẫu nhiên, DB chỉ lưu hash. `HttpOnly`, `SameSite=Strict`, `Secure` khi chạy HTTPS.
  - Hết hạn tuyệt đối sau 12 giờ, hết hạn khi không hoạt động sau 2 giờ.
- **Chống CSRF:** request ghi phải có header `X-CSRF-Token` khớp với phiên, và header `Origin` (nếu có) phải trùng host.
- **Chống dò mật khẩu:** khóa tài khoản 15 phút sau 5 lần sai, và giới hạn số lần thử theo IP và theo username.
- **Header bảo mật:** CSP `script-src 'self'`, `frame-ancestors 'none'`, `nosniff`, `no-referrer`.
- **Phân quyền:**
  - Vai trò Owner / Admin / Viewer, có thể giới hạn theo dự án.
  - Kiểm tra tập trung trong guard của phiên, khớp theo mẫu route, nên route mới không bị bỏ sót.
  - Dự án ngoài phạm vi trả 404 để không dò được id. Đổi quyền có hiệu lực ngay ở request kế tiếp.
  - Luôn còn ít nhất một owner.
  - Xóa dự án: chỉ owner, hoặc admin đã tạo ra dự án đó (cột `projects.created_by`). Dự án tạo trước khi có cột này lấy người tạo từ bản ghi `project.create` còn trong nhật ký. Không tìm được thì chỉ owner xóa được.
- **Khóa chủ:**
  - Đổi passphrase hoặc rekey chỉ bọc lại khóa dự án, trong một giao dịch.
  - Nếu khóa bị đổi từ bên ngoài khi server đang chạy, server tự khóa kho thay vì ghi dữ liệu bằng khóa cũ.

## OAuth đăng nhập cho connection

- **Bắt đầu:** chỉ admin có quyền ghi trên project. Hộp xác nhận hiện tên máy chủ đăng nhập trước khi chuyển trình duyệt đi.
- **Callback không có cookie phiên** (`SameSite=Strict`, điều hướng từ site khác). Nó được ràng buộc bằng:
  - `state` 256 bit, dùng một lần, hết hạn sau 10 phút, lưu trong bộ nhớ (xóa khi kho bị khóa).
  - PKCE S256: `code_verifier` không rời khỏi server.
  - Kiểm tra `iss` (RFC 9207) khi nhà cung cấp hỗ trợ, chống tấn công mix-up.
- **Khám phá endpoint:**
  - Metadata của resource phải cùng origin với máy chủ được cấu hình.
  - Mọi endpoint phải dùng HTTPS, trừ khi connection bật "Allow private network".
  - Mọi request đi qua network guard chống SSRF.
- **Ràng buộc token:** token gắn với origin của connection lúc đăng nhập. Đổi URL connection sang máy chủ khác thì Keynest không gửi token đi nữa và đòi đăng nhập lại.
- **Làm mới:** mỗi connection chỉ một lượt làm mới tại một thời điểm, có hỗ trợ refresh token xoay vòng. Nếu bị từ chối (`invalid_grant`), connection chuyển sang "cần đăng nhập lại" và ghi nhật ký.
- **Không lộ token:** token và client secret được đưa vào bộ lọc phản hồi. Lỗi từ token endpoint chỉ trả mã lỗi, không bao giờ trả nội dung.

## Nhật ký (audit)

- Mỗi dòng lưu hash của dòng trước đó. Sửa hoặc xóa một dòng ở giữa sẽ bị `keynest verify-audit` (hoặc nút kiểm tra trên UI) phát hiện.
- Nhật ký chỉ ghi metadata: method, path, status, thời gian xử lý. Không ghi body, header hay giá trị secret.
- `KEYNEST_AUDIT_STDOUT=true` gửi thêm từng dòng (kèm hash) ra stdout để đẩy sang hệ thống log bên ngoài.
- **Thời hạn lưu** (Cài đặt → Nhật ký, chỉ owner): mặc định giữ tất cả. Khi đặt N ngày (7–3650), Keynest xóa các dòng cũ hơn N ngày lúc khởi động, mỗi giờ một lần và ngay khi lưu cài đặt. Chỉ xóa từ đầu chuỗi. Hash của dòng cuối cùng bị xóa được giữ làm điểm neo (`meta.audit_anchor`), nên phần còn lại vẫn kiểm được. Mỗi lần dọn được ghi thành dòng `system.audit_prune` (số dòng đã xóa, id và hash điểm neo). Dòng này nằm trong chuỗi.
- Số liệu trên trang Tổng quan lấy từ bảng tổng hợp (`audit_stats_daily`, `audit_stats_hourly`), được cập nhật cùng transaction với mỗi dòng nhật ký. Hai bảng này là dữ liệu dẫn xuất, **không** nằm trong chuỗi hash. Khi cần đối chiếu thì dựa vào nhật ký gốc, không dựa vào dashboard.

## Rủi ro còn lại (cần biết)

- Keynest chống **lộ** secret, không chống **lạm dụng quyền**. Agent vẫn làm được mọi thứ mà policy cho phép.
- Bộ lọc response nhận ra giá trị gốc và các dạng: URL-encode, form-encode, JSON, hex, chữ hoa/thường, base64/base64url ở mọi vị trí byte. Nó vẫn không chặn được secret khi upstream biến đổi theo cách khác, ví dụ cắt nhỏ, đảo ngược hay băm.
- Xóa các dòng **cuối** của nhật ký thì không phát hiện được bằng chuỗi hash nếu chỉ có bản trong database. Bật `KEYNEST_AUDIT_STDOUT` và lưu log ở máy khác để phát hiện.
- Tương tự, người có quyền ghi vào database có thể xóa các dòng **đầu** rồi sửa điểm neo cho khớp. Bản log đẩy ra ngoài (có các dòng `system.audit_prune`) cho phép đối chiếu: mọi lần xóa hợp lệ đều có dòng `system.audit_prune` tương ứng.
- Node.js không xóa chắc chắn được chuỗi đã giải mã khỏi bộ nhớ. Ai có quyền đọc bộ nhớ tiến trình thì đọc được secret.
- Ở chế độ HTTP thường (không TLS), mạng nội bộ cần được tin cậy. Nên bật TLS hoặc đặt Keynest sau reverse proxy có TLS.
