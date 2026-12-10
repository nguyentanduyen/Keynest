# Triển khai Keynest an toàn

Keynest có hai cổng với mức tin cậy khác nhau:

| Cổng | Dịch vụ | Ai truy cập | Khuyến nghị |
|---|---|---|---|
| 8443 | Web UI + admin API | Người quản trị | Chỉ trong mạng nội bộ / VPN, luôn qua HTTPS |
| 9443 | Agent gateway (HTTP proxy + MCP) | Agent, CI | HTTPS; mở cho đúng các máy chạy agent |

## Cách 1 — Sau Caddy (khuyến nghị)

Caddy tự lấy và gia hạn chứng chỉ (Let's Encrypt / ZeroSSL), Keynest không mở port nào ra ngoài.

```bash
cp deploy/caddy/.env.example deploy/caddy/.env
# sửa KEYNEST_ADMIN_HOST và KEYNEST_AGENT_HOST thành tên miền của bạn (DNS trỏ về máy chủ)
docker compose -f docker-compose.yml -f deploy/caddy/docker-compose.caddy.yml --env-file deploy/caddy/.env up -d
```

- Hai tên miền riêng: `KEYNEST_ADMIN_HOST` cho UI, `KEYNEST_AGENT_HOST` cho agent. Cookie admin không bao giờ gửi tới tên miền agent.
- `deploy/caddy/Caddyfile` chặn UI admin với IP ngoài dải private (`remote_ip private_ranges`). Sửa dòng này nếu bạn truy cập qua VPN có dải khác.
- Gateway dùng `flush_interval -1` để không đệm phản hồi streaming (SSE của MCP).
- Keynest chạy với `KEYNEST_TRUST_PROXY=true`, vì chỉ Caddy kết nối được tới nó trong network `keynest`. **Không bật biến này nếu Keynest còn mở port trực tiếp**, vì client có thể giả `X-Forwarded-For` để lách IP allowlist.
- Không có tên miền công khai (chỉ dùng LAN): bỏ comment `local_certs` trong Caddyfile. Caddy dùng CA nội bộ; cài chứng chỉ gốc của Caddy (`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .`) vào máy quản trị và máy agent.

## Cách 2 — TLS trực tiếp trong Keynest

Khi đã có chứng chỉ (ví dụ do CA nội bộ cấp):

```yaml
services:
  keynest:
    environment:
      KEYNEST_TLS_CERT_FILE: /run/secrets/tls_cert
      KEYNEST_TLS_KEY_FILE: /run/secrets/tls_key
      KEYNEST_PUBLIC_PROXY_URL: "https://keynest.lan:9443"
    secrets: [keynest_master_key, tls_cert, tls_key]
secrets:
  tls_cert: { file: ./tls/fullchain.pem }
  tls_key:  { file: ./tls/privkey.pem }
```

Cả hai cổng 8443 và 9443 sẽ dùng HTTPS. Bạn tự lo việc gia hạn chứng chỉ (khởi động lại container sau khi thay tệp).

## Cách 3 — Nginx / Traefik / reverse proxy khác

Yêu cầu tối thiểu:

- Giữ nguyên header `Host` (Keynest so khớp `Origin` với `Host` để chống CSRF).
- Gửi `X-Forwarded-For` và `X-Forwarded-Proto`; đặt `KEYNEST_TRUST_PROXY=true` **và** không để Keynest nhận kết nối trực tiếp.
- Tắt đệm phản hồi cho gateway (Nginx: `proxy_buffering off;`, `proxy_read_timeout 300s;`).
- Giới hạn kích thước body tương ứng `KEYNEST_MAX_BODY_MB` (Nginx: `client_max_body_size 10m;`).

## OAuth đăng nhập cho connection

Redirect URL là địa chỉ UI quản trị mà trình duyệt đang dùng: `<scheme>://<host>/api/oauth/callback`, lấy từ `Host` và `X-Forwarded-Proto` khi chạy sau proxy tin cậy.

- Truy cập UI qua đúng tên miền cố định (ví dụ `https://keynest-admin.example.com`). Đổi tên miền thì Keynest tự đăng ký lại client.
- Dùng OAuth app riêng thì khai báo đúng redirect URL này ở nhà cung cấp. Nhiều nhà cung cấp chỉ chấp nhận HTTPS hoặc `http://localhost`.
- Máy chủ Keynest phải gọi ra được tới authorization server và token endpoint (HTTPS, cổng 443).

## Nhật ký ra ngoài máy chủ

Đặt `KEYNEST_AUDIT_STDOUT=true` để mỗi dòng nhật ký được ghi thêm ra stdout dạng JSON (`"type":"keynest.audit"`, kèm `prev_hash`/`hash`).
Dùng log driver của Docker (syslog, fluentd, journald…) hoặc Loki/Vector để đẩy về hệ thống khác. Kẻ chiếm được máy chủ Keynest khi đó không xóa được dấu vết đã gửi đi, và chuỗi hash cho phép đối chiếu với bản trong database.

```yaml
services:
  keynest:
    environment:
      KEYNEST_AUDIT_STDOUT: "true"
    logging:
      driver: syslog
      options: { syslog-address: "udp://logs.lan:514", tag: keynest }
```

## Danh sách kiểm tra

- [ ] UI admin chỉ truy cập được từ mạng tin cậy, qua HTTPS.
- [ ] Bật 2FA cho mọi tài khoản owner/admin; tài khoản chỉ xem dùng vai trò **Viewer**.
- [ ] `master.key` có quyền `600`, sao lưu tách riêng khỏi bản sao database.
- [ ] Mỗi agent một token, giới hạn connection, có hạn dùng và IP allowlist nếu được.
- [ ] Connection chỉ mở đúng các đường dẫn cần thiết; MCP chỉ cho phép các tool cần thiết.
- [ ] Không bật "Allow private network" nếu upstream không ở mạng nội bộ.
- [ ] Nhật ký được đẩy ra ngoài (`KEYNEST_AUDIT_STDOUT`) và định kỳ chạy `verify-audit`.
- [ ] Lịch sao lưu (`keynest backup`) và đã thử khôi phục ít nhất một lần.
