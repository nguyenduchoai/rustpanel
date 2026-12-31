# Chạy RustPanel trên máy Local / Mini PC tại nhà với Cloudflare Tunnel

Hướng dẫn từng bước để đưa máy tính Linux ở nhà (Mini PC, PC cũ, Raspberry Pi, Proxmox VM…) **không có IP tĩnh, sau NAT/CGNAT** ra Internet bằng **tên miền & nhiều subdomain riêng** hoàn toàn miễn phí — không cần mở port router, tự có HTTPS và ẩn hoàn toàn IP nhà.

## 1. Chuẩn bị & cài đặt RustPanel trên máy Local

Yêu cầu:
- Máy chạy **Debian 12/13** hoặc **Ubuntu 22.04/24.04** (`x86_64` hoặc `aarch64`).
- Tên miền riêng đã trỏ Nameserver về **Cloudflare (gói Free)**.

Cài RustPanel gắn với IP LAN của máy ở nhà (không xin Let's Encrypt trực tiếp vì chưa mở port 80):

```sh
curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash -s -- --ip <IP-LAN-MAY-NHA> --no-letsencrypt
```

*(Ví dụ `--ip 192.168.1.50`. Nếu muốn đặt mật khẩu thủ công ngay lúc cài, thêm `--interactive-pass`.)*

Sau khi cài xong, mở trình duyệt vào `https://<IP-LAN-MAY-NHA>/panel` (chấp nhận cảnh báo chứng chỉ tự ký ở lần đầu trong mạng LAN).

## 2. Tạo Cloudflare Named Tunnel & kết nối vào RustPanel

1. Đăng nhập **Cloudflare Dashboard → Zero Trust → Networks → Tunnels → Create a tunnel**.
2. Chọn loại **Cloudflared**, đặt tên (ví dụ `home-rustpanel`), bấm **Save tunnel**.
3. Ở bước cài connector, chọn **Debian / Ubuntu** và chỉ copy chuỗi **Token** dài (sau `--token `).
4. Trên giao diện RustPanel, vào mục **Cloudflare Tunnel**:
   - Bấm cài đặt `cloudflared` (nếu chưa có).
   - Chọn tab **Named Tunnel**, dán **Token** vào ô Token.
   - Nhập **Tên miền quản trị** (ví dụ `panel.tenmien.com`) — RustPanel sẽ tự thêm vào `tunnel-origins.json` để chấp nhận đúng `Host`/`Origin` mà không hạ lỏng CSRF/CSP.
   - Bấm lưu & khởi chạy (`cloudflared` chạy dưới dạng `systemd` service nên tự kết nối lại mỗi khi máy khởi động).

## 3. Gắn domain & nhiều subdomain (1 Tunnel cho tất cả)

Đầu tiên, trong Cloudflare Dashboard của từng domain → **SSL/TLS → Overview**, đặt chế độ mã hoá là **Full** *(không chọn Flexible để tránh lỗi vòng lặp redirect HTTPS)*.

Sau đó, trong mục **Public Hostnames** của Tunnel trên Cloudflare, thêm các tuyến sau (tất cả đều đẩy về Nginx nội bộ của RustPanel — Nginx sẽ tự đọc `Host` để chia đúng website):

| Subdomain / Domain | Service Type | URL | Cài đặt thêm |
|---|---|---|---|
| `panel.tenmien.com` | `HTTPS` | `127.0.0.1:443` | Bật **No TLS Verify** (Additional application settings → TLS) |
| `tenmien.com` | `HTTP` | `127.0.0.1:80` | — |
| `*.tenmien.com` *(mẹo)* | `HTTP` | `127.0.0.1:80` | Wildcard: tạo subdomain mới trên RustPanel là chạy ngay, khỏi vào Cloudflare thêm lại |

> [!TIP]
> Nếu dùng nhiều domain khác nhau (`web1.com`, `web2.vn`), chỉ cần thêm Public Hostname tương ứng trỏ về `http://127.0.0.1:80` trên **cùng 1 Tunnel** là dùng chung thoải mái.

> [!NOTE]
> Khi tạo website mới trong RustPanel với Cloudflare Tunnel, chọn chế độ SSL nội bộ là **None (HTTP)** hoặc **Self-Signed** (Cloudflare sẽ lo toàn bộ chứng chỉ HTTPS công khai ở phía ngoài). Nếu bạn muốn SSL End-to-End chặt hơn (`Full (Strict)`), cài **Cloudflare Origin Certificate** (15 năm) qua nút **SSL tuỳ chỉnh** trong từng website.

## 4. Bảo vệ trang quản trị `/panel`

Khi đưa `/panel` ra Internet, nên bật ít nhất một (tốt nhất là cả hai) lớp bảo vệ sau:

1. **Bật 2FA (TOTP) ngay trong RustPanel**: vào **Cài đặt → Xác thực 2 lớp (2FA / Authenticator)**, thêm khoá vào Google Authenticator / 1Password / Apple Passwords và cất kỹ **8 mã khôi phục dùng một lần**.
2. **Tuỳ chọn — Cloudflare Access**: trong **Zero Trust → Access → Applications**, thêm ứng dụng Self-hosted cho `panel.tenmien.com` yêu cầu OTP qua email trước khi chạm tới trang đăng nhập RustPanel.
3. **Tuỳ chọn — Dùng Tailscale Serve chỉ riêng cho `/panel` & SSH**:
   Nếu không muốn public `/panel` ra Internet, bỏ hostname `panel.tenmien.com` khỏi Cloudflare Tunnel, cài Tailscale trên máy ở nhà rồi chạy:
   ```sh
   sudo tailscale serve --bg https+insecure://127.0.0.1:443
   ```
   Sau đó thêm `https://<ten-may>.<tailnet>.ts.net` vào `/var/lib/rustpanel-local/tunnel-origins.json` và chạy `sudo systemctl restart rustpanel-local`. Khi đó chỉ thiết bị trong mạng Tailscale của bạn mới mở được `/panel`, còn website cho khách vẫn đi qua Cloudflare Tunnel bình thường.

### So sánh nhanh các cách public máy ở nhà không có IP

| Giải pháp | Không mở port router | Gắn domain & subdomain riêng | Phù hợp nhất cho |
|---|---|---|---|
| **Cloudflare Named Tunnel** (khuyên dùng) | Có | Có (miễn phí, hỗ trợ wildcard) | Website, API, WordPress, Next.js, Webhook Git |
| **Tailscale Serve** | Có | Không (chỉ `*.ts.net`, nội bộ tailnet) | Truy cập `/panel`, SSH, quản trị riêng tư |
| **Tailscale Funnel** | Có | Không (chỉ `*.ts.net`) | Demo nhanh, nhận Webhook khi chưa có domain |
| **VPS rẻ + Tailscale + Nginx** | Có | Có (không giới hạn 100 MB upload) | Upload tệp lớn, stream video, mở cổng TCP/UDP ngoài HTTP |

## 5. Mẹo vận hành ổn định 24/7

- **Git Push-to-Deploy & Web Analytics**: trong mục **Triển khai Git** và **Phân tích & Lỗi**, RustPanel tự hiển thị thêm **Webhook URL / SDK snippet theo domain Cloudflare Tunnel** — copy thẳng sang GitHub/GitLab/Gitea để push code là tự triển khai về máy ở nhà.
- **Tự bật lại sau mất điện**: vào BIOS/UEFI máy ở nhà bật **Restore on AC Power Loss → Power On**. Các dịch vụ `nginx`, `mpn-root`, `rustpanel-local`, `cloudflared` đều chạy qua `systemd` và tự khởi động lại.
- **Giới hạn gói Free Cloudflare**: upload một request tối đa khoảng **100 MB** và không phù hợp để phục vụ traffic video nặng qua proxy.
- **Nâng cấp RustPanel tại chỗ** (giữ nguyên toàn bộ tunnel, website, DB và tài khoản): dùng nút **Hệ thống → Kiểm tra & Cập nhật RustPanel** trên Web hoặc chạy lại:
  ```sh
  curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash
  ```
