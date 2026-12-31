# RustPanel — Panel quản trị VPS & Máy chủ tại nhà (AI-First)

**RustPanel** là bảng điều khiển quản lý VPS Linux và máy chủ tại nhà mã nguồn mở viết hoàn toàn bằng **Rust** — siêu nhẹ (~12 MB RAM), giao diện sáng gọn gàng, tích hợp sẵn **Trợ lý AI 24/7** và **Cloudflare Tunnel**.

Cài 1 lệnh trên Debian/Ubuntu là dùng ngay độc lập, không phụ thuộc dịch vụ bên thứ ba và không thu phí bản quyền.

![Tổng quan máy chủ RustPanel](docs/images/01-overview.png)

## RustPanel giúp bạn giải quyết điều gì?

- **Tiết kiệm tối đa tài nguyên VPS**: Viết bằng Rust nên phần panel chỉ tốn khoảng **12 MB RAM**, chạy mượt ngay cả trên VPS giá rẻ 512 MB – 1 GB RAM để nhường bộ nhớ cho website và cơ sở dữ liệu của bạn.
- **Trải nghiệm quen tay như aaPanel & 1Panel nhưng siêu nhẹ**:
  - **App Store 1-click (kiểu 1Panel)**: cài nhanh **WordPress, n8n, Adminer (Web SQL), Redis, Uptime Kuma, MinIO, Ghost, Open WebUI** với cấu hình an toàn (`127.0.0.1`, tự sinh mật khẩu).
  - **Quản lý Website trọn vẹn (kiểu aaPanel)**: tạo site **Upload/ZIP không cần Git** hoặc từ Git, tích **tạo sẵn Database kèm website**, **SSL tuỳ chỉnh (Cloudflare Origin / Wildcard)** + xem **ngày hết hạn SSL**, **URL Rewrite presets** (WordPress, Laravel, SPA, PHP Clean), điều hướng `www` 301, giới hạn upload Nginx và **Reverse Proxy phụ theo đường dẫn** (`/api/` → cổng nội bộ).
  - **Quản lý Tệp & Database khép kín**: Upload / Giải nén / **Nén `.zip`** / **Sao chép** / Đổi tên / **Tìm kiếm tệp**, chỉnh `.env` 1-click; quản lý **MariaDB / PostgreSQL / MongoDB** có **Xuất & Nhập `.sql` / `.sql.gz`** + mở **Adminer Web SQL** 1-click.
  - **Docker 4 tab (kiểu 1Panel) & Hệ thống**: theo dõi **CPU/RAM từng Container**, sửa/gỡ **Compose Stacks**, Pull/Prune **Images**, quản lý **Volumes/Networks**; xem **Network/Disk I/O**, **Top Processes** (dừng tiến trình an toàn), bật **Swap RAM 1-click**, đổi **Múi giờ Việt Nam** và quản lý **SSH Keys / Port**.
- **Giao diện Pro-Tool kiểu GPUI / Zed / Temps (v1.8.0)**: hỗ trợ **Dark / Light / Auto Mode**, mật độ giao diện gọn sắc nét (Desktop tinh gọn, Mobile chạm `44px`), pill trạng thái có chấm pulse, thanh CPU/RAM/Disk tự đổi màu theo ngưỡng, **Command Palette (`⌘K`)**, **AI Drawer (`⌘J`)**, **Toast thông báo nổi**, thao tác nhanh **`Deploy / Logs / Tệp`** ngay trên từng dòng Website và thanh lọc/copy/wrap cho Logs — vẫn không cần npm build và tuân thủ CSP chặt chẽ.
- **Gia cố vận hành Production (v1.9.0)**:
  - **2FA (TOTP RFC 6238)** thuần Rust (không thêm crate ngoài) kèm **8 mã khôi phục dùng một lần**, hỗ trợ mọi ứng dụng Authenticator cho cả Super Admin lẫn tài khoản phụ và nút **Gỡ 2FA** cho quản trị viên.
  - **Nhật ký hoạt động (Audit Log)** giới hạn 500 bản ghi (`user-audit.json`, tự che thông tin nhạy cảm) ghi lại đăng nhập, 2FA, đổi mật khẩu, phân quyền, deploy, rollback, sửa tệp và thao tác DB.
  - **Build Log Viewer & Rollback 1-click**: xem log biên dịch/triển khai đã lọc bí mật theo từng lượt deploy, giữ tự động **3 bản phát hành gần nhất** trong `.rustpanel-releases/` để rollback không rebuild.
  - **Rate-Limit & Debounced Disk Flush**: giới hạn tần suất cho `/panel/ingest/*` (120 req/phút/IP+site, 600 req/phút/site) và `/panel/hooks/deploy/*` (20 req/phút/IP+site), gom ghi `observability.json` mỗi 10 giây tránh bão IOPS.
- **Phân quyền đa tài khoản theo Domain & Database (v1.7.0)**: tạo tài khoản kỹ thuật viên (`Operator`) hoặc chỉ xem (`Viewer`) với mật khẩu PBKDF2 riêng (`users.json`), chỉ thấy và thao tác đúng Website/Domain và Database được gán (dump/import SQL, deploy, sửa tệp, `.env`, logs, analytics/errors); khoá chặt `403` mọi cấu hình cấp VPS và tự thu hồi phiên ngay khi đổi quyền hoặc khoá tài khoản.
- **Git Push-to-Deploy & PaaS không gián đoạn (v1.6.0)**:
  - **Webhook Push-to-Deploy & Auto-Poll**: hỗ trợ **GitHub, GitLab, Gitea/Forgejo & Generic Bearer/HMAC**, tự xếp hàng khi push liên tiếp (coalescing queue), **Git Auto-Poll** (1–30 phút) cho VPS/homelab sau NAT, lịch sử triển khai chi tiết kèm nút **Xem log** và **Hỏi AI sửa lỗi**.
  - **Private Git Repo bằng SSH Deploy Key (Ed25519 riêng từng site)**: tạo & xoay khoá ngay trên UI, chỉ trả về public key và fingerprint.
  - **Node.js build pipeline**: hỗ trợ chọn trình quản lý gói (`npm`, `pnpm`, `yarn`, `bun`) và script build (Next.js, Vite, NestJS).
- **Giám sát Uptime, Web Analytics & Error Tracking siêu nhẹ**:
  - **Uptime Monitor 24/7**: tự kiểm tra loopback mỗi 60 giây, tính % Uptime, độ trễ TB, 30 thanh lịch sử và cảnh báo Telegram/Webhook khi DOWN/phục hồi.
  - **Analytics riêng tư & Error Tracking kiểu Sentry**: nhúng 1 thẻ `<script>` (~2 KB) từ `/panel/ingest/sdk.js` — đếm khách duy nhất bằng hash xoay theo giờ trong RAM (không lưu IP gốc), nhận payload kiểu Sentry, tự ẩn bí mật và gộp lỗi theo fingerprint.
- **Đưa máy tính / Mini PC ở nhà ra Internet dễ dàng**: Tích hợp sẵn **Cloudflare Tunnel** (Quick Tunnel không cần tài khoản hoặc Named Tunnel gắn tên miền riêng) — chạy web tại nhà sau NAT/CGNAT mà **không cần IP tĩnh, không cần mở port router**.
- **AI Watchdog 24/7 canh máy hộ bạn — 0 đồng token lúc rảnh**: Lớp canh gác bằng Rust tự theo dõi tải hệ thống, log tấn công, lộ tệp `.env` / API key trong thư mục public và tình trạng website. Khi máy bình yên tốn **0 token AI**; khi có sự cố mới đánh thức AI (Claude, GPT, Gemini hoặc Ollama miễn phí), tự chặn IP tấn công, tự khởi động lại site bị treo và báo ngay qua **Telegram / Webhook**.
- **Kết nối thẳng với Claude Code, Cursor, Codex qua MCP (45 công cụ) & Agent Skill chính chủ**: Cho AI triển khai không gián đoạn (`deploy_site`), xem lịch sử deploy/lỗi/analytics/uptime, đọc log sửa lỗi và tạo SSH Deploy Key mà **không cần giao quyền SSH shell tự do**; đi kèm skill tại [skills/rustpanel/SKILL.md](skills/rustpanel/SKILL.md). Mọi thao tác ghi đều được lưu vào **AI Audit Log** và có trần giới hạn token theo tháng.
- **Sao lưu mã hoá lên Google Drive, OneDrive & S3/R2 ngay trên Web**: Tích hợp sẵn `rustic` + `rclone` cài 1-click, thêm kho **Google Drive**, **Microsoft OneDrive**, **Cloudflare R2 / S3** trực tiếp trên giao diện Panel, đặt lịch hằng ngày, cảnh báo ngay trên Tổng quan nếu có site chưa sao lưu và khôi phục trọn website sang VPS mới.

## Giao diện thực tế

### Trợ lý AI-First 24/7, Watchdog tự gác máy & MCP Server
Hỗ trợ nhiều mô hình AI cùng lúc (Claude, GPT/Ollama, Gemini), tự chuyển dự phòng khi lỗi, đề xuất kế hoạch duyệt 1-click và đặt hạn mức token chống phát sinh chi phí.

![Trợ lý AI và Watchdog 24/7 trên RustPanel](docs/images/02-ai-watchdog.png)

### Cloudflare Tunnel cho máy chủ tại nhà & VPS nội bộ
Cài `cloudflared`, bật Quick Tunnel dùng thử ngay hoặc dán Token gắn tên miền riêng chỉ bằng vài cú click, tự động mở quyền truy cập HTTPS cho `/panel`.

![Cloudflare Tunnel trên RustPanel](docs/images/03-cloudflare-tunnel.png)

### Bảo mật, Tường lửa & Quét lỗ hổng tức thời
Theo dõi UFW, Fail2ban, WAF ModSecurity, kiểm tra cổng DB có bị lộ ra ngoài hay không, phát hiện IP dò `.env` / lộ khóa API và chặn ngay bằng 1 click.

![Bảo mật và phân tích tấn công trên RustPanel](docs/images/04-security-triage.png)

### Sao lưu mã hoá lên Google Drive, OneDrive & S3 / R2
Cài `rustic` & `rclone` 1-click, kết nối Google Drive, Microsoft OneDrive hoặc Cloudflare R2 ngay trên giao diện Web; dữ liệu luôn được mã hoá đầu cuối trước khi đẩy lên cloud.

![Sao lưu mã hoá Google Drive, OneDrive và S3 trên RustPanel](docs/images/05-backup-cloud.png)

## Cài đặt nhanh trong 1 dòng lệnh (Quick Mode `sslip.io` HTTPS)

Yêu cầu: VPS hoặc máy tính chạy **Debian / Ubuntu** (`x86_64` hoặc `aarch64`) và quyền `sudo`.

```sh
curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash
```

Chế độ mặc định tự dò IPv4 công khai và cấu hình HTTPS qua `https://console.<ip-gach-ngang>.sslip.io/panel` (kèm Let's Encrypt nếu DNS/cổng 80 sẵn sàng). Hoặc cài theo IP thủ công từ repo:

```sh
git clone --depth 1 --branch v1.9.0 https://github.com/nguyenduchoai/rustpanel.git
cd rustpanel
sudo ./scripts/install-local.sh --ip <IP-MAY-CHU> --user admin
```

- Nhập mật khẩu đăng nhập Panel khi được hỏi (hoặc bấm `Enter` để hệ thống tự sinh mật khẩu mạnh 20 ký tự).
- Cài xong, màn hình sẽ hiện **khung thông tin đăng nhập** gồm đường dẫn `https://<IP-MAY-CHU>/panel`, tài khoản và lệnh kết nối MCP.

Một vài lệnh quản trị hay dùng trên máy chủ:

```sh
systemctl is-active rustpanel-local mpn-root nginx   # Kiểm tra dịch vụ đang chạy
sudo rustpanel-password admin                        # Đổi lại mật khẩu đăng nhập Panel
sudo journalctl -u rustpanel-local -n 50 --no-pager  # Xem nhật ký hoạt động
```

## Kết nối AI bên ngoài qua MCP (tùy chọn)

Nếu bạn dùng **Claude Code**, **Cursor** hoặc **Codex**, chỉ cần thêm 1 dòng để trợ lý có thể đọc log, kiểm tra sức khỏe VPS và hỗ trợ sửa lỗi an toàn:

```sh
claude mcp add rustpanel -- ssh root@<IP-MAY-CHU> rustpanel-mcp
```

## Nâng cấp từ bản cũ

RustPanel nâng cấp **tại chỗ** và giữ nguyên toàn bộ tài khoản, website, cơ sở dữ liệu cùng cấu hình (không cần tạo thư mục mới):

1. **Cách 1 (khuyên dùng — 1 click trên Web)**: Vào **Hệ thống → Kiểm tra & Cập nhật RustPanel**.
2. **Cách 2 (1 lệnh CLI tại chỗ)**:

```sh
curl -fsSL https://raw.githubusercontent.com/nguyenduchoai/rustpanel/main/scripts/install.sh | sudo bash
```

## Tài liệu hướng dẫn thêm

- [Chạy RustPanel trên máy Local / Mini PC tại nhà với Cloudflare Tunnel](docs/may-chu-tai-nha-cloudflare-tunnel.md)
- [Chuyển website từ aaPanel hoặc CyberPanel sang RustPanel](docs/nhap-tu-panel-cu.md)
- [Sao lưu mã hóa & khôi phục website sang VPS mới](docs/sao-luu-website.md)
- [Số liệu đo RAM, chịu tải, kiến trúc an toàn & tự biên dịch](docs/hieu-nang-va-kien-truc.md)
- [Tải bản phát hành & mã kiểm tra SHA-256](https://github.com/nguyenduchoai/rustpanel/releases)

## Giấy phép

Phát hành theo giấy phép mã nguồn mở **GNU General Public License v3 (`GPL-3.0-only`)** — xem chi tiết tại [LICENSE](LICENSE).
