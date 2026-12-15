# Hiệu năng, số đo RAM & kiến trúc triển khai RustPanel

Tài liệu này lưu các bài đo RAM, khả năng chịu tải, triển khai không gián đoạn và hướng dẫn tự biên dịch từ mã nguồn của RustPanel.

## Cấu hình VPS và mức dùng RAM thực tế

- Cấu hình tối thiểu đã thử nghiệm: **1 vCPU, 512 MiB RAM**, Debian 12 ARM64 (tắt swap) — cài được bản phát hành, đăng nhập HTTPS và chạy website reverse proxy qua Nginx.
- **1 vCPU, 1 GiB RAM**: đủ cho website vừa/nhỏ hoặc ứng dụng Go + PostgreSQL 16.
- **2 GiB RAM**: thoải mái hơn khi chạy nhiều cơ sở dữ liệu, ClamAV hoặc biên dịch ứng dụng ngay trên VPS.
- Ở trạng thái nhàn rỗi (v1.2.0 trên Debian 12 ARM64), hai tiến trình lõi `rustpanel-local` và `mpn-agent` dùng khoảng **12 MiB RSS** (~5 MiB PSS). Trình cài tự động bỏ qua ClamAV khi máy có dưới 1.900 MiB RAM.

## Bài đo Docker Compose + PostgreSQL trên VPS 1 GiB và 2 GiB

Hai máy ảo Debian 12.15 ARM64 (1 vCPU, tắt swap) chạy ứng dụng quản lý kho Go + PostgreSQL 16.16 (10.000 mặt hàng, `shared_buffers=64MB`, tối đa 8 kết nối). Máy tạo tải ngoài gửi yêu cầu HTTPS (80% đọc, 20% ghi cập nhật tồn kho), lấy mẫu RAM mỗi 100 ms theo `MemTotal - MemAvailable` (đơn vị MiB, ghi **RAM dùng cao nhất / RAM khả dụng thấp nhất**):

| Tình huống | VPS 1 GiB (dùng / còn) | VPS 2 GiB (dùng / còn) |
|---|---:|---:|
| Nhàn rỗi sau khi nạp dữ liệu | 333 / 648 | 367 / 1.619 |
| Panel triển khai lại web, chưa có tải | 351 / 630 | 384 / 1.601 |
| 5 yêu cầu/giây | 359 / 622 | 385 / 1.600 |
| 10 yêu cầu/giây | 364 / 617 | 392 / 1.593 |
| 15 yêu cầu/giây | 367 / 614 | 392 / 1.594 |
| Panel triển khai lại web trong lúc nhận 10 yêu cầu/giây | 374 / 607 | 390 / 1.596 |
| Biên dịch Go trên VPS trong lúc nhận 10 yêu cầu/giây | 586 / 394 | 627 / 1.359 |

- Ở mức 15 yêu cầu/giây: **900/900** yêu cầu thành công trong 60 giây, độ trễ p95 là **23,8 ms** (VPS 1 GiB) và **23,6 ms** (VPS 2 GiB), 0 lần OOM.

## Triển khai không gián đoạn (Zero-Downtime Rollout)

Khi triển khai lại ứng dụng Docker Compose hoặc ứng dụng Git chạy systemd sau Nginx do RustPanel tạo:

- Bản cũ tiếp tục phục vụ trong lúc bản mới khởi động trên cổng loopback riêng.
- Agent kiểm tra endpoint sức khỏe (mặc định `/` hoặc đường dẫn khai báo trong tệp `.rustpanel-health`, chấp nhận HTTP 2xx/3xx; chờ tối đa `MPN_WEB_READY_TIMEOUT_SECS`, mặc định 45 giây).
- Chỉ chuyển Nginx sang bản mới khi bản mới sẵn sàng. Nếu bản mới trả lỗi (ví dụ 503), Panel từ chối lần deploy và giữ nguyên bản cũ cho khách.

| Phép kiểm tra (10 yêu cầu HTTPS/giây) | VPS 1 GiB | VPS 2 GiB |
|---|---:|---:|
| Yêu cầu HTTPS hợp lệ trong 3 lần chuyển thành công | 257/257 | 259/259 |
| Yêu cầu HTTPS hợp lệ khi Panel từ chối bản mới trả 503 | 468/468 | 467/467 |
| Yêu cầu 14 giây ở container cũ hoàn tất sau khi chuyển | 3/3 | 3/3 |
| RAM đỉnh / RAM khả dụng thấp nhất khi deploy (MiB) | 360,1 / 620,8 | 366,4 / 1.619,0 |
| Giao dịch khớp SQL / giao dịch đã xác nhận | 302/302 | 301/301 |

[Tải bộ dữ liệu đối chiếu rollout (rollout-evidence.zip)](https://github.com/nguyenduchoai/rustpanel/releases/download/v0.2.1/rollout-evidence.zip)

## Mô hình an toàn AI-First & Watchdog 24/7

- **Lớp quét Rust 0-token**: Watchdog đọc trực tiếp tải CPU/RAM/Disk, trạng thái site/backup, log Nginx/WAF, cổng đang mở (`ss`) và kiểm tra vệ sinh bảo mật mã nguồn (`.env` sai quyền, `.env`/`.git` trong `public/`, API key cứng trong bundle JS/HTML) mà không tốn bất kỳ token AI nào khi hệ thống ổn định.
- **Phân tầng 3 cấp an toàn**:
  - **Tier-0 (Đọc)**: tự động thu thập ngữ cảnh nhiều bước, luôn ẩn giá trị bí mật trong `.env`.
  - **Tier-1 (Vận hành)**: ở chế độ `Guarded` luôn đề xuất để quản trị viên duyệt 1-click. Ở chế độ `Auto` chỉ tự chạy nhóm phòng thủ/hồi sinh an toàn (chặn IP tấn công, quét mã độc, khởi động lại site lỗi tối đa 2 lần/giờ/site, sao lưu ngay, ghi runbook); mọi thao tác sửa cấu hình/mã nguồn/DB/mở cổng vẫn yêu cầu người duyệt.
  - **Tier-2 (Phá hủy)**: xóa site, xóa DB, xóa tệp, xóa Cron luôn bắt buộc xác nhận tường minh.
- **Khóa bảo vệ hạ tầng**: AI và MCP không được phép mở tường lửa công khai cho các cổng cơ sở dữ liệu/nội bộ (`3306`, `5432`, `27017`, `6379`, `11211`, `2375`, `2376`, `9200`, `9300`, `5672`, `9092`); hỗ trợ đặt hạn mức token AI theo tháng để tránh phát sinh hóa đơn bất ngờ.

## Quản lý nhiều VPS bằng XGO Cloud (tùy chọn)

RustPanel hoạt động hoàn toàn độc lập trên từng VPS. Khi cần gom nhiều VPS về một bảng điều khiển chung, bạn có thể ghép nối thêm XGO Cloud qua [scripts/install-agent.sh](../scripts/install-agent.sh). Ngay cả khi mất kết nối Cloud, Panel cục bộ tại `https://<IP-VPS>/panel` và SSH vẫn hoạt động bình thường.

## Tự biên dịch từ mã nguồn

Trên Debian/Ubuntu, cài `git`, `build-essential` và [Rust stable (rustup)](https://rustup.rs/), sau đó chạy:

```sh
cargo test --workspace --locked
cargo build --release --locked -p mpn-agent -p rustpanel-local
sudo ./scripts/install-local.sh --ip 203.0.113.10 --bin-dir "$PWD/target/release"
```
