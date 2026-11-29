# RustPanel

RustPanel là Agent mã nguồn mở để quản lý VPS Linux từ XGO Cloud. Trên VPS, dịch vụ `mpn-agent` mở kết nối WebSocket ra Cloud qua TLS (`wss://`). Dịch vụ `mpn-root` thực hiện các thao tác cần quyền root qua Unix socket. Người quản trị đăng nhập vào `/panel` trên Cloud của tổ chức để triển khai website, quản lý runtime và theo dõi VPS.

## Cài RustPanel trên VPS

### Chuẩn bị

- Một VPS Linux 64-bit (`x86_64` hoặc `aarch64`) chạy systemd. Trình cài dùng `apt` trên Debian/Ubuntu hoặc `dnf`/`yum` trên các hệ tương thích.
- Tài khoản quản trị XGO Cloud. Cloud cần có bản Agent Linux đúng kiến trúc của VPS và kết nối được tới cổng SSH của máy. VPS cần truy cập được kho gói của hệ điều hành và địa chỉ HTTPS/WSS của Cloud.
- Một VPS mới là lựa chọn đơn giản nhất. Trình cài cấu hình Nginx, cài Docker nếu cần và thiết lập tường lửa cho SSH, HTTP (80) và HTTPS (443). Với máy đang chạy dịch vụ, hãy sao lưu dữ liệu, cấu hình Nginx và quy tắc tường lửa trước khi cài. [Xem toàn bộ script cài](scripts/install-agent.sh)

### Ghép nối qua Panel

1. Mở `/panel` qua HTTPS tại địa chỉ Cloud do tổ chức cung cấp. Đăng nhập và chọn **Thêm VPS Mới (SSH)**.
2. Nhập tên gợi nhớ, IP, cổng SSH thực tế và mật khẩu SSH của `root`. Để xác minh danh tính máy, lấy fingerprint khóa SSH qua console của nhà cung cấp VPS rồi điền phần `SHA256:…` vào ô tùy chọn **Fingerprint host key SSH**.

   ```sh
   ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

3. Chọn **Cài đặt Agent & Ghép nối Tunnel**. Cloud tạo mã đăng ký riêng cho VPS, chạy trình cài qua SSH và cung cấp SHA-256 để VPS đối chiếu tệp Agent tải về. VPS tự lưu cấu hình kết nối trong `/etc/mpn/agent.env`.
4. Đợi VPS hiển thị **Online** trong Panel. Trên VPS, hai dòng `active` từ lệnh sau xác nhận cả hai dịch vụ đã khởi động.

   ```sh
   systemctl is-active mpn-root mpn-agent
   ```

Nếu các dịch vụ đã chạy mà Panel vẫn báo **Offline**, xem nhật ký trên VPS và kiểm tra DNS, chứng chỉ TLS, kết nối đi tới Cloud.

```sh
sudo journalctl -u mpn-root -u mpn-agent -n 60 --no-pager
```

Trên VPS dùng UFW, có thể đối chiếu trạng thái bằng `sudo ufw status`. Một số bản Cloud dùng bộ cài cũ có thể hiển thị tường lửa tắt ngay sau khi ghép nối. Nếu UFW trả về `Status: active` và `systemctl is-active ufw` trả về `inactive`, chạy `sudo systemctl enable --now ufw`. Agent sẽ cập nhật trạng thái trong lần gửi thông tin tiếp theo.

## Biên dịch và kiểm thử từ mã nguồn

Để build trên Debian/Ubuntu, cài `git` và `build-essential` bằng trình quản lý gói, rồi cài Rust stable cho tài khoản dùng để build. Rust chỉ cần thiết khi tự biên dịch. [Cài Rust stable bằng rustup](https://rustup.rs/)

```sh
git clone --depth 1 --branch v0.1.0 https://github.com/nguyenduchoai/rustpanel.git
cd rustpanel
cargo test --workspace --locked
cargo build --release --locked -p mpn-agent
./target/release/mpn-agent --help
```

Tệp thực thi là `target/release/mpn-agent`. Để cấp bản tự biên dịch cho **VPS mới**, đội vận hành build trên Linux đúng kiến trúc và dùng phiên bản thư viện hệ thống tương thích với VPS. Đặt binary vào thư mục phân phối Agent của Cloud (`MPN_AGENT_BIN_DIR`) với tên `mpn-agent-linux-x86_64` hoặc `mpn-agent-linux-aarch64`, rồi ghép nối qua Panel như trên. Khi phân phối binary, cung cấp kèm liên kết đến mã nguồn đúng phiên bản để người nhận tải về và tự build.

## Giấy phép

RustPanel phát hành theo GNU General Public License phiên bản 3 (`GPL-3.0-only`). [Toàn văn giấy phép](LICENSE)
