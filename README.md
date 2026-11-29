# RustPanel – Panel quản lý VPS Linux

RustPanel là **panel quản lý VPS mã nguồn mở viết bằng Rust**. Bạn cài trên máy chủ của mình, mở `https://<IP-VPS>/panel` rồi đăng nhập bằng tên và mật khẩu cục bộ. Một VPS có thể tự hoạt động độc lập. XGO Cloud là lựa chọn khi cần quản lý nhiều máy từ một nơi.

Từ bảng điều khiển, bạn có thể xem tải CPU, bộ nhớ, dung lượng đĩa, triển khai website từ Git và khởi động, dừng hoặc triển khai lại từng site. Biểu mẫu hỗ trợ website tĩnh, PHP, Node.js, Python, Go và Rust. Với ứng dụng đang chạy qua Docker Compose hoặc systemd, chọn **Reverse proxy** để Nginx chuyển tiếp tên miền tới cổng nội bộ của ứng dụng.

## Cấu hình VPS và RAM

Cấu hình thấp nhất đã thử là **1 vCPU, 512 MiB RAM**, Debian 12 ARM64, với swap tắt. Máy cài được bản phát hành, đăng nhập qua HTTPS và phục vụ được một site reverse proxy qua Nginx.

Để bắt đầu, chọn **1 vCPU, 1 GB RAM** cho website tĩnh hoặc reverse proxy ít truy cập. Nếu chạy thêm một ứng dụng web và PostgreSQL trên cùng VPS, **2 GB RAM** là mức khởi điểm để theo dõi theo tải thực tế. Nếu biên dịch Rust hoặc đóng gói ứng dụng lớn ngay trên VPS, hãy chừa thêm RAM cho bước build.

Trên máy 1 GiB có một site ít tải, hai tiến trình RustPanel (`rustpanel-local` và `mpn-root`) dùng tổng cộng khoảng **5 MiB PSS**. Toàn máy dùng khoảng **237 MiB** tính theo `MemTotal - MemAvailable`, gồm cả hệ điều hành, Nginx, Docker, containerd và Fail2ban. Trình cài mặc định bỏ qua ClamAV khi hệ điều hành nhận dưới 1.900 MiB RAM. Mức RAM khi build hoặc xử lý lưu lượng sẽ thay đổi theo ứng dụng.

## Cài đặt trên VPS và đăng nhập bằng IP

Dùng VPS **Debian hoặc Ubuntu có systemd**, CPU `x86_64` hoặc `aarch64`, có `git` và quyền `sudo`. Trong lúc cài, máy cần truy cập GitHub và kho gói phần mềm. Cho phép truy cập cổng HTTPS 443 tới VPS. Trình cài cũng thiết lập Nginx, Docker và tường lửa cho SSH, HTTP và HTTPS. Với máy đã có website, hãy sao lưu dữ liệu, cấu hình Nginx và các quy tắc tường lửa trước khi cài. [Script cài cục bộ](scripts/install-local.sh)

1. Tải bản phát hành. Thay IP minh họa `203.0.113.10` bằng địa chỉ mà trình duyệt của bạn dùng để tới VPS.

   ```sh
   git clone --depth 1 --branch v0.2.0 https://github.com/nguyenduchoai/rustpanel.git
   cd rustpanel
   sudo ./scripts/install-local.sh --ip 203.0.113.10 --user admin
   ```

2. Nhập mật khẩu Panel khi được hỏi. Mật khẩu này độc lập với tài khoản SSH. Trình cài chọn đúng binary cho CPU, đối chiếu SHA-256 và in URL cùng dấu vân tay SHA-256 của chứng chỉ.
3. Mở `https://203.0.113.10/panel` bằng IP thật và đăng nhập. Mặc định trình cài tạo chứng chỉ tự ký chứa IP. Nếu trình duyệt yêu cầu xác nhận, đối chiếu dấu vân tay với kết quả trên console tin cậy của VPS. Nếu đã có chứng chỉ được trình duyệt tin cậy cho IP, truyền thêm `--cert /đường/dẫn/fullchain.pem --key /đường/dẫn/privkey.pem`. Chạy lại với hai đường dẫn này sau khi gia hạn chứng chỉ riêng.

Các lệnh sau kiểm tra trạng thái dịch vụ, đặt lại tài khoản và xem nhật ký trên VPS.

```sh
systemctl is-active rustpanel-local mpn-root nginx
sudo rustpanel-password admin
sudo journalctl -u rustpanel-local -u mpn-root -n 60 --no-pager
```

### Đưa website đầu tiên lên VPS

Trong Panel, mở biểu mẫu tạo website, nhập tên site và tên miền, rồi chọn loại ứng dụng. Với **website tĩnh**, dùng URL Git HTTPS của kho công khai có `index.html` và nhập nhánh triển khai. Với **reverse proxy**, chạy ứng dụng trên VPS trước và nhập cổng mà ứng dụng lắng nghe trên `127.0.0.1`. Trỏ DNS tên miền về VPS. Để cấp HTTPS cho website bằng Let’s Encrypt, tên miền cần truy cập được qua cổng 80.

Khi triển khai lại từ Git, Panel chỉ cập nhật theo kiểu fast-forward. Nếu bạn đã sửa file được Git theo dõi ngay trên VPS hoặc lịch sử nhánh đã rẽ, Panel dừng để bạn có thể sao lưu hoặc xử lý thay đổi. Panel kiểm tra phản hồi của website trước khi báo triển khai thành công. Định danh và trạng thái của các site cục bộ nằm trong `/var/lib/rustpanel-local`, tài khoản và chứng chỉ đăng nhập trong `/etc/rustpanel`. Khi sao lưu, giữ cả hai thư mục này, `/etc/mpn`, cấu hình Nginx và dữ liệu riêng của website hoặc cơ sở dữ liệu.

## Quản lý nhiều VPS bằng XGO Cloud (tùy chọn)

Trên `/panel` của XGO Cloud, chọn **Thêm VPS Mới (SSH)**, nhập IP, cổng SSH, mật khẩu `root`, rồi chọn **Cài đặt Agent & Ghép nối Tunnel**. Để điền ô fingerprint SSH, lấy giá trị `SHA256:…` từ console của nhà cung cấp bằng `ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub`. Cloud cấp mã riêng cho VPS. Dịch vụ `mpn-agent` kết nối ra ngoài qua WSS và VPS hiện **Online** khi ghép nối thành công. [Script ghép nối Cloud](scripts/install-agent.sh)

Panel cục bộ quản lý các site được tạo qua giao diện của nó. Nếu đường kết nối tới Cloud bị gián đoạn, bạn vẫn có thể mở Panel cục bộ bằng IP, dùng SSH và vận hành các website trên VPS. Bản Agent `v0.1.0` chỉ hỗ trợ điều khiển từ Cloud. Chế độ đăng nhập trực tiếp bằng IP có từ `v0.2.0`.

## Tự biên dịch

Trên Debian/Ubuntu, cài `git`, `build-essential` và Rust stable, rồi chạy trong thư mục mã nguồn. [Cài Rust bằng rustup](https://rustup.rs/)

```sh
cargo test --workspace --locked
cargo build --release --locked -p mpn-agent -p rustpanel-local
sudo ./scripts/install-local.sh --ip 203.0.113.10 --bin-dir "$PWD/target/release"
```

`--bin-dir` dùng hai binary Linux bạn vừa build cho kiến trúc của VPS. Các bản biên dịch sẵn kèm bảng SHA-256 được phân phối cùng phiên bản mã nguồn. [Tải bản phát hành](https://github.com/nguyenduchoai/rustpanel/releases)

## Giấy phép

RustPanel phát hành theo GNU General Public License phiên bản 3 (`GPL-3.0-only`). [Toàn văn giấy phép](LICENSE)
