# Chuyển website từ aaPanel hoặc CyberPanel sang RustPanel

Thực hiện từ **Website → Nhập từ panel cũ** trên RustPanel Community của VPS đích. Tài khoản quản trị trên VPS này có thể thực hiện toàn bộ quy trình qua trình duyệt. Cloud là tùy chọn.

## Website nào chuyển được

| Nguồn | Phần RustPanel tiếp nhận |
| --- | --- |
| Website tĩnh | Tệp trong thư mục web, tên miền chính và alias tương thích |
| PHP độc lập có `index.php` | Mã và tệp web, chạy với PHP 8.3 trong container riêng |
| WordPress tiêu chuẩn | Mã, plugin, giao diện, uploads và một database MySQL/MariaDB cục bộ. Người dùng, mật khẩu WordPress đã băm, bài viết và thiết lập nằm trong database. Máy đích chạy MariaDB 10.11 bằng volume riêng. |

WordPress cần cấu hình kết nối viết trực tiếp trong `wp-config.php`, database dùng các bảng InnoDB thông thường. Các ứng dụng dùng database ngoài, nhiều database, view, trigger, event, stored routine hoặc cấu hình kết nối động cần một quy trình riêng. Giới hạn mỗi lượt là 8 GiB cho tổng tar và SQL, 100.000 mục trong cây thư mục và 4.096 bảng. Máy đích cần đủ chỗ cho bản sao tạm, dữ liệu giải nén và database. Trình nhập giữ dự phòng ít nhất 512 MiB.

Hộp thư, bản ghi DNS, cron, FTP, tài khoản Linux, khóa TLS cũ và cấu hình dịch vụ toàn máy nằm ngoài bản sao website. Chuyển và kiểm tra riêng các mục đang sử dụng. Mẫu Apache tại đích dùng `index.php` làm điểm vào. Với site dựa vào quy tắc `.htaccess`, `.user.ini`, extension PHP riêng, OpenLiteSpeed hoặc cấu hình web tùy chỉnh, hãy kiểm tra tương thích trước khi chuyển lưu lượng.

## Thực hiện trên hai VPS

1. Sao lưu ngoài VPS cả tệp web và database nguồn. Với cửa hàng hoặc site nhận dữ liệu mới, chốt thời điểm tạm dừng ghi cho **lượt sao chép cuối**, kể cả tác vụ nền. Database được đọc bằng giao dịch nhất quán. Một giao dịch phát sinh sau thời điểm đó vẫn nằm trên máy nguồn.
2. Trên VPS đích, mở `https://<IP>/panel`, đăng nhập rồi chọn **Website → Nhập từ panel cũ**. Chọn aaPanel hoặc CyberPanel, nhập IP, cổng SSH và mật khẩu root của **máy nguồn**. Lấy fingerprint ED25519 từ console tin cậy của VPS nguồn bằng `ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub`.
3. Chọn **Đọc danh sách website**. Xem tên miền, ứng dụng, database và các điểm cần xử lý. Chọn từng site để xếp hàng. Nguồn cần Python 3.8 trở lên trên Linux, SSH đăng nhập bằng mật khẩu và bộ lệnh MySQL/MariaDB tương thích nếu có database. RustPanel chỉ mở SSH tới IP đã nhập và kiểm tra fingerprint trước khi gửi mật khẩu. Phiên chọn site hết hạn sau 10 phút. Có thể ngắt kết nối nguồn ngay khi đã xếp hàng.
4. Đặt tên site mới trên RustPanel. Giữ tùy chọn cấp HTTPS tắt nếu DNS vẫn phục vụ VPS cũ. Lượt nhập tạo ứng dụng riêng ở đích, đối chiếu SHA-256, số tệp, bảng và số bản ghi rồi thử HTTP qua tên miền. Xem tiến độ ở **Lịch sử chuyển website**. Nếu dịch vụ Panel khởi động lại giữa quá trình tải, hãy kết nối lại. Bản sao đã hoàn tất được đối chiếu với biên nhận của root helper sau khi khởi động lại.
5. Trước khi đổi DNS, dùng ánh xạ `hosts` trên máy thử để mở đúng tên miền trên IP đích. Kiểm tra trang chính, trang quản trị, một tệp media thật và các dữ liệu hoặc chức năng quan trọng của ứng dụng. Giữ máy nguồn và bản sao ngoài VPS cho đến khi đã kiểm tra xong.
6. Trỏ DNS của tên miền chính và các alias về VPS đích. Trong **Website → Quản lý**, chọn **Bật HTTPS**, rồi mở lại tên miền trên trình duyệt. Let's Encrypt cần truy cập được cổng 80 của máy đích để xác minh. Khi tất cả tên miền đã trỏ đúng ngay từ đầu, có thể chọn cấp HTTPS khi nhập.
7. Mở ghi ở máy đích khi HTTPS, trang web và dữ liệu đã đạt yêu cầu. Nếu cần quay lại sau thời điểm đã nhận giao dịch mới, hãy tạm dừng ghi và đối soát các thay đổi giữa hai máy trước khi chuyển DNS về nguồn.

## WordPress trên aaPanel Free và CyberPanel

Các bản sửa của RustPanel v0.3.1 đã được thử với hai site WordPress 7.1.5 có MariaDB. Từng site được tạo bằng công cụ quản trị của panel nguồn và giữ nguyên tên miền khi chuyển. Sau khi tắt hai máy nguồn, website đích và ảnh vẫn mở qua HTTPS.

| Panel nguồn | Cơ sở dữ liệu khi nhập | Bài viết | Tệp media đối chiếu SHA-256 | Tài khoản đăng nhập bằng mật khẩu gốc |
|---|---|---|---:|---|
| aaPanel Free 8.0.8, Debian 12 | 12 bảng, 185 dòng | 1 công khai, 1 nháp | 4/4 | Quản trị viên và biên tập viên |
| CyberPanel 3.0.21, Ubuntu 24.04 | 12 bảng, 210 dòng | 1 công khai, 1 nháp | 6/6 | Quản trị viên và biên tập viên |

Để nghiệm thu site của bạn, hãy đối chiếu tiêu đề, nội dung, tác giả và trạng thái bài với bản nguồn. Tải ảnh gốc và các kích thước thu nhỏ qua HTTPS. Dùng tài khoản quản trị và biên tập có sẵn để kiểm tra `wp-admin`, quyền quản lý người dùng và nội dung bản nháp trong Gutenberg. Khách mở trực tiếp bản nháp phải nhận HTTP 404. WordPress có thể tự tạo cache, phiên đăng nhập hoặc bản nháp tự động khi có người mở trang quản trị.

Trên bản cài chuẩn, trình cài v0.3.1 thiết lập hai hạn mức Nginx. Với máy có vhost IP quản lý riêng và đã cài hai binary Community chính thức, chạy `sudo /usr/local/lib/rustpanel/mpn-agent install-wordpress-rate-policy`, sau đó **Triển khai lại** từng WordPress đã nhập. Root helper cập nhật cấu hình Apache của web và kiểm tra nó trước khi chuyển cấu hình Nginx. Máy nguồn có thể tiếp tục tắt trong bước này.

## Kiểm tra trên hai VPS Debian 12

Trong bài thử của v0.3.0, một VPS nguồn phục vụ hai bản WordPress thực tế với MariaDB, dữ liệu người dùng, bài viết và tệp tải lên. Metadata của aaPanel và CyberPanel được dựng theo cấu trúc của từng panel. VPS đích được nâng từ RustPanel v0.2.1 và nhận dữ liệu qua SSH bằng luồng đăng nhập cục bộ.

- Mỗi WordPress khôi phục 3.232 tệp, 12 bảng và 157 bản ghi. Sau khi triển khai lại, container database vẫn giữ nguyên, một giá trị mới ghi ở đích còn đọc được. SHA-256 của tệp tải lên, dữ liệu bài viết và tài khoản WordPress khớp với từng nguồn.
- Hai website WordPress và một site tĩnh trả HTTP 200 trong Chromium qua HTTPS. Bài thử sử dụng chứng chỉ từ CA thử nghiệm với ACME HTTP-01. Một site xin chứng chỉ ngay khi nhập, hai site bật HTTPS sau khi khôi phục.
- Với một website PHP độc lập, Panel hiển thị đang chờ trong lúc root helper ngoại tuyến. Khi helper hoạt động lại, trang PHP trả đúng kết quả. Site dùng runtime ngoài phạm vi được hiển thị lý do ngay trong trình duyệt. Hai site WordPress nguồn vẫn phục vụ sau khi chuyển.

## Dữ liệu và phục hồi

Mỗi site đã nhập giữ tệp web và cấu hình trong `/var/lib/mpn/imported-sites/<tên-site>/`. Database dùng volume riêng của dự án Docker Compose, được liệt kê trong `compose.yaml` của site. Chỉ quản trị viên root được đọc cấu hình và mật khẩu database ở đây. Sao lưu cả thư mục site cùng **bản dump nhất quán** hoặc snapshot volume trong lúc database đã dừng, bên cạnh dữ liệu quản trị RustPanel. Khi lưu bản sao ra ngoài VPS, bảo vệ nó như thông tin đăng nhập.

**Triển khai lại** trên một site đã nhập giữ database và thư mục web tại đích. Một snapshot mới từ nguồn được coi là lượt nhập mới và cần đích riêng. RustPanel báo xung đột khi tên hoặc tên miền đã thuộc site khác. Lượt nhập giữ nguyên DNS và dịch vụ nguồn. Thư mục chuyển tạm trên đích được dọn sau khi khôi phục thành công.

Bố cục site và database của panel nguồn có thể thay đổi giữa các phiên bản. RustPanel báo những cấu hình đã phát hiện cần xử lý khi đọc nguồn hoặc khi tạo bản sao. [Tài liệu đường dẫn của aaPanel](https://www.aapanel.com/docs/faq/Panel_Related.html) · [Mô hình website của CyberPanel](https://github.com/usmannasir/cyberpanel/blob/stable/websiteFunctions/models.py) · [Mô hình database của CyberPanel](https://github.com/usmannasir/cyberpanel/blob/stable/databases/models.py)
