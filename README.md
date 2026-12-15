# RustPanel – Panel quản lý VPS Linux

RustPanel là **panel quản lý VPS mã nguồn mở viết bằng Rust**. Bạn cài trên máy chủ của mình, mở `https://<IP-VPS>/panel` rồi đăng nhập bằng tên và mật khẩu cục bộ. Một VPS có thể tự hoạt động độc lập. XGO Cloud là lựa chọn khi cần quản lý nhiều máy từ một nơi.

Từ bảng điều khiển cục bộ (`rustpanel-local`), bạn có thể vận hành trọn vẹn VPS độc lập ngang hàng aaPanel: xem tải CPU/RAM/Disk kèm biểu đồ SVG trong RAM, triển khai và sửa/xem log/xoá website (Tĩnh, PHP, Node.js, Python, Go, Rust, **Reverse proxy**), quản lý tệp an toàn theo site (`0600` cho `.env`), quản lý **MariaDB / PostgreSQL / MongoDB / Redis**, đặt lịch Cron, điều khiển Docker &amp; Compose stack, đưa máy chủ trong mạng gia đình ra Internet bằng **Cloudflare Tunnel** (Quick Tunnel không cần tài khoản hoặc Named Tunnel domain riêng), quản lý tường lửa/Fail2ban/WAF ModSecurity/ClamAV, cài đặt runtime 1-click, nhập site từ aaPanel/CyberPanel, sao lưu mã hóa **rustic**, và vận hành **AI-First** với **Trợ lý AI đa mô hình (Claude, GPT/Ollama, Gemini)** cùng **MCP Server 36 tool** (`rustpanel-mcp`).

## Cấu hình VPS và RAM

Cấu hình thấp nhất đã thử là **1 vCPU, 512 MiB RAM**, Debian 12 ARM64, với swap tắt. Máy cài được bản phát hành, đăng nhập qua HTTPS và phục vụ được một site reverse proxy qua Nginx.

**1 vCPU, 1 GiB RAM** đủ cho website nhẹ và cho app Go + PostgreSQL ở mức tải đã đo bên dưới. **2 GiB RAM** cho thêm dung lượng nếu cơ sở dữ liệu, số kết nối hoặc bước build của ứng dụng lớn hơn. [Số đo khi triển khai dưới tải trên gói Free](#triển-khai-lại-container-web-trên-gói-free)

Trên máy 1 GiB có một site ít tải, hai tiến trình RustPanel (`rustpanel-local` và `mpn-root`) dùng tổng cộng khoảng **5 MiB PSS**. Toàn máy dùng khoảng **237 MiB** tính theo `MemTotal - MemAvailable`, gồm cả hệ điều hành, Nginx, Docker, containerd và Fail2ban. Trình cài mặc định bỏ qua ClamAV khi hệ điều hành nhận dưới 1.900 MiB RAM. Mức RAM khi build hoặc xử lý lưu lượng sẽ thay đổi theo ứng dụng.

Khi tính cả web server phục vụ trang quản trị, RustPanel cùng Nginx dùng khoảng **18 MiB PSS** trong bài thử nhàn rỗi. Mở trang đăng nhập aaPanel Free 8.0.8 rồi để máy cùng cấu hình nghỉ cho kết quả **90 MiB PSS** đối với các tiến trình aaPanel và **271 MiB** cho toàn VPS. Bài thử này chưa đo FlashVPS/FlashPanel.

### Docker Compose với PostgreSQL trên VPS 1 GiB và 2 GiB

**Số đo ban đầu với v0.2.0.** Hai máy ảo thử nghiệm chạy Debian 12.15 ARM64, mỗi máy có 1 vCPU và tắt swap. Trên mỗi máy, RustPanel v0.2.0 chạy cùng một app quản lý kho viết bằng Go. Mỗi VPS được ghép với một môi trường XGO Cloud Free chạy ngoài máy. Panel triển khai container web qua chức năng website Docker Compose. PostgreSQL 16.16 chạy trong một project Compose riêng với volume có tên. Mỗi cơ sở dữ liệu có 10.000 mặt hàng, `shared_buffers=64MB` và app mở tối đa 8 kết nối. Container web có giới hạn 192 MiB. Trình cài dùng cấu hình mặc định, nên máy 2 GiB có thêm dịch vụ cập nhật ClamAV.

Máy tạo tải gửi yêu cầu HTTPS từ bên ngoài VPS. Mỗi người dùng mô phỏng gửi một yêu cầu mỗi giây. Trong đó 80% đọc một trang 20 mặt hàng qua chỉ mục và 20% ghi một giao dịch cập nhật tồn kho. RAM dùng toàn VPS được lấy mẫu mỗi 100 ms theo `MemTotal - MemAvailable`.

Bảng ghi **RAM dùng cao nhất / RAM còn khả dụng thấp nhất**, đơn vị MiB. Dòng nhàn rỗi ghi trung vị trong 30 giây. Hai dòng triển khai lấy số đo trong thời gian API của Panel thực hiện yêu cầu. Khi deploy, Panel dùng binary đã biên dịch sẵn. Dòng cuối đo riêng việc biên dịch cùng mã Go trên VPS, với cache trống trong một container, trong khi site vẫn phục vụ.

| Tình huống | VPS 1 GiB (dùng / còn) | VPS 2 GiB (dùng / còn) |
|---|---:|---:|
| Nhàn rỗi sau khi nạp dữ liệu | 333 / 648 | 367 / 1.619 |
| Panel triển khai lại web, chưa có tải | 351 / 630 | 384 / 1.601 |
| 5 yêu cầu/giây | 359 / 622 | 385 / 1.600 |
| 10 yêu cầu/giây | 364 / 617 | 392 / 1.593 |
| 15 yêu cầu/giây | 367 / 614 | 392 / 1.594 |
| Panel triển khai lại web trong lúc nhận 10 yêu cầu/giây | 374 / 607 | 390 / 1.596 |
| Biên dịch Go trên VPS trong lúc nhận 10 yêu cầu/giây | 586 / 394 | 627 / 1.359 |

Ở mức 15 yêu cầu/giây, mỗi máy xử lý đúng **900/900 yêu cầu trong 60 giây**. Độ trễ p95 qua HTTPS là **23,8 ms** trên máy 1 GiB và **23,6 ms** trên máy 2 GiB. Cả hai máy đều hoàn tất phép biên dịch Go và kernel ghi nhận 0 tiến trình bị dừng vì hết RAM (OOM).

Trong hai lượt 60 giây có triển khai lại với 10 yêu cầu/giây, mỗi máy có **4/1.200 yêu cầu trả HTTP 502**. Nhật ký Nginx ghi bốn kết nối bị từ chối đúng lúc Panel thay container web duy nhất. PostgreSQL giữ nguyên container và volume suốt bốn lần triển khai lại. Khi đối chiếu SQL cuối bài thử, các trường dữ liệu gốc của 10.000 mặt hàng giữ nguyên mã băm và số lượng tồn kho khớp với toàn bộ giao dịch ghi đã được ứng dụng xác nhận (810 trên máy 1 GiB, 809 trên máy 2 GiB).

Mốc 1 GiB áp dụng cho app, kích thước dữ liệu và tải ngắn hạn đã thử. Với ứng dụng thực tế, theo dõi RAM khả dụng vào giờ cao điểm và lúc deploy, nhất là khi tăng số worker, số kết nối PostgreSQL hoặc chạy thêm dịch vụ.

### Triển khai lại container web trên gói Free

Từ v0.2.1, khi dùng **Website → Docker Compose** trên XGO Cloud Free với Node.js, Python, Go hoặc Rust và cấu hình Nginx do Panel tạo, bản cũ tiếp tục phục vụ trong khi container mới khởi động trên một cổng loopback riêng. Agent gửi `GET /` với từng tên miền của site. Khi ứng dụng trả HTTP 2xx hoặc 3xx, Agent nạp lại Nginx và kiểm tra yêu cầu qua Nginx đã đến đúng bản mới. Các yêu cầu đã vào bản cũ được phục vụ đến khi xong. Nếu container mới liên tục trả lỗi, Panel đánh dấu lần deploy thất bại và tiếp tục phục vụ bản đang chạy.

Mặc định Agent chờ ứng dụng sẵn sàng 45 giây. Với ứng dụng cần thêm thời gian, có thể đặt `MPN_WEB_READY_TIMEOUT_SECS` cho dịch vụ `mpn-root` (1–900 giây). Để phép kiểm tra phản ánh trạng thái ứng dụng, hãy cho `/` trả 503 trong thời gian khởi động hoặc khi phụ thuộc thiết yếu chưa sẵn sàng. Dùng tên miền qua Nginx để truy cập web. Nếu WebSocket hoặc một yêu cầu dài còn giữ worker Nginx cũ, cả hai container vẫn dùng RAM và lần deploy kế tiếp có thể phải chờ. Hai phiên bản web cùng dùng PostgreSQL qua mạng Compose hiện có, nên các thay đổi schema cần tương thích với cả hai trong lúc chuyển.

**Kết quả v0.2.1 ngày 30/11/2026.** Hai máy ảo Debian 12 ARM64, mỗi máy 1 vCPU và tắt swap, được nâng từ v0.2.0 khi đang phục vụ app kho Go với 10.000 mặt hàng và PostgreSQL 16.16. Máy tạo tải bên ngoài xác minh tên miền và chứng chỉ bằng CA của bài thử, rồi gửi 10 yêu cầu HTTPS/giây qua Nginx, gồm 80% đọc và 20% ghi. Ba lần triển khai thành công có thời gian khởi động ứng dụng 3,5–6,5 giây. Một lần khác cố tình giữ ứng dụng mới ở HTTP 503. Những dòng đếm yêu cầu bên dưới chỉ tính các yêu cầu bắt đầu trong khi Panel đang xử lý lệnh deploy.

| Phép kiểm tra | VPS 1 GiB | VPS 2 GiB |
|---|---:|---:|
| Yêu cầu HTTPS hợp lệ trong ba lần chuyển thành công | 257/257 | 259/259 |
| Yêu cầu HTTPS hợp lệ khi Panel từ chối bản mới | 468/468 | 467/467 |
| Yêu cầu 14 giây ở container cũ hoàn tất sau khi bản mới đã nhận truy cập | 3/3 | 3/3 |
| RAM đỉnh / RAM khả dụng thấp nhất khi deploy (MiB, lấy mẫu mỗi 100 ms) | 360,1 / 620,8 | 366,4 / 1.619,0 |
| Giao dịch khớp SQL / giao dịch đã báo ghi thành công trong toàn bài, kể cả dữ liệu trước nâng cấp | 302/302 | 301/301 |

Khi container mới liên tục trả 503, API quản trị trả HTTP 502 cho lệnh deploy sau 46,8 giây trên VPS 1 GiB và 46,6 giây trên VPS 2 GiB. Khách tiếp tục đọc và ghi trên bản cũ. Qua cả bốn lượt tải, kể cả các khoảng trước và sau lệnh deploy, hai VPS lần lượt trả đúng **1.267/1.267** và **1.266/1.266** yêu cầu HTTPS. Máy tạo tải ghi nhận 0 yêu cầu gửi lại ở tầng HTTP. Cả hai VPS ghi nhận 0 lần OOM.

Sau lượt phục hồi và một lần khởi động lại dịch vụ web qua Panel, app vẫn mở qua HTTPS. PostgreSQL giữ nguyên container, volume và mã định danh cluster. SHA-256 của các trường dữ liệu gốc trên 10.000 mặt hàng giữ nguyên (7faab7c8…f2f5b), tồn kho khớp với từng giao dịch đã xác nhận. Một tệp được ghi vào container cũ trong lúc chuyển cũng đọc lại được với đúng SHA-256 trên cả hai máy. [Tải báo cáo, mẫu RAM và sổ giao dịch thử nghiệm](https://github.com/nguyenduchoai/rustpanel/releases/download/v0.2.1/rollout-evidence.zip)

## Cài đặt trên VPS và đăng nhập bằng IP

Dùng VPS **Debian hoặc Ubuntu có systemd**, CPU `x86_64` hoặc `aarch64`, có `git` và quyền `sudo`. Trong lúc cài, máy cần truy cập GitHub và kho gói phần mềm. Cho phép truy cập cổng HTTPS 443 tới VPS. Trình cài cũng thiết lập Nginx, Docker và tường lửa cho SSH, HTTP và HTTPS. Với máy đã có website, hãy sao lưu dữ liệu, cấu hình Nginx và các quy tắc tường lửa trước khi cài. [Script cài cục bộ](scripts/install-local.sh)

1. Tải bản phát hành. Thay IP minh họa `203.0.113.10` bằng địa chỉ mà trình duyệt của bạn dùng để tới VPS.

   ```sh
   git clone --depth 1 --branch v1.2.0 https://github.com/nguyenduchoai/rustpanel.git
   cd rustpanel
   sudo ./scripts/install-local.sh --ip 203.0.113.10 --user admin
   ```

2. Nhập mật khẩu Panel khi được hỏi (hoặc nhấn `Enter` / truyền `--generate-password` để trình cài tự sinh mật khẩu ngẫu nhiên 20 ký tự). Mật khẩu này độc lập với tài khoản SSH. Sau khi cài xong, trình cài in **khung thông tin đăng nhập** đầy đủ gồm URL, tên đăng nhập, mật khẩu vừa tạo (nếu tự sinh), dấu vân tay SHA-256 của chứng chỉ TLS và lệnh MCP.
3. Mở `https://203.0.113.10/panel` bằng IP thật và đăng nhập. Mặc định trình cài tạo chứng chỉ tự ký chứa IP. Nếu trình duyệt yêu cầu xác nhận, đối chiếu dấu vân tay với kết quả trên console tin cậy của VPS. Nếu đã có chứng chỉ được trình duyệt tin cậy cho IP, truyền thêm `--cert /đường/dẫn/fullchain.pem --key /đường/dẫn/privkey.pem`. Chạy lại với hai đường dẫn này sau khi gia hạn chứng chỉ riêng.

Để nâng một bản cài chuẩn từ v0.2.x, v0.3.x, v0.4.x hoặc v1.0.x–v1.1.x, sao lưu dữ liệu Panel, webroot, database của các site và cấu hình Nginx. Tải tag `v1.2.0` vào thư mục mới rồi chạy lại trình cài với cùng IP. Nếu đang dùng chứng chỉ riêng, truyền lại `--cert` và `--key`. Tài khoản quản trị và dữ liệu hiện có được giữ nguyên khi nâng cấp.

Từ v0.3.1, vhost của Panel chọn chứng chỉ IP cho cả trình duyệt kết nối bằng IP trực tiếp sau khi VPS có thêm website HTTPS. Nếu Panel và các dịch vụ khác cùng dùng một vhost IP do quản trị viên tự cấu hình, hãy giữ các `location` và đường dẫn gia hạn chứng chỉ trong vhost đó. Cấu hình `default_server` trên listener 443 phục vụ IP và chỉ định chứng chỉ có IP trong SAN. Kiểm tra bằng `nginx -t` trước khi reload, rồi mở cả `https://<IP-VPS>/panel` và từng tên miền HTTPS.

Các lệnh sau kiểm tra trạng thái dịch vụ, đặt lại tài khoản và xem nhật ký trên VPS.

```sh
systemctl is-active rustpanel-local mpn-root nginx
sudo rustpanel-password admin
sudo journalctl -u rustpanel-local -u mpn-root -n 60 --no-pager
```

### Cài đặt cục bộ và thông báo

Trên `https://<IP-VPS>/panel`, chọn **Cài đặt** để đổi mật khẩu quản trị. Nhập mật khẩu hiện tại, mật khẩu mới và xác nhận. Sau khi đổi, các trình duyệt đang đăng nhập phải dùng mật khẩu mới. Nếu quên mật khẩu, dùng `sudo rustpanel-password admin` ở console của VPS.

Trong **Cài đặt → Thông báo**, bạn có thể bật hoặc tắt thông báo về website, chuyển dữ liệu và kết nối dịch vụ điều khiển, đọc lịch sử và đánh dấu đã đọc. Panel luôn ghi sự kiện đổi mật khẩu từ trình duyệt. Tùy chọn và 100 thông báo gần nhất nằm trên VPS. Các chức năng này dùng tài khoản cục bộ.

### Chuyển website từ aaPanel hoặc CyberPanel

Chọn **Website → Nhập từ panel cũ** trên VPS đích, nhập IP, cổng SSH, mật khẩu root của máy nguồn và fingerprint từ console tin cậy. Panel liệt kê các website, domain và database, cho chọn site rồi sao chép, khôi phục và kiểm tra. RustPanel hỗ trợ site tĩnh, PHP độc lập và WordPress với một database MySQL/MariaDB cục bộ. WordPress ở đích dùng volume MariaDB riêng. Với cửa hàng đang nhận đơn, tạm dừng ghi ở nguồn trong lượt sao chép cuối. Kiểm tra dữ liệu và HTTPS trước khi mở ghi ở đích. [Phạm vi hỗ trợ, hướng dẫn chuyển, sao lưu và đổi DNS](docs/nhap-tu-panel-cu.md)

**WordPress trên v0.3.1.** RustPanel đọc được danh mục site và database của aaPanel Free 8.0.8 khi chúng nằm trong `default.db`. Khi đọc hoặc xuất MySQL/MariaDB, tệp đăng nhập tạm có quyền `0600`. Các tệp lõi tĩnh của WordPress có hạn mức riêng để trình soạn thảo mở được khi trình duyệt tải nhiều CSS và JavaScript cùng lúc. Trang đăng nhập, PHP và REST API tiếp tục dùng hạn mức động.

Với site WordPress đã nhập bằng v0.3.0, sau khi nâng Panel, mở **Website → Quản lý → Triển khai lại** cho từng site. RustPanel áp dụng cấu hình mới vào container web và giữ database cùng volume hiện có. Lần đầu nâng cấu hình có thể gián đoạn web trong lúc thay container.

Hai lượt nhập thử từ aaPanel Free 8.0.8 và CyberPanel 3.0.21 đã khôi phục đủ 12 bảng MariaDB trên mỗi site. Nội dung bài viết, bản nháp, 10 tệp ảnh và quyền của bốn tài khoản khớp nguồn. [Kết quả thử và cách kiểm tra site sau khi chuyển](docs/nhap-tu-panel-cu.md#wordpress-trên-aapanel-free-và-cyberpanel)

### Đưa website đầu tiên lên VPS

Trong Panel, mở biểu mẫu tạo website, nhập tên site và tên miền, rồi chọn loại ứng dụng. Với **website tĩnh**, dùng URL Git HTTPS của kho công khai có `index.html` và nhập nhánh triển khai. Với **reverse proxy**, chạy ứng dụng trên VPS trước và nhập cổng mà ứng dụng lắng nghe trên `127.0.0.1`. Trỏ DNS tên miền về VPS. Để cấp HTTPS cho website bằng Let’s Encrypt, tên miền cần truy cập được qua cổng 80.

Khi triển khai lại từ Git, Panel chỉ cập nhật theo kiểu fast-forward. Nếu bạn đã sửa file được Git theo dõi ngay trên VPS hoặc lịch sử nhánh đã rẽ, Panel dừng để bạn có thể sao lưu hoặc xử lý thay đổi. Panel kiểm tra phản hồi của website trước khi báo triển khai thành công. Định danh và trạng thái của các site cục bộ nằm trong `/var/lib/rustpanel-local`, tài khoản và chứng chỉ đăng nhập trong `/etc/rustpanel`. Khi sao lưu, giữ cả hai thư mục này, `/etc/mpn`, cấu hình Nginx và dữ liệu riêng của website hoặc cơ sở dữ liệu.

**Deploy Git trên nhánh phát triển.** Panel dựng mã và các phụ thuộc ở thư mục phiên bản riêng. Nếu một file Git đã được sửa tay hoặc build lỗi, bản đang phục vụ tiếp tục chạy. Với app HTTP dùng systemd, chương trình cần đọc cổng từ `PORT` để Panel khởi động thử bản mới song song. Thêm tệp `.rustpanel-health` vào gốc kho Git, chỉ chứa đường dẫn như `/ready`. Endpoint này cần trả 2xx khi kết nối database và các dịch vụ bắt buộc đã sẵn sàng. Mặc định Panel thử `/` và chấp nhận 2xx/3xx. Thay đổi schema cần tương thích với cả hai bản trong lúc chuyển. Mã tự ghi dữ liệu ngoài cây nguồn, bao gồm các bước migration database, sử dụng cơ chế giao dịch riêng của ứng dụng.

Khi thay app systemd đang chạy sau Nginx do Panel tạo, bản cũ tiếp tục nhận truy cập qua một cổng loopback trong lúc khởi động bản mới. Nếu kết nối cũ còn truyền dữ liệu khi hết thời gian chờ, Panel giữ bản đang phục vụ để quản trị viên có thể thử lại sau. Panel thử cấu hình TLS mới trên loopback, rồi xác nhận đúng mã phiên bản qua địa chỉ chính thức. Nếu helper bị ngắt giữa chừng, lần khởi động sau tự đọc nhật ký để khôi phục. Nếu bản mới đã có thể nhận ghi trước khi kiểm tra cuối thất bại, thư mục của lần triển khai đó được giữ để đối chiếu.

## Trợ lý AI-First 24/7, AI Watchdog, MCP Server (37 tool) & Cloudflare Tunnel (`v1.2.0`)

RustPanel tích hợp kiến trúc **AI-First BYOK** ngay trong panel (`0 MB RAM` khi rảnh, hỗ trợ **Claude / Anthropic**, **GPT / OpenRouter / Ollama**, và **Google Gemini**) có tự động chuyển dự phòng khi lỗi hoặc hết quota:

- **AI Watchdog 24/7 (0 token khi máy ổn định)**:
  - Lớp canh gác bằng Rust chạy ngầm định kỳ (mặc định 180s) kiểm tra log Nginx/WAF/port lộ (`SecurityTriage`), ngưỡng CPU/RAM/Ổ đĩa, sức khoẻ website và sao lưu — tốn **0 đồng token** khi VPS bình yên.
  - Chỉ đánh thức AI khi có bất thường thực sự (cooldown 15 phút chống spam), hỗ trợ công tắc **Tự động chặn IP tấn công**, **Tự động hồi sinh website bị lỗi** (Self-Healing tối đa 2 lần/giờ/site), đẩy cảnh báo **Telegram / Webhook**, và **Báo cáo sức khoẻ hằng ngày (Daily Digest)** theo giờ UTC.

- **Vận hành toàn diện 10 phân hệ theo 3 tầng an toàn (31 thao tác)**:
  - **Tier-0 (Đọc tự động nhiều bước)**: AI tự gọi tool đọc log site, liệt kê/đọc tệp (đã che secret), kiểm tra DB, Docker, Cron, Backup, Runtime, Bảo mật và Cloudflare Tunnel trước khi kết luận.
  - **Tier-1 (Vận hành ngày-2)**: Tạo/sửa/redeploy/bật HTTPS cho website, ghi tệp (`0600` bắt buộc cho `.env`), tạo/đổi mật khẩu DB (MariaDB/PostgreSQL/MongoDB), thêm/chạy thử Cron, điều khiển container & deploy Compose stack, mở/đóng cổng & chặn IP tường lửa, cài runtime 1-click, chạy sao lưu/đặt lịch, cài & mở Cloudflare Tunnel — hỗ trợ duyệt từng bước hoặc **Duyệt & chạy toàn bộ kế hoạch** 1-click (và tự chạy Tier-1 ở chế độ `Auto`).
  - **Tier-2 (Tác vụ phá huỷ — xoá site / DB / tệp / Cron)**: luôn bắt buộc Admin xác nhận tường minh, không bao giờ tự chạy mù; mọi thao tác AI & MCP đều được ghi vào **AI Audit Log** (`ai-audit.json`).
- **Cloudflare Tunnel tích hợp sẵn (`Hạ tầng → Cloudflare Tunnel`)**: Đưa máy chủ/mini PC đặt trong mạng gia đình (sau NAT/CGNAT, không cần mở cổng router hay IP tĩnh) ra Internet công khai qua HTTPS bằng 1 click:
  - **Quick Tunnel (`*.trycloudflare.com`)**: không cần tài khoản Cloudflare, tự động cho phép Origin truy cập `/panel`.
  - **Named Tunnel (Token)**: lưu `TUNNEL_TOKEN` quyền `0600`, gắn tên miền riêng bền vững cho `/panel` và toàn bộ website Nginx.
- **MCP Server qua SSH (37 tool an toàn)**: Kết nối **Claude Code**, **LightCode**, **Cursor** hoặc **Codex** với VPS (không lộ raw shell, mọi lệnh ghi đều vào Audit Log):

```sh
claude mcp add rustpanel -- ssh root@<IP-VPS> rustpanel-mcp
```

## Sao lưu website từ /panel

Từ v0.4.0, mở **Website → Sao lưu** để tạo snapshot mã hóa, đặt lịch, khôi phục ra thư mục riêng hoặc **khôi phục cả website sang VPS mới**. Với ứng dụng Compose đã đăng ký service web và PostgreSQL, RustPanel khôi phục mã nguồn, image, database và quyền dữ liệu vào volume mới, sau đó kiểm tra web và cấu hình HTTPS cho tên miền đích. VPS mới chỉ cần truy cập được kho và có khóa giải mã. Tính năng dùng **rustic** viết bằng Rust, chạy trong gói Community cục bộ. [Cấu hình kho ngoài VPS, phạm vi hỗ trợ và diễn tập khôi phục](docs/sao-luu-website.md)

Với WordPress nhập từ aaPanel hoặc CyberPanel, mỗi bản sao gồm tệp web, ảnh, cấu hình triển khai và bản dump MariaDB nhất quán. Ứng dụng Docker Compose có PostgreSQL riêng được hỗ trợ qua ánh xạ thư mục app và volume database. Khi khôi phục, Panel kiểm tra SHA-256, quyền và chủ sở hữu tệp trước khi trả đường dẫn kết quả. [Công cụ rustic](https://github.com/rustic-rs/rustic)

## Quản lý nhiều VPS bằng XGO Cloud (tùy chọn)

Trên `/panel` của XGO Cloud, chọn **Thêm VPS Mới (SSH)**, nhập IP, cổng SSH, mật khẩu `root`, rồi chọn **Cài đặt Agent & Ghép nối Tunnel**. Để điền ô fingerprint SSH, lấy giá trị `SHA256:…` từ console của nhà cung cấp bằng `ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub`. Cloud cấp mã riêng cho VPS. Dịch vụ `mpn-agent` kết nối ra ngoài qua WSS và VPS hiện **Online** khi ghép nối thành công. [Script ghép nối Cloud](scripts/install-agent.sh)

Panel cục bộ quản lý các site được tạo qua giao diện của nó. Nếu đường kết nối tới Cloud bị gián đoạn, bạn vẫn có thể mở Panel cục bộ bằng IP, dùng SSH và vận hành các website trên VPS. Bản Agent `v0.1.0` chỉ hỗ trợ điều khiển từ Cloud. Chế độ đăng nhập trực tiếp bằng IP có từ `v0.2.0`.

Từ v0.4.0, các biến môi trường Cloud cấu hình cho ứng dụng Node.js, Python, Go và Rust chạy bằng systemd nằm trong `/etc/mpn/service-env/<site>.env`, do root sở hữu, quyền `0600`. Khi nâng từ v0.3.1, cập nhật cả agent và root helper rồi triển khai lại từng site dùng biến môi trường để thay unit cũ. Thay các khóa hoặc mật khẩu DB đã từng lưu trong unit cũ sau khi app chạy lại.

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
