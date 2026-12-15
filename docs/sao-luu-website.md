# Sao lưu và khôi phục website

Quản trị viên đăng nhập RustPanel cục bộ, vào **Website → Sao lưu**, chọn website và kho. **Sao lưu ngay** tạo một snapshot. **Xem bản sao trong kho** đọc lịch sử trực tiếp từ kho đã chọn. Chọn snapshot theo ngày/giờ rồi bấm **Khôi phục**. Mỗi lần khôi phục hoàn tất có một đường dẫn riêng trên VPS. Tác vụ dùng cùng quyền quản trị và phiên đăng nhập của Panel.

## Cài đặt

Trong bản phát triển, biên dịch trên máy Linux cùng kiến trúc rồi đưa cặp binary đến VPS. Ví dụ dưới đây dùng cùng một máy cho cả hai bước. Khi nâng máy đã dùng chứng chỉ riêng, truyền lại các tham số `--cert` và `--key` của lần cài trước.

```sh
cargo build --locked --release -p mpn-agent -p rustpanel-local
sudo ./scripts/install-local.sh --ip 203.0.113.10 --bin-dir "$PWD/target/release" --with-backups
```

Nếu VPS đã chạy hai binary hỗ trợ sao lưu, chạy riêng `sudo bash scripts/install-backup-engine.sh`. Trình cài kiểm SHA-256 của rustic 0.12.0 cho Linux x86-64 hoặc ARM64 và tạo kho `local` tại `/var/backups/rustpanel/repository`. Rustic chỉ chạy trong lúc truy cập kho. Để dùng riêng kho ngoài VPS, cài bộ máy bằng `sudo bash scripts/install-backup-engine.sh --engine-only`, rồi thêm kho như bên dưới. [Bản phát hành rustic](https://github.com/rustic-rs/rustic/releases/tag/v0.12.0)

Kho `local` cùng đĩa phục vụ khôi phục một phiên bản cũ. Để khôi phục sau khi mất cả VPS, lưu snapshot ở kho độc lập và cất bản riêng của **profile, mật khẩu giải mã, thông tin truy cập kho và CA riêng**. Quản trị viên root đọc được các tệp này. Ai có thể đọc kho và giữ đủ các thông tin đó có thể khôi phục toàn bộ website.

## Thêm kho Cloud ngay trên giao diện Web (Google Drive, OneDrive, S3 / Cloudflare R2)

Từ **v1.3.0**, bạn không cần tạo thủ công `profile.toml` bằng SSH nữa. Vào **Website → Sao lưu** trên `/panel`:

1. Nếu chưa cài bộ máy sao lưu, bấm **Cài rustic** (tự tải & kiểm tra SHA-256). Nếu dùng Google Drive hoặc OneDrive, bấm thêm **Cài rclone**.
2. Mở mục **Quản lý kho sao lưu (Google Drive · OneDrive · S3/R2 · Cục bộ)** → chọn loại kho:
   - **Google Drive**: Trên máy tính cá nhân (Windows/macOS/Linux đã cài [rclone](https://rclone.org/downloads/)), chạy lệnh:
     ```sh
     rclone authorize "drive"
     ```
     Đăng nhập tài khoản Google trên trình duyệt, copy đoạn JSON giữa `--->` và `<---` rồi dán vào ô **OAuth Token JSON** trên Panel.
   - **Microsoft OneDrive**: Trên máy tính cá nhân, chạy lệnh:
     ```sh
     rclone authorize "onedrive"
     ```
     Đăng nhập tài khoản Microsoft, copy đoạn JSON kết quả dán vào Panel. RustPanel sẽ tự động nhận diện `drive_id` và loại tài khoản (Personal / Business / SharePoint).
   - **S3 / Cloudflare R2 / Backblaze B2 / MinIO**: Nhập Endpoint HTTPS, Region, Bucket, Access Key và Secret Key.
   - **Kho cục bộ / NAS**: Nhập đường dẫn thư mục tuyệt đối (hoặc bỏ trống để dùng `/var/backups/rustpanel/...`).
3. Bấm **Lưu & Kết nối kho sao lưu**. RustPanel tự sinh mật khẩu mã hoá `rustic` 64 ký tự (hiển thị **1 lần duy nhất** để bạn cất giữ ngoài VPS), lưu cấu hình `rclone.conf` quyền `0600` và tự khởi tạo / xác minh kho. Toàn bộ dữ liệu web và database đều được **mã hoá đầu cuối bằng rustic trước khi đẩy lên Google Drive / OneDrive / S3**.

## Thêm kho ngoài VPS (cách thủ công qua SSH)

Mỗi kho có ID như `offsite`, tương ứng với `/etc/rustpanel/backups/offsite/`. Thư mục do root sở hữu với quyền `0700`. Hai tệp `profile.toml` và `password` trong đó có quyền `0600`. Làm một lần trên VPS, rồi chọn kho này trong Panel. Ví dụ sau tạo một profile **mới** và dừng nếu tên đã dùng.

```sh
sudo sh -eu -c '
  umask 077
  mkdir -p /etc/rustpanel/backups
  mkdir /etc/rustpanel/backups/offsite
  cd /etc/rustpanel/backups/offsite
  openssl rand -hex 32 > password
  touch profile.toml
'
sudoedit /etc/rustpanel/backups/offsite/profile.toml
```

Ví dụ kho REST qua HTTPS. Với CA nội bộ, thêm `http-cacert = "/etc/rustpanel/backups/offsite/ca.pem"` dưới `[repository.options]`. Thiết lập quyền truy cập kho trên máy chủ lưu trữ.

```toml
[repository]
repository = "rest:https://backup.example.com/shop/"
```

Ví dụ cho một bucket S3-compatible đã tạo. Cấp khóa riêng cho bucket hoặc prefix dùng cho RustPanel và thay toàn bộ giá trị minh họa. Mật khẩu trong `password` bảo vệ dữ liệu ở tầng rustic, còn hai khóa trong profile cho phép truy cập dịch vụ lưu trữ.

```toml
[repository]
repository = "opendal:s3"

[repository.options]
endpoint = "https://objects.example.com"
region = "us-east-1"
bucket = "rustpanel-backups"
root = "sites"
access_key_id = "YOUR_ACCESS_KEY"
secret_access_key = "YOUR_SECRET_KEY"
```

Chỉ khởi tạo **kho mới và trống**. Với kho đã có dữ liệu, phục hồi profile cùng mật khẩu ban đầu rồi dùng `snapshots` để kiểm tra quyền đọc.

```sh
profile=/etc/rustpanel/backups/offsite
sudo /usr/local/lib/rustpanel/rustic -P "$profile/profile.toml" -p "$profile/password" init
```

Một ổ riêng hoặc NAS đã mount có thể dùng đường dẫn tuyệt đối trong `repository`. Khởi tạo khi mount đã sẵn sàng. Panel cần đọc được đúng kho khi bắt đầu tác vụ. [Các backend của rustic](https://github.com/rustic-rs/rustic)

## Dữ liệu được đưa vào snapshot

| Nguồn | Dữ liệu sau khôi phục |
|---|---|
| Site tĩnh cục bộ | `web/` chứa tệp của phiên bản thực tế, `site.json` chứa cấu hình site. |
| Site tĩnh hoặc PHP nhập từ panel cũ | `web/`, cấu hình triển khai và đăng ký tại `deployment/`, cùng `site.json`. |
| WordPress đã nhập | Các mục trên và `database.sql` của database `app`. Panel xác minh đúng dự án Docker và volume MariaDB rồi xuất bảng InnoDB. |
| App dùng Reverse proxy với PostgreSQL riêng | `web/` chứa cây thư mục ứng dụng mà quản trị viên đã chọn, `database.dump` là bản dump định dạng custom của một database PostgreSQL và `site.json` ghi ánh xạ nguồn. |

RustPanel so sánh lại cây tệp trong khoảng tạo bản dump. Nếu tệp thay đổi trong khoảng này, tác vụ báo lỗi để quản trị viên có thể thử lại. Với site ghi liên tục và cần mốc khôi phục đồng bộ giữa ảnh, tệp và đơn hàng, hãy tạm dừng các thao tác ghi cho lượt sao lưu đó. Nguồn có symlink, hardlink nhiều tên, thư mục mount lồng, ACL hoặc thuộc tính mở rộng cần được xử lý riêng. Tác vụ sẽ báo lỗi khi gặp đối tượng chưa hỗ trợ.

### Ứng dụng Compose và PostgreSQL

Tạo site **Reverse proxy** trỏ đến ứng dụng. Trong thư mục `/etc/rustpanel/backup-sources` do root sở hữu, tạo tệp `<tên-site>.json` do root sở hữu với quyền `0600`. Lấy giá trị `owner` từ tệp `/etc/mpn/local-sites/<tên-site>.json`. Ví dụ cho site `shop` có một dịch vụ PostgreSQL mang tên `db` và volume Docker có tên thực tế `shop_pgdata`.

```json
{
  "owner": "11111111-2222-4333-8444-555555555555",
  "webroot": "/srv/shop/web",
  "postgres": {
    "project": "shop",
    "service": "db",
    "volume": "shop_pgdata",
    "database": "shop",
    "user": "postgres"
  },
  "recovery": {
    "web_project": "shop",
    "web_service": "web",
    "web_mount": "/app",
    "web_port": 8080,
    "web_user": "1000:1000",
    "command": ["python3", "/app/server.py"],
    "app_role": "shop_app"
  }
}
```

Chọn cây thư mục ứng dụng chứa cả tệp cấu hình và dữ liệu web cần phục hồi. Dùng một thư mục con của `/srv`, `/opt`, `/home` hoặc `/var/www` có đường dẫn cha do root kiểm soát. Những volume khác, dữ liệu bên ngoài thư mục và các role toàn cluster cần chính sách sao lưu riêng. Tác vụ dùng `pg_dump` trong container đang chạy, qua Unix socket cục bộ của PostgreSQL. Tài khoản đã chọn cần quyền đọc toàn bộ database và xem `data_directory`. Container cần có các chương trình `psql`, `pg_dump` và `pg_restore`. Cấu hình triển khai và danh tính xác thực của RustPanel cũng cần bản sao riêng khi lập kế hoạch phục hồi toàn VPS.

Mục `recovery` dùng để dựng lại cả ứng dụng. Điền thông tin thực tế của service web, đường dẫn đích của bind mount, cổng nghe bên trong container và UID:GID chạy web. Service Compose độc lập cần có đúng một bind mount chứa webroot. Với web do agent RustPanel quản lý, dùng tên project `mpn-<site>`, `web_service: "active"` và webroot đăng ký để theo phiên bản đang phục vụ sau mỗi lần deploy. Panel chỉ chấp nhận hai mount phụ `original` và `shared` của đúng phiên bản do agent quản lý khi cả hai còn trống suốt lúc tạo snapshot. Dữ liệu riêng ở các mount đó cần được đưa vào kế hoạch phục hồi trước. Nếu image đã có lệnh khởi động phù hợp, có thể bỏ `command`. Thêm các biến riêng của app vào `environment`. Đặt `writable_web: true` khi app cần ghi vào webroot và cấp quyền cho UID tương ứng. Khi web nguồn chạy bằng root, quản trị viên chọn UID:GID thường có quyền đọc hoặc ghi đủ cho ứng dụng ở đích. Với tiến trình nguồn đã chạy bằng tài khoản thường, UID:GID phải khớp. Giữ tệp ánh xạ bên ngoài webroot.

RustPanel ghi vào snapshot hai image đang chạy, database, quyền sở hữu và quyền trực tiếp trên các đối tượng. Khi khôi phục, web nhận `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD` và `DATABASE_URL` mới. Dùng tài khoản `app_role` với quyền ứng dụng thực sự cần. Các tài khoản chỉ sở hữu đối tượng được tạo ở chế độ `NOLOGIN`. Để dựng lại toàn site, role ứng dụng phải là tài khoản `LOGIN` thông thường. RustPanel kiểm tra quyền đọc, ghi và thực thi của role này ở nguồn rồi đăng nhập bằng mật khẩu mới ở máy đích để đối chiếu trước khi mở web. Nếu có tài khoản đăng nhập thứ hai được cấp quyền trực tiếp, group role, `BYPASSRLS`, thiết lập riêng như `search_path` hoặc hàm `SECURITY DEFINER` phụ thuộc quyền quản trị, tác vụ yêu cầu quy trình sao lưu quyền riêng. Khi thay DDL hoặc quyền trong lúc sao lưu, tạo lại snapshot sau khi hoàn tất thay đổi. Cấu hình nhiều database hoặc dịch vụ phụ cần quy trình riêng. Trên cùng kiến trúc CPU, snapshot mặc định có đủ image để dựng app PostgreSQL khi registry ngừng hoạt động. Đặt `"bundle_images": false` nếu chủ động tải lại image theo digest từ registry ở máy đích. Image chỉ có cục bộ luôn được kèm theo.

## Dựng lại cả site trên VPS mới

1. Cài RustPanel Community cùng phiên bản có chức năng khôi phục và bộ máy rustic trên VPS đích. Đăng nhập bằng tài khoản quản trị của máy mới. Chép profile, mật khẩu giải mã, khóa truy cập kho và CA đã cất riêng vào `/etc/rustpanel/backups/<id>/` với quyền như trên. Dùng kho đã có snapshot.
2. Mở **Website → Sao lưu**, chọn kho rồi mở **Khôi phục cả website sang VPS này** và bấm **Đọc các site trong kho**. Danh sách đọc trực tiếp từ kho ngay cả khi Panel ở máy đích chưa có site nào.
3. Chọn bản sao theo tên, thời điểm và ID. Nhập tên site mới, hostname và cổng loopback còn trống. Bật **Cấp HTTPS** khi DNS trỏ về VPS đích và tên miền dùng được với Let's Encrypt. Để diễn tập song song với hệ thống nguồn, dùng tên miền thử đã trỏ về máy mới. WordPress cần giữ tên miền gốc để đường dẫn bài viết và phiên đăng nhập hoạt động đúng.
4. RustPanel kiểm tra danh tính chủ sở hữu trong snapshot, SHA-256 và dung lượng đĩa trước khi dựng site. Với PostgreSQL, Panel tạo volume rỗng và tài khoản mới, nhập dump, khởi động container web, kiểm tra phản hồi rồi mới cấu hình vhost. Theo dõi mã thao tác tại **Website**. Có thể triển khai lại hoặc sao lưu site vừa khôi phục. Bản sao PostgreSQL cũ chỉ có `database.dump` cần được khôi phục ra thư mục riêng hoặc tạo lại với mục `recovery` ở nguồn.
5. Mở `https://<hostname-đích>/` qua trình duyệt, đối chiếu số dòng, mã giao dịch hoặc checksum với mốc snapshot. `pg_dump` lấy ảnh nhất quán của database tại một thời điểm. Những giao dịch commit sau mốc đó thuộc lần sao lưu kế tiếp.

Sau khi nạp xong database và đối chiếu quyền, Panel ghi trạng thái xuống đĩa trước khi cho web chạy. Nếu web hoặc HTTPS chưa lên, triển khai lại cùng site để tiếp tục dùng volume đó. Muốn thử snapshot khác sau mốc này, chọn tên site, hostname và cổng đích mới.

Quy trình cũng nhận site tĩnh, PHP và WordPress thuộc các kiểu được liệt kê ở trên. Site PHP và WordPress dùng mẫu container của RustPanel và cần các image runtime đó trên VPS đích hoặc truy cập registry. Diễn tập trước khi đổi DNS. Chỉ xóa site nguồn hoặc mở ghi ở đích khi đã đối chiếu dữ liệu với mốc đã chọn.

## Lịch chạy và khôi phục

VPS chạy từng tác vụ sao lưu hoặc khôi phục lần lượt. Khi lấy tệp và dump từ site đang chạy, root helper điều phối với các lệnh triển khai. Sau khi có bản tạm riêng, việc gửi dữ liệu lên kho có thể diễn ra đồng thời với việc triển khai site. Lỗi tác vụ xuất hiện trong lịch sử. Khi bật thông báo Website, Panel cũng ghi lỗi vào hộp thông báo.

Đặt một giờ hằng ngày cho từng cặp website và kho. Giờ nhập theo UTC, chẳng hạn `19:00 UTC` là `02:00` hôm sau ở Việt Nam. Nếu Panel khởi động lại sau nhiều mốc, nó chạy bù mốc gần nhất một lần. Lịch sử phân biệt đang chờ, đang thực hiện, hoàn tất, lỗi và cần kiểm tra. Snapshot thiếu tệp hoặc không có biên nhận thành công sẽ không được báo là đã sao lưu. Chính sách xóa phiên bản cũ do quản trị viên kho quyết định.

Panel khôi phục vào `/var/lib/mpn/backups/restored/<mã-tác-vụ>/`, kiểm lại tên, nội dung SHA-256, UID, GID và quyền truy cập. Có thể diễn tập ngay khi website chính vẫn phục vụ. Quản trị viên dựng một site thử riêng với `web/` và dữ liệu tương ứng. Với WordPress, nhập `database.sql` vào MariaDB trống của bản thử bằng tài khoản ứng dụng. Với PostgreSQL, tạo database trống cùng các role cần thiết rồi chạy `pg_restore --exit-on-error --dbname=<database-thử> database.dump`. Trước khi chuyển truy cập, mở bài viết, đăng nhập và so sánh tệp tải lên hoặc số liệu nghiệp vụ.

Khi mất cả VPS, máy phục hồi có thể đọc kho trực tiếp bằng rustic với bản cấu hình và khóa đã cất riêng. Tạo một thư mục đích trống có quyền `0700`. Trong danh sách snapshot, đối chiếu `hostname` (UUID chủ sở hữu site), `label` (tên site), đường dẫn `/rustpanel`, thời điểm và `summary.error_count` (bằng 0 hoặc vắng mặt). Dùng đúng ID 64 ký tự của phiên bản đã chọn.

```sh
engine=/usr/local/lib/rustpanel/rustic
profile=/etc/rustpanel/backups/offsite
sudo "$engine" -P "$profile/profile.toml" -p "$profile/password" snapshots --json --filter-label shop --filter-tags rustpanel-site
sudo "$engine" -P "$profile/profile.toml" -p "$profile/password" check --read-data
dest=$(sudo mktemp -d /var/tmp/rustpanel-restore.XXXXXXXX)
sudo "$engine" -P "$profile/profile.toml" -p "$profile/password" restore --numeric-id "<ID-64-ký-tự>:/rustpanel" "$dest"
```
