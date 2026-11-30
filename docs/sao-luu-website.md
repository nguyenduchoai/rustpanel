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

## Thêm kho ngoài VPS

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
  "webroot": "/srv/shop",
  "postgres": {
    "project": "shop",
    "service": "db",
    "volume": "shop_pgdata",
    "database": "shop",
    "user": "postgres"
  }
}
```

Chọn cây thư mục ứng dụng chứa cả tệp cấu hình và dữ liệu web cần phục hồi. Dùng một thư mục con của `/srv`, `/opt`, `/home` hoặc `/var/www` có đường dẫn cha do root kiểm soát. Những volume khác, dữ liệu bên ngoài thư mục và các role toàn cluster cần chính sách sao lưu riêng. Tác vụ dùng `pg_dump` trong container đang chạy, qua Unix socket cục bộ của PostgreSQL. Tài khoản đã chọn cần quyền đọc toàn bộ database và xem `data_directory`. Container cần có các chương trình `psql`, `pg_dump` và `pg_restore`. Cấu hình triển khai và danh tính xác thực của RustPanel cũng cần bản sao riêng khi lập kế hoạch phục hồi toàn VPS.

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
