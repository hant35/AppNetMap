# AppNetMap

[English](README.md) · **Tiếng Việt**

Ứng dụng macOS (giao diện tiếng Anh) cho biết mỗi app đang kết nối tới đâu (IP, tên máy, tổ chức, quốc gia), dùng bao nhiêu dữ liệu, và cho phép chặn IP.

## Build và chạy

Cần macOS 14 trở lên, Xcode và Python 3.

```bash
./scripts/make-app.sh && open dist/AppNetMap.app
```

Chạy test: `swift test` (test đọc gói tin thật chỉ chạy sau khi đã cấp quyền trong app)

Icon app: `swift scripts/make_icon.swift` vẽ lại `Resources/AppIcon.icon` (dạng Icon Composer, macOS 26 trở lên tự thêm hiệu ứng Liquid Glass) và `Resources/AppIcon.icns` (cho macOS 14 và 15). `make-app.sh` dịch icon bằng `actool` khi build.

## Dữ liệu

- **GeoIP:** DB-IP Lite (CC BY 4.0, https://db-ip.com), cập nhật hằng tháng. Để cập nhật, tải `dbip-country-lite-YYYY-MM.csv.gz` và `dbip-asn-lite-YYYY-MM.csv.gz` vào `data/geoip-src/`, xoá `Resources/geoip.bin` rồi build lại.
- **Biên giới trên bản đồ:** Natural Earth (phạm vi công cộng) qua `world-atlas` 2.0.2, chuyển đổi bằng `scripts/build_map.py`.
- **Dữ liệu của bạn** nằm ở `~/Library/Application Support/AppNetMap/` (lịch sử và danh sách chặn), không gửi đi đâu. App chỉ gửi truy vấn reverse DNS tới máy chủ DNS của máy; có thể tắt trong Cài đặt.

## Domain lấy từ đâu

Theo thứ tự ưu tiên:

1. **SNI:** tên máy chủ app gửi khi mở kết nối HTTPS, đọc từ TLS ClientHello. Với TCP thì đọc thẳng; với QUIC (HTTP/3) thì giải mã gói Initial, vốn dùng khoá suy ra từ chính gói đó (RFC 9001, hỗ trợ QUIC v1 và v2).
2. **DNS:** câu trả lời DNS gần nhất có chứa IP đó, lấy tên app đã hỏi (không phải tên CNAME của CDN).
3. **Reverse DNS:** tên của chính IP, thường là nhà mạng hoặc CDN (vd. IP của tuoitre.vn ra `static.vnpt.vn`).

(1) và (2) đọc gói tin bằng libpcap (`Sources/AppNetMapCore/DomainSniffer.swift`). Bộ lọc trong kernel chỉ cho qua gói TCP tới cổng 443 có dữ liệu, gói QUIC long header tới cổng 443 (chỉ có trong lúc bắt tay) và câu trả lời DNS (UDP cổng 53); app chỉ giữ tên miền trong bộ nhớ. Để đọc được, app chuyển quyền sở hữu `/dev/bpf*` cho tài khoản của bạn (giống ChmodBPF của Wireshark), cần mật khẩu quản trị và phải làm lại sau mỗi lần khởi động máy. Trong lúc đó, các chương trình khác chạy dưới tài khoản của bạn cũng đọc được gói tin. Muốn trả quyền ngay:

```bash
sudo chown root /dev/bpf*
```

## Cách chặn hoạt động

App nạp quy tắc `pf` vào anchor riêng `com.apple/appnetmap`, không sửa `/etc/pf.conf`. macOS hỏi mật khẩu quản trị mỗi lần thay đổi.

- `pf` không phân biệt app: IP bị chặn sẽ bị chặn cho **cả máy**.
- "Block All" chặn các IP internet app đang dùng. App chuyển sang IP khác thì phải bấm "Block More".
- Quy tắc còn hiệu lực sau khi thoát app, mất khi khởi động lại máy; app sẽ nhắc áp dụng lại.

Gỡ quy tắc bằng tay nếu cần:

```bash
sudo pfctl -a com.apple/appnetmap -F rules
```

## Giới hạn

- Lấy mẫu 2 giây một lần bằng `nettop`, nên kết nối rất ngắn có thể bị bỏ sót.
- Kết nối mở trước khi app bắt đầu đọc gói tin không có SNI; khi đó app dùng DNS hoặc reverse DNS.
- Trình duyệt dùng DNS qua HTTPS (vd. Chrome khi máy dùng DNS 8.8.8.8 hoặc 1.1.1.1) thì không thấy được câu trả lời DNS.
- Trang dùng Encrypted Client Hello chỉ lộ tên công khai của CDN (vd. `cloudflare-ech.com`).
- Chặn đúng từng app và thấy domain chính xác hơn cần Network Extension (tài khoản Apple Developer trả phí). Phần chặn nằm gọn trong `Sources/AppNetMapCore/Firewall.swift` để thay thế sau này.
