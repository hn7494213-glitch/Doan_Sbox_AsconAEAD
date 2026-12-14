# Ascon_ESP32

Project PlatformIO/Arduino chạy Ascon-AEAD128 (NIST SP 800-232) trên ESP32 với 4 S-box:
Ascon gốc, Ascon2, Ascon3, Ascon4. Cả 4 S-box được cài đặt bitslice theo cùng khuôn của cài đặt
chuẩn Ascon (sinh bởi công cụ `sbox_gen` trong Ascon_Hg), giống hệt chương trình Python.

| S-box | AND | XOR | NOT | Tổng |
|---|---|---|---|---|
| Ascon gốc | 5 | 11 | 6 | 22 |
| Ascon2 | 10 | 26 | 0 | 36 |
| Ascon3 | 8 | 21 | 3 | 32 |
| Ascon4 | 8 | 21 | 3 | 32 |

## Chương trình làm gì (chế độ mặc định)

Bấm nút BOOT để bắt đầu, sau đó lần lượt:

1. **Nhận dữ liệu từ điện thoại qua Wi-Fi** (`wifi_rx.h`): ESP32 phát mạng `ESP32_ASCON` (mật khẩu
   `12345678`). Điện thoại mở `http://192.168.4.1`, nhập bản rõ, AD, chọn S-box; trang web mã hóa
   ngay trên điện thoại bằng JavaScript (cùng cách cài đặt S-box với main.cpp) và chỉ gửi nonce, AD,
   bản mã, thẻ. **Để trống ô nonce thì mỗi lần gửi trình duyệt tự sinh nonce ngẫu nhiên 16 byte**
   bằng `crypto.getRandomValues()`. ESP32 giải mã, xác thực, thử lật bit bản mã/thẻ, rồi tắt Wi-Fi.
   Nhấn BOOT để bỏ qua bước này; tự bỏ qua sau 180 giây.
2. **3 tình huống xác thực** cho mỗi S-box: dữ liệu hợp lệ (LED/relay bật 3 giây), sửa bản mã,
   sửa thẻ (đều bị từ chối, LED/relay tắt).
3. **KAT** của Ascon gốc: 4 vector của tệp KAT chính thức (Count 1, 2, 34, 545).
4. **Kiểm tra S-box**: tính lại bảng tra 32 giá trị từ hàm bitslice, kiểm tra song ánh và khớp bảng tra.
5. **Demo** mã hóa/giải mã cho 4 S-box (khóa, nonce cố định để đối chiếu với Python: bản mã và thẻ
   in ra trùng từng byte với `ascon_AEAD_final_vn.py`).
6. **Kiểm thử chức năng**: 4 trường hợp (bản rõ 5/1024 byte, AD rỗng/khác rỗng) × lật bit bản mã/thẻ.
7. **Hiệu năng bằng `micros()`**: bản rõ 5, 64, 256, 1024, 2048 byte, AD 14 byte, 100 lần đo sau
   5 lần khởi động; in bảng và khối CSV để dán vào Excel.
8. **Số chu kỳ CPU bằng `ESP.getCycleCount()`**: riêng lớp S-box (trung bình 16 lần gọi), hoán vị
   p[12], p[8] và mã hóa 64 byte; 1000 lần đo sau 10 lần khởi động; in bảng (kèm % so với bản gốc)
   và khối CSV.
9. **Tổng kết** rồi vào deep sleep (bấm BOOT để chạy lại).

## Các công tắc trong `src/main.cpp`

| Công tắc | Mặc định | Ý nghĩa |
|---|---|---|
| `AUTH_FAIL_TEST` | 0 | 1 = chỉ chạy kịch bản B: in thông báo khi sửa bản mã và sửa thẻ, LED/relay luôn tắt. |
| `KAT_DUMP` | 0 | 1 = chỉ in 1089 vector KAT của cả 4 phiên bản (định dạng `LWC_AEAD_KAT_128_128.txt`, mỗi phiên bản giữa `# BEGIN KAT <tên>` và `# END KAT <tên>`) rồi dừng. In mất khoảng 1,5 phút. |
| `RELAY_ACTIVE_HIGH` | false | `false` nếu module relay kích mức LOW, `true` nếu kích mức HIGH. |
| `RELAY_PIN`, `LED_PIN` | 26, 2 | Chân relay và LED. |
| `WIFI_RX_ENABLED` (trong `wifi_rx.h`) | 1 | 0 = bỏ hẳn bước nhận dữ liệu qua Wi-Fi. |

## Đối chiếu 1089 vector KAT với Python

1. Đặt `#define KAT_DUMP 1`, build và upload.
2. Mở monitor có lưu log: `pio device monitor -f log2file` (tệp log nằm trong thư mục project),
   bấm BOOT, đợi đến dòng `# KAT_DUMP HOAN TAT`.
3. Trong Ascon_Hg chạy `python main.py`, chọn **9**, chọn S-box, nhập đường dẫn tệp log. Chương trình
   tự tách phần của S-box đó, so từng vector và so SHA-256 với tệp KAT do Python sinh ra.
   Kết quả mong đợi: `khớp: 1089, lệch: 0` và `Trùng từng byte ...: CÓ` cho cả 4 S-box.
4. Đặt lại `KAT_DUMP 0` để chạy chương trình bình thường.

## Phần cứng

- ESP32 Dev Module (ESP32-D0WD-V3, 240 MHz).
- LED onboard: GPIO2. Relay IN: GPIO26, GND relay nối chung GND ESP32, VCC relay cấp đúng điện áp module.

## Chạy

1. Mở thư mục project bằng VS Code đã cài PlatformIO IDE.
2. Build, Upload, mở Serial Monitor 115200 baud.
3. Bấm nút BOOT trên board để bắt đầu.

Thư mục `logs/` chứa các log đo trước đây (giữ lại để tham khảo).
