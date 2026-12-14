# Ascon_Hg – Công cụ sinh, đánh giá S-box và kiểm tra Ascon-AEAD128 khi thay S-box

Chạy: `python main.py` (Python 3.8 trở lên), rồi chọn chức năng trong menu.
Thư viện cần thêm: `numpy` (chức năng 3, 4, 10); `matplotlib` nếu muốn vẽ heatmap SAC.

```
pip install numpy matplotlib
```

## Quy ước bit (dùng thống nhất trong mọi công cụ)

Theo NIST SP 800-232: tại mỗi cột của trạng thái, bit lấy từ S0 là x0 và là **bit cao nhất** của
chỉ số 5 bit trong bảng tra; bit lấy từ S4 là x4, bit thấp nhất. Đầu ra cũng vậy (y0 là bit cao nhất).
Các công cụ đánh giá đều hỏi chọn S-box khi chạy, **không cần sửa code**; có thể chọn cả các S-box
một lần, hoặc tự nhập một bảng tra mới.

## Quy trình tự động (không có bảng tra nào ghi sẵn, trừ S-box gốc của chuẩn)

```
chức năng 1  (Sinh_SBOX.py, phương pháp 1)           ─┐  sinh Ascon2, Ascon3, Ascon4
chức năng 10 (Tim_SBOX_lop_affine.py, phương pháp 2)  ─┤  sinh Ascon5
                                                       ▼  (tự động ngay sau khi sinh)
   ket_qua_sbox.json            file kết quả: bảng tra, vị trí chọn, tham số, DU, NL, BCT, ANF ...
   sboxes.py  (khối SBOX_SINH)  file bảng tra (LUT) dùng chung
   sbox_bitslice.py             file mã bitsliced Python (sbox_gen sinh, dịch sang Python)
   sbox_gen/sbox_bitslice_gen.h file mã bitsliced C (cho ESP32), kèm bảng tra và danh sách hàm
                                                       ▼
chức năng 2–9 đọc các file trên → chạy được ngay với mọi S-box vừa sinh
```

Lần đầu dùng: chạy **chức năng 1** (khoảng 1,5 phút, phần lâu nhất là sbox_gen cho Ascon2) rồi
**chức năng 10** (khoảng 2–4 phút). Sau đó dùng các chức năng khác như bình thường. Chạy lại 1/10 thì
các file trên được ghi đè theo kết quả mới. Không cần thoát menu: mỗi chức năng đọc lại file khi chạy.
Muốn đổi vị trí chọn: `VI_TRI` trong `Sinh_SBOX.py`, `VI_TRI_CHON` trong `Tim_SBOX_lop_affine.py`.
Không có gcc/clang (và không có `sbox_gen.exe` dựng sẵn) thì mã bitsliced được dựng thẳng từ ANF:
vẫn đúng nhưng nhiều phép toán hơn.

## Các chức năng

| # | Tệp | Chức năng |
|---|---|---|
| 1 | `Sinh_SBOX.py` | **Phương pháp 1.** Duyệt vét cạn không gian ANF bậc 2 theo quy tắc dịch vòng, lọc song ánh, DU ≤ 8, maxWalsh ≤ 16, BCT ≤ 16 → 720 S-box (160 DU=2, 240 DU=4, 320 DU=8). Chọn 3 đại diện: Ascon2 (#2, DU=2), Ascon3 (#245, DU=4), Ascon4 (#249, DU=4), in ANF theo quy ước SP 800-232, rồi **tự ghi** kết quả, bảng tra và mã bitsliced (xem Quy trình tự động). |
| 2 | `Danhgiasobranhvisaituyentinh.py` | Số nhánh vi sai B_d, số nhánh tuyến tính B_l, DU, NL. |
| 3 | `Tinh_SAC.py` | Ma trận SAC (hàng x0..x4, cột y0..y4), sai lệch trung bình/lớn nhất, số ô khác 0,5; tùy chọn vẽ heatmap. |
| 4 | `Tinh_BIC.py` | Tương quan BIC trung bình và lớn nhất. |
| 5 | `tinhdauvaohoasconColScore1.py` | Bảng wr, wc, wrev_dts, wrev_lts cho AsconTrailTool (ascnColScore1). Lưu `colscore_<S-box>.txt`. |
| 6 | `tinhchoascontrail1.py` | Các bảng weightListPerInput, directOutputListPerInput, affinePerInput, reverseOutputListPerInput, … cho AsconTrailTool (asconTrail), vi sai và tuyến tính. Lưu `trail_tables_<S-box>.txt`. |
| 7 | `ascon_AEAD_final_vn.py` | Ascon-AEAD128 (SP 800-232) với mọi S-box trong `sboxes.py` (hàm bitsliced lấy từ `sbox_bitslice.py`): KAT 4 vector, kiểm tra LUT 32/32, đối chiếu 1089 vector KAT chính thức, sinh tệp KAT 1089 vector cho từng phiên bản (thư mục `kat/`, kèm SHA-256), kiểm thử biên 54 trường hợp, kiểm thử chức năng, demo, dòng XCHK để đối chiếu với ESP32. |
| 8 | `sinh_bitslice.py` | Sinh mã C bitslice cho S-box theo khuôn cài đặt chuẩn Ascon (gọi `sbox_gen/sbox_gen.c`), rồi đồng bộ lại `sbox_bitslice.py` và `sbox_gen/sbox_bitslice_gen.h` với `sboxes.py`. Chức năng 1 và 10 đã tự gọi bước này; chỉ cần chạy tay khi muốn xem mã hoặc thử một bảng tra tự nhập. Cần gcc/clang (hoặc `sbox_gen.exe` dựng sẵn). |
| 9 | `kiemtra_kat.py` | Đối chiếu một tệp KAT bất kỳ (ví dụ do ESP32 in ra ở chế độ `KAT_DUMP`) với Python. |
| 10 | `Tim_SBOX_lop_affine.py` | **Phương pháp 2.** Tìm theo lớp tương đương affine có ràng buộc số nhánh: lấy đại diện 18 lớp hoán vị 5 bit bậc 2 có δ ≤ 8, λ ≤ 8 (phân loại 75 lớp của Božilov và cộng sự, ToSC 2017), duyệt vét cạn 83.328 × 83.328 cặp cơ sở (U, V) theo tiêu chí cơ sở – cơ sở đối ngẫu → chỉ lớp 68 (Ascon gốc) và lớp 70 đạt 3/3. Bỏ lớp 68; liệt kê cả 12 nghiệm 3/3 của lớp 70, gom theo ANF (bỏ đổi thứ tự bit, XOR hằng) → 1 S-box, khác S-box đã công bố; quét 32 × 32 biến thể hằng bằng `sbox_gen/quet_hang.c`, chọn không có điểm bất động rồi ít phép toán nhất (7 AND, 16 XOR, 2 NOT, 173.400 bảng tra); bỏ thêm điểm bất động đối còn 66.480, sắp xếp tăng dần và lấy vị trí #2437 → **Ascon5** (không ghi sẵn bảng tra hay tham số), rồi **tự ghi** kết quả, bảng tra và mã bitsliced. Cần numpy và gcc/clang, khoảng 2–4 phút. |

## Kết quả kiểm tra (chức năng 7)

- Ascon gốc khớp **1089/1089** vector của `LWC_AEAD_KAT_128_128.txt` chính thức (đặt sẵn trong thư mục);
  tệp KAT sinh lại trùng từng byte với tệp chính thức.
- Cả 5 S-box khớp 32/32 giá trị bảng tra; giải mã đúng và từ chối thẻ sai trên 1089/1089 vector;
  kiểm thử biên 54/54.
- SHA-256 của 5 tệp KAT sinh ra (sau khi chạy chức năng 1 và 10):

```
ascon   bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33
ascon2  9ee170321f4e706b6f87fd42a8ba2a45f06df1d99aae931a2a5bca0cc535c2cb
ascon3  42c46fcfd7206985daa75fa21ef9862465dbb9bfc69ebc398a5a306f03589112
ascon4  2ef0a56cdf67a426ed7dce332e6f9768ca5c8a79236bdb07bbac8a03d3f1c3f7
ascon5  77b5f844e487d2aa278b4e2bf20a485d3463a4126d3c5c157b4d45634ff1a4f0
```

## Cài đặt S-box bitslice

Các S-box trong `sbox_bitslice.py` / `sbox_gen/sbox_bitslice_gen.h` (chép header này sang Ascon_ESP32)
dùng cùng khuôn của cài đặt chuẩn Ascon, do `sbox_gen` sinh ra:

| S-box | AND | XOR | NOT | Tổng |
|---|---|---|---|---|
| Ascon gốc | 5 | 11 | 6 | 22 |
| Ascon2 | 10 | 26 | 0 | 36 |
| Ascon3 | 8 | 21 | 3 | 32 |
| Ascon4 | 8 | 21 | 3 | 32 |
| Ascon5 | 7 | 16 | 2 | 25 |

Chi tiết công cụ: `sbox_gen/README.md`.

## Đối chiếu với ESP32

1. Trong `Ascon_ESP32/src/main.cpp` đặt `#define KAT_DUMP 1`, nạp lên board, lưu toàn bộ log Serial
   thành tệp (ví dụ dùng bộ lọc `log2file` của PlatformIO Monitor).
2. Chạy chức năng 9, chọn S-box, nhập đường dẫn tệp log. Chương trình tự tách phần của S-box đó
   (giữa `# BEGIN KAT <tên>` và `# END KAT <tên>`), so từng vector và so SHA-256 với tệp do Python sinh.
   Kết quả mong đợi: `khớp: 1089, lệch: 0` và `Trùng từng byte với tệp KAT của Python: CÓ`.
