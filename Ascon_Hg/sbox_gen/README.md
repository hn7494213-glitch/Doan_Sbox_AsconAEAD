# Bộ sinh code bitslice cho S-box 5 bit (khuôn cài đặt chuẩn Ascon)

Đưa vào bảng tra (LUT) 32 giá trị của một S-box 5 bit bậc 2, chương trình in ra
hàm C bitslice theo đúng khuôn cài đặt chuẩn của Ascon:

```
nạp s[] → lớp XOR vào → t_k = (~)x_a & x_b → x_i ^= t_k → lớp XOR ra → NOT → ghi s[]
```

Với S-box gốc của Ascon, chương trình sinh lại đúng cài đặt chuẩn (5 AND, 11 XOR, 6 NOT).
Muốn S-box khác thì chỉ cần đổi LUT.

## Nội dung thư mục

| Tệp | Vai trò |
|---|---|
| `sbox_gen.c` | Chương trình sinh code (viết bằng C) |
| `gen_all.sh` | Script sinh lại header cho mọi S-box có trong `../sboxes.py` (gọi `sinh_bitslice.py --cap-nhat`) và chạy kiểm thử |
| `sbox_bitslice_gen.h` | TỰ SINH (chức năng 1, 10, 8 của `main.py`): hàm `sbox_<tên>` cho mọi S-box trong `sboxes.py`, kèm bảng `SBOX_GEN_DS` (tên, hàm, bảng tra). Ban đầu chỉ có `sbox_ascon` |
| `out_<tên>.h` | Bộ đệm mã của từng S-box (dòng đầu ghi bảng tra); bảng tra không đổi thì không chạy lại sbox_gen |
| `test_sbox_gen.c` | Kiểm thử vét cạn 32 đầu vào × 64 lát bit cho mọi hàm trong `SBOX_GEN_DS`, so với bảng tra của nó và với cài đặt chuẩn |
| `quet_hang.c` | Dùng lại mô hình chi phí của `sbox_gen.c`, đếm AND/XOR/NOT cho cả 32 × 32 biến thể hằng S(x ⊕ b) ⊕ c trong một lần chạy (dùng ở chức năng 10, bước 5). Biên dịch: `gcc -O2 -o quet_hang quet_hang.c` (cùng thư mục với `sbox_gen.c`) |

## Yêu cầu

- Có `gcc` (Linux, macOS, hoặc Windows dùng WSL/MSYS2).
- Khoảng 200 MB RAM khi chạy `sbox_gen` (để chứa các bảng BFS).

## Cách 1 – Sinh cho mọi S-box trong sboxes.py (thường không cần: chức năng 1 và 10 đã tự làm)

```sh
cd sbox_gen
sh gen_all.sh
```

Script sẽ:
1. Biên dịch `sbox_gen.c` (nếu cần).
2. Sinh lại `sbox_bitslice_gen.h` và `../sbox_bitslice.py` cho mọi S-box trong `sboxes.py`
   (S-box đã có trong bộ đệm `out_<tên>.h` thì không chạy lại; lần đầu Ascon2 lâu nhất ~1,5 phút).
3. Biên dịch và chạy `test_sbox_gen.c`. Kết quả đúng (sau khi đã chạy chức năng 1 và 10) sẽ in:

```
ascon          64/64 lát đúng
ascon2         64/64 lát đúng
ascon3         64/64 lát đúng
ascon4         64/64 lát đúng
ascon5         64/64 lát đúng
Ascon (chuẩn) 64/64 lát đúng
TẤT CẢ ĐÚNG
```

## Cách 2 – Sinh cho một S-box bất kỳ

```sh
gcc -O2 -o sbox_gen sbox_gen.c
./sbox_gen <ten_ham> <32 giá trị hex của LUT>  > ten_file.h
```

Ví dụ:

```sh
./sbox_gen ascon2 00 1e 1d 02 1b 0c 04 12 17 03 18 0d 08 15 05 19 \
                  0f 01 06 09 11 16 1a 1c 10 14 0b 0e 0a 07 13 1f  > ascon2.h
```

- Hàm C sinh ra (tên `sbox_<ten_ham>`) được in ra màn hình (stdout), dùng `>` để ghi vào tệp.
- Dòng thống kê (số AND/XOR/NOT, đã kiểm 32/32 đầu vào) in ra stderr, vẫn hiện trên màn hình.

**Quy ước bit:** LUT viết theo chỉ số `S[x]`, với `x0` (lấy từ `s[0]`) là **bit cao nhất (MSB)**
của chỉ số, giống đặc tả Ascon (NIST SP 800-232). Ví dụ `S[0x01]` là đầu ra khi `x4 = 1`, các bit còn lại bằng 0.

### Thông báo lỗi có thể gặp

| Thông báo | Ý nghĩa |
|---|---|
| `LUT không phải hoán vị 5 bit` | 32 giá trị nhập vào bị trùng hoặc thiếu |
| `S-box có bậc > 2` | Khuôn này chỉ áp dụng cho S-box bậc đại số 2 |
| `LỖI: mô phỏng sai` | Không nên xảy ra; nếu gặp hãy kiểm tra lại LUT |

## Thêm S-box mới vào `gen_all.sh`

Mở `gen_all.sh`, chép thêm một dòng giống các dòng `./sbox_gen ...` có sẵn, đổi tên hàm và LUT:

```sh
./sbox_gen ascon5 <32 giá trị hex>; echo
```

Nếu muốn kiểm thử luôn S-box mới, thêm LUT của nó vào mảng `LUT[][]` và tên hàm vào mảng `f[]`
trong `test_sbox_gen.c`.

## Dùng các hàm trong mã nguồn Ascon (ví dụ trên ESP32)

```c
#include "sbox_bitslice_gen.h"

/* trong hàm vòng p = p_L ∘ p_S ∘ p_C */
s->x[2] ^= C;                 /* p_C: cộng hằng số vòng   */
sbox_ascon2(s->x);            /* p_S: thay bằng S-box cần dùng (sbox_ascon / sbox_ascon2 / 3 / 4) */
/* p_L: lớp tuyến tính giữ nguyên */
```

Hàm nhận mảng `uint64_t s[5]` là 5 từ trạng thái Ascon (S0…S4); 64 S-box chạy song song trên 64 cột.

## Kết quả (sau khi chạy chức năng 1 và 10)

| S-box | AND | XOR | NOT | Tổng phép toán |
|---|---|---|---|---|
| Ascon gốc | 5 | 11 | 6 | 22 |
| Ascon2 | 10 | 26 | 0 | 36 |
| Ascon3 | 8 | 21 | 3 | 32 |
| Ascon4 | 8 | 21 | 3 | 32 |
| Ascon5 | 7 | 16 | 2 | 25 |

Ascon2/3/4 cần nhiều hơn 5 AND vì chúng không tương đương affine với χ của Ascon
(DU lần lượt là 2, 4, 4 so với 8 của S-box gốc), nên không thể dùng đúng lõi χ.
Ascon5 có cùng DU = 8 với S-box gốc nhưng thuộc lớp tương đương affine khác (lớp 70, Ascon
thuộc lớp 68), nên cần 7 AND trong khuôn này.

## Nguyên lý (tóm tắt)

1. Viết S-box dưới dạng `S = A2 ∘ Q ∘ A1`, với A1, A2 affine và Q là lõi gồm các tích `x_a & x_b`.
2. Duyệt mọi phép đổi biến affine đầu vào (GL(5,2) × hằng số); số tích trong ANF = số AND. Giữ các phép đổi biến cho ít tích nhất.
3. Với mỗi phép đổi biến, thử các cách đặt dấu `~` cho từng tích; tính lớp ra và cách cộng tích vào biến.
4. Số lệnh `xi ^= xj` của lớp vào/lớp ra lấy từ tìm kiếm theo chiều rộng (BFS) trên GL(5,2); hoán vị biến làm miễn phí khi nạp/ghi `s[]`.
5. Chọn nghiệm ít AND nhất, rồi ít phép toán nhất, rồi ít NOT nhất; cuối cùng mô phỏng lại code trên cả 32 đầu vào.

Với Ascon2 (10 tích) chương trình dò dần từng tích thay vì thử hết, nên 36 phép toán là kết quả tốt nhất tìm được, chưa chứng minh là tối ưu.
