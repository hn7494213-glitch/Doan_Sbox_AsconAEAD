#!/bin/sh
# Sinh lại sbox_bitslice_gen.h (và sbox_bitslice.py) cho mọi S-box có trong sboxes.py, rồi chạy kiểm thử.
# Bảng tra KHÔNG ghi sẵn ở đây: lấy từ sboxes.py (do chức năng 1 và 10 của main.py sinh ra).
set -e
cd "$(dirname "$0")"
(cd .. && python3 sinh_bitslice.py --cap-nhat)
gcc -O2 -Wall -Wextra -o test_sbox_gen test_sbox_gen.c && ./test_sbox_gen
