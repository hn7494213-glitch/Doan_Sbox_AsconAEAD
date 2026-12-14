"""
Tinh_BIC.py - Tiêu chuẩn độc lập bit (BIC) của S-box 5 bit.
Đánh số bit theo quy ước SP 800-232 (x0, y0 là bit cao nhất). Chọn S-box khi chạy.
"""
import numpy as np
from itertools import combinations
from sboxes import chon_sbox

N    = 5        # số bit (Ascon: 5x5)
SIZE = 1 << N   # số phần tử = 32

def bic(sbox):
    # Ma trận bit ra: out[j][x] = bit thứ j của S(x)
    out = np.array(
        [[(sbox[x] >> (N-1-j)) & 1 for x in range(SIZE)] for j in range(N)],
        dtype=np.int8
    )
    xs, corrs = np.arange(SIZE), []
    for i in range(N):
        # Bước 2-3: flip bit i, tính biến thác đổ Δi_fj(x)
        d = (out ^ out[:, xs ^ (1 << (N-1-i))]).astype(np.int8)
        # Bước 4: tính |correlation| mọi cặp (j,k)
        for j, k in combinations(range(N), 2):
            ex, ey = d[j].mean(), d[k].mean()
            vx, vy = ex*(1-ex), ey*(1-ey)
            if vx < 1e-12 or vy < 1e-12:
                corrs.append(0.0)
            else:
                corrs.append(abs((np.mean(d[j]*d[k]) - ex*ey) / np.sqrt(vx*vy)))
    # Bước 5: tổng hợp
    return float(np.mean(corrs)), float(np.max(corrs))

def main():
    for name, sbox in chon_sbox():
        avg_corr, max_corr = bic(sbox)
        print("=" * 40)
        print(f"  KẾT QUẢ BIC - {name}")
        print("=" * 40)
        print(f"  Tương quan trung bình : {avg_corr:.4f}")
        print(f"  Tương quan lớn nhất   : {max_corr:.4f}")
        print("=" * 40)


if __name__ == "__main__":
    main()
