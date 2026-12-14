 
"""
Danhgiasobranhvisaituyentinh.py - Số nhánh vi sai B_d, số nhánh tuyến tính B_l,
độ đồng đều vi sai DU và độ phi tuyến NL của S-box.
Chọn S-box khi chạy (không cần sửa code). Bảng tra theo quy ước SP 800-232 (sboxes.py).
"""
from sboxes import chon_sbox, lut_str

N = 5           # so bit cua S-hop
FULL = 1 << N   # 32
 
 
# =====================================================================
# 2. CAC HAM TIEN ICH
# =====================================================================
def popcount(x):
    return bin(x).count("1")
 
 
def is_permutation(sbox):
    return sorted(sbox) == list(range(FULL))
 
 
def build_ddt(sbox):
    """Bang phan bo vi sai DDT[dx][dy] = so cap x thoa S(x) xor S(x xor dx) = dy."""
    ddt = [[0] * FULL for _ in range(FULL)]
    for x in range(FULL):
        for dx in range(FULL):
            dy = sbox[x] ^ sbox[x ^ dx]
            ddt[dx][dy] += 1
    return ddt
 
 
def walsh_component(sbox, b):
    """Bien doi Walsh-Hadamard cua thanh phan tuyen tinh f_b(x) = <b, S(x)> (parity)."""
    v = [1 - 2 * (popcount(b & sbox[x]) & 1) for x in range(FULL)]
    for i in range(N):
        step = 1 << i
        for j in range(0, FULL, step * 2):
            for k in range(j, j + step):
                u, w = v[k], v[k + step]
                v[k], v[k + step] = u + w, u - w
    return v
 
 
def build_lat_nonzero_mask_pairs(sbox):
    """Tra ve tap hop cac cap (a,b) voi a,b != 0 ma tuong quan Walsh W(a,b) != 0."""
    pairs = set()
    for b in range(1, FULL):
        W = walsh_component(sbox, b)
        for a in range(1, FULL):
            if W[a] != 0:
                pairs.add((a, b))
    return pairs
 
 
# =====================================================================
# 3. SO NHANH VI SAI (DIFFERENTIAL BRANCH NUMBER)
# =====================================================================
def differential_branch_number(sbox):
    ddt = build_ddt(sbox)
    best = None
    for dx in range(1, FULL):          # dx = 0 khong tinh (khong phai vi sai thuc su)
        for dy in range(FULL):
            if ddt[dx][dy] != 0:
                b = popcount(dx) + popcount(dy)
                if best is None or b < best:
                    best = b
    return best
 
 
# =====================================================================
# 4. SO NHANH TUYEN TINH (LINEAR BRANCH NUMBER)
# =====================================================================
def linear_branch_number(sbox):
    pairs = build_lat_nonzero_mask_pairs(sbox)   # a,b deu != 0
    best = None
    for (a, b) in pairs:
        w = popcount(a) + popcount(b)
        if best is None or w < best:
            best = w
    return best
 
 
# =====================================================================
# (Tuy chon them) DU va NL de doi chieu nhanh, khong bat buoc dung
# =====================================================================
def diff_uniformity(sbox):
    ddt = build_ddt(sbox)
    m = 0
    for dx in range(1, FULL):
        for dy in range(FULL):
            if ddt[dx][dy] > m:
                m = ddt[dx][dy]
    return m
 
 
def nonlinearity(sbox):
    m = 0
    for b in range(1, FULL):
        W = walsh_component(sbox, b)
        m = max(m, max(abs(w) for w in W))
    return (FULL // 2) - m // 2
 
 
# =====================================================================
# 5. MAIN: bo comment dong nao muon tinh, comment lai dong khong can
# =====================================================================
def main():
    for name, sbox in chon_sbox():
        print()
        print(f"=== {name} ===")
        print("LUT:", lut_str(sbox))
        print("Là song ánh hợp lệ:", is_permutation(sbox))
        print("Số nhánh vi sai     B_d =", differential_branch_number(sbox))
        print("Số nhánh tuyến tính B_l =", linear_branch_number(sbox))
        print("Độ đồng đều vi sai  DU  =", diff_uniformity(sbox))
        print("Độ phi tuyến        NL  =", nonlinearity(sbox))


if __name__ == "__main__":
    main()
