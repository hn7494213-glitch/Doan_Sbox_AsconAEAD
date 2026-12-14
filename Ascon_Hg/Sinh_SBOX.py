"""
Sinh_SBOX.py - Sinh và sàng lọc S-box 5 bit bậc 2 theo quy tắc dịch vòng.

Chương trình KHÔNG biết trước ANF/LUT của S-box nào. Nó chỉ:
  1. Duyệt vét cạn không gian hàm Boolean bậc 2 có dạng
     y_k = c ⊕ (tổ hợp tuyến tính) ⊕ (tối đa 3 đơn thức bậc 2), các bit ra sinh bằng dịch vòng.
  2. Lọc song ánh, tính DU, maxWalsh (NL) và BCT; giữ các S-box có DU ≤ 8, maxWalsh ≤ 16, BCT ≤ 16.
  3. Sắp xếp theo (DU tăng dần, rồi maxWalsh, rồi BCT). Kết quả: 720 S-box
     (160 S-box DU = 2, 240 S-box DU = 4, 320 S-box DU = 8).
  4. Chọn 3 đại diện theo thứ hạng trong danh sách đã sắp xếp:
       - vị trí #2   (tầng DU = 2)  -> Ascon2
       - vị trí #245 (tầng DU = 4)  -> Ascon3
       - vị trí #249 (tầng DU = 4)  -> Ascon4

Về quy ước bit: trong quá trình SINH, x_i được lấy là bit thứ i tính từ bit thấp. Việc đảo
thứ tự bit đồng thời ở đầu vào và đầu ra không làm thay đổi DU, NL, BCT, nên kết quả sàng lọc
không đổi. Bảng tra (LUT) in ra được dùng nguyên văn làm bảng tra chuẩn của S-box và được hiểu
theo quy ước SP 800-232 (x0 = bit cao nhất). Vì vậy ANF in ra ở đây được viết theo quy ước
SP 800-232, khớp với mục 2.4.1 của báo cáo và với mã nguồn Ascon-AEAD.

Kết quả được TỰ ĐỘNG ghi vào ket_qua_sbox.json, bảng tra vào sboxes.py, mã bitsliced vào
sbox_bitslice.py và sbox_gen/sbox_bitslice_gen.h; các chức năng khác dùng được ngay.

Chạy: python Sinh_SBOX.py   (hoặc chức năng 1 trong main.py)
"""

import itertools

N = 5
FULL = 1 << N  # 32
# Vị trí (thứ hạng, đếm từ 0 như chỉ số Python) của 3 đại diện trong danh sách đã sắp xếp
VI_TRI = {"Ascon2": 2, "Ascon3": 245, "Ascon4": 249}
QUAD_ALL = list(itertools.combinations(range(N), 2))


# =====================================================================
# 1. CAC HAM DANH GIA TINH CHAT MAT MA 
# =====================================================================
def popcount(x):
    return bin(x).count("1")

def is_permutation(sbox):
    return sorted(sbox) == list(range(FULL))

def ddt_uniformity(sbox):
    m = 0
    for dx in range(1, FULL):
        cnt = [0] * FULL
        for x in range(FULL):
            cnt[sbox[x] ^ sbox[x ^ dx]] += 1
        m = max(m, max(cnt))
    return m

def walsh_component(sbox, b):
    v = [1 - 2 * (popcount(b & sbox[x]) & 1) for x in range(FULL)]
    for i in range(N):
        step = 1 << i
        for j in range(0, FULL, step * 2):
            for k in range(j, j + step):
                a, c = v[k], v[k + step]
                v[k], v[k + step] = a + c, a - c
    return v

def max_walsh(sbox):
    m = 0
    for b in range(1, FULL):
        m = max(m, max(abs(w) for w in walsh_component(sbox, b)))
    return m

def nonlinearity(sbox):
    return (FULL // 2) - max_walsh(sbox) // 2

def bct_uniformity(sbox):
    inv = [0] * FULL
    for x in range(FULL):
        inv[sbox[x]] = x
    m = 0
    for dx in range(1, FULL):
        for dy in range(1, FULL):
            cnt = 0
            for x in range(FULL):
                if inv[sbox[x] ^ dy] ^ inv[sbox[x ^ dx] ^ dy] == dx:
                    cnt += 1
            m = max(m, cnt)
    return m

def fixed_points(sbox):
    return sum(1 for x in range(FULL) if sbox[x] == x)

def mobius_transform(outbits):
    f = outbits[:]
    for i in range(N):
        step = 1 << i
        for j in range(0, FULL, step * 2):
            for k in range(j, j + step):
                f[k + step] ^= f[k]
    return f

def anf_string_from_sbox_bit(sbox, bit):
    outbits = [(sbox[x] >> bit) & 1 for x in range(FULL)]
    coeffs = mobius_transform(outbits)
    terms = []
    for m in range(FULL):
        if coeffs[m]:
            terms.append("1" if m == 0 else "".join(f"x{i}" for i in range(N) if (m >> i) & 1))
    return " \u2295 ".join(terms)

def anf_sp800232(sbox, j):
    """ANF của bit ra y_j theo quy ước SP 800-232: x_i = bit (4-i) của chỉ số, y_j = bit (4-j)."""
    outbits = [(sbox[x] >> (N - 1 - j)) & 1 for x in range(FULL)]
    coeffs = mobius_transform(outbits)          # chỉ số m: bit k của m <-> x_(4-k)
    terms = []
    for m in range(FULL):
        if coeffs[m]:
            vars_ = [f"x{N - 1 - k}" for k in range(N) if (m >> k) & 1]
            terms.append((len(vars_), sorted(vars_), "1" if m == 0 else "".join(sorted(vars_))))
    terms.sort(key=lambda t: (t[0], t[1]))
    return " \u2295 ".join(t[2] for t in terms)

# =====================================================================
# 2. XAY S-BOX THEO QUY TAC DICH VONG
# =====================================================================
def build_rotation_sbox(const, lin_idx, quad_pairs):
    sbox = [0] * FULL
    for x in range(FULL):
        bits = [(x >> i) & 1 for i in range(N)]
        y = 0
        for k in range(N):
            v = const
            for i in lin_idx:
                v ^= bits[(i + k) % N]
            for (i, j) in quad_pairs:
                v ^= bits[(i + k) % N] & bits[(j + k) % N]
            y |= v << k
        sbox[x] = y
    return sbox

# =====================================================================
# 3. DUYET VET CAN 
# =====================================================================
def search_rotation_sboxes(max_quad=3, du_limit=8, walsh_limit=16, bct_limit=16):
    results = []
    for nq in range(1, max_quad + 1):
        for quad_pairs in itertools.combinations(QUAD_ALL, nq):
            for lin_mask in range(FULL):
                lin_idx = [i for i in range(N) if (lin_mask >> i) & 1]
                for const in (0, 1):
                    sbox = build_rotation_sbox(const, lin_idx, quad_pairs)
                    if not is_permutation(sbox):
                        continue
                    du = ddt_uniformity(sbox)
                    if du > du_limit:
                        continue
                    mw = max_walsh(sbox)
                    if mw > walsh_limit:
                        continue
                    bctu = bct_uniformity(sbox)
                    if bctu > bct_limit:
                        continue
                    results.append(dict(const=const, lin_idx=lin_idx, quad_pairs=quad_pairs,
                                         sbox=sbox, DU=du, maxWalsh=mw, BCT=bctu))
    results.sort(key=lambda r: (r["DU"], r["maxWalsh"], r["BCT"]))
    return results

# =====================================================================
# 4. CHAY CHUONG TRINH CHINH
# =====================================================================
def main():
    print("Đang duyệt vét cạn toàn bộ không gian ANF bậc 2 (chưa biết kết quả)...")
    results = search_rotation_sboxes()
    print(f"Tìm thấy {len(results)} ứng viên song ánh đạt DU<=8, maxWalsh<=16, BCT<=16.\n")

    # Xem pho phan bo DU de biet co bao nhieu "tang" chat luong
    from collections import Counter
    du_spectrum = Counter(r["DU"] for r in results)
    print("Phổ phân bố DU trong danh sách:", dict(sorted(du_spectrum.items())))
    print()

    # Chọn đại diện theo thứ hạng trong danh sách đã sắp xếp (xem mô tả đầu file).
    picks = {
        "Ascon2": VI_TRI["Ascon2"],
        "Ascon3": VI_TRI["Ascon3"],
        "Ascon4": VI_TRI["Ascon4"],
    }

    ket_qua = {}
    for name, vt in picks.items():
        r = results[vt]
        sbox = r["sbox"]
        print(f"=== {name} (vị trí #{vt}, tầng DU = {r['DU']}) ===")
        print("Tham số tìm được (const, lin_idx, quad_pairs):",
              r["const"], r["lin_idx"], r["quad_pairs"])
        print("LUT:", " ".join(f"{v:02x}" for v in sbox))
        print("DU =", r["DU"], " NL =", (FULL // 2) - r["maxWalsh"] // 2,
              " BCT =", r["BCT"], " điểm bất động =", fixed_points(sbox))
        print("ANF theo quy ước SP 800-232 (x0 = bit lấy từ S0 = bit cao nhất):")
        for j in range(N):
            print(f"  y{j} = " + anf_sp800232(sbox, j))
        print()
        ket_qua[name] = {
            "phuong_phap": "1 - quy tắc dịch vòng (Sinh_SBOX.py)",
            "vi_tri": vt, "so_ung_vien": len(results),
            "tham_so": f"const = {r['const']}, lin_idx = {list(r['lin_idx'])}, "
                       f"quad_pairs = {[tuple(q) for q in r['quad_pairs']]}",
            "LUT": sbox,
            "DU": r["DU"], "NL": (FULL // 2) - r["maxWalsh"] // 2, "BCT": r["BCT"],
            "diem_bat_dong": fixed_points(sbox),
            "ANF": [f"y{j} = " + anf_sp800232(sbox, j) for j in range(N)],
        }

    # Tự động: ghi file kết quả + bảng tra (sboxes.py) + mã bitsliced (sbox_bitslice.py, .h)
    import sboxes
    import sinh_bitslice
    sboxes.luu_ket_qua(ket_qua)
    sinh_bitslice.cap_nhat_bitslice()


if __name__ == "__main__":
    main()
