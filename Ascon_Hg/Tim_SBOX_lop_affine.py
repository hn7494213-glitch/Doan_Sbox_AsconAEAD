"""
Tim_SBOX_lop_affine.py - PHƯƠNG PHÁP 2: tìm S-box 5 bit bậc 2 theo lớp tương đương affine,
có ràng buộc số nhánh vi sai và số nhánh tuyến tính bằng 3 (như S-box Ascon gốc).

Ý tưởng
  - Mọi hoán vị 5 bit bậc 2 thuộc một trong 75 lớp tương đương affine
    (D. Božilov, B. Bilgin, H. A. Şahin, "A Note on 5-bit Quadratic Permutations' Classification",
    IACR ToSC 2017(1), tr. 398-404). Bài báo cho đại diện của từng lớp và cho biết S-box của
    Keccak/Ascon thuộc lớp 68.
  - Biến đổi affine S' = A∘S∘B (A, B khả nghịch) KHÔNG đổi DU, độ phi tuyến, BCT, bậc đại số,
    nhưng LÀM ĐỔI số nhánh. Vì vậy với mỗi lớp cần hỏi: có tồn tại A, B để S' đạt số nhánh 3/3?
  - Tiêu chí cơ sở - cơ sở đối ngẫu (đề tài xây dựng): đặt U = các cột của B, V = các cột của A^-1.
        Số nhánh vi sai của S' = 3     <=>  DDT_S(u, v) = 0   với mọi u ∈ U, v ∈ V
        Số nhánh tuyến tính của S' = 3 <=>  LAT_S(u*, v*) = 0 với mọi u* ∈ U*, v* ∈ V*
    trong đó U*, V* là cơ sở đối ngẫu (các hàng của ma trận nghịch đảo của ma trận có cột U, V).
    Nhờ đó có thể duyệt vét cạn mọi cặp cơ sở (83.328 x 83.328) cho từng lớp.

Các bước
  1. Lấy đại diện các lớp có δ <= 8 và λ <= 8 (không kém S-box Ascon gốc; theo bảng của bài báo,
     57 lớp còn lại có δ >= 16 hoặc λ >= 16 nên bị loại ngay).
  2. Với mỗi lớp: tính DU, độ phi tuyến, BCT và kiểm tra có đạt số nhánh vi sai = 3,
     tuyến tính = 3, cả hai = 3/3 hay không.
  3. Trong các lớp đạt 3/3, bỏ lớp 68 (theo bài báo, đây là lớp của S-box Keccak/Ascon) -> lớp 70.
     Liệt kê MỌI cặp (U, V) đạt 3/3 của lớp 70 (12 cặp), dựng S' = A∘R∘B cho từng cặp, rồi gom
     các S-box có ANF giống nhau sau khi bỏ khác biệt "tầm thường" (đổi thứ tự bit, XOR hằng
     vào/ra). Kết quả: cả 12 cặp cho cùng MỘT S-box.
  4. Loại S-box đã công bố: các thuật toán đã biết dùng lớp 68 (Keccak, Ascon...) hoặc 74 (Fides,
     PRIMATEs), khác lớp nên khác ANF; trong lớp 70 chỉ có đại diện của bài báo (số nhánh 2/2,
     khác ANF với nghiệm ở bước 3).
  5. Chọn cài đặt bitsliced ít phép toán nhất: quét 32 x 32 biến thể hằng S(x ⊕ b) ⊕ c bằng
     sbox_gen/quet_hang.c (cùng mô hình chi phí với sbox_gen.c; đổi thứ tự bit không đổi chi phí).
     Tiêu chí như S-box Ascon gốc: không có điểm bất động, rồi ít AND, ít tổng phép toán, ít NOT
     -> 7 AND, 16 XOR, 2 NOT, gồm 173.400 bảng tra (tính cả cách đánh số bit vào/ra).
     (Nếu bỏ điều kiện điểm bất động thì có biến thể 24 phép toán nhưng luôn có điểm bất động.)
  6. Bỏ thêm S-box có điểm bất động đối (S(x) = x ⊕ 11111) -> 66.480 S-box có cùng mọi tính chất
     mật mã. Sắp xếp bảng tra tăng dần, lấy S-box ở vị trí VI_TRI_CHON (= 2437) làm Ascon5
     (giống cách phương pháp 1 chọn Ascon2/3/4 theo vị trí). Kiểm tra lại ANF, số phép toán,
     song ánh, DU, NL, BCT, số nhánh, điểm bất động và in ANF.
  Chương trình không chứa sẵn bảng tra hay tham số biến đổi của S-box nào; dữ liệu đầu vào chỉ là
  bảng đại diện các lớp tương đương affine của bài báo trên và vị trí được chọn.

Quy ước bit: bảng tra (LUT) được hiểu theo SP 800-232 (x0 = bit lấy từ S0 = bit cao nhất của
chỉ số), giống Sinh_SBOX.py. Các tính chất DU, NL, BCT, số nhánh không phụ thuộc quy ước này.

Chạy: python Tim_SBOX_lop_affine.py   (hoặc chức năng 10 trong main.py; cần numpy và gcc/clang cho bước 5; khoảng 2-4 phút)
Phần tìm kiếm không dùng dữ liệu của file khác (phương pháp 1 nằm ở Sinh_SBOX.py). Kết quả được TỰ ĐỘNG
ghi vào ket_qua_sbox.json, bảng tra vào sboxes.py, mã bitsliced vào sbox_bitslice.py và
sbox_gen/sbox_bitslice_gen.h; các chức năng khác dùng được Ascon5 ngay.
"""

import itertools
import sys

try:
    import numpy as np
except ImportError:
    sys.exit("Cần cài numpy: pip install numpy")

N = 5
FULL = 1 << N

# =====================================================================
# 0. DỮ LIỆU: đại diện các lớp có δ <= 8, λ <= 8 (Bảng 1, 2 của Božilov và cộng sự, 2017)
#    lớp: (δ, λ, MC theo bài báo, bảng tra đại diện)
#    λ theo định nghĩa của bài báo = max |#{<a,x> = <b,S(x)>} - 16| = maxWalsh / 2
# =====================================================================
CLASSES = {
    53: (8, 8, 5, [0, 1, 2, 3, 4, 5, 7, 6, 8, 10, 12, 14, 16, 18, 21, 23, 9, 13, 11, 15, 24, 28, 27, 31, 25, 30, 29, 26, 20, 19, 17, 22]),
    57: (8, 8, 6, [0, 1, 2, 3, 4, 5, 7, 6, 8, 16, 10, 18, 12, 20, 15, 23, 9, 24, 13, 28, 14, 31, 11, 26, 25, 17, 29, 21, 30, 22, 27, 19]),
    59: (8, 8, 5, [0, 1, 2, 3, 4, 5, 7, 6, 8, 16, 10, 18, 12, 20, 15, 23, 9, 26, 13, 30, 14, 29, 11, 24, 17, 27, 21, 31, 22, 28, 19, 25]),
    61: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 11, 7, 16, 28, 19, 31, 12, 14, 15, 13, 20, 22, 25, 27, 18, 29, 30, 17, 24, 23, 26, 21]),
    62: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 11, 7, 16, 28, 19, 31, 12, 14, 15, 13, 20, 22, 25, 27, 29, 18, 17, 30, 23, 24, 21, 26]),
    63: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 11, 7, 16, 28, 19, 31, 12, 14, 15, 13, 21, 23, 24, 26, 18, 29, 30, 17, 25, 22, 27, 20]),
    64: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 11, 7, 16, 28, 19, 31, 12, 14, 15, 13, 21, 23, 24, 26, 29, 18, 17, 30, 22, 25, 20, 27]),
    65: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 16, 28, 7, 11, 31, 19, 12, 14, 20, 22, 13, 15, 27, 25, 17, 30, 29, 18, 21, 26, 23, 24]),
    66: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 16, 28, 7, 11, 31, 19, 12, 14, 20, 22, 15, 13, 25, 27, 17, 30, 29, 18, 23, 24, 21, 26]),
    67: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 10, 16, 28, 7, 11, 31, 19, 12, 14, 21, 23, 15, 13, 24, 26, 20, 27, 25, 22, 18, 29, 17, 30]),
    68: (8, 8, 5, [0, 1, 2, 3, 4, 5, 8, 9, 6, 16, 10, 28, 13, 27, 15, 25, 7, 20, 12, 31, 11, 24, 14, 29, 18, 22, 23, 19, 17, 21, 26, 30]),
    69: (8, 8, 6, [0, 1, 2, 3, 4, 5, 8, 9, 6, 16, 10, 28, 13, 27, 15, 25, 7, 31, 12, 20, 14, 22, 11, 19, 23, 24, 18, 29, 17, 30, 26, 21]),
    70: (8, 8, 5, [0, 1, 2, 3, 4, 5, 8, 9, 6, 16, 10, 28, 15, 25, 13, 27, 7, 20, 14, 29, 12, 31, 11, 24, 21, 17, 18, 22, 19, 23, 26, 30]),
    71: (4, 8, 6, [0, 1, 2, 3, 4, 6, 8, 10, 5, 12, 16, 25, 7, 13, 28, 22, 9, 15, 17, 23, 11, 14, 29, 24, 26, 20, 21, 27, 30, 19, 31, 18]),
    72: (4, 8, 5, [0, 1, 2, 3, 4, 6, 8, 10, 5, 12, 16, 25, 7, 13, 28, 22, 9, 15, 24, 30, 11, 14, 20, 17, 27, 21, 29, 19, 31, 18, 23, 26]),
    73: (4, 8, 6, [0, 1, 2, 3, 4, 6, 8, 10, 5, 12, 16, 25, 13, 7, 22, 28, 9, 14, 19, 20, 15, 11, 27, 31, 24, 23, 21, 26, 18, 30, 17, 29]),
    74: (2, 4, 8, [0, 1, 2, 4, 3, 8, 16, 28, 5, 10, 25, 17, 18, 23, 31, 29, 6, 20, 13, 24, 19, 11, 9, 22, 27, 7, 14, 21, 26, 12, 30, 15]),
    75: (2, 4, 7, [0, 1, 2, 4, 3, 8, 16, 28, 5, 10, 26, 18, 17, 20, 31, 29, 6, 21, 24, 12, 22, 15, 25, 7, 14, 19, 13, 23, 9, 30, 27, 11]),
}

# =====================================================================
# 1. TÍNH CHẤT MẬT MÃ CỦA S-BOX
# =====================================================================
def popcount(x):
    return bin(x).count("1")


def parity(x):
    return popcount(x) & 1


def ddt(sbox):
    t = [[0] * FULL for _ in range(FULL)]
    for a in range(FULL):
        for x in range(FULL):
            t[a][sbox[x] ^ sbox[x ^ a]] += 1
    return t


def lat(sbox):
    """LAT[a][b] = Σ_x (-1)^(<a,x> ⊕ <b,S(x)>)  (hệ số Walsh)."""
    return [[sum(1 - 2 * (parity(a & x) ^ parity(b & sbox[x])) for x in range(FULL)) for b in range(FULL)]
            for a in range(FULL)]


def bct_uniformity(sbox):
    inv = [0] * FULL
    for x in range(FULL):
        inv[sbox[x]] = x
    m = 0
    for a in range(1, FULL):
        for b in range(1, FULL):
            m = max(m, sum(1 for x in range(FULL) if inv[sbox[x] ^ b] ^ inv[sbox[x ^ a] ^ b] == a))
    return m


def properties(sbox):
    D, L = ddt(sbox), lat(sbox)
    du = max(D[a][b] for a in range(1, FULL) for b in range(FULL))
    mw = max(abs(L[a][b]) for a in range(FULL) for b in range(1, FULL))
    bd = min(popcount(a) + popcount(b) for a in range(1, FULL) for b in range(FULL) if D[a][b])
    bl = min(popcount(a) + popcount(b) for a in range(FULL) for b in range(1, FULL) if L[a][b])
    return dict(DU=du, NL=FULL // 2 - mw // 2, maxWalsh=mw, BCT=bct_uniformity(sbox), Bd=bd, Bl=bl,
                fixed=sum(1 for x in range(FULL) if sbox[x] == x), D=D, L=L)


# =====================================================================
# 2. CƠ SỞ VÀ CƠ SỞ ĐỐI NGẪU CỦA F_2^5
# =====================================================================
def is_basis(vs):
    basis = []
    for v in vs:
        for b in basis:
            v = min(v, v ^ b)
        if v == 0:
            return False
        basis.append(v)
    return True


def dual_basis(cols):
    """Các hàng của ma trận nghịch đảo của ma trận có các cột cols (mỗi hàng là 1 vector)."""
    M = [sum(((cols[c] >> r) & 1) << c for c in range(N)) for r in range(N)]
    I = [1 << r for r in range(N)]
    for c in range(N):
        p = next(r for r in range(c, N) if (M[r] >> c) & 1)
        M[c], M[p] = M[p], M[c]
        I[c], I[p] = I[p], I[c]
        for r in range(N):
            if r != c and (M[r] >> c) & 1:
                M[r] ^= M[c]
                I[r] ^= I[c]
    return I


def all_bases():
    return [c for c in itertools.combinations(range(1, FULL), N) if is_basis(c)]


# =====================================================================
# 3. KIỂM TRA SỐ NHÁNH 3/3 TRÊN TOÀN BỘ CÁC CẶP CƠ SỞ (U, V)
# =====================================================================
def branch_search(sbox, bases, base_mask, dual_mask, duals):
    """Trả về (có nhánh vi sai 3, có nhánh tuyến tính 3, có cả 3/3, ví dụ (U, V) đạt 3/3)."""
    D, L = ddt(sbox), lat(sbox)
    ddt_nz = [sum(1 << b for b in range(1, FULL) if D[a][b]) for a in range(FULL)]   # đầu ra có DDT ≠ 0
    lat_nz = [sum(1 << b for b in range(1, FULL) if L[a][b]) for a in range(FULL)]   # mặt nạ ra có LAT ≠ 0
    # Gom các U có cùng cặp (tập đầu ra bị cấm theo vi sai, tập mặt nạ bị cấm theo tuyến tính)
    groups = {}
    for i, U in enumerate(bases):
        fd = 0
        for u in U:
            fd |= ddt_nz[u]
        fl = 0
        for us in duals[i]:
            fl |= lat_nz[us]
        groups.setdefault((fd, fl), i)
    has_d = has_l = False
    example = None
    for (fd, fl), i in groups.items():
        okd = (base_mask & fd) == 0          # mọi v ∈ V có DDT(u, v) = 0 với mọi u ∈ U
        okl = (dual_mask & fl) == 0          # mọi v* ∈ V* có LAT(u*, v*) = 0 với mọi u* ∈ U*
        has_d |= bool(okd.any())
        has_l |= bool(okl.any())
        both = np.nonzero(okd & okl)[0]
        if len(both):
            example = (bases[i], bases[int(both[0])])
            break
    if example is not None:
        has_d = has_l = True
    return has_d, has_l, example is not None, example



def tat_ca_cap_33(sbox, bases, base_mask, dual_mask, duals):
    """Liệt kê MỌI cặp cơ sở (U, V) (không tính thứ tự phần tử) làm S-box đạt số nhánh 3/3."""
    D, L = ddt(sbox), lat(sbox)
    ddt_nz = [sum(1 << b for b in range(1, FULL) if D[a][b]) for a in range(FULL)]
    lat_nz = [sum(1 << b for b in range(1, FULL) if L[a][b]) for a in range(FULL)]
    groups = {}
    for i, U in enumerate(bases):
        fd = fl = 0
        for u in U:
            fd |= ddt_nz[u]
        for us in duals[i]:
            fl |= lat_nz[us]
        groups.setdefault((fd, fl), []).append(i)
    cap = []
    for (fd, fl), ids in groups.items():
        ok = np.nonzero(((base_mask & fd) == 0) & ((dual_mask & fl) == 0))[0]
        for i in ids:
            for j in ok:
                cap.append((list(bases[i]), list(bases[int(j)])))
    return cap

# =====================================================================
# 4. DỰNG S-BOX TỪ ĐẠI DIỆN LỚP BẰNG BIẾN ĐỔI AFFINE
# =====================================================================
def apply_cols(cols, x):
    y = 0
    for k in range(N):
        if (x >> k) & 1:
            y ^= cols[k]
    return y


# Vị trí của S-box được chọn (Ascon5) trong danh sách nhóm tối ưu đã sắp xếp (bước 6),
# giống cách phương pháp 1 chọn Ascon2/3/4 theo vị trí #2, #245, #249.
VI_TRI_CHON = 2437


def kiem_tieu_chi(rep, U, V):
    """Kiểm tra trực tiếp tiêu chí cơ sở - cơ sở đối ngẫu cho cặp (U, V) với S-box rep."""
    D, L = ddt(rep), lat(rep)
    Us, Vs = dual_basis(list(U)), dual_basis(list(V))
    vi_sai = all(D[u][v] == 0 for u in U for v in V)
    tuyen_tinh = all(L[u][v] == 0 for u in Us for v in Vs)
    return vi_sai, tuyen_tinh


def sbox_tu_bien_doi(rep, A_cols, B_cols, b, c):
    return [apply_cols(A_cols, rep[apply_cols(B_cols, x) ^ b]) ^ c for x in range(FULL)]


def cot_nghich_dao(V):
    """Cột của ma trận nghịch đảo của ma trận có các cột V (dùng để lấy A từ V = cột của A^-1)."""
    rows = dual_basis(list(V))                       # hàng của ma trận nghịch đảo
    return [sum(((rows[r] >> k) & 1) << r for r in range(N)) for k in range(N)]


# =====================================================================
# 5. LOẠI S-BOX ĐÃ CÓ: so ANF sai khác "tầm thường" (đổi thứ tự bit, XOR hằng vào/ra)
# =====================================================================
_PERMS = list(itertools.permutations(range(N)))
_PT = np.array([[sum(((x >> i) & 1) << p[i] for i in range(N)) for x in range(FULL)] for p in _PERMS],
               dtype=np.int16)                       # _PT[q][x] = x sau khi hoán vị bit q


def dang_chinh_tac(sbox):
    """Bảng tra nhỏ nhất (thứ tự từ điển) trong mọi S-box P2·S(P1·x ⊕ b) ⊕ c (P1, P2 hoán vị bit).
    Hai S-box có cùng dạng chính tắc <=> ANF của chúng giống nhau, chỉ khác tên biến/hằng số."""
    S = np.array(sbox, dtype=np.int16)
    T = np.stack([S[_PT[p] ^ b] for p in range(len(_PERMS)) for b in range(FULL)])   # (3840, 32)
    best = None
    for q in range(len(_PERMS)):
        Uq = _PT[q][T]
        Uq ^= Uq[:, :1]                              # hằng ra c: đưa S(0) về 0
        rows = Uq
        for col in range(1, FULL):                   # lấy hàng nhỏ nhất theo thứ tự từ điển
            rows = rows[rows[:, col] == rows[:, col].min()]
            if len(rows) == 1:
                break
        cand = tuple(int(v) for v in rows[0])
        if best is None or cand < best:
            best = cand
    return best


# =====================================================================
# 6. ĐẾM SỐ PHÉP TOÁN BITSLICED (gọi sbox_gen trong thư mục sbox_gen/)
# =====================================================================
import os
import re
import shutil
import subprocess

_GEN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sbox_gen")
_GEN_SRC = os.path.join(_GEN_DIR, "sbox_gen.c")
_GEN_EXE = os.path.join(_GEN_DIR, "sbox_gen.exe" if os.name == "nt" else "sbox_gen")


_QH_SRC = os.path.join(_GEN_DIR, "quet_hang.c")
_QH_EXE = os.path.join(_GEN_DIR, "quet_hang.exe" if os.name == "nt" else "quet_hang")


def _tim_trinh_bien_dich():
    """gcc/clang trong PATH, hoặc gcc của MSYS2 ở các thư mục cài mặc định trên Windows."""
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if cc:
        return cc
    if os.name == "nt":
        for d in (r"C:\msys64\ucrt64\bin", r"C:\msys64\mingw64\bin", r"C:\msys64\clang64\bin"):
            exe = os.path.join(d, "gcc.exe")
            if os.path.isfile(exe):
                os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")   # để gcc tìm được DLL
                return exe
    return None


def _bien_dich(src, exe):
    co_san = os.path.isfile(exe)
    if co_san and os.path.getmtime(exe) >= max(os.path.getmtime(src), os.path.getmtime(_GEN_SRC)):
        return True
    cc = _tim_trinh_bien_dich()
    if not cc:
        return co_san                    # không có trình biên dịch: dùng bản .exe đã biên dịch sẵn
    r = subprocess.run([cc, "-O2", "-o", exe, src], capture_output=True, text=True, cwd=_GEN_DIR)
    return r.returncode == 0 or co_san


def bien_dich_sbox_gen():
    return _bien_dich(_GEN_SRC, _GEN_EXE) and _bien_dich(_QH_SRC, _QH_EXE)


def quet_hang(sbox):
    """Số phép toán bitsliced của mọi biến thể S(x ⊕ b) ⊕ c (32 x 32 cặp hằng), cùng mô hình
    chi phí với sbox_gen. Trả về dict {(b, c): (AND, XOR, NOT)}."""
    r = subprocess.run([_QH_EXE] + [f"{v:02x}" for v in sbox], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("quet_hang lỗi: " + r.stderr.strip())
    kq = {}
    for line in r.stdout.split("\n"):
        if line.strip():
            b, c, a, x, n = map(int, line.split())
            kq[(b, c)] = (a, x, n)
    return kq


def co_the_khong_bat_dong(sbox):
    """Có cách đánh số lại bit vào/ra (miễn phí khi cài bitsliced) để S-box không có điểm bất động?"""
    S = np.array(sbox, dtype=np.int16)
    Y = _PT[:, S[_PT]]                                # Y[q, p, x] = P_q · S(P_p · x)
    return bool(((Y != np.arange(FULL)).all(axis=2)).any())


def liet_ke_nhom(sb0, kq, khoa):
    """Liệt kê mọi bảng tra P2·S(P1·x) với S = sb0(x ⊕ b) ⊕ c, theo từng mức chi phí (khóa tăng dần);
    trả về mức đầu tiên có S-box không có điểm bất động cùng các bảng tra đó (đã sắp xếp tăng dần)."""
    PT = _PT.astype(np.uint8)
    S0 = np.array(sb0, dtype=np.uint8)
    idx = np.arange(FULL, dtype=np.uint8)
    for k in sorted(set(kq.values()), key=khoa):
        rows = np.concatenate([PT[:, (S0[idx ^ b] ^ c)[PT]].reshape(-1, FULL)
                               for (b, c), kk in kq.items() if kk == k])
        rows = np.unique(rows, axis=0)                       # bỏ trùng + sắp xếp tăng dần
        rows = rows[(rows != idx).all(axis=1)]               # không có điểm bất động
        if len(rows):
            return k, rows
    return None, None


def dem_phep_toan(sbox):
    """(số AND, số XOR, số NOT) của cài đặt bitsliced do sbox_gen sinh ra."""
    r = subprocess.run([_GEN_EXE, "s"] + [f"{v:02x}" for v in sbox], capture_output=True, text=True)
    m = re.search(r"(\d+) AND, (\d+) XOR.*?(\d+) NOT", r.stderr)
    if r.returncode != 0 or not m:
        raise RuntimeError("sbox_gen lỗi: " + r.stderr.strip())
    return tuple(int(g) for g in m.groups())


def anf_sp800232(sbox, j):
    """ANF của bit ra y_j theo quy ước SP 800-232: x_i = bit (4-i) của chỉ số, y_j = bit (4-j)."""
    f = [(sbox[x] >> (N - 1 - j)) & 1 for x in range(FULL)]
    for i in range(N):
        for x in range(FULL):
            if (x >> i) & 1:
                f[x] ^= f[x ^ (1 << i)]
    terms = []
    for m in range(FULL):
        if f[m]:
            v = sorted(f"x{N - 1 - k}" for k in range(N) if (m >> k) & 1)
            terms.append((len(v), v, "1" if m == 0 else "".join(v)))
    terms.sort(key=lambda t: (t[0], t[1]))
    return " ⊕ ".join(t[2] for t in terms)


# =====================================================================
# 5. CHƯƠNG TRÌNH CHÍNH
# =====================================================================
def main():
    print("=== PHƯƠNG PHÁP 2: tìm S-box theo lớp tương đương affine có ràng buộc số nhánh ===")
    print("Nguồn các lớp: Božilov, Bilgin, Şahin, IACR ToSC 2017(1):398-404 (75 lớp hoán vị 5 bit bậc 2).")
    print(f"Xét {len(CLASSES)} lớp có δ <= 8 và λ <= 8 (57 lớp còn lại kém hơn S-box Ascon gốc).\n")

    bases = all_bases()
    duals = [dual_basis(U) for U in bases]
    base_mask = np.array([sum(1 << v for v in U) for U in bases], dtype=np.int64)
    dual_mask = np.array([sum(1 << v for v in d) for d in duals], dtype=np.int64)
    print(f"Số cơ sở của F_2^5: {len(bases)}  -> duyệt {len(bases)} x {len(bases)} cặp (U, V) cho mỗi lớp\n")

    print(f"{'Lớp':>4} {'DU':>3} {'NL':>3} {'BCT':>4} {'MC':>3} | {'nhánh VS=3':>10} {'nhánh TT=3':>10} {'cả 3/3':>7}")
    print("-" * 58)
    found = {}
    for cl, (delta, lam, mc, rep) in CLASSES.items():
        p = properties(rep)
        assert p["DU"] == delta and p["maxWalsh"] == 2 * lam, f"lớp {cl} không khớp bảng bài báo"
        hd, hl, both, ex = branch_search(rep, bases, base_mask, dual_mask, duals)
        if both:
            found[cl] = ex
        yn = lambda b: "có" if b else "không"
        print(f"{cl:>4} {p['DU']:>3} {p['NL']:>3} {p['BCT']:>4} {mc:>3} | {yn(hd):>10} {yn(hl):>10} {yn(both):>7}")

    print("\nCác lớp đạt số nhánh 3/3:", sorted(found))
    moi = [cl for cl in sorted(found) if cl != 68]
    print("Theo bài báo, lớp 68 là lớp của S-box Keccak/Ascon gốc.")
    print("Nhận xét: không lớp nào có DU <= 4 đạt được 3/3. Lớp được dùng để sinh S-box mới:", moi, "\n")
    if not moi:
        return

    cl = moi[0]
    rep = CLASSES[cl][3]

    # ---- Bước 3: mọi nghiệm 3/3 của lớp, gom theo ANF (bỏ khác biệt tên bit / hằng số) ----
    cap = tat_ca_cap_33(rep, bases, base_mask, dual_mask, duals)
    print(f"=== Bước 3: các nghiệm 3/3 của lớp {cl} ===")
    print(f"Số cặp cơ sở (U, V) đạt 3/3 (không tính thứ tự phần tử): {len(cap)}")
    nhom = {}
    for U, V in cap:
        sb = sbox_tu_bien_doi(rep, cot_nghich_dao(V), U, 0, 0)
        assert properties(sb)["Bd"] == 3 and properties(sb)["Bl"] == 3
        nhom.setdefault(dang_chinh_tac(sb), []).append(sb)
    print(f"Số S-box khác nhau về ANF (sau khi bỏ đổi thứ tự bit, XOR hằng vào/ra): {len(nhom)}\n")

    # ---- Bước 4: loại S-box đã công bố ----
    print("=== Bước 4: loại các S-box đã công bố ===")
    print("Theo bài báo: Keccak, Ketje, Keyak, Ascon thuộc lớp 68; Fides, PRIMATEs thuộc lớp 74;")
    print(f"bài báo không nêu thuật toán nào dùng lớp {cl}. S-box duy nhất của lớp {cl} đã công bố")
    print("là chính đại diện trong bài báo -> so ANF với đại diện đó.")
    ct_rep = dang_chinh_tac(rep)
    moi_nhom = {k: v for k, v in nhom.items() if k != ct_rep}
    print(f"Đại diện lớp {cl}: số nhánh = {properties(rep)['Bd']}/{properties(rep)['Bl']}, "
          f"{'TRÙNG' if ct_rep in nhom else 'khác'} ANF với nghiệm 3/3 -> còn {len(moi_nhom)} S-box mới\n")
    if not moi_nhom:
        return

    # ---- Bước 5: chọn cài đặt bitsliced ít phép toán nhất ----
    print("=== Bước 5: chọn cài đặt bitsliced ít phép toán nhất ===")
    if not bien_dich_sbox_gen():
        print("Không có trình biên dịch C (gcc/clang) và chưa có sbox_gen/quet_hang đã biên dịch -> bỏ qua bước 5.")
        print("Cài MSYS2 (gcc) vào C:\\msys64, hoặc biên dịch tay 2 file trong thư mục sbox_gen/ rồi chạy lại.")
        return
    print("Đổi thứ tự bit vào/ra không làm đổi số phép toán (nạp/ghi s[] theo hoán vị là miễn phí),")
    print("nhưng hằng vào b và hằng ra c thì có -> quét đủ 32 x 32 biến thể S(x ⊕ b) ⊕ c")
    print("bằng quet_hang (cùng mô hình chi phí với sbox_gen, khoảng 20-40 giây)...")
    khoa = lambda k: (k[0], sum(k), k[2])            # ít AND -> ít tổng phép toán -> ít NOT
    sb0 = next(iter(moi_nhom.values()))[0]
    kq = quet_hang(sb0)
    muc = sorted({sum(k) for k in kq.values()})
    print("Phân bố số phép toán:", ", ".join(f"{m}: {sum(sum(k) == m for k in kq.values())} biến thể" for m in muc))
    tot_all = min(kq.values(), key=khoa)
    print(f"(a) Chỉ xét số phép toán: tối thiểu {tot_all[0]} AND, {tot_all[1]} XOR, {tot_all[2]} NOT = {sum(tot_all)}"
          f"; các biến thể này luôn có điểm bất động")
    tot, nhom_tot = liet_ke_nhom(sb0, kq, khoa)
    print(f"(b) Không có điểm bất động (như S-box Ascon gốc), rồi ít phép toán nhất: "
          f"{tot[0]} AND, {tot[1]} XOR, {tot[2]} NOT = {sum(tot)}")
    print(f"    -> chọn theo (b): {len(nhom_tot)} S-box (tính cả cách đánh số bit vào/ra).")
    print("    S-box Ascon gốc: 5 AND, 11 XOR, 6 NOT = 22, không có điểm bất động.\n")

    # ---- Bước 6: chọn S-box theo vị trí trong danh sách đã sắp xếp ----
    print("=== Bước 6: chọn S-box ===")
    idx = np.arange(FULL)
    ds = nhom_tot[(nhom_tot != (idx ^ (FULL - 1))).all(axis=1)]   # bỏ điểm bất động đối S(x) = x ⊕ 11111
    print(f"Bỏ thêm S-box có điểm bất động đối (S(x) = x ⊕ 11111): còn {len(ds)} S-box.")
    print("Các S-box này có cùng DU, NL, BCT, số nhánh 3/3, cùng số phép toán (chỉ khác cách đánh số bit")
    print("và hằng số). Sắp xếp bảng tra tăng dần và lấy S-box ở vị trí đã chọn (giống phương pháp 1).")
    ascon5 = [int(v) for v in ds[VI_TRI_CHON - 1]]
    k5 = dem_phep_toan(ascon5)
    p = properties(ascon5)
    print(f"\n>>> Ascon5 = S-box ở vị trí #{VI_TRI_CHON} / {len(ds)}")
    print("LUT:", " ".join(f"{v:02x}" for v in ascon5))
    print(f"Cùng ANF với nghiệm mới ở bước 4: {dang_chinh_tac(ascon5) in moi_nhom}")
    print(f"Số phép toán (sbox_gen): {k5[0]} AND, {k5[1]} XOR, {k5[2]} NOT = {sum(k5)}"
          f"  -> {'đạt mức (b)' if khoa(k5) == khoa(tot) else 'CHƯA đạt mức (b)'}")
    print("Song ánh:", sorted(ascon5) == list(range(FULL)))
    print(f"DU = {p['DU']}  NL = {p['NL']}  BCT = {p['BCT']}  số nhánh vi sai = {p['Bd']}  "
          f"số nhánh tuyến tính = {p['Bl']}  điểm bất động = {p['fixed']}  "
          f"điểm bất động đối = {sum(1 for x in range(FULL) if ascon5[x] == x ^ (FULL - 1))}")
    print("ANF theo quy ước SP 800-232 (x0 = bit lấy từ S0 = bit cao nhất):")
    for j in range(N):
        print(f"  y{j} = " + anf_sp800232(ascon5, j))

    # Tự động: ghi file kết quả + bảng tra (sboxes.py) + mã bitsliced (sbox_bitslice.py, .h)
    import sboxes
    import sinh_bitslice
    sboxes.luu_ket_qua({"Ascon5": {
        "phuong_phap": f"2 - lớp tương đương affine {cl} có ràng buộc số nhánh (Tim_SBOX_lop_affine.py)",
        "vi_tri": VI_TRI_CHON, "so_ung_vien": int(len(ds)),
        "LUT": ascon5,
        "DU": p["DU"], "NL": p["NL"], "BCT": p["BCT"], "so_nhanh": [p["Bd"], p["Bl"]],
        "diem_bat_dong": p["fixed"], "so_phep_toan": list(k5),
        "ANF": [f"y{j} = " + anf_sp800232(ascon5, j) for j in range(N)],
    }})
    sinh_bitslice.cap_nhat_bitslice()


if __name__ == "__main__":
    main()
