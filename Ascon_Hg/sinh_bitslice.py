"""
sinh_bitslice.py - Sinh mã bitslice cho S-box 5 bit bậc 2 theo khuôn của cài đặt chuẩn Ascon:
    lớp XOR vào -> t_k = (~)x_a & x_b -> x_i ^= t_k -> lớp XOR ra -> NOT -> ghi s[]

Gọi chương trình sbox_gen (viết bằng C, thư mục sbox_gen/). Lần đầu chạy, chương trình được
biên dịch tự động nếu máy có gcc/clang (Windows: cài MinGW-w64/MSYS2 hoặc dùng WSL).
Với S-box gốc, kết quả chính là cài đặt chuẩn (5 AND, 11 XOR, 6 NOT).
Thời gian chạy: vài giây với Ascon gốc, Ascon3, Ascon4, Ascon5; khoảng 1-2 phút với Ascon2.

Hai tệp kết quả (TỰ SINH, không sửa tay) cho mọi S-box trong sboxes.py:
  sbox_bitslice.py              - các hàm substitution_<tên>(S) cho ascon_AEAD_final_vn.py
  sbox_gen/sbox_bitslice_gen.h  - các hàm C sbox_<tên>(s) + bảng tra, cho ESP32 và test_sbox_gen.c
Hàm cap_nhat_bitslice() được gọi tự động sau chức năng 1 và 10; chức năng 8 cũng gọi lại.
Mã của từng S-box được lưu đệm ở sbox_gen/out_<tên>.h (dòng đầu ghi bảng tra), nên S-box đã
sinh rồi thì không phải chạy lại sbox_gen.
Nếu không có trình biên dịch C, mã bitsliced được dựng thẳng từ ANF (đúng nhưng nhiều phép toán hơn).
"""
import os
import re
import shutil
import subprocess
import sboxes
from sboxes import chon_sbox, ten_ham

HERE = os.path.dirname(os.path.abspath(__file__))
GEN_DIR = os.path.join(HERE, "sbox_gen")
SRC = os.path.join(GEN_DIR, "sbox_gen.c")
EXE = os.path.join(GEN_DIR, "sbox_gen.exe" if os.name == "nt" else "sbox_gen")
HEADER = os.path.join(GEN_DIR, "sbox_bitslice_gen.h")
PY_OUT = os.path.join(HERE, "sbox_bitslice.py")
PREBUILT = HEADER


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


def bien_dich():
    co_san = os.path.isfile(EXE)
    if co_san and os.path.getmtime(EXE) >= os.path.getmtime(SRC):
        return True
    cc = _tim_trinh_bien_dich()
    if not cc:
        return co_san                    # không có trình biên dịch: dùng bản .exe đã biên dịch sẵn
    print(f"Biên dịch {os.path.basename(SRC)} bằng {os.path.basename(cc)} ...")
    r = subprocess.run([cc, "-O2", "-o", EXE, SRC], capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        return co_san
    return True


def ham_sinh_san(name):
    """Lấy hàm sbox_<name> đã sinh trong sbox_bitslice_gen.h (nếu có)."""
    if not os.path.isfile(HEADER):
        return None
    text = open(HEADER, encoding="utf-8").read()
    fn = "sbox_" + ten_ham(name)
    m = re.search(r"/\* S-box %s:.*?\n\}\n" % re.escape(ten_ham(name)), text, re.S)
    if not m:
        m = re.search(r"static inline void %s\(.*?\n\}\n" % re.escape(fn), text, re.S)
    return m.group(0) if m else None


# =====================================================================
# Sinh mã C cho một S-box (sbox_gen, có lưu đệm out_<tên>.h; không có gcc thì dựng từ ANF)
# =====================================================================
def _tep_dem(ten):
    return os.path.join(GEN_DIR, f"out_{ten}.h")


def _doc_dem(ten, lut):
    p = _tep_dem(ten)
    if not os.path.isfile(p):
        return None
    text = open(p, encoding="utf-8").read()
    dau = f"/* LUT: {sboxes.lut_str(lut)} */\n"
    return text[len(dau):] if text.startswith(dau) else None


def _ghi_dem(ten, lut, code):
    with open(_tep_dem(ten), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"/* LUT: {sboxes.lut_str(lut)} */\n" + code)


def chay_sbox_gen(ten, lut, in_thong_bao=True):
    """Chạy sbox_gen, trả về mã C (hoặc None nếu lỗi)."""
    args = [EXE, ten] + [f"{v:02x}" for v in lut]
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        print(r.stderr.strip() or "Lỗi khi chạy sbox_gen")
        return None
    if in_thong_bao and r.stderr.strip():
        print("   ", r.stderr.strip())
    return "\n".join(l.rstrip() for l in r.stdout.rstrip().split("\n")) + "\n"


def _anf(lut, j):
    """Các đơn thức ANF của bit ra y_j (quy ước SP 800-232: x0, y0 là bit cao nhất)."""
    f = [(lut[x] >> (4 - j)) & 1 for x in range(32)]
    for i in range(5):
        for x in range(32):
            if (x >> i) & 1:
                f[x] ^= f[x ^ (1 << i)]
    return [[i for i in range(5) if (m >> (4 - i)) & 1] for m in range(32) if f[m]]


def anf_c(ten, lut):
    """Mã C bitsliced dựng thẳng từ ANF (dùng khi không có trình biên dịch C để chạy sbox_gen)."""
    nand = nxor = nnot = 0
    dong = []
    for j in range(5):
        hang = []
        for mono in _anf(lut, j):
            if not mono:
                hang.append("~(uint64_t)0")
            else:
                hang.append(" & ".join(f"x{i}" for i in mono))
                nand += len(mono) - 1
        nxor += max(len(hang) - 1, 0)
        dong.append(f"    uint64_t y{j} = " + (" ^ ".join(hang) if hang else "0") + ";")
    code = [f"/* S-box {ten}: {nand} AND, {nxor} XOR, {nnot} NOT (dựng từ ANF, chưa tối ưu) */",
            f"static inline void sbox_{ten}(uint64_t s[5]) {{",
            "    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];"]
    code += dong
    code += ["    s[0] = y0; s[1] = y1; s[2] = y2; s[3] = y3; s[4] = y4;", "}"]
    return "\n".join(code) + "\n"


def lay_ma_c(name, lut, co_cc):
    """Trả về (mã C, nguồn) cho S-box; nguồn: 'đệm', 'sbox_gen' hoặc 'ANF'."""
    ten = ten_ham(name)
    code = _doc_dem(ten, lut)
    if code:
        return code, "đệm"
    if co_cc:
        print(f"  sbox_gen {name} ...", flush=True)
        code = chay_sbox_gen(ten, lut)
        if code:
            _ghi_dem(ten, lut, code)
            return code, "sbox_gen"
    return anf_c(ten, lut), "ANF"


# =====================================================================
# Dịch mã C sang Python (ascon_AEAD_final_vn.py dùng)
# =====================================================================
def c_sang_python(code):
    """Dịch hàm C do sbox_gen (hoặc anf_c) sinh thành hàm Python substitution_<tên>(S)."""
    lines = code.strip().split("\n")
    m = re.match(r"/\* S-box (\w+): (.*?) \((.*)\) \*/", lines[0])
    ten, chi_phi = m.group(1), m.group(2)
    py = [f"# {ten}: {chi_phi}", f"def substitution_{ten}(S):"]
    for line in lines[2:]:
        s = line.strip()
        if not s or s == "}":
            continue
        m = re.match(r"uint64_t x0 = s\[(\d)\], x1 = s\[(\d)\], x2 = s\[(\d)\], x3 = s\[(\d)\], x4 = s\[(\d)\];", s)
        if m:
            py.append("    x0, x1, x2, x3, x4 = " + ", ".join(f"S[{p}]" for p in m.groups()))
            continue
        if re.match(r"uint64_t t\d", s):
            continue
        m = re.match(r"s\[0\] = (\w+); s\[1\] = (\w+); s\[2\] = (\w+); s\[3\] = (\w+); s\[4\] = (\w+);", s)
        if m:
            py.append("    S[0], S[1], S[2], S[3], S[4] = " + ", ".join(m.groups()))
            continue
        lenh = []
        for st in s.split(";"):
            st = st.strip()
            if not st:
                continue
            st = st.replace("uint64_t ", "").replace("~(uint64_t)0", "MASK64")
            mm = re.fullmatch(r"(x\d) = ~(x\d)", st)
            if mm and mm.group(1) == mm.group(2):
                st = f"{mm.group(1)} ^= MASK64"
            st = re.sub(r"~(x\d)", r"(\1 ^ MASK64)", st)
            lenh.append(st)
        py.append("    " + ";  ".join(lenh))
    return "\n".join(py) + "\n"


def _so_phep_toan(code):
    m = re.search(r"(\d+) AND, (\d+) XOR, (\d+) NOT", code)
    return tuple(int(v) for v in m.groups())


def ham_tu_anf(lut):
    """Hàm Python bitsliced dựng từ ANF (dự phòng khi sbox_bitslice.py chưa có S-box này)."""
    ns = {"MASK64": (1 << 64) - 1}
    exec(c_sang_python(anf_c("tam", lut)), ns)
    return ns["substitution_tam"]


# =====================================================================
# Ghi 2 tệp kết quả cho MỌI S-box trong sboxes.py
# =====================================================================
def cap_nhat_bitslice():
    """Sinh (hoặc lấy từ đệm) mã bitsliced của mọi S-box trong sboxes.SBOXES rồi ghi
    sbox_bitslice.py và sbox_gen/sbox_bitslice_gen.h. Trả về True nếu mọi S-box đều qua sbox_gen."""
    print("\n>>> Cập nhật mã bitsliced (sbox_bitslice.py, sbox_gen/sbox_bitslice_gen.h) ...")
    co_cc = bien_dich()
    if not co_cc:
        print("Không có trình biên dịch C (gcc/clang) và chưa có sbox_gen đã biên dịch:")
        print("S-box chưa có trong bộ đệm sẽ được dựng thẳng từ ANF (đúng nhưng chưa tối ưu số phép toán).")
    muc = []
    for name, lut in sboxes.SBOXES.items():
        code, nguon = lay_ma_c(name, lut, co_cc)
        muc.append((name, ten_ham(name), list(lut), code, nguon))

    # ---- C ----
    h = ["#ifndef SBOX_BITSLICE_GEN_H", "#define SBOX_BITSLICE_GEN_H", "#include <stdint.h>",
         "/* TỰ SINH bởi sinh_bitslice.py từ sboxes.py (không sửa tay).",
         " * Khuôn: lớp XOR vào -> t = (~)xa & xb -> x ^= t -> lớp XOR ra. */", ""]
    for _, _, _, code, _ in muc:
        h += [code.rstrip(), ""]
    h += ["/* Bảng tra (quy ước SP 800-232) và danh sách hàm, dùng để kiểm thử / chọn S-box theo tên */",
          "typedef struct { const char *ten; void (*ham)(uint64_t s[5]); uint8_t lut[32]; } sbox_gen_muc_t;",
          "static const sbox_gen_muc_t SBOX_GEN_DS[] = {"]
    for _, ten, lut, _, _ in muc:
        h.append(f'    {{"{ten}", sbox_{ten}, {{' + ",".join(f"0x{v:02x}" for v in lut) + "}},")
    h += ["};", "#define SBOX_GEN_SO ((int)(sizeof(SBOX_GEN_DS) / sizeof(SBOX_GEN_DS[0])))", "", "#endif", ""]
    with open(HEADER, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(h))

    # ---- Python ----
    p = ['"""',
         "sbox_bitslice.py - TỰ SINH bởi sinh_bitslice.py từ sboxes.py (không sửa tay).",
         "Hàm thay thế dạng bitsliced trên 5 từ 64 bit, dịch từ mã C do sbox_gen sinh",
         "(cùng nội dung với sbox_gen/sbox_bitslice_gen.h). ~x được viết là x ^ MASK64.",
         "Quy ước: x0 = bit lấy từ S0 = bit cao nhất của chỉ số trong bảng tra.",
         '"""', "", "MASK64 = 0xFFFFFFFFFFFFFFFF", "", ""]
    for _, _, _, code, _ in muc:
        p += [c_sang_python(code), ""]
    p.append("HAM = {" + ", ".join(f'"{ten}": substitution_{ten}' for _, ten, _, _, _ in muc) + "}")
    p.append("SO_PHEP_TOAN = {" + ", ".join(f'"{ten}": {_so_phep_toan(code)}' for _, ten, _, code, _ in muc) + "}")
    p.append("# bảng tra lúc sinh mã, để phát hiện khi sboxes.py đổi mà chưa sinh lại")
    p.append("LUT = {")
    for _, ten, lut, _, _ in muc:
        p.append(f'    "{ten}": [' + ", ".join(f"0x{v:02x}" for v in lut) + "],")
    p += ["}", ""]
    with open(PY_OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(p))

    # kiểm tra lại: hàm Python sinh ra phải cho đúng bảng tra
    ns = {}
    exec(open(PY_OUT, encoding="utf-8").read(), ns)
    for name, ten, lut, code, nguon in muc:
        S_out = []
        for x in range(32):
            S = [(x >> (4 - j)) & 1 for j in range(5)]
            ns["HAM"][ten](S)
            S_out.append(sum((S[j] & 1) << (4 - j) for j in range(5)))
        a, x_, n = _so_phep_toan(code)
        print(f"  {name:<8} {a:>2} AND, {x_:>2} XOR, {n:>2} NOT  (nguồn: {nguon})  "
              f"kiểm 32/32: {'ĐÚNG' if S_out == lut else 'SAI'}")
    print(f">>> Đã ghi {os.path.relpath(PY_OUT, HERE)} và {os.path.relpath(HEADER, HERE)}")
    return all(nguon != "ANF" for *_, nguon in muc)


def main():
    chon = chon_sbox()
    co_cc = bien_dich()
    if not co_cc:
        print("Không tìm thấy trình biên dịch C (gcc/clang).")
        print("Cài MinGW-w64 (Windows) hoặc dùng WSL/Linux, rồi chạy lại chức năng này.")
        print("Trong lúc chờ, in ra các hàm đã sinh sẵn (nếu có):\n")
    for name, sbox in chon:
        ten = ten_ham(name)
        print(f"=== {name} ===")
        if co_cc:
            code = _doc_dem(ten, sbox)
            if code:
                print("(lấy từ bộ đệm", os.path.relpath(_tep_dem(ten), HERE) + ")")
            else:
                code = chay_sbox_gen(ten, sbox)
                if not code:
                    continue
                _ghi_dem(ten, sbox, code)
            print(code)
            print(f">>> Đã lưu vào {_tep_dem(ten)}\n")
        else:
            code = ham_sinh_san(name) if name in sboxes.SBOXES else None
            print(code if code else "(Không có hàm sinh sẵn cho S-box này: cần trình biên dịch C.)")
            print()
    # đồng bộ 2 tệp kết quả với sboxes.py (S-box đã sinh ở trên lấy lại từ bộ đệm, không chạy lại)
    cap_nhat_bitslice()


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--cap-nhat":
        cap_nhat_bitslice()
    else:
        main()
