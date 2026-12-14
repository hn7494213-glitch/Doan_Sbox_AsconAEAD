"""
sboxes.py - Bảng tra (LUT) của các S-box dùng chung cho mọi công cụ trong Ascon_Hg.

Quy ước bit theo NIST SP 800-232: x0 (bit lấy từ S0) là bit CAO NHẤT của chỉ số 5 bit,
y0 là bit cao nhất của giá trị đầu ra. Ví dụ S[0b00001] là đầu ra khi chỉ x4 = 1.

Quy trình (không có bảng tra nào được ghi sẵn ngoài S-box gốc của chuẩn):
  chức năng 1 (Sinh_SBOX.py, phương pháp 1)          -> sinh Ascon2, Ascon3, Ascon4
  chức năng 10 (Tim_SBOX_lop_affine.py, phương pháp 2) -> sinh Ascon5
  Sau khi sinh, chương trình TỰ ĐỘNG:
    1. ghi kết quả (bảng tra, tham số, vị trí, DU, NL, BCT, ANF ...) vào ket_qua_sbox.json;
    2. ghi lại bảng tra vào khối SBOX_SINH bên dưới (file này);
    3. sinh mã bitsliced bằng sbox_gen -> sbox_bitslice.py (Python) và
       sbox_gen/sbox_bitslice_gen.h (C, dùng cho ESP32).
  Mọi công cụ khác (chức năng 2-9) đọc danh sách S-box từ file này, nên chạy được ngay.
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
KET_QUA = os.path.join(HERE, "ket_qua_sbox.json")       # file kết quả sinh S-box

# S-box gốc của Ascon (Table 6, SP 800-232) - là chuẩn, không phải kết quả sinh
ASCON_GOC = [
    0x04, 0x0b, 0x1f, 0x14, 0x1a, 0x15, 0x09, 0x02,
    0x1b, 0x05, 0x08, 0x12, 0x1d, 0x03, 0x06, 0x1c,
    0x1e, 0x13, 0x07, 0x0e, 0x00, 0x0d, 0x11, 0x18,
    0x10, 0x0c, 0x01, 0x19, 0x16, 0x0a, 0x0f, 0x17,
]

# ==== BẮT ĐẦU BẢNG TRA TỰ SINH (chức năng 1 và 10 tự ghi lại khối này, không sửa tay) ====
SBOX_SINH = {
    "Ascon2": [
        0x00, 0x1e, 0x1d, 0x02, 0x1b, 0x0c, 0x04, 0x12,
        0x17, 0x03, 0x18, 0x0d, 0x08, 0x15, 0x05, 0x19,
        0x0f, 0x01, 0x06, 0x09, 0x11, 0x16, 0x1a, 0x1c,
        0x10, 0x14, 0x0b, 0x0e, 0x0a, 0x07, 0x13, 0x1f,
    ],
    "Ascon3": [
        0x1f, 0x0b, 0x16, 0x01, 0x0d, 0x18, 0x02, 0x14,
        0x1a, 0x06, 0x11, 0x0e, 0x04, 0x19, 0x09, 0x17,
        0x15, 0x10, 0x0c, 0x0a, 0x03, 0x07, 0x1c, 0x1b,
        0x08, 0x05, 0x13, 0x1d, 0x12, 0x1e, 0x0f, 0x00,
    ],
    "Ascon4": [
        0x1f, 0x04, 0x08, 0x12, 0x10, 0x1a, 0x05, 0x0e,
        0x01, 0x16, 0x15, 0x03, 0x0a, 0x0c, 0x1c, 0x1b,
        0x02, 0x09, 0x0d, 0x07, 0x0b, 0x11, 0x06, 0x1d,
        0x14, 0x13, 0x18, 0x1e, 0x19, 0x0f, 0x17, 0x00,
    ],
    "Ascon5": [
        0x01, 0x0d, 0x14, 0x0a, 0x0e, 0x16, 0x1b, 0x11,
        0x1a, 0x07, 0x1f, 0x10, 0x00, 0x09, 0x05, 0x1e,
        0x0c, 0x12, 0x03, 0x0f, 0x13, 0x19, 0x1c, 0x04,
        0x17, 0x18, 0x08, 0x15, 0x1d, 0x06, 0x02, 0x0b,
    ],
}
# ==== HẾT BẢNG TRA TỰ SINH ====

SBOXES = {"Ascon": ASCON_GOC, **SBOX_SINH}
NAMES = list(SBOXES)


def lut_str(sbox):
    return " ".join(f"{v:02x}" for v in sbox)


def parse_lut(text):
    """Đọc 32 giá trị hex (cách nhau bởi khoảng trắng hoặc dấu phẩy) thành LUT."""
    vals = [int(t, 16) for t in text.replace(",", " ").split()]
    if len(vals) != 32 or sorted(vals) != list(range(32)):
        raise ValueError("Cần đúng 32 giá trị hex và phải là một hoán vị của 0..31")
    return vals


def ten_ham(name):
    """Tên dùng trong mã nguồn: 'Ascon2' -> 'ascon2' (tên hàm bitsliced, tên tệp KAT ...)."""
    return re.sub(r"[^a-z0-9_]", "", name.lower().replace(" ", "_").replace("-", "_")) or "sbox_moi"


def _khoa_ten(name):
    m = re.match(r"(.*?)(\d*)$", name)
    return (m.group(1), int(m.group(2) or 0))


# =====================================================================
# Ghi kết quả sinh S-box (gọi ở cuối chức năng 1 và chức năng 10)
# =====================================================================
def doc_ket_qua():
    if not os.path.isfile(KET_QUA):
        return {}
    with open(KET_QUA, encoding="utf-8") as f:
        return json.load(f)


def _ghi_khoi_sbox_sinh(sinh):
    """Ghi lại khối SBOX_SINH trong chính file sboxes.py."""
    path = os.path.join(HERE, "sboxes.py")
    text = open(path, encoding="utf-8").read()
    dong = ["SBOX_SINH = {"]
    for name, lut in sinh.items():
        dong.append(f'    "{name}": [')
        for i in range(0, 32, 8):
            dong.append("        " + ", ".join(f"0x{v:02x}" for v in lut[i:i + 8]) + ",")
        dong.append("    ],")
    dong.append("}")
    moi, n = re.subn(r"(# ==== BẮT ĐẦU BẢNG TRA TỰ SINH[^\n]*\n).*?(\n# ==== HẾT BẢNG TRA TỰ SINH ====)",
                     lambda m: m.group(1) + "\n".join(dong) + m.group(2), text, count=1, flags=re.S)
    if n != 1:
        raise RuntimeError("Không tìm thấy khối BẢNG TRA TỰ SINH trong sboxes.py")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(moi)


def luu_ket_qua(ds):
    """ds: {tên: {"LUT": [32 số], ...thông tin khác}}.
    Ghi vào ket_qua_sbox.json (giữ các S-box khác đã có), ghi lại khối SBOX_SINH của sboxes.py,
    cập nhật SBOXES/NAMES đang nạp trong bộ nhớ. Trả về danh sách tên vừa lưu."""
    kq = doc_ket_qua()
    for name, info in ds.items():
        lut = [int(v) for v in info["LUT"]]
        if sorted(lut) != list(range(32)):
            raise ValueError(f"{name}: bảng tra không phải hoán vị 5 bit")
        info = dict(info)
        info["LUT"] = lut_str(lut)
        kq[name] = info
    kq = dict(sorted(kq.items(), key=lambda it: _khoa_ten(it[0])))
    with open(KET_QUA, "w", encoding="utf-8", newline="\n") as f:
        json.dump(kq, f, ensure_ascii=False, indent=2, default=int)   # default=int: số kiểu numpy
        f.write("\n")
    sinh = {name: parse_lut(info["LUT"]) for name, info in kq.items()}
    _ghi_khoi_sbox_sinh(sinh)
    SBOX_SINH.clear()
    SBOX_SINH.update(sinh)
    SBOXES.clear()
    SBOXES.update({"Ascon": ASCON_GOC, **SBOX_SINH})
    NAMES[:] = list(SBOXES)
    print(f"\n>>> Đã ghi kết quả vào {os.path.basename(KET_QUA)} và bảng tra vào sboxes.py: "
          + ", ".join(ds))
    return list(ds)


def chon_sbox(cho_phep_tat_ca=True, cho_phep_nhap=True):
    """Hỏi người dùng chọn S-box. Trả về danh sách (tên, LUT).
    Số thứ tự tự đánh theo danh sách SBOXES, nên S-box mới sinh ra là chọn được ngay."""
    n = len(NAMES)
    print("Chọn S-box:")
    for i, name in enumerate(NAMES, 1):
        print(f"  {i}. {name}")
    if cho_phep_tat_ca:
        print(f"  {n + 1}. Cả {n} S-box")
    if cho_phep_nhap:
        print(f"  {n + 2}. Tự nhập bảng tra (32 giá trị hex)")
    if not SBOX_SINH:
        print("  (Chưa có S-box nào được sinh: chạy chức năng 1 và chức năng 10 trước.)")
    while True:
        c = input("Lựa chọn: ").strip()
        if c.isdigit() and 1 <= int(c) <= n:
            name = NAMES[int(c) - 1]
            return [(name, SBOXES[name])]
        if c == str(n + 1) and cho_phep_tat_ca:
            return list(SBOXES.items())
        if c == str(n + 2) and cho_phep_nhap:
            try:
                return [("S-box nhập", parse_lut(input("Nhập 32 giá trị hex: ")))]
            except ValueError as e:
                print("Lỗi:", e)
                continue
        print("Lựa chọn không hợp lệ.")
