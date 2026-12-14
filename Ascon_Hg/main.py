"""
main.py - Giao diện điều khiển chính của công cụ Ascon_Hg.

Mỗi chức năng nằm trong một file .py riêng, main.py chỉ hiển thị menu
và gọi hàm main() của file tương ứng.
"""

import os
import sys
import importlib
import traceback

# Đảm bảo in được tiếng Việt / ký tự ⊕ trên Windows
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


MENU = """
========================================
                 Ascon_Hg
      Công cụ sinh và đánh giá S-box
========================================

1. Sinh S-box theo quy tắc dịch vòng (phương pháp 1)
2. Đánh giá số nhánh vi sai và tuyến tính
3. Tính SAC
4. Tính BIC
5. Tạo đầu vào cho AsconTrailTool ascnColScore1
6. Tạo đầu vào AscontrailTool asconTrail
7. Đánh giá tính đúng đắn khi thay S-Box (kiểm thử + KAT 1089 vector)
8. Sinh mã bitslice cho S-box (sbox_gen)
9. Đối chiếu tệp KAT (ví dụ do ESP32 in ra)
10. Tìm S-box theo lớp tương đương affine có ràng buộc số nhánh (phương pháp 2)
0. Thoát

========================================"""

# lựa chọn -> (tên module, tên chức năng)
CHUC_NANG = {
    "1": ("Sinh_SBOX", "Sinh S-box"),
    "2": ("Danhgiasobranhvisaituyentinh", "Đánh giá số nhánh vi sai và tuyến tính"),
    "3": ("Tinh_SAC", "Tính SAC"),
    "4": ("Tinh_BIC", "Tính BIC"),
    "5": ("tinhdauvaohoasconColScore1", "Tạo đầu vào cho AsconTrailTool ascnColScore1"),
    "6": ("tinhchoascontrail1", "Tạo đầu vào AscontrailTool asconTrail"),
    "7": ("ascon_AEAD_final_vn", "Đánh giá tính đúng đắn khi thay S-Box"),
    "8": ("sinh_bitslice", "Sinh mã bitslice cho S-box"),
    "9": ("kiemtra_kat", "Đối chiếu tệp KAT"),
    "10": ("Tim_SBOX_lop_affine", "Tìm S-box theo lớp tương đương affine (phương pháp 2)"),
}


HERE = os.path.dirname(os.path.abspath(__file__))


def _nap_lai_module_du_an():
    """Bỏ các module của dự án khỏi bộ nhớ để lần chạy sau đọc lại từ đĩa: chức năng 1 / 10 / 8
    ghi lại sboxes.py và sbox_bitslice.py, các chức năng chạy sau phải thấy S-box mới."""
    for ten, mod in list(sys.modules.items()):
        f = getattr(mod, "__file__", None)
        if f and os.path.dirname(os.path.abspath(f)) == HERE and ten != "__main__":
            del sys.modules[ten]


def chay(ten_module, ten_chuc_nang):
    print(f"\n>>> {ten_chuc_nang}\n")
    _nap_lai_module_du_an()
    try:
        # import khi cần: thiếu thư viện (numpy, matplotlib) chỉ ảnh hưởng
        # đúng chức năng dùng nó, không làm hỏng cả menu
        mod = importlib.import_module(ten_module)
        mod.main()
    except SystemExit as e:
        if e.code not in (None, 0):
            print(e.code)          # ví dụ: thông báo thiếu thư viện
    except Exception:
        print("Lỗi khi chạy chức năng này:")
        traceback.print_exc()


def main():
    while True:
        print(MENU)
        chon = input("Chọn chức năng: ").strip()
        if chon == "0":
            print("Thoát Ascon_Hg.")
            break
        if chon in CHUC_NANG:
            chay(*CHUC_NANG[chon])
            input("\nNhấn Enter để quay lại menu...")
        else:
            print("Lựa chọn không hợp lệ, vui lòng nhập 0-10.")


if __name__ == "__main__":
    main()