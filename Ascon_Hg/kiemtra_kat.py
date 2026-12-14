"""
kiemtra_kat.py - Đối chiếu một tệp KAT (định dạng LWC_AEAD_KAT_128_128.txt) với chương trình
Python, cho S-box tùy chọn.

Dùng được với:
  - tệp KAT chính thức (S-box gốc);
  - log Serial của ESP32 ở chế độ KAT_DUMP (Ascon_ESP32): log chứa nhiều phiên bản, mỗi phiên bản
    nằm giữa hai dòng "# BEGIN KAT <tên>" và "# END KAT <tên>"; chương trình tự tách đúng phần của
    S-box đã chọn, so từng vector và so mã SHA-256 với tệp KAT do Python sinh ra.
"""
import hashlib
import os
import tempfile
import ascon_AEAD_final_vn as A

TEN = {str(i): s for i, s in enumerate(A.SBOXES, 1)}      # tự theo danh sách S-box trong sboxes.py


def tach_phan(path, sbox):
    """Nếu tệp có dấu "# BEGIN KAT <sbox>", trả về nội dung phần đó (chuẩn hóa xuống dòng LF)."""
    lines = open(path, encoding="utf-8", errors="replace").read().replace("\r\n", "\n").split("\n")
    begin, end = f"# BEGIN KAT {sbox}", f"# END KAT {sbox}"
    starts = [i for i, l in enumerate(lines) if l.strip() == begin]
    if not starts:
        return None
    i0 = starts[-1] + 1
    i1 = next((i for i in range(i0, len(lines)) if lines[i].strip() == end), None)
    if i1 is None:
        print(f"Cảnh báo: không thấy dòng '{end}' (log bị cắt?).")
        i1 = len(lines)
    body = [l.rstrip() if not l.startswith(("PT =", "AD =")) else l for l in lines[i0:i1]]
    return "\n".join(body).strip("\n") + "\n\n"


def main():
    print("Chọn S-box của tệp KAT:")
    for k, v in TEN.items():
        print(f"  {k}. {A.SBOX_NAMES[v]}")
    c = input("Lựa chọn: ").strip()
    if c not in TEN:
        print("Lựa chọn không hợp lệ.")
        return
    sbox = TEN[c]
    path = input("Đường dẫn tệp KAT hoặc log ESP32 (Enter = tệp chính thức LWC_AEAD_KAT_128_128.txt): ").strip().strip('"')
    if not path:
        path = A.find_official_kat()
        if not path:
            print("Không tìm thấy LWC_AEAD_KAT_128_128.txt cạnh chương trình.")
            return
    if not os.path.isfile(path):
        print("Không tìm thấy tệp:", path)
        return

    phan = tach_phan(path, sbox)
    if phan is not None:
        print(f"Đã tách phần '# BEGIN KAT {sbox}' từ log.")
        fd, tmp = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(phan)
        ok = A.check_kat_file(tmp, sbox)
        os.remove(tmp)
        ref = A.generate_kat(sbox)[0]
        h_esp = hashlib.sha256(phan.encode()).hexdigest()
        h_py = hashlib.sha256(ref.encode()).hexdigest()
        print(f"SHA-256 phần log : {h_esp}")
        print(f"SHA-256 Python   : {h_py}")
        print("Trùng từng byte với tệp KAT của Python:", "CÓ" if h_esp == h_py else "KHÔNG")
        return ok
    return A.check_kat_file(path, sbox)


if __name__ == "__main__":
    main()
