"""
ASCON-AEAD128 (NIST SP 800-232, 8/2025) - ĐÁNH GIÁ CÁC S-BOX (Python)

Tham số Ascon-AEAD128 theo SP 800-232:
  key 128 bit, nonce 128 bit, tag 128 bit
  rate r = 128 bit (16 byte), capacity c = 192 bit
  Ascon-p[12] cho khởi tạo/kết thúc, Ascon-p[8] cho xử lý dữ liệu
  IV = 0x00001000808c0001 (Phụ lục B của SP 800-232)
  little-endian: byte 0 của khối là byte thấp nhất của từ 64 bit
  padding: bit 1 rồi các bit 0 -> byte 0x01 đặt ngay sau dữ liệu (little-endian)
  phân tách miền: S4 ^= 0x8000000000000000
  khởi tạo: XOR key vào S3, S4 | kết thúc: XOR key vào S2, S3, rồi tag = (S3 || S4) ^ key

Khác với Ascon-128 v1.2 (bản cũ): IV mới, rate 16 byte thay vì 8, p[8] thay vì p[6],
little-endian thay vì big-endian, padding 0x01 thay vì 0x80, bit phân tách miền ở bit cao
nhất của S4 thay vì bit thấp nhất, key ở khâu kết thúc XOR vào S2, S3 thay vì S1, S2.

Lưu ý: các S-box sinh ra (ascon2, ascon3, ...) là biến thể nghiên cứu, không còn là
Ascon-AEAD128 chuẩn. Danh sách S-box và bảng tra lấy từ sboxes.py; hàm thay thế bitsliced lấy
từ sbox_bitslice.py (cả hai do chức năng 1 / 10 tự sinh). Quy ước của SP 800-232: x0 (bit lấy
từ S0) là bit CAO NHẤT của chỉ số 5 bit, y0 là bit cao nhất của đầu ra.

Cách dùng (hoặc chức năng 7 và 9 trong main.py):
  python ascon_AEAD_final_vn.py                          # chạy toàn bộ kiểm thử + bộ KAT 1089 vector
  python ascon_AEAD_final_vn.py LWC_AEAD_KAT_128_128.txt # chỉ rõ đường dẫn file KAT chính thức
  python ascon_AEAD_final_vn.py --check ascon2 tep.txt   # đối chiếu 1 tệp KAT (vd. do ESP32 sinh)
Nếu không chỉ đường dẫn, chương trình tự tìm LWC_AEAD_KAT_128_128.txt ở thư mục hiện tại
và thư mục chứa file này. Các tệp KAT sinh ra được ghi vào thư mục kat/.
File KAT chính thức: thư mục crypto_aead/asconaead128 trong https://github.com/ascon/ascon-c
"""

import hashlib
import hmac
import os
import sys

MASK64 = 0xFFFFFFFFFFFFFFFF
RATE = 16                      # byte
TAG_LEN = 16
ROUNDS_A = 12
ROUNDS_B = 8
IV = 0x00001000808C0001
PAD = 0x01                     # little-endian: bit '1' của padding nằm ở bit thấp nhất của byte
DSEP = 0x8000000000000000      # S4 ^= 0^319 || 1

# Danh sách S-box lấy từ sboxes.py (Ascon gốc + các S-box do chức năng 1 và 10 sinh ra)
import sboxes as _sboxes
SBOXES = [_sboxes.ten_ham(n) for n in _sboxes.NAMES]                    # "ascon", "ascon2", ...
SBOX_NAMES = {_sboxes.ten_ham(n): ("Ascon gốc" if n == "Ascon" else n) for n in _sboxes.NAMES}
VARIANT = "Ascon-AEAD128"


# ============================================================
# Ascon-AEAD128: mã hóa / giải mã (Algorithm 3, 4 trong SP 800-232)
# ============================================================

def ascon_encrypt(key, nonce, ad, plaintext, variant=VARIANT, sbox_variant="ascon"):
    """Trả về bản mã || thẻ (16 byte cuối)."""
    assert variant == VARIANT
    assert sbox_variant in SBOXES
    assert len(key) == 16 and len(nonce) == 16
    S = [0] * 5
    ascon_initialize(S, key, nonce, sbox_variant)
    ascon_process_associated_data(S, ad, sbox_variant)
    ciphertext = ascon_process_plaintext(S, plaintext, sbox_variant)
    tag = ascon_finalize(S, key, sbox_variant)
    return ciphertext + tag


def ascon_decrypt(key, nonce, ad, ciphertext, variant=VARIANT, sbox_variant="ascon"):
    """Trả về bản rõ nếu thẻ hợp lệ, ngược lại trả về None (fail) và không xuất bản rõ."""
    assert variant == VARIANT
    assert sbox_variant in SBOXES
    assert len(key) == 16 and len(nonce) == 16
    if len(ciphertext) < TAG_LEN:
        return None
    S = [0] * 5
    ascon_initialize(S, key, nonce, sbox_variant)
    ascon_process_associated_data(S, ad, sbox_variant)
    plaintext = ascon_process_ciphertext(S, ciphertext[:-TAG_LEN], sbox_variant)
    tag = ascon_finalize(S, key, sbox_variant)
    if hmac.compare_digest(tag, ciphertext[-TAG_LEN:]):
        return plaintext
    return None


# ============================================================
# Các khối xây dựng (little-endian theo SP 800-232)
# ============================================================

def load64(b):
    """8 byte -> từ 64 bit, byte 0 là byte thấp nhất. Nhận cả khối ngắn hơn 8 byte."""
    return int.from_bytes(b, "little")


def store64(v, n=8):
    """Từ 64 bit -> n byte đầu (byte thấp trước)."""
    return (v & MASK64).to_bytes(8, "little")[:n]


def pad_block(last):
    """pad(X, 128) = X || 1 || 0^j: khối cuối (0..15 byte) -> 16 byte, byte 0x01 đặt sau dữ liệu."""
    assert len(last) < RATE
    return last + bytes([PAD]) + b"\x00" * (RATE - len(last) - 1)


def absorb(S, block16):
    """XOR khối 16 byte vào phần rate S[0:127] = S0 || S1."""
    S[0] ^= load64(block16[0:8])
    S[1] ^= load64(block16[8:16])


def squeeze(S):
    """Phần rate S[0:127] dưới dạng 16 byte."""
    return store64(S[0]) + store64(S[1])


def ascon_initialize(S, key, nonce, sbox_variant):
    k0, k1 = load64(key[0:8]), load64(key[8:16])
    S[0] = IV                                     # S <- IV || K || N
    S[1] = k0
    S[2] = k1
    S[3] = load64(nonce[0:8])
    S[4] = load64(nonce[8:16])
    ascon_permutation(S, ROUNDS_A, sbox_variant)  # Ascon-p[12]
    S[3] ^= k0                                    # S <- S xor (0^192 || K)
    S[4] ^= k1


def ascon_process_associated_data(S, ad, sbox_variant):
    if len(ad) > 0:
        pos = 0
        while len(ad) - pos >= RATE:
            absorb(S, ad[pos:pos + RATE])
            ascon_permutation(S, ROUNDS_B, sbox_variant)
            pos += RATE
        # Khối cuối luôn được đệm (kể cả khi độ dài chia hết cho 16: khối đệm đầy đủ).
        absorb(S, pad_block(ad[pos:]))
        ascon_permutation(S, ROUNDS_B, sbox_variant)
    S[4] ^= DSEP                                  # phân tách miền, luôn thực hiện


def ascon_process_plaintext(S, plaintext, sbox_variant):
    ciphertext = b""
    pos = 0
    while len(plaintext) - pos >= RATE:
        absorb(S, plaintext[pos:pos + RATE])
        ciphertext += squeeze(S)
        ascon_permutation(S, ROUNDS_B, sbox_variant)
        pos += RATE
    last = plaintext[pos:]                        # 0..15 byte
    absorb(S, pad_block(last))
    ciphertext += squeeze(S)[:len(last)]          # khối cuối: không gọi hoán vị
    return ciphertext


def ascon_process_ciphertext(S, ciphertext, sbox_variant):
    plaintext = b""
    pos = 0
    while len(ciphertext) - pos >= RATE:
        c = ciphertext[pos:pos + RATE]
        c0, c1 = load64(c[0:8]), load64(c[8:16])
        plaintext += store64(S[0] ^ c0) + store64(S[1] ^ c1)
        S[0], S[1] = c0, c1                       # thay phần rate bằng bản mã
        ascon_permutation(S, ROUNDS_B, sbox_variant)
        pos += RATE
    last = ciphertext[pos:]                       # 0..15 byte
    state = bytearray(squeeze(S))
    for i, c in enumerate(last):
        plaintext += bytes([state[i] ^ c])
        state[i] = c                              # S[0:l-1] <- C~
    state[len(last)] ^= PAD                       # S[l:127] ^= 1 || 0^(127-l)
    S[0], S[1] = load64(bytes(state[0:8])), load64(bytes(state[8:16]))
    return plaintext


def ascon_finalize(S, key, sbox_variant):
    k0, k1 = load64(key[0:8]), load64(key[8:16])
    S[2] ^= k0                                    # S xor (0^128 || K || 0^64)
    S[3] ^= k1
    ascon_permutation(S, ROUNDS_A, sbox_variant)  # Ascon-p[12]
    S[3] ^= k0                                    # T = S[192:319] xor K
    S[4] ^= k1
    return store64(S[3]) + store64(S[4])


# ============================================================
# Lớp thay thế (S-box), dạng bitslice trên 5 từ 64 bit.
# Ascon gốc: cài đặt chuẩn (5 AND, 11 XOR, 6 NOT), viết tay theo SP 800-232.
# Các S-box sinh ra: hàm substitution_<tên> trong sbox_bitslice.py, TỰ SINH bởi sbox_gen
# (chức năng 1, 10 hoặc 8) theo cùng khuôn với cài đặt chuẩn:
#   lớp XOR vào -> t_k = (~)x_a & x_b -> x_i ^= t_k -> lớp XOR ra -> NOT -> ghi S
# Số phép toán của từng S-box: SO_PHEP_TOAN trong sbox_bitslice.py.
# Quy ước: x0 = bit lấy từ S0 = bit cao nhất của chỉ số trong LUT. ~x viết là x ^ MASK64.
# ============================================================

def substitution_ascon_original(S):
    x0, x1, x2, x3, x4 = S
    x0 ^= x4;  x2 ^= x1;  x4 ^= x3
    t0 = (x0 ^ MASK64) & x1;  t1 = (x1 ^ MASK64) & x2;  t2 = (x2 ^ MASK64) & x3
    t3 = (x3 ^ MASK64) & x4;  t4 = (x4 ^ MASK64) & x0
    x0 ^= t1;  x1 ^= t2;  x2 ^= t3;  x3 ^= t4;  x4 ^= t0
    x3 ^= x2;  x1 ^= x0;  x0 ^= x4;  x2 ^= MASK64
    S[0], S[1], S[2], S[3], S[4] = x0, x1, x2, x3, x4


def _nap_ham_bitslice():
    """Lấy hàm bitsliced của các S-box sinh ra từ sbox_bitslice.py. Nếu tệp chưa có S-box này
    (hoặc bảng tra trong sboxes.py đã đổi mà chưa sinh lại), dùng tạm hàm dựng từ ANF."""
    try:
        import sbox_bitslice as bs
        ham, lut = bs.HAM, bs.LUT
    except ImportError:
        ham, lut = {}, {}
    kq = {}
    for name in _sboxes.NAMES[1:]:
        s = _sboxes.ten_ham(name)
        if s in ham and lut.get(s) == list(_sboxes.SBOXES[name]):
            kq[s] = ham[s]
        else:
            import sinh_bitslice
            print(f"[Cảnh báo] sbox_bitslice.py chưa có mã của {name}: dùng tạm hàm dựng từ ANF "
                  f"(chạy chức năng 8 để sinh mã sbox_gen).")
            kq[s] = sinh_bitslice.ham_tu_anf(_sboxes.SBOXES[name])
    return kq


SUBSTITUTION = {"ascon": substitution_ascon_original, **_nap_ham_bitslice()}


def apply_substitution_layer(S, sbox_variant="ascon"):
    ham = SUBSTITUTION.get(sbox_variant)
    if ham is None:
        raise ValueError(f"Unsupported sbox_variant: {sbox_variant}")
    ham(S)


# ============================================================
# Hoán vị Ascon-p[rnd] (SP 800-232, mục 3)
# 16 hằng số const_0..const_15 (Bảng 5), vòng i dùng c_i = const_(16 - rnd + i).
# p[12] dùng const_4..const_15 (f0..4b), p[8] dùng const_8..const_15 (b4..4b).
# ============================================================

ROUND_CONSTANTS = [0x3C, 0x2D, 0x1E, 0x0F, 0xF0, 0xE1, 0xD2, 0xC3,
                   0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]


def rotr(val, r):
    return ((val >> r) | (val << (64 - r))) & MASK64


def ascon_permutation(S, rounds, sbox_variant="ascon"):
    assert 1 <= rounds <= 16
    for i in range(rounds):
        S[2] ^= ROUND_CONSTANTS[16 - rounds + i]                # p_C
        apply_substitution_layer(S, sbox_variant)               # p_S
        S[0] ^= rotr(S[0], 19) ^ rotr(S[0], 28)                 # p_L
        S[1] ^= rotr(S[1], 61) ^ rotr(S[1], 39)
        S[2] ^= rotr(S[2], 1) ^ rotr(S[2], 6)
        S[3] ^= rotr(S[3], 10) ^ rotr(S[3], 17)
        S[4] ^= rotr(S[4], 7) ^ rotr(S[4], 41)


# ============================================================
# Kiểm tra S-box: LUT, song ánh, so với LUT đã định nghĩa trong tài liệu
# Quy ước SP 800-232: x0 là bit cao nhất của chỉ số 5 bit (x = 1 <-> (0,0,0,0,1)).
# ============================================================

# Bảng tra chuẩn của từng S-box: lấy từ sboxes.py (Ascon gốc: Table 6 SP 800-232;
# các S-box khác: bảng tra do chức năng 1 / 10 sinh ra). Hàm bitsliced phải cho đúng bảng này.
EXPECTED_LUT = {_sboxes.ten_ham(n): list(l) for n, l in _sboxes.SBOXES.items()}


def compute_sbox_lut(sbox_variant):
    lut = []
    for c in range(32):
        S = [(c >> (4 - j)) & 1 for j in range(5)]
        apply_substitution_layer(S, sbox_variant)
        lut.append(sum((S[j] & 1) << (4 - j) for j in range(5)))
    return lut


def run_sbox_checks():
    print("\n=== Kiểm tra S-box (LUT 32 giá trị, song ánh, khớp bảng) ===")
    ok_all = True
    for s in SBOXES:
        lut = compute_sbox_lut(s)
        bij = len(set(lut)) == 32
        match = (lut == EXPECTED_LUT[s])
        ok_all &= bij and match
        print(f"{SBOX_NAMES[s]} LUT: " + " ".join(f"{v:02x}" for v in lut))
        print(f"  Song ánh (32 đầu ra khác nhau): "
              f"{'ĐẠT' if bij else 'KHÔNG ĐẠT (không phải hoán vị hợp lệ)'}")
        print(f"  Khớp LUT trong sboxes.py: {'ĐẠT' if match else 'KHÔNG ĐẠT'}")
    return ok_all


# ============================================================
# KAT (Known Answer Test) của Ascon-AEAD128
# Lấy từ file LWC_AEAD_KAT_128_128.txt chính thức (ascon-c, crypto_aead/asconaead128).
# CT = bản mã || thẻ.
# ============================================================

KAT_VECTORS = [
    # (Count, Key, Nonce, PT, AD, CT)
    (1, "000102030405060708090A0B0C0D0E0F", "101112131415161718191A1B1C1D1E1F",
     "", "", "4F9C278211BEC9316BF68F46EE8B2EC6"),
    (2, "000102030405060708090A0B0C0D0E0F", "101112131415161718191A1B1C1D1E1F",
     "", "30", "CCCB674FE18A09A285D6AB11B35675C0"),
    (34, "000102030405060708090A0B0C0D0E0F", "101112131415161718191A1B1C1D1E1F",
     "20", "", "E8DD576ABA1CD3E6FC704DE02AEDB79588"),
    (545, "000102030405060708090A0B0C0D0E0F", "101112131415161718191A1B1C1D1E1F",
     "202122232425262728292A2B2C2D2E2F", "303132333435363738393A3B3C3D3E3F",
     "6373EBB28BE97C9BAC090CF399C13EF13ABFC0D209E8F4844C90814D13F32C59"),
]


def run_kat():
    print("\n=== KAT Ascon-AEAD128 (S-box gốc), trích từ file KAT chính thức ===")
    ok_all = True
    for count, k, n, pt, ad, ct in KAT_VECTORS:
        k, n, pt, ad, ct = (bytes.fromhex(x) for x in (k, n, pt, ad, ct))
        out = ascon_encrypt(k, n, ad, pt, sbox_variant="ascon")
        dec = ascon_decrypt(k, n, ad, ct, sbox_variant="ascon")
        ok = (out == ct and dec == pt)
        ok_all &= ok
        print(f"Count = {count:<4} PT={len(pt):>2}B AD={len(ad):>2}B  "
              f"CT tính được: {out.hex().upper()}  -> {'PASS' if ok else 'FAIL'}")
    return ok_all


def check_kat_file(path, sbox_variant="ascon"):
    """Đối chiếu với một tệp KAT (định dạng LWC_AEAD_KAT_128_128.txt).
    Mỗi bản ghi: Count, Key, Nonce, PT, AD, CT (CT = bản mã || thẻ).
    Mặc định dùng S-box gốc (file KAT chính thức); với tệp do ESP32 sinh thì chỉ rõ sbox_variant."""
    total, bad = 0, []
    rec = {}
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            name, _, val = line.partition("=")
            name, val = name.strip(), val.strip()
            if name == "Count":
                rec = {"Count": int(val)}
            elif name in ("Key", "Nonce", "PT", "AD", "CT"):
                rec[name] = bytes.fromhex(val)
                if name == "CT":
                    total += 1
                    out = ascon_encrypt(rec["Key"], rec["Nonce"], rec["AD"], rec["PT"],
                                        sbox_variant=sbox_variant)
                    dec = ascon_decrypt(rec["Key"], rec["Nonce"], rec["AD"], rec["CT"],
                                        sbox_variant=sbox_variant)
                    if out != rec["CT"] or dec != rec["PT"]:
                        bad.append(rec["Count"])
    print(f"\n=== Đối chiếu tệp KAT ({SBOX_NAMES[sbox_variant]}): {path} ===")
    print(f"Số bản ghi: {total}, khớp: {total - len(bad)}, lệch: {len(bad)}")
    if bad:
        print("Count lệch (tối đa 20):", bad[:20])
    print("KẾT QUẢ FILE KAT:", "PASS" if total > 0 and not bad else "FAIL")
    return total > 0 and not bad


# ============================================================
# Bộ KAT 1089 vector cho mọi phiên bản (Chương 3, quy trình 4 bước)
# Đầu vào giống genkat của bản tham chiếu: Key = 00..0F, Nonce = 10..1F,
# PT = 20 21 22 ..., AD = 30 31 32 ...; |PT| và |AD| chạy 0..32 byte (33 x 33 = 1089).
# Thứ tự: vòng ngoài theo |PT|, vòng trong theo |AD| (Count 2 là PT rỗng, AD = 30).
# ============================================================

KAT_MAX_LEN = 32
KAT_KEY = bytes(range(0x00, 0x10))
KAT_NONCE = bytes(range(0x10, 0x20))
OFFICIAL_KAT_NAME = "LWC_AEAD_KAT_128_128.txt"


def kat_inputs():
    count = 1
    for pl in range(KAT_MAX_LEN + 1):
        for al in range(KAT_MAX_LEN + 1):
            pt = bytes((0x20 + i) & 0xFF for i in range(pl))
            ad = bytes((0x30 + i) & 0xFF for i in range(al))
            yield count, pt, ad
            count += 1


def generate_kat(sbox_variant):
    """Sinh nội dung tệp KAT và kiểm tra từng vector: giải mã đúng, lật 1 bit thẻ bị từ chối."""
    lines, dec_ok, rej_ok, total = [], 0, 0, 0
    for count, pt, ad in kat_inputs():
        ct = ascon_encrypt(KAT_KEY, KAT_NONCE, ad, pt, sbox_variant=sbox_variant)
        total += 1
        dec_ok += ascon_decrypt(KAT_KEY, KAT_NONCE, ad, ct, sbox_variant=sbox_variant) == pt
        bad = bytearray(ct)
        bad[-1] ^= 0x01                                   # lật 1 bit của thẻ
        rej_ok += ascon_decrypt(KAT_KEY, KAT_NONCE, ad, bytes(bad), sbox_variant=sbox_variant) is None
        lines += [f"Count = {count}", f"Key = {KAT_KEY.hex().upper()}",
                  f"Nonce = {KAT_NONCE.hex().upper()}", f"PT = {pt.hex().upper()}",
                  f"AD = {ad.hex().upper()}", f"CT = {ct.hex().upper()}", ""]
    text = "\n".join(lines) + "\n"
    return text, total, dec_ok, rej_ok


def parse_kat(path):
    """Đọc tệp KAT -> danh sách bản ghi (Count, Key, Nonce, PT, AD, CT)."""
    recs, rec = [], {}
    with open(path, "r") as f:
        for line in f:
            name, _, val = line.strip().partition("=")
            name, val = name.strip(), val.strip()
            if name == "Count":
                rec = {"Count": int(val)}
            elif name in ("Key", "Nonce", "PT", "AD", "CT"):
                rec[name] = bytes.fromhex(val)
                if name == "CT":
                    recs.append(rec)
    return recs


def find_official_kat(path=None):
    if path:
        return path if os.path.isfile(path) else None
    for d in (os.getcwd(), os.path.dirname(os.path.abspath(__file__))):
        p = os.path.join(d, OFFICIAL_KAT_NAME)
        if os.path.isfile(p):
            return p
    return None


def run_kat_suite(official_path=None, outdir="kat"):
    """Bước (1)-(3): đối chiếu KAT chính thức, sinh tệp KAT cho mọi phiên bản, kiểm giải mã/từ chối thẻ.
    Bước (4) làm trên ESP32: chạy --check <sbox> <tệp do ESP32 sinh>."""
    print("\n=== Bộ KAT 1089 vector (Key 00..0F, Nonce 10..1F, PT 20.., AD 30.., độ dài 0..32) ===")
    os.makedirs(outdir, exist_ok=True)
    official = find_official_kat(official_path)
    rows, all_ok = [], True
    for s in SBOXES:
        text, total, dec_ok, rej_ok = generate_kat(s)
        fname = os.path.join(outdir, f"LWC_AEAD_KAT_128_128_{s}.txt")
        with open(fname, "w", newline="\n") as f:
            f.write(text)
        sha = hashlib.sha256(text.encode()).hexdigest()
        if s == "ascon" and official:
            recs = parse_kat(official)
            mine = parse_kat(fname)
            match = sum(1 for a, b in zip(recs, mine) if a == b) if len(recs) == len(mine) else 0
            ref = f"{match}/{len(recs)}"
            ok = match == total == len(recs)
        elif s == "ascon":
            ref, ok = "thiếu tệp KAT chính thức", True
        else:
            ref, ok = "sinh tệp", True
        ok &= dec_ok == total and rej_ok == total
        all_ok &= ok
        rows.append((SBOX_NAMES[s], ref, f"{dec_ok}/{total}", f"{rej_ok}/{total}", fname, sha))

    print(f"{'Phiên bản':<11} {'Python so với KAT chính thức':<29} {'Giải mã đúng':<13} {'Từ chối thẻ sai':<15}")
    print("-" * 72)
    for name, ref, d, r, _, _ in rows:
        print(f"{name:<11} {ref:<29} {d:<13} {r:<15}")
    if not official:
        print(f"(Không tìm thấy {OFFICIAL_KAT_NAME}: đặt tệp này cạnh chương trình để đối chiếu bước 1.)")
    print("\nTệp KAT đã sinh và mã băm SHA-256 (đưa vào phụ lục):")
    for name, _, _, _, fname, sha in rows:
        print(f"  {fname}  {sha}")
    print("\nBốn vector đầu của mỗi tệp KAT:")
    for s in SBOXES:
        recs = parse_kat(os.path.join(outdir, f"LWC_AEAD_KAT_128_128_{s}.txt"))[:4]
        print(f"  {SBOX_NAMES[s]}:")
        for r in recs:
            print(f"    Count = {r['Count']:<2} PT = {r['PT'].hex().upper():<6} AD = {r['AD'].hex().upper():<8} "
                  f"CT = {r['CT'].hex().upper()}")
    print("\nKẾT QUẢ BỘ KAT:", "PASS" if all_ok else "FAIL")
    return all_ok, official is not None


# ============================================================
# Kiểm thử chức năng
# ============================================================

def functional_test_case(name, key, nonce, ad, pt, variant, sbox_variant):
    ct_tag = ascon_encrypt(key, nonce, ad, pt, variant=variant, sbox_variant=sbox_variant)
    recovered = ascon_decrypt(key, nonce, ad, ct_tag, variant=variant, sbox_variant=sbox_variant)
    ok_tag_accept = (recovered is not None)          # thẻ hợp lệ được chấp nhận
    ok_recover = (recovered == pt)                   # bản rõ khôi phục đúng

    tampered_ct = bytearray(ct_tag)
    if len(ct_tag) > TAG_LEN:
        tampered_ct[0] ^= 0x01
    else:
        tampered_ct[-1] ^= 0x01
    ok_tamper_ct = ascon_decrypt(key, nonce, ad, bytes(tampered_ct),
                                 variant=variant, sbox_variant=sbox_variant) is None

    tampered_tag = bytearray(ct_tag)
    tampered_tag[-1] ^= 0x01
    ok_tamper_tag = ascon_decrypt(key, nonce, ad, bytes(tampered_tag),
                                  variant=variant, sbox_variant=sbox_variant) is None

    return {
        "name": name,
        "plaintext_len": len(pt),
        "ad_len": len(ad),
        "recover_ok": ok_recover,
        "tag_accept_ok": ok_tag_accept,
        "tamper_ciphertext_detected": ok_tamper_ct,
        "tamper_tag_detected": ok_tamper_tag,
    }


# Khóa và nonce CỐ ĐỊNH chỉ để kiểm thử lặp lại được. Khi dùng thật: khóa sinh từ RBG
# được phê duyệt (yêu cầu R1) và nonce không được lặp lại với cùng khóa (R3).
TEST_KEY = b'hL;\xbe}Y \x1c\x94\x17d\x9e\x8d\x88\xf5\xa3'
TEST_NONCE = b'OV\xbc ,\xf3\xde\xf0hy\xd2\xf3\xd1\x99.\xa0'


def run_functional_tests(sbox_variant="ascon", variant=VARIANT):
    key, nonce = TEST_KEY, TEST_NONCE
    cases = [
        ("Bản rõ ngắn, AD rỗng", key, nonce, b"", b"ASCON", variant, sbox_variant),
        ("Bản rõ ngắn, AD khác rỗng", key, nonce, b"associate-data", b"ASCON", variant, sbox_variant),
        ("Bản rõ dài, AD rỗng", key, nonce, b"", b"A" * 1024, variant, sbox_variant),
        ("Bản rõ dài, AD khác rỗng", key, nonce, b"metadata-associated-data", b"B" * 1024,
         variant, sbox_variant),
    ]
    results = [functional_test_case(*c) for c in cases]

    def st(b):
        return "ĐẠT" if b else "KHÔNG ĐẠT"

    print(f"\n=== Kiểm thử chức năng cho {variant} với {SBOX_NAMES.get(sbox_variant, sbox_variant)} ===")
    print(f"{'Trường hợp':<30} {'PT(B)':>6} {'AD(B)':>6} "
          f"{'Khôi phục':>10} {'Tag đúng':>10} {'Lật bit CT':>11} "
          f"{'Lật bit tag':>12} {'Tổng thể':>9}")
    print("-" * 110)

    all_ok = True
    for r in results:
        overall = (r["recover_ok"] and r["tag_accept_ok"]
                   and r["tamper_ciphertext_detected"] and r["tamper_tag_detected"])
        all_ok &= overall
        print(f"{r['name']:<30} {r['plaintext_len']:>6} {r['ad_len']:>6} "
              f"{st(r['recover_ok']):>10} {st(r['tag_accept_ok']):>10} "
              f"{st(r['tamper_ciphertext_detected']):>11} "
              f"{st(r['tamper_tag_detected']):>12} {st(overall):>9}")

    print("\nVị trí gây sai hỏng được sử dụng:")
    print("- Lật 1 bit bản mã: ciphertext[0] ^= 0x01")
    print("- Lật 1 bit thẻ xác thực: tag[-1] ^= 0x01")
    print(f"\nKết quả tổng thể: {st(all_ok)}")
    return all_ok


def run_edge_case_tests(sbox_variant="ascon"):
    """Độ dài biên quanh bội số của rate (16 byte), kèm sửa thẻ, bản mã, AD và nonce."""
    key, nonce = TEST_KEY, TEST_NONCE
    pt_lens = [0, 1, 15, 16, 17, 31, 32, 33, 1024]
    ad_lens = [0, 1, 15, 16, 17, 32]
    total, fails = 0, []

    for al in ad_lens:
        ad = bytes((i * 3 + 1) & 0xFF for i in range(al))
        for pl in pt_lens:
            pt = bytes((i * 7 + 5) & 0xFF for i in range(pl))
            total += 1
            ct = ascon_encrypt(key, nonce, ad, pt, sbox_variant=sbox_variant)

            ok = len(ct) == pl + TAG_LEN
            ok &= (ascon_decrypt(key, nonce, ad, ct, sbox_variant=sbox_variant) == pt)

            t = bytearray(ct)
            t[-1] ^= 1                                   # sửa thẻ
            ok &= ascon_decrypt(key, nonce, ad, bytes(t), sbox_variant=sbox_variant) is None

            if pl > 0:
                t = bytearray(ct)
                t[pl - 1] ^= 0x80                        # sửa byte cuối của bản mã
                ok &= ascon_decrypt(key, nonce, ad, bytes(t), sbox_variant=sbox_variant) is None

            if al > 0:
                bad_ad = bytes([ad[0] ^ 1]) + ad[1:]     # sửa AD
                ok &= ascon_decrypt(key, nonce, bad_ad, ct, sbox_variant=sbox_variant) is None

            bad_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]  # sửa nonce
            ok &= ascon_decrypt(key, bad_nonce, ad, ct, sbox_variant=sbox_variant) is None

            if not ok:
                fails.append((al, pl))

    print(f"Kiểm thử biên {SBOX_NAMES[sbox_variant]}: {total - len(fails)}/{total} ĐẠT"
          + (f", lỗi tại (AD,PT) = {fails}" if fails else ""))
    return not fails


def crosscheck():
    """In các dòng XCHK để so với ESP32 / JavaScript (cùng key, nonce, dữ liệu sinh theo công thức)."""
    cases = [(0, 0), (0, 5), (14, 5), (15, 15), (16, 16), (17, 17), (32, 32), (24, 1024)]
    print("\n=== XCHK: dữ liệu đối chiếu với ESP32 / JavaScript ===")
    for s in SBOXES:
        for idx, (al, pl) in enumerate(cases):
            ad = bytes((i * 3 + 1) & 0xFF for i in range(al))
            pt = bytes((i * 7 + 5) & 0xFF for i in range(pl))
            out = ascon_encrypt(TEST_KEY, TEST_NONCE, ad, pt, sbox_variant=s)
            ct, tag = out[:-TAG_LEN], out[-TAG_LEN:]
            print(f"XCHK {s} {idx} ct={ct[:32].hex()} tag={tag.hex()}")


# ============================================================
# Demo
# ============================================================

def demo_print(data):
    maxlen = max(len(t) for t, _ in data)
    for text, val in data:
        print(f"{text}:{' ' * (maxlen - len(text))} 0x{val.hex()} ({len(val)} bytes)")


def demo_aead(variant=VARIANT, sbox_variant="ascon"):
    print(f"\n=== Demo mã hóa và giải mã dùng {variant} với {sbox_variant} ===")
    key = os.urandom(16)      # khóa ngẫu nhiên từ RNG của hệ điều hành
    nonce = os.urandom(16)    # nonce mới cho mỗi lần mã hóa
    ad = b"associate-data"
    pt = b"ASCON"

    ct = ascon_encrypt(key, nonce, ad, pt, variant, sbox_variant)
    received = ascon_decrypt(key, nonce, ad, ct, variant, sbox_variant)
    if received is None:
        print("Xác thực thất bại!")

    demo_print([
        ("key", key),
        ("nonce", nonce),
        ("plaintext", pt),
        ("ass.data", ad),
        ("ciphertext", ct[:-TAG_LEN]),
        ("tag", ct[-TAG_LEN:]),
        ("received", received if received is not None else b""),
    ])


# ============================================================
# main
# ============================================================

def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--check":
        # Bước (4): đối chiếu tệp KAT do ESP32 (hoặc nền tảng khác) sinh ra
        s = sys.argv[2]
        if s not in SBOXES:
            print("sbox phải là một trong:", ", ".join(SBOXES))
            sys.exit(2)
        sys.exit(0 if check_kat_file(sys.argv[3], s) else 1)

    kat_ok = run_kat()
    sbox_ok = run_sbox_checks()

    kat_file_ok = None
    official = find_official_kat(sys.argv[1] if len(sys.argv) > 1 else None)
    if official:
        kat_file_ok = check_kat_file(official)
    kat_suite_ok, _ = run_kat_suite(official)

    print("\n=== Kiểm thử biên (độ dài quanh bội số của 16 byte) ===")
    edge_ok = all([run_edge_case_tests(s) for s in SBOXES])

    for s in SBOXES:
        demo_aead(VARIANT, s)

    func_ok = all([run_functional_tests(s, VARIANT) for s in SBOXES])

    crosscheck()

    print("\n=== TỔNG KẾT ===")
    print("KAT Ascon-AEAD128 (Ascon gốc):    ", "PASS" if kat_ok else "FAIL")
    if kat_file_ok is not None:
        print("Đối chiếu file KAT chính thức:    ", "PASS" if kat_file_ok else "FAIL")
    k = len(SBOXES)
    print(f"Bộ KAT 1089 vector ({k} phiên bản): ", "PASS" if kat_suite_ok else "FAIL")
    print(f"{k} S-box khớp LUT trong sboxes.py: ", "ĐẠT" if sbox_ok else "KHÔNG ĐẠT")
    print(f"Kiểm thử biên ({k} S-box):          ", "ĐẠT" if edge_ok else "KHÔNG ĐẠT")
    print(f"Kiểm thử chức năng ({k} S-box):     ", "ĐẠT" if func_ok else "KHÔNG ĐẠT")
    print("Lưu ý: các S-box sinh ra là biến thể nghiên cứu, không còn là Ascon-AEAD128 chuẩn.")
    if len(SBOXES) == 1:
        print("(Chưa có S-box sinh ra: chạy chức năng 1 và 10 trước để kiểm thử Ascon2..Ascon5.)")


if __name__ == "__main__":
    main()
