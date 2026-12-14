"""
tinhdauvaohoasconColScore1.py - Tính các bảng metric của S-box 5 bit dùng cho AsconTrailTool
(ascnColScore1):
  wr(b)       - differential restriction weight
  wc(b)       - linear restriction weight
  wrev_dts(a) - reverse differential weight
  wrev_lts(a) - reverse linear weight
Chọn S-box khi chạy (không cần sửa code). Bảng tra theo quy ước SP 800-232 (sboxes.py).
Kết quả in ra màn hình và lưu vào tệp colscore_<tên S-box>.txt.
"""
import contextlib
import io
from sboxes import chon_sbox

SBOX = None   # được gán khi chạy main()

# ═══════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════

def popcount(x):
    return bin(x).count("1")

def dot(a,b):
    return popcount(a & b) & 1
# ═══════════════════════════════════════════════════════════════
# wr(b) — Differential restriction weight
#
# wr(b) = log2(|{S(x) ⊕ S(x⊕b)}|)
# ═══════════════════════════════════════════════════════════════

def compute_wr():

    wr=[0]*32

    for b in range(1,32):

        outputs=set()

        for x in range(32):
            outputs.add(SBOX[x]^SBOX[x^b])

        wr[b]=(len(outputs)).bit_length()-1

    return wr
# ═══════════════════════════════════════════════════════════════
# wc(b) — Linear restriction weight
#
# wc(b) = log2(|{a : LAT(a,b) ≠ 0}|)
# ═══════════════════════════════════════════════════════════════
def compute_wc():

    wc=[0]*32

    for b in range(1,32):

        compat=set()

        for a in range(32):

            cnt=0

            for x in range(32):

                if dot(a,x)==dot(b,SBOX[x]):
                    cnt+=1

            if cnt!=16:
                compat.add(a)

        wc[b]=(len(compat)).bit_length()-1

    return wc
# ═══════════════════════════════════════════════════════════════
# Reverse differential weight
#
# wrev_dts(a) = min wr(b)
#               s.t. ∃x: S(x)⊕S(x⊕b)=a
# ══════════════════════════════════════════════════════════════
def compute_wrev_dts(wr):

    wrev=[0]*32

    for a in range(1,32):

        best=999

        for b in range(1,32):

            for x in range(32):

                if (SBOX[x]^SBOX[x^b])==a:
                    best=min(best,wr[b])
                    break

        wrev[a]=best

    return wrev
# ═══════════════════════════════════════════════════════════════
# Reverse linear weight
#
# wrev_lts(a) = min wc(b)
#               s.t. LAT(a,b) ≠ 0
# ═══════════════════════════════════════════════════════════════
def compute_wrev_lts(wc):

    wrev=[0]*32

    for a in range(1,32):

        best=999

        for b in range(1,32):

            cnt=0

            for x in range(32):

                if dot(a,x)==dot(b,SBOX[x]):
                    cnt+=1

            if cnt!=16:
                best=min(best,wc[b])

        wrev[a]=best

    return wrev
# ═══════════════════════════════════════════════════════════════
# Compute metrics
# ═══════════════════════════════════════════════════════════════
def compute_all():
    wr = compute_wr()
    wc = compute_wc()
    return wr, wc, compute_wrev_dts(wr), compute_wrev_lts(wc)
# ═══════════════════════════════════════════════════════════════
# Print results
# ═══════════════════════════════════════════════════════════════
def print_tables(wr, wc, wrev_dts, wrev_lts):

    print("wr (DTS weightListPerInput)")
    print(wr)
    print()

    print("wc (LTS weightListPerInput)")
    print(wc)
    print()

    print("wrev_dts (minRevWeightPerOutput)")
    print(wrev_dts)
    print()

    print("wrev_lts (minRevWeightPerOutput)")
    print(wrev_lts)
    print()

def main():
    global SBOX
    for name, sbox in chon_sbox():
        SBOX = sbox
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print(f"S-box: {name}")
            print("LUT  : " + " ".join(f"{v:02x}" for v in sbox))
            print()
            print_tables(*compute_all())
        text = buf.getvalue()
        print(text)
        fname = "colscore_" + name.replace(" ", "_").replace("-", "_") + ".txt"
        with open(fname, "w", encoding="utf-8") as f:
            f.write(text)
        print(f">>> Đã lưu vào {fname}")


if __name__ == "__main__":
    main()
