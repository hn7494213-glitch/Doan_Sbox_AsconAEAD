"""
sbox_bitslice.py - TỰ SINH bởi sinh_bitslice.py từ sboxes.py (không sửa tay).
Hàm thay thế dạng bitsliced trên 5 từ 64 bit, dịch từ mã C do sbox_gen sinh
(cùng nội dung với sbox_gen/sbox_bitslice_gen.h). ~x được viết là x ^ MASK64.
Quy ước: x0 = bit lấy từ S0 = bit cao nhất của chỉ số trong bảng tra.
"""

MASK64 = 0xFFFFFFFFFFFFFFFF


# ascon: 5 AND, 11 XOR, 6 NOT
def substitution_ascon(S):
    x0, x1, x2, x3, x4 = S[0], S[1], S[2], S[3], S[4]
    x0 ^= x4;  x2 ^= x1;  x4 ^= x3
    t0 = (x0 ^ MASK64) & x1;  t1 = (x1 ^ MASK64) & x2;  t2 = (x2 ^ MASK64) & x3;  t3 = (x3 ^ MASK64) & x4;  t4 = (x4 ^ MASK64) & x0
    x0 ^= t1;  x1 ^= t2;  x2 ^= t3;  x3 ^= t4;  x4 ^= t0
    x3 ^= x2;  x1 ^= x0;  x0 ^= x4;  x2 ^= MASK64
    S[0], S[1], S[2], S[3], S[4] = x0, x1, x2, x3, x4


# ascon2: 10 AND, 26 XOR, 0 NOT
def substitution_ascon2(S):
    x0, x1, x2, x3, x4 = S[0], S[1], S[2], S[3], S[4]
    x0 ^= x4;  x1 ^= x2;  x0 ^= x1
    t0 = x0 & x1;  t1 = x0 & x2;  t2 = x0 & x3;  t3 = x0 & x4;  t4 = x1 & x2
    t5 = x1 & x3;  t6 = x1 & x4;  t7 = x2 & x3;  t8 = x2 & x4;  t9 = x3 & x4
    x0 ^= t5;  x0 ^= t6;  x0 ^= t8;  x1 ^= t1;  x1 ^= t3;  x1 ^= t7;  x2 ^= t0;  x2 ^= t2;  x2 ^= t4;  x2 ^= t5;  x2 ^= t9;  x3 ^= t1;  x3 ^= t2;  x3 ^= t6;  x3 ^= t9;  x4 ^= t2;  x4 ^= t4;  x4 ^= t5;  x4 ^= t8
    x1 ^= x3;  x3 ^= x0;  x4 ^= x3;  x2 ^= x3
    S[0], S[1], S[2], S[3], S[4] = x1, x2, x3, x0, x4


# ascon3: 8 AND, 21 XOR, 3 NOT
def substitution_ascon3(S):
    x0, x1, x2, x3, x4 = S[0], S[1], S[2], S[3], S[4]
    x1 ^= x3;  x0 ^= x1;  x2 ^= x0;  x3 ^= x2;  x3 ^= x4;  x4 ^= x1;  x1 ^= x3;  x0 ^= MASK64;  x4 ^= MASK64
    t0 = x0 & x1;  t1 = x0 & x4;  t2 = x1 & x2;  t3 = x1 & x3;  t4 = x1 & x4
    t5 = (x2 ^ MASK64) & x0;  t6 = x2 & x3;  t7 = x3 & x4
    x0 ^= t6;  x0 ^= t7;  x1 ^= t5;  x2 ^= t1;  x2 ^= t4;  x2 ^= t7;  x3 ^= t0;  x3 ^= t1;  x3 ^= t2;  x3 ^= t3;  x3 ^= t5;  x4 ^= t3;  x4 ^= t4
    x3 ^= x4
    S[0], S[1], S[2], S[3], S[4] = x2, x0, x1, x3, x4


# ascon4: 8 AND, 21 XOR, 3 NOT
def substitution_ascon4(S):
    x0, x1, x2, x3, x4 = S[0], S[1], S[2], S[3], S[4]
    x0 ^= x3;  x3 ^= x1;  x1 ^= x4;  x2 ^= x3;  x2 ^= MASK64;  x4 ^= MASK64
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = (x1 ^ MASK64) & x0;  t3 = x1 & x3;  t4 = x1 & x4
    t5 = x2 & x3;  t6 = x2 & x4;  t7 = x3 & x4
    x0 ^= t3;  x0 ^= t4;  x0 ^= t6;  x0 ^= t7;  x1 ^= t5;  x1 ^= t6;  x2 ^= t1;  x2 ^= t5;  x3 ^= t0;  x3 ^= t4;  x4 ^= t0;  x4 ^= t2
    x2 ^= x3;  x1 ^= x2;  x4 ^= x1;  x1 ^= x0;  x3 ^= x1
    S[0], S[1], S[2], S[3], S[4] = x4, x3, x2, x1, x0


# ascon5: 7 AND, 16 XOR, 2 NOT
def substitution_ascon5(S):
    x0, x1, x2, x3, x4 = S[0], S[1], S[2], S[3], S[4]
    x1 ^= x4;  x2 ^= x1;  x3 ^= x0;  x3 ^= x4;  x1 ^= MASK64
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = x0 & x4;  t3 = x1 & x2;  t4 = x1 & x3
    t5 = (x2 ^ MASK64) & x4;  t6 = x3 & x4
    x0 ^= t6;  x1 ^= t5;  x2 ^= t1;  x2 ^= t2;  x3 ^= t3;  x4 ^= t0;  x4 ^= t2;  x4 ^= t3;  x4 ^= t4
    x4 ^= x2;  x1 ^= x3;  x0 ^= x2
    S[0], S[1], S[2], S[3], S[4] = x4, x2, x3, x0, x1


HAM = {"ascon": substitution_ascon, "ascon2": substitution_ascon2, "ascon3": substitution_ascon3, "ascon4": substitution_ascon4, "ascon5": substitution_ascon5}
SO_PHEP_TOAN = {"ascon": (5, 11, 6), "ascon2": (10, 26, 0), "ascon3": (8, 21, 3), "ascon4": (8, 21, 3), "ascon5": (7, 16, 2)}
# bảng tra lúc sinh mã, để phát hiện khi sboxes.py đổi mà chưa sinh lại
LUT = {
    "ascon": [0x04, 0x0b, 0x1f, 0x14, 0x1a, 0x15, 0x09, 0x02, 0x1b, 0x05, 0x08, 0x12, 0x1d, 0x03, 0x06, 0x1c, 0x1e, 0x13, 0x07, 0x0e, 0x00, 0x0d, 0x11, 0x18, 0x10, 0x0c, 0x01, 0x19, 0x16, 0x0a, 0x0f, 0x17],
    "ascon2": [0x00, 0x1e, 0x1d, 0x02, 0x1b, 0x0c, 0x04, 0x12, 0x17, 0x03, 0x18, 0x0d, 0x08, 0x15, 0x05, 0x19, 0x0f, 0x01, 0x06, 0x09, 0x11, 0x16, 0x1a, 0x1c, 0x10, 0x14, 0x0b, 0x0e, 0x0a, 0x07, 0x13, 0x1f],
    "ascon3": [0x1f, 0x0b, 0x16, 0x01, 0x0d, 0x18, 0x02, 0x14, 0x1a, 0x06, 0x11, 0x0e, 0x04, 0x19, 0x09, 0x17, 0x15, 0x10, 0x0c, 0x0a, 0x03, 0x07, 0x1c, 0x1b, 0x08, 0x05, 0x13, 0x1d, 0x12, 0x1e, 0x0f, 0x00],
    "ascon4": [0x1f, 0x04, 0x08, 0x12, 0x10, 0x1a, 0x05, 0x0e, 0x01, 0x16, 0x15, 0x03, 0x0a, 0x0c, 0x1c, 0x1b, 0x02, 0x09, 0x0d, 0x07, 0x0b, 0x11, 0x06, 0x1d, 0x14, 0x13, 0x18, 0x1e, 0x19, 0x0f, 0x17, 0x00],
    "ascon5": [0x01, 0x0d, 0x14, 0x0a, 0x0e, 0x16, 0x1b, 0x11, 0x1a, 0x07, 0x1f, 0x10, 0x00, 0x09, 0x05, 0x1e, 0x0c, 0x12, 0x03, 0x0f, 0x13, 0x19, 0x1c, 0x04, 0x17, 0x18, 0x08, 0x15, 0x1d, 0x06, 0x02, 0x0b],
}
