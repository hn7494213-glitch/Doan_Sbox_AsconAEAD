#ifndef SBOX_BITSLICE_GEN_H
#define SBOX_BITSLICE_GEN_H
#include <stdint.h>
/* TỰ SINH bởi sinh_bitslice.py từ sboxes.py (không sửa tay).
 * Khuôn: lớp XOR vào -> t = (~)xa & xb -> x ^= t -> lớp XOR ra. */

/* S-box ascon: 5 AND, 11 XOR, 6 NOT (sinh bởi sbox_gen) */
static inline void sbox_ascon(uint64_t s[5]) {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    uint64_t t0, t1, t2, t3, t4;
    x0 ^= x4;  x2 ^= x1;  x4 ^= x3;
    t0 = ~x0 & x1;  t1 = ~x1 & x2;  t2 = ~x2 & x3;  t3 = ~x3 & x4;  t4 = ~x4 & x0;
    x0 ^= t1;  x1 ^= t2;  x2 ^= t3;  x3 ^= t4;  x4 ^= t0;
    x3 ^= x2;  x1 ^= x0;  x0 ^= x4;  x2 = ~x2;
    s[0] = x0; s[1] = x1; s[2] = x2; s[3] = x3; s[4] = x4;
}

/* S-box ascon2: 10 AND, 26 XOR, 0 NOT (sinh bởi sbox_gen) */
static inline void sbox_ascon2(uint64_t s[5]) {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    x0 ^= x4;  x1 ^= x2;  x0 ^= x1;
    t0 = x0 & x1;  t1 = x0 & x2;  t2 = x0 & x3;  t3 = x0 & x4;  t4 = x1 & x2;
    t5 = x1 & x3;  t6 = x1 & x4;  t7 = x2 & x3;  t8 = x2 & x4;  t9 = x3 & x4;
    x0 ^= t5;  x0 ^= t6;  x0 ^= t8;  x1 ^= t1;  x1 ^= t3;  x1 ^= t7;  x2 ^= t0;  x2 ^= t2;  x2 ^= t4;  x2 ^= t5;  x2 ^= t9;  x3 ^= t1;  x3 ^= t2;  x3 ^= t6;  x3 ^= t9;  x4 ^= t2;  x4 ^= t4;  x4 ^= t5;  x4 ^= t8;
    x1 ^= x3;  x3 ^= x0;  x4 ^= x3;  x2 ^= x3;
    s[0] = x1; s[1] = x2; s[2] = x3; s[3] = x0; s[4] = x4;
}

/* S-box ascon3: 8 AND, 21 XOR, 3 NOT (sinh bởi sbox_gen) */
static inline void sbox_ascon3(uint64_t s[5]) {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    x1 ^= x3;  x0 ^= x1;  x2 ^= x0;  x3 ^= x2;  x3 ^= x4;  x4 ^= x1;  x1 ^= x3;  x0 = ~x0;  x4 = ~x4;
    t0 = x0 & x1;  t1 = x0 & x4;  t2 = x1 & x2;  t3 = x1 & x3;  t4 = x1 & x4;
    t5 = ~x2 & x0;  t6 = x2 & x3;  t7 = x3 & x4;
    x0 ^= t6;  x0 ^= t7;  x1 ^= t5;  x2 ^= t1;  x2 ^= t4;  x2 ^= t7;  x3 ^= t0;  x3 ^= t1;  x3 ^= t2;  x3 ^= t3;  x3 ^= t5;  x4 ^= t3;  x4 ^= t4;
    x3 ^= x4;
    s[0] = x2; s[1] = x0; s[2] = x1; s[3] = x3; s[4] = x4;
}

/* S-box ascon4: 8 AND, 21 XOR, 3 NOT (sinh bởi sbox_gen) */
static inline void sbox_ascon4(uint64_t s[5]) {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    x0 ^= x3;  x3 ^= x1;  x1 ^= x4;  x2 ^= x3;  x2 = ~x2;  x4 = ~x4;
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = ~x1 & x0;  t3 = x1 & x3;  t4 = x1 & x4;
    t5 = x2 & x3;  t6 = x2 & x4;  t7 = x3 & x4;
    x0 ^= t3;  x0 ^= t4;  x0 ^= t6;  x0 ^= t7;  x1 ^= t5;  x1 ^= t6;  x2 ^= t1;  x2 ^= t5;  x3 ^= t0;  x3 ^= t4;  x4 ^= t0;  x4 ^= t2;
    x2 ^= x3;  x1 ^= x2;  x4 ^= x1;  x1 ^= x0;  x3 ^= x1;
    s[0] = x4; s[1] = x3; s[2] = x2; s[3] = x1; s[4] = x0;
}

/* S-box ascon5: 7 AND, 16 XOR, 2 NOT (sinh bởi sbox_gen) */
static inline void sbox_ascon5(uint64_t s[5]) {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6;
    x1 ^= x4;  x2 ^= x1;  x3 ^= x0;  x3 ^= x4;  x1 = ~x1;
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = x0 & x4;  t3 = x1 & x2;  t4 = x1 & x3;
    t5 = ~x2 & x4;  t6 = x3 & x4;
    x0 ^= t6;  x1 ^= t5;  x2 ^= t1;  x2 ^= t2;  x3 ^= t3;  x4 ^= t0;  x4 ^= t2;  x4 ^= t3;  x4 ^= t4;
    x4 ^= x2;  x1 ^= x3;  x0 ^= x2;
    s[0] = x4; s[1] = x2; s[2] = x3; s[3] = x0; s[4] = x1;
}

/* Bảng tra (quy ước SP 800-232) và danh sách hàm, dùng để kiểm thử / chọn S-box theo tên */
typedef struct { const char *ten; void (*ham)(uint64_t s[5]); uint8_t lut[32]; } sbox_gen_muc_t;
static const sbox_gen_muc_t SBOX_GEN_DS[] = {
    {"ascon", sbox_ascon, {0x04,0x0b,0x1f,0x14,0x1a,0x15,0x09,0x02,0x1b,0x05,0x08,0x12,0x1d,0x03,0x06,0x1c,0x1e,0x13,0x07,0x0e,0x00,0x0d,0x11,0x18,0x10,0x0c,0x01,0x19,0x16,0x0a,0x0f,0x17}},
    {"ascon2", sbox_ascon2, {0x00,0x1e,0x1d,0x02,0x1b,0x0c,0x04,0x12,0x17,0x03,0x18,0x0d,0x08,0x15,0x05,0x19,0x0f,0x01,0x06,0x09,0x11,0x16,0x1a,0x1c,0x10,0x14,0x0b,0x0e,0x0a,0x07,0x13,0x1f}},
    {"ascon3", sbox_ascon3, {0x1f,0x0b,0x16,0x01,0x0d,0x18,0x02,0x14,0x1a,0x06,0x11,0x0e,0x04,0x19,0x09,0x17,0x15,0x10,0x0c,0x0a,0x03,0x07,0x1c,0x1b,0x08,0x05,0x13,0x1d,0x12,0x1e,0x0f,0x00}},
    {"ascon4", sbox_ascon4, {0x1f,0x04,0x08,0x12,0x10,0x1a,0x05,0x0e,0x01,0x16,0x15,0x03,0x0a,0x0c,0x1c,0x1b,0x02,0x09,0x0d,0x07,0x0b,0x11,0x06,0x1d,0x14,0x13,0x18,0x1e,0x19,0x0f,0x17,0x00}},
    {"ascon5", sbox_ascon5, {0x01,0x0d,0x14,0x0a,0x0e,0x16,0x1b,0x11,0x1a,0x07,0x1f,0x10,0x00,0x09,0x05,0x1e,0x0c,0x12,0x03,0x0f,0x13,0x19,0x1c,0x04,0x17,0x18,0x08,0x15,0x1d,0x06,0x02,0x0b}},
};
#define SBOX_GEN_SO ((int)(sizeof(SBOX_GEN_DS) / sizeof(SBOX_GEN_DS[0])))

#endif
