/* LUT: 00 1e 1d 02 1b 0c 04 12 17 03 18 0d 08 15 05 19 0f 01 06 09 11 16 1a 1c 10 14 0b 0e 0a 07 13 1f */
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
