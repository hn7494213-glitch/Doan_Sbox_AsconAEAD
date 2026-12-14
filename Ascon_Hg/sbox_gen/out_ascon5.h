/* LUT: 01 0d 14 0a 0e 16 1b 11 1a 07 1f 10 00 09 05 1e 0c 12 03 0f 13 19 1c 04 17 18 08 15 1d 06 02 0b */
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
