/* LUT: 1f 04 08 12 10 1a 05 0e 01 16 15 03 0a 0c 1c 1b 02 09 0d 07 0b 11 06 1d 14 13 18 1e 19 0f 17 00 */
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
