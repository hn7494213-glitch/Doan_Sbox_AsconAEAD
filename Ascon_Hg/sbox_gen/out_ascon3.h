/* LUT: 1f 0b 16 01 0d 18 02 14 1a 06 11 0e 04 19 09 17 15 10 0c 0a 03 07 1c 1b 08 05 13 1d 12 1e 0f 00 */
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
