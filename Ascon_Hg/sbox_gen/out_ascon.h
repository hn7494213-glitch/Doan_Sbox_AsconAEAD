/* LUT: 04 0b 1f 14 1a 15 09 02 1b 05 08 12 1d 03 06 1c 1e 13 07 0e 00 0d 11 18 10 0c 01 19 16 0a 0f 17 */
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
