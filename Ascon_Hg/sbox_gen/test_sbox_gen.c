/* Kiểm thử vét cạn: 32 đầu vào x 64 lát bit, so mọi hàm trong sbox_bitslice_gen.h với bảng tra của nó
 * (bảng tra và danh sách hàm do sinh_bitslice.py ghi vào SBOX_GEN_DS), và so với cài đặt chuẩn Ascon. */
#include <stdio.h>
#include "sbox_bitslice_gen.h"
static const uint8_t LUT_ASCON[32] = {0x04,0x0b,0x1f,0x14,0x1a,0x15,0x09,0x02,0x1b,0x05,0x08,0x12,0x1d,0x03,0x06,0x1c,
                                      0x1e,0x13,0x07,0x0e,0x00,0x0d,0x11,0x18,0x10,0x0c,0x01,0x19,0x16,0x0a,0x0f,0x17};
static void official(uint64_t s[5]) {   /* cài đặt chuẩn [1], [8] */
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4], t0, t1, t2, t3, t4;
    x0 ^= x4; x4 ^= x3; x2 ^= x1;
    t0 = ~x0 & x1; t1 = ~x1 & x2; t2 = ~x2 & x3; t3 = ~x3 & x4; t4 = ~x4 & x0;
    x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
    x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
    s[0] = x0; s[1] = x1; s[2] = x2; s[3] = x3; s[4] = x4;
}
static int kiem(void (*f)(uint64_t *), const uint8_t *lut) {
    uint64_t s[5] = {0};   /* lát j chứa đầu vào (j % 32) */
    for (int j = 0; j < 64; j++) for (int i = 0; i < 5; i++) s[i] |= (uint64_t)((j % 32) >> (4 - i) & 1) << j;
    f(s);
    int ok = 0;
    for (int j = 0; j < 64; j++) { int y = 0; for (int i = 0; i < 5; i++) y |= (int)(s[i] >> j & 1) << (4 - i); ok += y == lut[j % 32]; }
    return ok;
}
int main(void) {
    int fail = 0;
    for (int b = 0; b < SBOX_GEN_SO; b++) {
        int ok = kiem(SBOX_GEN_DS[b].ham, SBOX_GEN_DS[b].lut);
        printf("%-14s %d/64 lát đúng\n", SBOX_GEN_DS[b].ten, ok); fail |= ok != 64;
    }
    int ok = kiem(official, LUT_ASCON);
    printf("%-14s %d/64 lát đúng\n", "Ascon (chuẩn)", ok); fail |= ok != 64;
    puts(fail ? "CÓ LỖI" : "TẤT CẢ ĐÚNG"); return fail;
}
