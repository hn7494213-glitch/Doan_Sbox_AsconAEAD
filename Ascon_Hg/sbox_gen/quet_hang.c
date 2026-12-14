/*
 * quet_hang.c - Đếm số phép toán bitsliced (theo đúng mô hình chi phí của sbox_gen.c) cho
 * MỌI biến thể S'(x) = S(x ^ b) ^ c của một S-box 5 bit bậc 2, với 32 x 32 cặp hằng (b, c),
 * trong một lần chạy (thay vì chạy sbox_gen 1024 lần).
 *
 * Dùng lại nguyên các hàm của sbox_gen.c (BFS trên GL(5,2), ANF, evaluate).
 * Với mỗi phép đổi biến M (ít tích nhất) và mỗi hằng d: phần chi phí không phụ thuộc hằng
 * (số AND + XOR + NOT của dấu ~ trong tích) được tối ưu một lần theo dấu; sau đó cộng số NOT
 * do hằng vào (M^-1 (d ^ b)) và hằng ra (G(0) ^ c) cho từng (b, c).
 * Đổi thứ tự bit vào/ra không làm đổi chi phí (nạp/ghi s[] theo hoán vị là miễn phí).
 *
 * Biên dịch: gcc -O2 -o quet_hang quet_hang.c
 * Dùng:      ./quet_hang <32 giá trị hex của LUT>
 * In ra 1024 dòng: b c AND XOR NOT   (b, c theo quy ước chỉ số LUT, x0 = MSB)
 */
#define main sbox_gen_main
#include "sbox_gen.c"
#undef main

int main(int argc, char **argv) {
    if (argc != 33) { fprintf(stderr, "Dùng: %s <32 giá trị hex của LUT>\n", argv[0]); return 1; }
    int S[32];
    for (int i = 0; i < 32; i++) S[i] = (int)strtol(argv[1 + i], NULL, 16);
    for (int u = 0; u < 32; u++) Sv[u] = rev5(S[rev5(u)]);

    int a5[5] = {0, 1, 2, 3, 4}; gen_perms(a5, 0);
    mvIn = malloc(NS); mvOut = malloc(NS); dIn = malloc(NS); dOut = malloc(NS);
    bfs(mvIn, dIn, 0); bfs(mvOut, dOut, 1);

    /* Tập M ít tích nhất (giống sbox_gen.c) */
    static int candM[83328][5]; int nc = 0, minK = 99;
    for (int pass = 0; pass < 2; pass++) {
        int m[5];
        for (m[0] = 1; m[0] < 32; m[0]++) for (m[1] = m[0] + 1; m[1] < 32; m[1]++)
        for (m[2] = m[1] + 1; m[2] < 32; m[2]++) for (m[3] = m[2] + 1; m[3] < 32; m[3]++)
        for (m[4] = m[3] + 1; m[4] < 32; m[4]++) {
            int Bz[32]; unsigned seen = 1; Bz[0] = 0;
            for (int z = 1; z < 32; z++) { Bz[z] = Bz[z & (z - 1)] ^ m[__builtin_ctz(z)]; seen |= 1u << Bz[z]; }
            if (seen != 0xFFFFFFFFu) continue;
            int A[32]; anf(Bz, 0, A);
            int k = 0; for (int x = 0; x < 32; x++) if (__builtin_popcount(x) == 2 && A[x]) k++;
            if (pass == 0) { if (k < minK) minK = k; }
            else if (k == minK) { memcpy(candM[nc], m, sizeof m); nc++; }
        }
    }
    K = minK;
    long space = 1; for (int k = 0; k < K; k++) space *= 3;

    /* best[b][c] = (tổng, số NOT) nhỏ nhất; b, c trong toạ độ biến (bit i = x_i) */
    static int bestCost[32][32], bestNot[32][32];
    for (int b = 0; b < 32; b++) for (int c = 0; c < 32; c++) { bestCost[b][c] = 1 << 30; bestNot[b][c] = 99; }

    for (int ci = 0; ci < nc; ci++) {
        int Bz[32], Minv[32]; Bz[0] = 0;
        for (int z = 1; z < 32; z++) Bz[z] = Bz[z & (z - 1)] ^ candM[ci][__builtin_ctz(z)];
        for (int z = 0; z < 32; z++) Minv[Bz[z]] = z;
        uint32_t MinvS = 0;
        for (int j = 0; j < 5; j++) for (int i = 0; i < 5; i++) if (Minv[1 << j] >> i & 1) MinvS |= 1u << (5 * i + j);
        int inCost = dIn[MinvS];
        for (int d = 0; d < 32; d++) {
            int A[32]; anf(Bz, d, A);
            int q[16], kk = 0;
            for (int x = 0; x < 32; x++) if (__builtin_popcount(x) == 2 && A[x]) {
                ma[kk] = __builtin_ctz(x); mb[kk] = 31 - __builtin_clz(x); q[kk++] = A[x]; }
            uint32_t L = 0;
            for (int j = 0; j < 5; j++) for (int i = 0; i < 5; i++) if (A[1 << j] >> i & 1) L |= 1u << (5 * i + j);
            /* phần không phụ thuộc hằng: tối ưu theo dấu ~ (vét cạn 3^K) */
            int lc = 1 << 30, ln = 99, neg[16];
            for (long e = 0; e < space; e++) {
                long ee = e; int nn = 0;
                for (int k = 0; k < K; k++) { neg[k] = ee % 3; ee /= 3; nn += neg[k] != 0; }
                int cst = evaluate(L, q, 0, MinvS, 0, inCost, neg, NULL);   /* = K + XOR + nn */
                if (cst < lc || (cst == lc && nn < ln)) { lc = cst; ln = nn; }
            }
            if (lc >= (1 << 30)) continue;
            /* S'(s) = S(s ^ b) ^ c: cùng G với d, hằng vào M^-1(d ^ b) -> chọn d' = d ^ b */
            for (int b = 0; b < 32; b++) {
                int n1 = __builtin_popcount(Minv[d ^ b]);    /* NOT ở hằng vào của S' */
                for (int c = 0; c < 32; c++) {
                    int nt = ln + n1 + __builtin_popcount(A[0] ^ c);
                    int tot = lc + n1 + __builtin_popcount(A[0] ^ c);
                    if (tot < bestCost[b][c] || (tot == bestCost[b][c] && nt < bestNot[b][c])) {
                        bestCost[b][c] = tot; bestNot[b][c] = nt; }
                }
            }
        }
    }
    for (int b = 0; b < 32; b++) for (int c = 0; c < 32; c++) {
        int tot = bestCost[rev5(b)][rev5(c)], nt = bestNot[rev5(b)][rev5(c)];
        printf("%d %d %d %d %d\n", b, c, K, tot - K - nt, nt);
    }
    return 0;
}
