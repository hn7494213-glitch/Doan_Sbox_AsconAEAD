/*
 * sbox_gen.c - Bộ sinh code bitslice cho S-box 5 bit bậc 2, theo đúng khuôn
 * cài đặt chuẩn của Ascon [1], [8]:
 *
 *     nạp s[]  ->  lớp XOR vào  ->  t_k = (~)x_a & (~)x_b  ->  x_i ^= t_k
 *              ->  lớp XOR ra   ->  NOT  ->  ghi s[]
 *
 * Với S-box gốc của Ascon, chương trình sinh lại đúng cài đặt chuẩn
 * (5 AND, 11 XOR, 6 NOT). Chỉ cần đổi bảng tra (LUT) là có code cho S-box khác.
 *
 * Cách làm (S = A2 ∘ Q ∘ A1, Q là lõi tích):
 *  1. Duyệt mọi phép đổi biến tuyến tính khả nghịch M (|GL(5,2)| = 9 999 360,
 *     rút gọn theo hoán vị biến còn 83 328) và mọi hằng d: G(x) = S(Mx ^ d).
 *     Số tích x_a x_b trong ANF của G = số phép AND. Giữ các M có ít tích nhất.
 *  2. Với mỗi (M, d) và mỗi cách đặt dấu ~ cho các tích, tính:
 *       lớp ra L' = L ^ sum_k q_k (x) lin_k   (L: phần tuyến tính của G)
 *       ma trận cộng tích N = L'^{-1} Q
 *     Số XOR của lớp vào/lớp ra lấy từ BFS trên GL(5,2) (chuỗi "xi ^= xj"
 *     ngắn nhất, hoán vị biến làm miễn phí khi nạp/ghi s[]).
 *  3. Chọn nghiệm ít AND nhất, rồi ít phép toán nhất, rồi ít NOT nhất.
 *  4. Mô phỏng lại đoạn code sinh ra trên cả 32 đầu vào và so với LUT.
 *
 * Quy ước bit: x0 (lấy từ s[0]) là bit cao nhất (MSB) của chỉ số trong LUT,
 * giống đặc tả Ascon (NIST SP 800-232).
 *
 * Biên dịch:  gcc -O2 -o sbox_gen sbox_gen.c
 * Dùng:       ./sbox_gen <ten_ham> <32 giá trị hex của LUT>   > out.h
 * Ví dụ:      ./sbox_gen ascon 04 0b 1f 14 1a 15 09 02 1b 05 08 12 1d 03 06 1c \
 *                              1e 13 07 0e 00 0d 11 18 10 0c 01 19 16 0a 0f 17
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define NS (1u << 25)
static int rev5(int v) { int r = 0; for (int i = 0; i < 5; i++) if (v >> (4 - i) & 1) r |= 1 << i; return r; }

/* ---------------- BFS trên GL(5,2) ----------------
 * Trạng thái: 5 hàng x 5 bit (hàng i, bit j = hệ số của biến j), gói 25 bit.
 * Lệnh k <-> (i,j), i != j:  "x_i ^= x_j".
 *  - mvIn : nhân trái (phép hàng)  — lớp vào:  M  = T_m ... T_1 · P
 *  - mvOut: nhân phải (phép cột)   — lớp ra :  L' = P · T_1 ... T_m
 * Nguồn BFS là 120 ma trận hoán vị (nạp/ghi s[] theo hoán vị: miễn phí). */
static uint8_t *mvIn, *mvOut, *dIn, *dOut;
static void op_ij(int k, int *i, int *j) { *i = k / 4; int jj = k % 4; *j = jj >= *i ? jj + 1 : jj; }
static uint32_t row_op(uint32_t st, int k) { int i, j; op_ij(k, &i, &j); return st ^ ((st >> (5 * j) & 31) << (5 * i)); }
static uint32_t col_op(uint32_t st, int k) {          /* cột j ^= cột i  (M·T, T = I + e_i e_j^T) */
    int i, j; op_ij(k, &i, &j);
    for (int r = 0; r < 5; r++) if (st >> (5 * r + i) & 1) st ^= 1u << (5 * r + j);
    return st;
}
static int perms[120][5], nperm = 0;
static void gen_perms(int *a, int k) {
    if (k == 5) { memcpy(perms[nperm++], a, sizeof(int) * 5); return; }
    for (int i = k; i < 5; i++) { int t = a[k]; a[k] = a[i]; a[i] = t; gen_perms(a, k + 1); t = a[k]; a[k] = a[i]; a[i] = t; }
}
static uint32_t perm_state(const int *p) { uint32_t s = 0; for (int i = 0; i < 5; i++) s |= (1u << p[i]) << (5 * i); return s; }
static void bfs(uint8_t *mv, uint8_t *dd, int col) {
    memset(mv, 0xFF, NS); memset(dd, 0xFF, NS);
    uint32_t *q = malloc(sizeof(uint32_t) * 10000000u); size_t h = 0, t = 0;
    for (int p = 0; p < nperm; p++) { uint32_t s = perm_state(perms[p]); mv[s] = 0xFE; dd[s] = 0; q[t++] = s; }
    while (h < t) {
        uint32_t s = q[h++];
        for (int k = 0; k < 20; k++) {
            uint32_t n = col ? col_op(s, k) : row_op(s, k);
            if (mv[n] == 0xFF) { mv[n] = k; dd[n] = dd[s] + 1; q[t++] = n; }
        }
    }
    free(q);
}
/* chuỗi lệnh theo thứ tự thực thi + hoán vị nguồn (hàng i của P = e_{perm[i]}) */
static int trace(uint32_t st, int col, int *ops, int *perm) {
    uint8_t *mv = col ? mvOut : mvIn; int n = 0, tmp[64];
    while (mv[st] != 0xFE) { int k = mv[st]; tmp[n++] = k; st = col ? col_op(st, k) : row_op(st, k); }
    for (int i = 0; i < 5; i++) perm[i] = __builtin_ctz(st >> (5 * i) & 31);
    if (col) for (int i = 0; i < n; i++) ops[i] = tmp[i];          /* ra : thứ tự lùi = thứ tự chạy */
    else     for (int i = 0; i < n; i++) ops[i] = tmp[n - 1 - i];  /* vào: đảo ngược */
    return n;
}

/* ---------------- dữ liệu bài toán ---------------- */
static int Sv[32];                       /* S trong toạ độ biến: bit i = x_i */
static int K;                            /* số tích (số AND) */
static int ma[16], mb[16];               /* tích k = x_ma & x_mb */

typedef struct {
    int cost, nxor, nnot, pen;
    uint32_t Minv, Lp;                   /* lớp vào (hàng), lớp ra L' (hàng) */
    int c1, c2, neg[16], N[16];          /* hằng vào/ra, dấu ~ của tích, cột N */
} Sol;
static Sol best;

static void anf(const int *Bz, int d, int *A) {     /* A[x] = hệ số ANF (vector 5 bit) */
    for (int x = 0; x < 32; x++) A[x] = Sv[Bz[x] ^ d];
    for (int h = 1; h < 32; h <<= 1) for (int x = 0; x < 32; x++) if (x & h) A[x] ^= A[x ^ h];
}

/* neg[k]: 0 = x_a & x_b, 1 = ~x_a & x_b, 2 = x_a & ~x_b */
static int evaluate(uint32_t L, const int *q, int c, uint32_t Minv, int c1, int inCost, const int *neg, Sol *out) {
    uint32_t Lp = L; int nn = 0;
    for (int k = 0; k < K; k++) {
        if (!neg[k]) continue;
        nn++;
        int lin = neg[k] == 1 ? (1 << mb[k]) : (1 << ma[k]);    /* (~a)&b = ab ^ b ; a&(~b) = ab ^ a */
        for (int i = 0; i < 5; i++) if (q[k] >> i & 1) Lp ^= (uint32_t)lin << (5 * i);
    }
    if (dOut[Lp] == 0xFF) return 1 << 30;                       /* L' suy biến */
    int img[32], inv[32]; img[0] = 0;                           /* img[v] = L' v */
    for (int v = 1; v < 32; v++) { int j = __builtin_ctz(v), col = 0; for (int i = 0; i < 5; i++) if (Lp >> (5 * i + j) & 1) col |= 1 << i; img[v] = img[v & (v - 1)] ^ col; }
    for (int v = 0; v < 32; v++) inv[img[v]] = v;
    int nN = 0, N[16]; for (int k = 0; k < K; k++) { N[k] = inv[q[k]]; nN += __builtin_popcount(N[k]); }
    int nx = inCost + nN + dOut[Lp];
    int nt = nn + __builtin_popcount(c1) + __builtin_popcount(c);
    int cost = K + nx + nt;
    int better = out && (cost < out->cost || (cost == out->cost && nt < out->nnot));
    int pen = 0;
    if (out && !better && cost == out->cost && nt == out->nnot) {
        int ops[64], pi[5], po[5]; trace(Minv, 0, ops, pi); trace(Lp, 1, ops, po);
        for (int i = 0; i < 5; i++) pen += (pi[i] != i) + (po[i] != i);
        better = pen < out->pen;
    } else if (better) {
        int ops[64], pi[5], po[5]; trace(Minv, 0, ops, pi); trace(Lp, 1, ops, po);
        for (int i = 0; i < 5; i++) pen += (pi[i] != i) + (po[i] != i);
    }
    if (better) {
        out->pen = pen; out->cost = cost; out->nxor = nx; out->nnot = nt; out->Minv = Minv; out->Lp = Lp;
        out->c1 = c1; out->c2 = c; memcpy(out->neg, neg, sizeof(int) * K); memcpy(out->N, N, sizeof(int) * K);
    }
    return cost;
}

/* ---------------- mô phỏng đoạn code sinh ra ---------------- */
typedef struct { int pin[5], nin, oin[64], c1, ta[16], tb[16], na[16], nb[16], N[16], pout[5], nout, oout[64], c2; } Prog;
static int run(const Prog *P, int sv) {                /* sv: vector s (bit i = s[i]) */
    int x[5], t[16];
    for (int i = 0; i < 5; i++) x[i] = sv >> P->pin[i] & 1;
    for (int k = 0; k < P->nin; k++) { int i, j; op_ij(P->oin[k], &i, &j); x[i] ^= x[j]; }
    for (int i = 0; i < 5; i++) if (P->c1 >> i & 1) x[i] ^= 1;
    for (int k = 0; k < K; k++) t[k] = (x[P->ta[k]] ^ P->na[k]) & (x[P->tb[k]] ^ P->nb[k]);
    for (int k = 0; k < K; k++) for (int i = 0; i < 5; i++) if (P->N[k] >> i & 1) x[i] ^= t[k];
    for (int k = 0; k < P->nout; k++) { int i, j; op_ij(P->oout[k], &i, &j); x[i] ^= x[j]; }
    int o = 0;
    for (int i = 0; i < 5; i++) o |= (x[P->pout[i]] ^ (P->c2 >> i & 1)) << i;
    return o;
}

static long evals = 0;
static void search_M(const int *mcol, int exhaustive, double space) {
    int Bz[32], Minv[32]; Bz[0] = 0;
    for (int z = 1; z < 32; z++) Bz[z] = Bz[z & (z - 1)] ^ mcol[__builtin_ctz(z)];
        for (int z = 0; z < 32; z++) Minv[Bz[z]] = z;
    uint32_t MinvS = 0;                                       /* hàng i của M^{-1} */
    for (int j = 0; j < 5; j++) for (int i = 0; i < 5; i++) if (Minv[1 << j] >> i & 1) MinvS |= 1u << (5 * i + j);
    int inCost = dIn[MinvS];
    for (int d = 0; d < 32; d++) {
        int A[32]; anf(Bz, d, A);
        int q[16], kk = 0;
        for (int x = 0; x < 32; x++) if (__builtin_popcount(x) == 2 && A[x]) {
            ma[kk] = __builtin_ctz(x); mb[kk] = 31 - __builtin_clz(x); q[kk++] = A[x]; }
        uint32_t L = 0;
        for (int j = 0; j < 5; j++) for (int i = 0; i < 5; i++) if (A[1 << j] >> i & 1) L |= 1u << (5 * i + j);
        int c1 = Minv[d], neg[16] = {0};
        if (inCost + K > best.cost) continue;
        if (exhaustive) {
            for (long e = 0; e < (long)space; e++) {
                long ee = e; for (int k = 0; k < K; k++) { neg[k] = ee % 3; ee /= 3; }
                evaluate(L, q, A[0], MinvS, c1, inCost, neg, &best); evals++;
            }
        } else {                                              /* tìm kiếm cục bộ theo từng tích */
            int cur = evaluate(L, q, A[0], MinvS, c1, inCost, neg, &best); evals++;
            for (int improved = 1; improved;) {
                improved = 0;
                for (int k = 0; k < K; k++) for (int v = 0; v < 3; v++) {
                    if (v == neg[k]) continue;
                    int old = neg[k]; neg[k] = v;
                    int cst = evaluate(L, q, A[0], MinvS, c1, inCost, neg, &best); evals++;
                    if (cst < cur) { cur = cst; improved = 1; } else neg[k] = old;
                }
            }
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 34) { fprintf(stderr, "Dùng: %s <ten_ham> <32 giá trị hex của LUT>\n", argv[0]); return 1; }
    const char *name = argv[1]; int S[32];
    for (int i = 0; i < 32; i++) S[i] = (int)strtol(argv[2 + i], NULL, 16);
    { unsigned seen = 0; for (int i = 0; i < 32; i++) seen |= 1u << (S[i] & 31); if (seen != 0xFFFFFFFFu) { fprintf(stderr, "LUT không phải hoán vị 5 bit\n"); return 1; } }
    for (int u = 0; u < 32; u++) Sv[u] = rev5(S[rev5(u)]);
    { int A[32], B0[32]; for (int z = 0; z < 32; z++) B0[z] = z; anf(B0, 0, A);
      for (int x = 0; x < 32; x++) if (__builtin_popcount(x) > 2 && A[x]) { fprintf(stderr, "S-box có bậc > 2: khuôn này chỉ áp dụng cho S-box bậc 2\n"); return 1; } }

    int a5[5] = {0, 1, 2, 3, 4}; gen_perms(a5, 0);
    mvIn = malloc(NS); mvOut = malloc(NS); dIn = malloc(NS); dOut = malloc(NS);
    bfs(mvIn, dIn, 0); bfs(mvOut, dOut, 1);

    /* Duyệt M theo cột m0<m1<...<m4 (hoán vị cột = đổi tên biến) */
    static uint32_t candM[83328][5]; int nc = 0, minK = 99;
    for (int pass = 0; pass < 2; pass++) {
        int m[5];
        for (m[0] = 1; m[0] < 32; m[0]++) for (m[1] = m[0] + 1; m[1] < 32; m[1]++)
        for (m[2] = m[1] + 1; m[2] < 32; m[2]++) for (m[3] = m[2] + 1; m[3] < 32; m[3]++)
        for (m[4] = m[3] + 1; m[4] < 32; m[4]++) {
            int Bz[32]; unsigned seen = 1; Bz[0] = 0;
            for (int z = 1; z < 32; z++) { Bz[z] = Bz[z & (z - 1)] ^ m[__builtin_ctz(z)]; seen |= 1u << Bz[z]; }
            if (seen != 0xFFFFFFFFu) continue;                    /* M suy biến */
            int A[32]; anf(Bz, 0, A);
            int k = 0; for (int x = 0; x < 32; x++) if (__builtin_popcount(x) == 2 && A[x]) k++;
            if (pass == 0) { if (k < minK) minK = k; }
            else if (k == minK) { memcpy(candM[nc], m, sizeof m); nc++; }
        }
    }
    K = minK;

    best.cost = 1 << 30;
    double space = 1; for (int k = 0; k < K; k++) space *= 3;
    int exhaustive = space * 32.0 * nc <= 2e8;
    for (int c = 0; c < nc; c++) { int mc[5]; for (int j = 0; j < 5; j++) mc[j] = (int)candM[c][j]; search_M(mc, exhaustive, space); }
    /* chạy lại với 120 cách đặt tên biến của M tốt nhất để nạp/ghi s[] theo thứ tự */
    {   int img[32], Bm[32]; img[0] = 0;
        for (int v = 1; v < 32; v++) { int j = __builtin_ctz(v), col = 0; for (int i = 0; i < 5; i++) if (best.Minv >> (5 * i + j) & 1) col |= 1 << i; img[v] = img[v & (v - 1)] ^ col; }
        for (int v = 0; v < 32; v++) Bm[img[v]] = v;
        int m0[5]; for (int j = 0; j < 5; j++) m0[j] = Bm[1 << j];
        for (int p = 0; p < nperm; p++) { int mc[5]; for (int j = 0; j < 5; j++) mc[j] = m0[perms[p][j]]; search_M(mc, space <= 1e5, space); }
    }
    if (best.cost >= (1 << 30)) { fprintf(stderr, "Không tìm được nghiệm\n"); return 2; }

    /* Dựng lại ma, mb cho nghiệm tốt nhất */
    {   int Minv[32], img[32]; img[0] = 0;                        /* M = (M^{-1})^{-1} */
        for (int v = 1; v < 32; v++) { int j = __builtin_ctz(v), col = 0; for (int i = 0; i < 5; i++) if (best.Minv >> (5 * i + j) & 1) col |= 1 << i; img[v] = img[v & (v - 1)] ^ col; }
        for (int v = 0; v < 32; v++) Minv[v] = img[v];
        int Bz[32]; for (int v = 0; v < 32; v++) Bz[Minv[v]] = v;
        int d = Bz[best.c1], A[32]; anf(Bz, d, A); int kk = 0;
        for (int x = 0; x < 32; x++) if (__builtin_popcount(x) == 2 && A[x]) { ma[kk] = __builtin_ctz(x); mb[kk] = 31 - __builtin_clz(x); kk++; }
    }

    Prog P; memset(&P, 0, sizeof P);
    P.nin = trace(best.Minv, 0, P.oin, P.pin);
    P.nout = trace(best.Lp, 1, P.oout, P.pout);
    P.c1 = best.c1;
    {   /* dạng in: toán hạng có dấu ~ đứng trước; đặt tên t theo toán hạng đầu (giống bản chuẩn) */
        int idx[16], key[16];
        for (int k = 0; k < K; k++) { idx[k] = k; key[k] = (best.neg[k] == 2 ? mb[k] : ma[k]) * 32 + (best.neg[k] == 2 ? ma[k] : mb[k]); }
        for (int a = 0; a < K; a++) for (int b = a + 1; b < K; b++) if (key[idx[b]] < key[idx[a]]) { int t = idx[a]; idx[a] = idx[b]; idx[b] = t; }
        for (int r = 0; r < K; r++) { int k = idx[r];
            if (best.neg[k] == 2) { P.ta[r] = mb[k]; P.tb[r] = ma[k]; P.na[r] = 1; P.nb[r] = 0; }
            else { P.ta[r] = ma[k]; P.tb[r] = mb[k]; P.na[r] = best.neg[k] == 1; P.nb[r] = 0; }
            P.N[r] = best.N[k]; }
    }
    /* hằng ra theo vị trí ghi: s[i] = x_{pout[i]} */
    P.c2 = best.c2;

    /* Kiểm tra trên toàn bộ 32 đầu vào */
    for (int v = 0; v < 32; v++) {
        int sv = rev5(v);                 /* v là chỉ số LUT (x0 = MSB) -> vector s */
        if (rev5(run(&P, sv)) != S[v]) { fprintf(stderr, "LỖI: mô phỏng sai tại %d\n", v); return 3; }
    }
    int nAndXor = 0; for (int k = 0; k < K; k++) nAndXor += __builtin_popcount(P.N[k]);
    fprintf(stderr, "%s: %d AND, %d XOR (vào %d, cộng tích %d, ra %d), %d NOT; đã kiểm 32/32 đầu vào; %ld phép thử\n",
            name, K, best.nxor, P.nin, nAndXor, P.nout, best.nnot, evals);

    /* ---------------- in code ---------------- */
    printf("/* S-box %s: %d AND, %d XOR, %d NOT (sinh bởi sbox_gen) */\n", name, K, best.nxor, best.nnot);
    printf("static inline void sbox_%s(uint64_t s[5]) {\n", name);
    printf("    uint64_t x0 = s[%d], x1 = s[%d], x2 = s[%d], x3 = s[%d], x4 = s[%d];\n", P.pin[0], P.pin[1], P.pin[2], P.pin[3], P.pin[4]);
    printf("    uint64_t");
    for (int k = 0; k < K; k++) printf(" t%d%s", k, k + 1 < K ? "," : ";\n");
    if (P.nin || P.c1) {
        printf("   ");
        for (int k = 0; k < P.nin; k++) { int i, j; op_ij(P.oin[k], &i, &j); printf(" x%d ^= x%d; ", i, j); }
        for (int i = 0; i < 5; i++) if (P.c1 >> i & 1) printf(" x%d = ~x%d; ", i, i);
        printf("\n");
    }
    for (int k = 0; k < K; k++) {
        if (k % 5 == 0) printf("   ");
        printf(" t%d = %sx%d & %sx%d; ", k, P.na[k] ? "~" : "", P.ta[k], P.nb[k] ? "~" : "", P.tb[k]);
        if (k % 5 == 4 || k == K - 1) printf("\n");
    }
    printf("   ");
    for (int i = 0; i < 5; i++) for (int k = 0; k < K; k++) if (P.N[k] >> i & 1) printf(" x%d ^= t%d; ", i, k);
    printf("\n");
    int anyNotOut = 0; for (int i = 0; i < 5; i++) if (P.c2 >> i & 1) anyNotOut = 1;
    if (P.nout || anyNotOut) {
        printf("   ");
        for (int k = 0; k < P.nout; k++) { int i, j; op_ij(P.oout[k], &i, &j); printf(" x%d ^= x%d; ", i, j); }
        for (int i = 0; i < 5; i++) if (P.c2 >> i & 1) printf(" x%d = ~x%d; ", P.pout[i], P.pout[i]);
        printf("\n");
    }
    printf("    s[0] = x%d; s[1] = x%d; s[2] = x%d; s[3] = x%d; s[4] = x%d;\n}\n", P.pout[0], P.pout[1], P.pout[2], P.pout[3], P.pout[4]);
    return 0;
}
