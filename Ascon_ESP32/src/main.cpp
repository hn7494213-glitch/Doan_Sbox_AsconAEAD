#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <vector>
#include "driver/gpio.h"
#include "driver/rtc_io.h"
#include "esp_sleep.h"

// ============================================================
// ASCON-AEAD128 (NIST SP 800-232, 8/2025) ESP32 - 5 S-BOX EVALUATION
// Key 128 bit, nonce 128 bit, rate 128 bit (16 byte), tag 128 bit
// Ascon-p[12] cho khởi tạo/kết thúc, Ascon-p[8] cho xử lý dữ liệu
// IV = 0x00001000808c0001, little-endian, padding 0x01, phân tách miền S4 ^= 0x80..00
// Lưu ý: 4 S-box mới => biến thể nghiên cứu, không còn là Ascon-AEAD128 chuẩn.
// ============================================================

// ------------------------- CẤU HÌNH PHẦN CỨNG -----------------
#define LED_PIN 2
#define START_BUTTON_PIN 0

#define RELAY_PIN 26
#define RELAY_ENABLED true

// true  = relay ĐÓNG khi GPIO HIGH
// false = relay ĐÓNG khi GPIO LOW
#define RELAY_ACTIVE_HIGH false

// Thời gian LED + relay giữ BẬT để hiển thị kết quả sau khi một tình huống thành công
// được xác nhận (ms).
#define RELAY_HOLD_MS 3000

// ------------------- CÔNG TẮC KỊCH BẢN XÁC THỰC -----------------
// 0 = KICH BAN A - MAC DINH: 3 tinh huong xac thuc (hop le / sua ciphertext / sua tag)
//     roi chay toan bo luong cu (KAT, S-box, chuc nang, hieu nang).
// 1 = KICH BAN B - KIEM THU XAC THUC THAT BAI: chi in dong bao loi khi sua CIPHERTEXT
//     va sua TAG (LED/relay giu TAT), cuoi cung nhac Ctrl+C de tat.
//     KHONG chay cac bai kiem thu cu.
// Muon chay kich ban B: chi can doi so 0 thanh 1 o dong duoi.
#define AUTH_FAIL_TEST 0

// ------------------- CHẾ ĐỘ IN KAT 1089 VECTOR -----------------
// 0 = chạy bình thường (mặc định).
// 1 = chỉ in 1089 vector KAT của cả 5 phiên bản theo đúng định dạng LWC_AEAD_KAT_128_128.txt
//     (Key 00..0F, Nonce 10..1F, PT 20.., AD 30.., độ dài 0..32 byte), mỗi phiên bản nằm giữa
//     "# BEGIN KAT <tên>" và "# END KAT <tên>", rồi dừng. Lưu log Serial thành tệp và đối chiếu
//     bằng chức năng 9 của Ascon_Hg (kiemtra_kat.py). In hết mất khoảng 2 phút ở 115200 baud.
#define KAT_DUMP 0

static const uint64_t MASK64 = 0xFFFFFFFFFFFFFFFFULL;
static const size_t TAG_LEN = 16;
static const size_t RATE = 16;                // Ascon-AEAD128: rate 128 bit = 16 byte
static const int ROUNDS_A = 12;               // Ascon-p[12]
static const int ROUNDS_B = 8;                // Ascon-p[8]
static const uint64_t ASCON_AEAD128_IV = 0x00001000808c0001ULL;   // SP 800-232, Phụ lục B
static const uint8_t PAD_BYTE = 0x01;         // little-endian: bit '1' của padding là bit thấp nhất
static const uint64_t DSEP = 0x8000000000000000ULL;               // S ^= 0^319 || 1

enum SBoxVariant {
    SBOX_ASCON,
    SBOX_ASCON2,
    SBOX_ASCON3,
    SBOX_ASCON4,
    SBOX_ASCON5
};

static const int NUM_VARIANTS = 5;     // Ascon gốc, Ascon2, Ascon3, Ascon4, Ascon5

static const SBoxVariant ALL_VARIANTS[NUM_VARIANTS] = {
    SBOX_ASCON, SBOX_ASCON2, SBOX_ASCON3, SBOX_ASCON4, SBOX_ASCON5
};

static bool g_all_ok = true;          // chức năng (mã hóa/giải mã/xác thực)
static bool g_kat_ok = false;         // KAT Ascon gốc
static bool g_sbox_orig_ok = false;   // S-box gốc khớp LUT chính thức
static bool g_sbox_bij[NUM_VARIANTS] = {false, false, false, false, false};

// Trạng thái THỰC TẾ của LED/relay (do led_set/relay_set cập nhật).
static bool g_led_on = false;
static bool g_relay_on = false;       // true = relay đang được kích hoạt

// ============================================================
// HÀM TIỆN ÍCH (LITTLE-ENDIAN theo SP 800-232)
// Byte 0 của khối là byte thấp nhất của từ 64 bit.
// ============================================================

static uint64_t load64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)((v >> (8 * i)) & 0xFF);
    }
}

static inline uint64_t IRAM_ATTR rotr64(uint64_t val, unsigned r) {
    return (val >> r) | (val << (64 - r));
}

static void print_hex(const char *label, const std::vector<uint8_t>& data) {
    Serial.printf("%-14s 0x", label);
    for (size_t i = 0; i < data.size(); ++i) {
        Serial.printf("%02x", data[i]);
    }
    Serial.printf(" (%u bytes)\n", (unsigned)data.size());
}

static void print_hex_raw(const char *label, const uint8_t *data, size_t len) {
    Serial.printf("%-14s 0x", label);
    for (size_t i = 0; i < len; ++i) {
        Serial.printf("%02x", data[i]);
    }
    Serial.printf(" (%u bytes)\n", (unsigned)len);
}

static const char* sbox_name(SBoxVariant v) {
    switch (v) {
        case SBOX_ASCON:  return "ascon";
        case SBOX_ASCON2: return "ascon2";
        case SBOX_ASCON3: return "ascon3";
        case SBOX_ASCON4: return "ascon4";
        case SBOX_ASCON5: return "ascon5";
        default:          return "unknown";
    }
}

static const char* sbox_display_name(SBoxVariant v) {
    switch (v) {
        case SBOX_ASCON:  return "Ascon gốc";
        case SBOX_ASCON2: return "Ascon2";
        case SBOX_ASCON3: return "Ascon3";
        case SBOX_ASCON4: return "Ascon4";
        case SBOX_ASCON5: return "Ascon5";
        default:          return "Unknown";
    }
}

// ============================================================
// ĐIỀU KHIỂN LED / RELAY
// ============================================================

static void led_set(bool on) {
    g_led_on = on;
    digitalWrite(LED_PIN, on ? HIGH : LOW);
}

static void relay_set(bool on) {
    g_relay_on = on;
#if RELAY_ENABLED
    bool level = RELAY_ACTIVE_HIGH ? on : !on;
    digitalWrite(RELAY_PIN, level ? HIGH : LOW);
#else
    (void)on;
#endif
}

// Khởi tạo relay ở trạng thái TẮT, nhả hoàn toàn hold/RTC của lần deep sleep trước.
static void relay_init_off() {
#if RELAY_ENABLED
    gpio_deep_sleep_hold_dis();
    gpio_hold_dis((gpio_num_t)RELAY_PIN);
    if (rtc_gpio_is_valid_gpio((gpio_num_t)RELAY_PIN)) {
        rtc_gpio_hold_dis((gpio_num_t)RELAY_PIN);
        rtc_gpio_deinit((gpio_num_t)RELAY_PIN);
    }

    digitalWrite(RELAY_PIN, RELAY_ACTIVE_HIGH ? LOW : HIGH);
    pinMode(RELAY_PIN, OUTPUT);
    digitalWrite(RELAY_PIN, RELAY_ACTIVE_HIGH ? LOW : HIGH);
    g_relay_on = false;
#endif
}

static void indicator_off() {
    led_set(false);
    relay_set(false);
}

static void mark_failure() {
    g_all_ok = false;
    indicator_off();
}

// ============================================================
// LỚP THAY THẾ (S-BOX), DẠNG BITSLICE TRÊN 5 TỪ 64 BIT
// Cả 5 S-box cùng một khuôn với cài đặt chuẩn Ascon (sinh bởi sbox_gen.c):
//   lớp XOR vào -> t_k = (~)x_a & x_b -> x_i ^= t_k -> lớp XOR ra -> NOT -> ghi S
// Với S-box gốc, khuôn này chính là cài đặt chuẩn (5 AND, 11 XOR, 6 NOT).
// Ascon2: 10 AND, 26 XOR, 0 NOT | Ascon3, Ascon4: 8 AND, 21 XOR, 3 NOT.
// Ascon5: 7 AND, 16 XOR, 2 NOT.
// Quy ước: x0 = bit lấy từ S0 = bit cao nhất của chỉ số trong LUT.
// IRAM_ATTR: các hàm S-box và hoán vị được đặt trong IRAM để chạy trực tiếp từ RAM trong,
// không phụ thuộc bộ đệm flash. Nếu để trong flash, thời gian đo phụ thuộc vị trí mã trong
// bộ đệm nên các phiên bản có cùng số phép toán vẫn có thể cho thời gian rất khác nhau.
// ============================================================

static void IRAM_ATTR substitution_ascon_original(uint64_t S[5]) {
    uint64_t x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    uint64_t t0, t1, t2, t3, t4;
    x0 ^= x4;  x2 ^= x1;  x4 ^= x3;
    t0 = ~x0 & x1;  t1 = ~x1 & x2;  t2 = ~x2 & x3;  t3 = ~x3 & x4;  t4 = ~x4 & x0;
    x0 ^= t1;  x1 ^= t2;  x2 ^= t3;  x3 ^= t4;  x4 ^= t0;
    x3 ^= x2;  x1 ^= x0;  x0 ^= x4;  x2 = ~x2;
    S[0] = x0; S[1] = x1; S[2] = x2; S[3] = x3; S[4] = x4;
}

static void IRAM_ATTR substitution_ascon2(uint64_t S[5]) {
    uint64_t x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    x0 ^= x4;  x1 ^= x2;  x0 ^= x1;
    t0 = x0 & x1;  t1 = x0 & x2;  t2 = x0 & x3;  t3 = x0 & x4;  t4 = x1 & x2;
    t5 = x1 & x3;  t6 = x1 & x4;  t7 = x2 & x3;  t8 = x2 & x4;  t9 = x3 & x4;
    x0 ^= t5;  x0 ^= t6;  x0 ^= t8;
    x1 ^= t1;  x1 ^= t3;  x1 ^= t7;
    x2 ^= t0;  x2 ^= t2;  x2 ^= t4;  x2 ^= t5;  x2 ^= t9;
    x3 ^= t1;  x3 ^= t2;  x3 ^= t6;  x3 ^= t9;
    x4 ^= t2;  x4 ^= t4;  x4 ^= t5;  x4 ^= t8;
    x1 ^= x3;  x3 ^= x0;  x4 ^= x3;  x2 ^= x3;
    S[0] = x1; S[1] = x2; S[2] = x3; S[3] = x0; S[4] = x4;
}

static void IRAM_ATTR substitution_ascon3(uint64_t S[5]) {
    uint64_t x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    x1 ^= x3;  x0 ^= x1;  x2 ^= x0;  x3 ^= x2;  x3 ^= x4;  x4 ^= x1;  x1 ^= x3;
    x0 = ~x0;  x4 = ~x4;
    t0 = x0 & x1;  t1 = x0 & x4;  t2 = x1 & x2;  t3 = x1 & x3;  t4 = x1 & x4;
    t5 = ~x2 & x0;  t6 = x2 & x3;  t7 = x3 & x4;
    x0 ^= t6;  x0 ^= t7;
    x1 ^= t5;
    x2 ^= t1;  x2 ^= t4;  x2 ^= t7;
    x3 ^= t0;  x3 ^= t1;  x3 ^= t2;  x3 ^= t3;  x3 ^= t5;
    x4 ^= t3;  x4 ^= t4;
    x3 ^= x4;
    S[0] = x2; S[1] = x0; S[2] = x1; S[3] = x3; S[4] = x4;
}

static void IRAM_ATTR substitution_ascon4(uint64_t S[5]) {
    uint64_t x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    x0 ^= x3;  x3 ^= x1;  x1 ^= x4;  x2 ^= x3;
    x2 = ~x2;  x4 = ~x4;
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = ~x1 & x0;  t3 = x1 & x3;  t4 = x1 & x4;
    t5 = x2 & x3;  t6 = x2 & x4;  t7 = x3 & x4;
    x0 ^= t3;  x0 ^= t4;  x0 ^= t6;  x0 ^= t7;
    x1 ^= t5;  x1 ^= t6;
    x2 ^= t1;  x2 ^= t5;
    x3 ^= t0;  x3 ^= t4;
    x4 ^= t0;  x4 ^= t2;
    x2 ^= x3;  x1 ^= x2;  x4 ^= x1;  x1 ^= x0;  x3 ^= x1;
    S[0] = x4; S[1] = x3; S[2] = x2; S[3] = x1; S[4] = x0;
}

static void IRAM_ATTR substitution_ascon5(uint64_t S[5]) {
    uint64_t x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    uint64_t t0, t1, t2, t3, t4, t5, t6;
    x1 ^= x4;  x2 ^= x1;  x3 ^= x0;  x3 ^= x4;
    x1 = ~x1;
    t0 = x0 & x2;  t1 = x0 & x3;  t2 = x0 & x4;  t3 = x1 & x2;  t4 = x1 & x3;
    t5 = ~x2 & x4;  t6 = x3 & x4;
    x0 ^= t6;
    x1 ^= t5;
    x2 ^= t1;  x2 ^= t2;
    x3 ^= t3;
    x4 ^= t0;  x4 ^= t2;  x4 ^= t3;  x4 ^= t4;
    x4 ^= x2;  x1 ^= x3;  x0 ^= x2;
    S[0] = x4; S[1] = x2; S[2] = x3; S[3] = x0; S[4] = x1;
}

static void IRAM_ATTR apply_substitution_layer(uint64_t S[5], SBoxVariant variant) {
    switch (variant) {
        case SBOX_ASCON:  substitution_ascon_original(S); break;
        case SBOX_ASCON2: substitution_ascon2(S);         break;
        case SBOX_ASCON3: substitution_ascon3(S);         break;
        case SBOX_ASCON4: substitution_ascon4(S);         break;
        case SBOX_ASCON5: substitution_ascon5(S);         break;
    }
}

// ============================================================
// ASCON PERMUTATION Ascon-p[rnd] (SP 800-232, mục 3)
// 16 hằng số const_0..const_15 (Bảng 5); vòng i dùng c_i = const_(16 - rnd + i).
// p[12]: const_4..const_15 (0xf0..0x4b); p[8]: const_8..const_15 (0xb4..0x4b)
// ============================================================

static const uint8_t ROUND_CONSTANTS[16] = {
    0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3,
    0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};

static void IRAM_ATTR ascon_permutation(uint64_t S[5], int rounds, SBoxVariant variant) {
    for (int i = 0; i < rounds; ++i) {
        uint64_t rc = (uint64_t)ROUND_CONSTANTS[16 - rounds + i];
        S[2] ^= rc;

        apply_substitution_layer(S, variant);

        S[0] ^= rotr64(S[0], 19) ^ rotr64(S[0], 28);
        S[1] ^= rotr64(S[1], 61) ^ rotr64(S[1], 39);
        S[2] ^= rotr64(S[2], 1)  ^ rotr64(S[2], 6);
        S[3] ^= rotr64(S[3], 10) ^ rotr64(S[3], 17);
        S[4] ^= rotr64(S[4], 7)  ^ rotr64(S[4], 41);
    }
}

// ============================================================
// INITIALIZATION
// S = IV || K || N, p12, rồi XOR K vào S3, S4
// ============================================================

static void ascon_initialize(uint64_t S[5],
                             const uint8_t key[16],
                             const uint8_t nonce[16],
                             SBoxVariant variant) {
    uint64_t k0 = load64_le(key);
    uint64_t k1 = load64_le(key + 8);

    S[0] = ASCON_AEAD128_IV;
    S[1] = k0;
    S[2] = k1;
    S[3] = load64_le(nonce);
    S[4] = load64_le(nonce + 8);

    ascon_permutation(S, ROUNDS_A, variant);

    S[3] ^= k0;
    S[4] ^= k1;
}

// ============================================================
// ASSOCIATED DATA
// Block 16 byte (XOR vào S0, S1), block cuối luôn được đệm 0x01 rồi 0x00...
// (kể cả khi độ dài chia hết cho 16 thì thêm 1 block đệm đầy đủ).
// Domain separation S4 ^= 0x8000000000000000 luôn thực hiện.
// ============================================================

static void ascon_process_associated_data(uint64_t S[5],
                                           const uint8_t *ad,
                                           size_t ad_len,
                                           SBoxVariant variant) {
    if (ad_len > 0) {
        size_t pos = 0;

        while (ad_len - pos >= RATE) {
            S[0] ^= load64_le(ad + pos);
            S[1] ^= load64_le(ad + pos + 8);
            ascon_permutation(S, ROUNDS_B, variant);
            pos += RATE;
        }

        uint8_t buf[RATE];
        memset(buf, 0, sizeof(buf));
        size_t rem = ad_len - pos;          // 0..15
        if (rem > 0) {
            memcpy(buf, ad + pos, rem);
        }
        buf[rem] = PAD_BYTE;

        S[0] ^= load64_le(buf);
        S[1] ^= load64_le(buf + 8);
        ascon_permutation(S, ROUNDS_B, variant);
    }

    S[4] ^= DSEP;
}

// ============================================================
// XỬ LÝ BẢN RÕ
// Các block đầy đủ 16 byte: XOR vào S0, S1, xuất, p8. Block cuối (0..15 byte) + padding,
// KHÔNG permutation.
// ============================================================

static std::vector<uint8_t> ascon_process_plaintext(uint64_t S[5],
                                                    const uint8_t *plaintext,
                                                    size_t plaintext_len,
                                                    SBoxVariant variant) {
    std::vector<uint8_t> ciphertext;
    ciphertext.reserve(plaintext_len);

    size_t pos = 0;
    uint8_t out[RATE];

    while (plaintext_len - pos >= RATE) {
        S[0] ^= load64_le(plaintext + pos);
        S[1] ^= load64_le(plaintext + pos + 8);

        store64_le(out, S[0]);
        store64_le(out + 8, S[1]);
        ciphertext.insert(ciphertext.end(), out, out + RATE);

        ascon_permutation(S, ROUNDS_B, variant);
        pos += RATE;
    }

    uint8_t buf[RATE];
    memset(buf, 0, sizeof(buf));
    size_t rem = plaintext_len - pos;       // 0..15
    if (rem > 0) {
        memcpy(buf, plaintext + pos, rem);
    }
    buf[rem] = PAD_BYTE;

    S[0] ^= load64_le(buf);
    S[1] ^= load64_le(buf + 8);

    store64_le(out, S[0]);
    store64_le(out + 8, S[1]);
    ciphertext.insert(ciphertext.end(), out, out + rem);

    return ciphertext;
}

// ============================================================
// XỬ LÝ BẢN MÃ
// ============================================================

static std::vector<uint8_t> ascon_process_ciphertext(uint64_t S[5],
                                                     const uint8_t *ciphertext,
                                                     size_t ciphertext_len,
                                                     SBoxVariant variant) {
    std::vector<uint8_t> plaintext;
    plaintext.reserve(ciphertext_len);

    size_t pos = 0;
    uint8_t out[RATE];

    while (ciphertext_len - pos >= RATE) {
        uint64_t c0 = load64_le(ciphertext + pos);
        uint64_t c1 = load64_le(ciphertext + pos + 8);

        store64_le(out, S[0] ^ c0);
        store64_le(out + 8, S[1] ^ c1);
        plaintext.insert(plaintext.end(), out, out + RATE);

        S[0] = c0;                          // thay phần rate bằng bản mã
        S[1] = c1;

        ascon_permutation(S, ROUNDS_B, variant);
        pos += RATE;
    }

    size_t rem = ciphertext_len - pos;      // 0..15

    uint8_t state_bytes[RATE];
    store64_le(state_bytes, S[0]);
    store64_le(state_bytes + 8, S[1]);

    for (size_t i = 0; i < rem; ++i) {
        uint8_t c = ciphertext[pos + i];
        plaintext.push_back((uint8_t)(state_bytes[i] ^ c));
        state_bytes[i] = c;                 // thay phần rate bằng bản mã
    }
    state_bytes[rem] ^= PAD_BYTE;           // padding

    S[0] = load64_le(state_bytes);
    S[1] = load64_le(state_bytes + 8);

    return plaintext;
}

// ============================================================
// FINALIZATION
// XOR K vào S2, S3 -> p12 -> XOR K vào S3, S4 -> tag = S3 || S4 (= S[192:319] xor K)
// ============================================================

static std::vector<uint8_t> ascon_finalize(uint64_t S[5],
                                           const uint8_t key[16],
                                           SBoxVariant variant) {
    uint64_t k0 = load64_le(key);
    uint64_t k1 = load64_le(key + 8);

    S[2] ^= k0;
    S[3] ^= k1;

    ascon_permutation(S, ROUNDS_A, variant);

    S[3] ^= k0;
    S[4] ^= k1;

    std::vector<uint8_t> tag(TAG_LEN);
    store64_le(tag.data(), S[3]);
    store64_le(tag.data() + 8, S[4]);
    return tag;
}

// ============================================================
// AEAD ENCRYPT / DECRYPT
// ============================================================

static std::vector<uint8_t> ascon_encrypt(const uint8_t key[16],
                                          const uint8_t nonce[16],
                                          const uint8_t *ad,
                                          size_t ad_len,
                                          const uint8_t *plaintext,
                                          size_t plaintext_len,
                                          SBoxVariant variant) {
    uint64_t S[5] = {0, 0, 0, 0, 0};

    ascon_initialize(S, key, nonce, variant);
    ascon_process_associated_data(S, ad, ad_len, variant);

    std::vector<uint8_t> ciphertext =
        ascon_process_plaintext(S, plaintext, plaintext_len, variant);

    std::vector<uint8_t> tag = ascon_finalize(S, key, variant);

    ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());
    return ciphertext;
}

static bool ascon_decrypt(const uint8_t key[16],
                          const uint8_t nonce[16],
                          const uint8_t *ad,
                          size_t ad_len,
                          const uint8_t *ciphertext_tag,
                          size_t ciphertext_tag_len,
                          SBoxVariant variant,
                          std::vector<uint8_t>& plaintext_out) {
    plaintext_out.clear();

    if (ciphertext_tag_len < TAG_LEN) {
        return false;
    }

    uint64_t S[5] = {0, 0, 0, 0, 0};

    ascon_initialize(S, key, nonce, variant);
    ascon_process_associated_data(S, ad, ad_len, variant);

    size_t ciphertext_len = ciphertext_tag_len - TAG_LEN;

    plaintext_out =
        ascon_process_ciphertext(S, ciphertext_tag, ciphertext_len, variant);

    std::vector<uint8_t> tag = ascon_finalize(S, key, variant);

    const uint8_t *received_tag = ciphertext_tag + ciphertext_len;

    uint8_t diff = 0;
    for (size_t i = 0; i < TAG_LEN; ++i) {
        diff |= (uint8_t)(tag[i] ^ received_tag[i]);
    }
    bool tag_ok = (diff == 0);

    if (!tag_ok) {
        plaintext_out.clear();
    }
    return tag_ok;
}

// ============================================================
// TEST CASE
// ============================================================

struct TestCase {
    const char *name;
    std::vector<uint8_t> ad;
    std::vector<uint8_t> plaintext;
};

static TestCase make_test_case_1() {
    return {"Bản rõ ngắn, AD rỗng", {}, {'A','S','C','O','N'}};
}

static TestCase make_test_case_2() {
    const char *s = "associate-data";
    return {"Bản rõ ngắn, AD khác rỗng",
            std::vector<uint8_t>(s, s + strlen(s)),
            {'A','S','C','O','N'}};
}

static TestCase make_test_case_3() {
    return {"Bản rõ dài, AD rỗng",
            {},
            std::vector<uint8_t>(1024, 'A')};
}

static TestCase make_test_case_4() {
    const char *s = "metadata-associated-data";
    return {"Bản rõ dài, AD khác rỗng",
            std::vector<uint8_t>(s, s + strlen(s)),
            std::vector<uint8_t>(1024, 'B')};
}

static const uint8_t TEST_KEY[16] = {
    0x68,0x4c,0x3b,0xbe,0x7d,0x59,0x20,0x1c,
    0x94,0x17,0x64,0x9e,0x8d,0x88,0xf5,0xa3
};

static const uint8_t TEST_NONCE[16] = {
    0x4f,0x56,0xbc,0x20,0x2c,0xf3,0xde,0xf0,
    0x68,0x79,0xd2,0xf3,0xd1,0x99,0x2e,0xa0
};
#include "wifi_rx.h"
// ============================================================
// KAT TỰ ĐỘNG (Ascon-AEAD128 theo NIST SP 800-232, S-box Ascon gốc)
// Các vector lấy từ file KAT chính thức LWC_AEAD_KAT_128_128.txt
// (repo ascon-c, thư mục crypto_aead/asconaead128).
// Key = 00 01 ... 0f; Nonce = 10 11 ... 1f; CT = bản mã || tag.
// KAT sai được báo cáo trong tổng kết; không trực tiếp gọi mark_failure().
// ============================================================

struct KatVector {
    int count;
    uint8_t pt_len;
    uint8_t ad_len;
    uint8_t ct[32];        // bản mã || tag
};

// PT[i] = 0x20 + i, AD[i] = 0x30 + i (đúng như trong file KAT)
static const KatVector KAT_VECTORS[] = {
    {1,   0,  0, {0x4F,0x9C,0x27,0x82,0x11,0xBE,0xC9,0x31,0x6B,0xF6,0x8F,0x46,0xEE,0x8B,0x2E,0xC6}},
    {2,   0,  1, {0xCC,0xCB,0x67,0x4F,0xE1,0x8A,0x09,0xA2,0x85,0xD6,0xAB,0x11,0xB3,0x56,0x75,0xC0}},
    {34,  1,  0, {0xE8,0xDD,0x57,0x6A,0xBA,0x1C,0xD3,0xE6,0xFC,0x70,0x4D,0xE0,0x2A,0xED,0xB7,0x95,
                  0x88}},
    {545, 16, 16, {0x63,0x73,0xEB,0xB2,0x8B,0xE9,0x7C,0x9B,0xAC,0x09,0x0C,0xF3,0x99,0xC1,0x3E,0xF1,
                   0x3A,0xBF,0xC0,0xD2,0x09,0xE8,0xF4,0x84,0x4C,0x90,0x81,0x4D,0x13,0xF3,0x2C,0x59}},
};
static const int KAT_COUNT = (int)(sizeof(KAT_VECTORS) / sizeof(KAT_VECTORS[0]));

static void run_kat_check() {
    uint8_t key[16], nonce[16];
    for (int i = 0; i < 16; ++i) {
        key[i] = (uint8_t)i;
        nonce[i] = (uint8_t)(0x10 + i);
    }

    Serial.println();
    Serial.println("=== KAT Ascon-AEAD128 (S-box gốc): key = 000102..0f, nonce = 101112..1f ===");

    g_kat_ok = true;
    for (int k = 0; k < KAT_COUNT; ++k) {
        const KatVector &kv = KAT_VECTORS[k];
        uint8_t pt[16], ad[16];
        for (int i = 0; i < 16; ++i) {
            pt[i] = (uint8_t)(0x20 + i);
            ad[i] = (uint8_t)(0x30 + i);
        }
        size_t ct_len = (size_t)kv.pt_len + TAG_LEN;

        std::vector<uint8_t> out =
            ascon_encrypt(key, nonce, ad, kv.ad_len, pt, kv.pt_len, SBOX_ASCON);

        std::vector<uint8_t> dec;
        bool dec_ok = ascon_decrypt(key, nonce, ad, kv.ad_len, kv.ct, ct_len, SBOX_ASCON, dec) &&
                      dec.size() == kv.pt_len &&
                      (kv.pt_len == 0 || memcmp(dec.data(), pt, kv.pt_len) == 0);

        bool ok = (out.size() == ct_len) &&
                  (memcmp(out.data(), kv.ct, ct_len) == 0) && dec_ok;
        g_kat_ok = g_kat_ok && ok;

        Serial.printf("Count = %-4d PT=%2u B AD=%2u B\n", kv.count, kv.pt_len, kv.ad_len);
        print_hex("  CT tính được:", out);
        print_hex_raw("  CT kỳ vọng:", kv.ct, ct_len);
        Serial.printf("  -> %s\n", ok ? "PASS" : "FAIL");
    }

    Serial.printf("KAT: %s\n", g_kat_ok ? "PASS" : "FAIL");
    if (!g_kat_ok) {
        Serial.println("(Nếu FAIL: kiểm tra lại IV, little-endian, rate 16 byte, p[8], padding 0x01.)");
    }
}

// ============================================================
// KAT_DUMP: IN 1089 VECTOR KAT CHO CẢ 5 PHIÊN BẢN (định dạng LWC_AEAD_KAT_128_128.txt)
// Thứ tự giống genkat của bản cài đặt tham chiếu: vòng ngoài theo |PT|, vòng trong theo |AD|.
// ============================================================

static void print_hex_line(const char *label, const uint8_t *d, size_t n) {
    Serial.printf("%s = ", label);
    for (size_t i = 0; i < n; ++i) Serial.printf("%02X", d[i]);
    Serial.print("\n");
}

__attribute__((unused)) static void run_kat_dump() {
    uint8_t key[16], nonce[16], pt[32], ad[32];
    for (int i = 0; i < 16; ++i) { key[i] = (uint8_t)i; nonce[i] = (uint8_t)(0x10 + i); }
    for (int i = 0; i < 32; ++i) { pt[i] = (uint8_t)(0x20 + i); ad[i] = (uint8_t)(0x30 + i); }

    for (int v = 0; v < NUM_VARIANTS; ++v) {
        SBoxVariant var = ALL_VARIANTS[v];
        int dec_ok = 0, rej_ok = 0, count = 1;
        Serial.printf("# BEGIN KAT %s\n", sbox_name(var));
        for (int pl = 0; pl <= 32; ++pl) {
            for (int al = 0; al <= 32; ++al) {
                std::vector<uint8_t> ct = ascon_encrypt(key, nonce, ad, al, pt, pl, var);

                std::vector<uint8_t> dec;
                if (ascon_decrypt(key, nonce, ad, al, ct.data(), ct.size(), var, dec) &&
                    dec.size() == (size_t)pl && (pl == 0 || memcmp(dec.data(), pt, pl) == 0)) {
                    ++dec_ok;
                }
                std::vector<uint8_t> bad = ct;
                bad.back() ^= 0x01;                       // lật 1 bit của thẻ
                std::vector<uint8_t> tmp;
                if (!ascon_decrypt(key, nonce, ad, al, bad.data(), bad.size(), var, tmp)) ++rej_ok;

                Serial.printf("Count = %d\n", count++);
                print_hex_line("Key", key, 16);
                print_hex_line("Nonce", nonce, 16);
                print_hex_line("PT", pt, pl);
                print_hex_line("AD", ad, al);
                print_hex_line("CT", ct.data(), ct.size());
                Serial.print("\n");
            }
        }
        Serial.printf("# END KAT %s\n", sbox_name(var));
        Serial.printf("# %s: giai ma dung %d/1089, tu choi the sai %d/1089\n\n",
                      sbox_name(var), dec_ok, rej_ok);
    }
    Serial.println("# KAT_DUMP HOAN TAT");
}

// ============================================================
// KIỂM TRA S-BOX: LUT, SONG ÁNH, SO VỚI LUT CHÍNH THỨC
// Quy ước: x0 là bit cao nhất của chỉ số 5 bit.
// ============================================================

static const uint8_t ASCON_LUT_OFFICIAL[32] = {
    0x04,0x0b,0x1f,0x14,0x1a,0x15,0x09,0x02,
    0x1b,0x05,0x08,0x12,0x1d,0x03,0x06,0x1c,
    0x1e,0x13,0x07,0x0e,0x00,0x0d,0x11,0x18,
    0x10,0x0c,0x01,0x19,0x16,0x0a,0x0f,0x17
};

// LUT THAM CHIẾU CHO ASCON2/3/4/5 (đối chiếu độc lập với bảng đã xác nhận).
// Điền 32 giá trị đã được xác nhận từ thiết kế/bài báo của TỪNG phiên bản, cùng quy ước
// với ASCON_LUT_OFFICIAL (x0 là bit cao nhất của chỉ số 5 bit). KHÔNG chép từ chính
// output của chương trình này, vì như vậy phép so sánh luôn "ĐẠT" và không xác nhận gì.
// Để nullptr nếu chưa có: chương trình sẽ in "CHƯA CÓ LUT THAM CHIẾU" (chưa kiểm tra)
// thay vì báo ĐẠT. Vị trí 0 (Ascon gốc) đã được kiểm tra bằng ASCON_LUT_OFFICIAL.
// Cách điền (3 bước): khai báo bảng, rồi thay nullptr tương ứng bên dưới, rồi chạy lại:
//   static const uint8_t ASCON2_LUT_REF[32] = { /* 32 giá trị đã xác nhận */ };
//   static const uint8_t ASCON3_LUT_REF[32] = { /* 32 giá trị đã xác nhận */ };
//   static const uint8_t ASCON4_LUT_REF[32] = { /* 32 giá trị đã xác nhận */ };
//   => SBOX_REF_LUT = { nullptr, ASCON2_LUT_REF, ASCON3_LUT_REF, ASCON4_LUT_REF };
// Khi cả ba bảng đã điền và khớp đủ 32 giá trị, "Kết quả chung" mới có thể là TẤT CẢ ĐẠT.
// Bảng tra lấy từ báo cáo (Bảng 2.4 - 2.6), quy ước x0 là bit cao nhất như SP 800-232.
static const uint8_t ASCON2_LUT_REF[32] = {
    0x00,0x1e,0x1d,0x02,0x1b,0x0c,0x04,0x12,0x17,0x03,0x18,0x0d,0x08,0x15,0x05,0x19,
    0x0f,0x01,0x06,0x09,0x11,0x16,0x1a,0x1c,0x10,0x14,0x0b,0x0e,0x0a,0x07,0x13,0x1f
};
static const uint8_t ASCON3_LUT_REF[32] = {
    0x1f,0x0b,0x16,0x01,0x0d,0x18,0x02,0x14,0x1a,0x06,0x11,0x0e,0x04,0x19,0x09,0x17,
    0x15,0x10,0x0c,0x0a,0x03,0x07,0x1c,0x1b,0x08,0x05,0x13,0x1d,0x12,0x1e,0x0f,0x00
};
static const uint8_t ASCON4_LUT_REF[32] = {
    0x1f,0x04,0x08,0x12,0x10,0x1a,0x05,0x0e,0x01,0x16,0x15,0x03,0x0a,0x0c,0x1c,0x1b,
    0x02,0x09,0x0d,0x07,0x0b,0x11,0x06,0x1d,0x14,0x13,0x18,0x1e,0x19,0x0f,0x17,0x00
};
// Ascon5: bảng tra ở Chương 2 của báo cáo (phương pháp tìm theo lớp tương đương affine).
static const uint8_t ASCON5_LUT_REF[32] = {
    0x01,0x0d,0x14,0x0a,0x0e,0x16,0x1b,0x11,0x1a,0x07,0x1f,0x10,0x00,0x09,0x05,0x1e,
    0x0c,0x12,0x03,0x0f,0x13,0x19,0x1c,0x04,0x17,0x18,0x08,0x15,0x1d,0x06,0x02,0x0b
};
static const uint8_t *const SBOX_REF_LUT[NUM_VARIANTS] = {
    nullptr,          // Ascon gốc: dùng ASCON_LUT_OFFICIAL ở nhánh riêng
    ASCON2_LUT_REF,   // Ascon2
    ASCON3_LUT_REF,   // Ascon3
    ASCON4_LUT_REF,   // Ascon4
    ASCON5_LUT_REF    // Ascon5
};

// Trạng thái đối chiếu: 0 = chưa có LUT tham chiếu, 1 = khớp, 2 = lệch.
static int g_sbox_ref_state[NUM_VARIANTS] = {0, 0, 0, 0, 0};

static const char* ref_state_text(int state) {
    switch (state) {
        case 1:  return "ĐẠT";
        case 2:  return "KHÔNG ĐẠT";
        default: return "CHƯA CÓ LUT THAM CHIẾU (chưa kiểm tra)";
    }
}

// Kết quả từng tình huống LED/relay (run_auth_scenarios), theo từng phiên bản.
// Độc lập với g_all_ok và với các cảnh báo KAT/S-box: LED/relay chỉ dựa vào kết quả
// của chính tình huống đang chạy, còn tổng kết (print_summary) báo cáo tất cả riêng biệt.
static bool g_scn_ran = false;
static bool g_scn_success_ok[NUM_VARIANTS]   = {false, false, false, false, false};  // tình huống 1
static bool g_scn_ct_rejected[NUM_VARIANTS]  = {false, false, false, false, false};  // tình huống 2: sửa ciphertext
static bool g_scn_tag_rejected[NUM_VARIANTS] = {false, false, false, false, false};  // tình huống 3: sửa tag

static void compute_sbox_lut(SBoxVariant v, uint8_t lut[32]) {
    uint64_t S[5] = {0, 0, 0, 0, 0};

    // Cột c (0..31) của 5 từ 64-bit chính là đầu vào 5 bit c.
    for (int c = 0; c < 32; ++c) {
        for (int j = 0; j < 5; ++j) {
            if ((c >> (4 - j)) & 1) {
                S[j] |= (1ULL << c);
            }
        }
    }

    apply_substitution_layer(S, v);

    for (int c = 0; c < 32; ++c) {
        uint8_t y = 0;
        for (int j = 0; j < 5; ++j) {
            y |= (uint8_t)(((S[j] >> c) & 1ULL) << (4 - j));
        }
        lut[c] = y;
    }
}

static void run_sbox_checks() {
    Serial.println();
    Serial.println("=== Kiểm tra S-box (LUT 32 giá trị, song ánh) ===");

    for (int i = 0; i < NUM_VARIANTS; ++i) {
        SBoxVariant v = ALL_VARIANTS[i];
        uint8_t lut[32];
        compute_sbox_lut(v, lut);

        uint32_t seen = 0;
        for (int c = 0; c < 32; ++c) {
            seen |= (1UL << lut[c]);
        }
        bool bijective = (seen == 0xFFFFFFFFUL);
        g_sbox_bij[i] = bijective;

        Serial.printf("%s LUT:", sbox_display_name(v));
        for (int c = 0; c < 32; ++c) {
            Serial.printf(" %02x", lut[c]);
        }
        Serial.println();
        Serial.printf("  Song ánh (32 đầu ra khác nhau): %s\n",
                      bijective ? "ĐẠT" : "KHÔNG ĐẠT (không phải hoán vị hợp lệ)");

        if (v == SBOX_ASCON) {
            g_sbox_orig_ok = (memcmp(lut, ASCON_LUT_OFFICIAL, 32) == 0);
            Serial.printf("  Khớp LUT chính thức của Ascon: %s\n",
                          g_sbox_orig_ok ? "ĐẠT" : "KHÔNG ĐẠT");
            if (!g_sbox_orig_ok) {
                mark_failure();
            }
        }

        // Đối chiếu LUT của Ascon2/3/4/5 với bảng tham chiếu (nếu đã điền).
        if (v != SBOX_ASCON) {
            const uint8_t *ref = SBOX_REF_LUT[i];
            if (ref == nullptr) {
                g_sbox_ref_state[i] = 0;
            } else {
                bool match = (memcmp(lut, ref, 32) == 0);
                g_sbox_ref_state[i] = match ? 1 : 2;
                if (!match) {
                    mark_failure();     // lệch bảng tham chiếu: giống cách xử lý Ascon gốc
                }
            }
            Serial.printf("  Khớp LUT tham chiếu: %s\n", ref_state_text(g_sbox_ref_state[i]));
        }
    }
}

// ============================================================
// DEMO
// ============================================================

static void run_demo(SBoxVariant variant) {
    const uint8_t plaintext[] = {'A','S','C','O','N'};
    const uint8_t ad[] = {
        'a','s','s','o','c','i','a','t','e','-','d','a','t','a'
    };

    std::vector<uint8_t> result =
        ascon_encrypt(TEST_KEY, TEST_NONCE,
                      ad, sizeof(ad),
                      plaintext, sizeof(plaintext),
                      variant);

    size_t ciphertext_len = result.size() - TAG_LEN;

    std::vector<uint8_t> ciphertext(result.begin(),
                                    result.begin() + ciphertext_len);
    std::vector<uint8_t> tag(result.begin() + ciphertext_len,
                             result.end());

    std::vector<uint8_t> received;
    bool auth_ok =
        ascon_decrypt(TEST_KEY, TEST_NONCE,
                      ad, sizeof(ad),
                      result.data(), result.size(),
                      variant, received);

    bool recover_ok = auth_ok &&
                  received.size() == sizeof(plaintext) &&
                  memcmp(received.data(), plaintext, sizeof(plaintext)) == 0;

    if (!recover_ok) {
        mark_failure();
    } else {
        led_set(true);
        relay_set(true);
    }

    Serial.println();
    Serial.printf("=== Demo mã hóa và giải mã dùng Ascon-AEAD128 (NIST SP 800-232) với %s ===\n",
                  sbox_name(variant));

    print_hex_raw("key:", TEST_KEY, 16);
    print_hex_raw("nonce:", TEST_NONCE, 16);
    print_hex_raw("plaintext:", plaintext, sizeof(plaintext));
    print_hex_raw("ass.data:", ad, sizeof(ad));
    print_hex("ciphertext:", ciphertext);
    print_hex("tag:", tag);
    print_hex("received:", received);

    Serial.printf("Authentication: %s\n", auth_ok ? "ĐẠT" : "KHÔNG ĐẠT");
    // In trạng thái LED THỰC TẾ (g_led_on), không suy ra từ g_all_ok.
    Serial.printf("Đèn: %s\n", g_led_on ? "SÁNG" : "TẮT");
}

// ============================================================
// FUNCTIONAL TEST
// ============================================================

struct FunctionalResult {
    bool recover_ok;
    bool tag_ok;
    bool tamper_ct_ok;
    bool tamper_tag_ok;
};

static FunctionalResult run_one_functional_case(const TestCase& tc,
                                                SBoxVariant variant) {
    FunctionalResult result = {false, false, false, false};

    std::vector<uint8_t> ct_tag =
        ascon_encrypt(TEST_KEY, TEST_NONCE,
                      tc.ad.data(), tc.ad.size(),
                      tc.plaintext.data(), tc.plaintext.size(),
                      variant);

    std::vector<uint8_t> recovered;
    bool auth_ok =
        ascon_decrypt(TEST_KEY, TEST_NONCE,
                      tc.ad.data(), tc.ad.size(),
                      ct_tag.data(), ct_tag.size(),
                      variant, recovered);

    result.recover_ok = auth_ok && (recovered == tc.plaintext);
    result.tag_ok = auth_ok;

    if (!result.recover_ok || !result.tag_ok) {
        mark_failure();
    }

    std::vector<uint8_t> tampered_ct = ct_tag;

    if (tc.plaintext.size() > 0) {
        tampered_ct[0] ^= 0x01;

        std::vector<uint8_t> tmp;
        bool auth_tampered_ct =
            ascon_decrypt(TEST_KEY, TEST_NONCE,
                          tc.ad.data(), tc.ad.size(),
                          tampered_ct.data(), tampered_ct.size(),
                          variant, tmp);

        result.tamper_ct_ok = !auth_tampered_ct;

        if (!result.tamper_ct_ok) {
            mark_failure();
        }
    } else {
        result.tamper_ct_ok = true;
    }

    std::vector<uint8_t> tampered_tag = ct_tag;
    tampered_tag[tampered_tag.size() - 1] ^= 0x01;

    std::vector<uint8_t> tmp2;
    bool auth_tampered_tag =
        ascon_decrypt(TEST_KEY, TEST_NONCE,
                      tc.ad.data(), tc.ad.size(),
                      tampered_tag.data(), tampered_tag.size(),
                      variant, tmp2);

    result.tamper_tag_ok = !auth_tampered_tag;

    if (!result.tamper_tag_ok) {
        mark_failure();
    }

    return result;
}

static void run_functional_tests(SBoxVariant variant) {
    TestCase cases[4] = {
        make_test_case_1(),
        make_test_case_2(),
        make_test_case_3(),
        make_test_case_4()
    };

    Serial.println();
    Serial.printf("=== Kiểm thử chức năng cho Ascon-AEAD128 (NIST SP 800-232) với %s ===\n",
                  sbox_display_name(variant));

    Serial.printf("%-30s %6s %6s %10s %10s %11s %12s %9s\n",
                  "Trường hợp", "PT(B)", "AD(B)",
                  "Khôi phục", "Tag đúng",
                  "Lật bit CT", "Lật bit tag", "Tổng thể");

    Serial.println("--------------------------------------------------------------------------------------------------------------");

    bool all_ok = true;

    for (int i = 0; i < 4; ++i) {
        FunctionalResult r = run_one_functional_case(cases[i], variant);

        bool overall =
            r.recover_ok &&
            r.tag_ok &&
            r.tamper_ct_ok &&
            r.tamper_tag_ok;

        if (!overall) {
            all_ok = false;
            mark_failure();
        }

        Serial.printf("%-30s %6u %6u %10s %10s %11s %12s %9s\n",
                      cases[i].name,
                      (unsigned)cases[i].plaintext.size(),
                      (unsigned)cases[i].ad.size(),
                      r.recover_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                      r.tag_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                      r.tamper_ct_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                      r.tamper_tag_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                      overall ? "ĐẠT" : "KHÔNG ĐẠT");
    }

    Serial.println();
    Serial.println("Vị trí gây sai hỏng được sử dụng:");
    Serial.println("- Lật 1 bit bản mã: ciphertext[0] ^= 0x01");
    Serial.println("- Lật 1 bit thẻ xác thực: tag[-1] ^= 0x01");

    Serial.printf("\nKết quả tổng thể: %s\n",
                  all_ok ? "ĐẠT" : "KHÔNG ĐẠT");
}

// ============================================================
// ĐO HIỆU NĂNG
// Bản rõ 5 byte, AD 14 byte, nonce đổi theo từng lần đo,
// trung bình trên ITERATIONS lần (sau 5 lần warm-up).
// ============================================================

struct PerformanceResult {
    uint32_t enc_us;
    uint32_t dec_us;
};

// Lưu kết quả bài đo 5 byte để bảng nhiều kích thước dùng lại, không đo trùng lặp.
static PerformanceResult g_perf5[NUM_VARIANTS] = {{0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}};
static bool g_perf5_valid = false;

// Bản rõ là chuỗi "ASCON" lặp lại; với plaintext_len = 5 chính xác là "ASCON".
static PerformanceResult run_performance_test(SBoxVariant variant,
                                              int iterations = 100,
                                              size_t plaintext_len = 5) {
    static const char PT_PATTERN[5] = {'A','S','C','O','N'};
    std::vector<uint8_t> plaintext_buf(plaintext_len);
    for (size_t i = 0; i < plaintext_len; ++i) {
        plaintext_buf[i] = (uint8_t)PT_PATTERN[i % 5];
    }
    const uint8_t *plaintext = plaintext_buf.data();
    const size_t plaintext_size = plaintext_buf.size();

    const uint8_t ad[] = {
        'a','s','s','o','c','i','a','t','e','-','d','a','t','a'
    };

    uint8_t nonce[16];
    memcpy(nonce, TEST_NONCE, 16);

    uint64_t enc_total = 0;
    uint64_t dec_total = 0;

    std::vector<uint8_t> ct_tag;

    for (int i = 0; i < 5; ++i) {
        nonce[0] = (uint8_t)i;
        ct_tag = ascon_encrypt(TEST_KEY, nonce,
                               ad, sizeof(ad),
                               plaintext, plaintext_size,
                               variant);

        std::vector<uint8_t> tmp;
        ascon_decrypt(TEST_KEY, nonce,
                      ad, sizeof(ad),
                      ct_tag.data(), ct_tag.size(),
                      variant, tmp);
    }

    for (int i = 0; i < iterations; ++i) {
        nonce[0] = (uint8_t)i;
        nonce[1] = (uint8_t)(i >> 8);

        uint32_t start_enc = micros();

        ct_tag = ascon_encrypt(TEST_KEY, nonce,
                               ad, sizeof(ad),
                               plaintext, plaintext_size,
                               variant);

        uint32_t end_enc = micros();

        std::vector<uint8_t> recovered;

        uint32_t start_dec = micros();

        bool auth_ok =
            ascon_decrypt(TEST_KEY, nonce,
                          ad, sizeof(ad),
                          ct_tag.data(), ct_tag.size(),
                          variant, recovered);

        uint32_t end_dec = micros();

        bool content_ok = auth_ok &&
                          recovered.size() == plaintext_size &&
                          memcmp(recovered.data(), plaintext, plaintext_size) == 0;

        if (!content_ok) {
            Serial.println("LỖI: kiểm tra hiệu năng không khôi phục đúng bản rõ.");
            mark_failure();
        }

        enc_total += (uint32_t)(end_enc - start_enc);
        dec_total += (uint32_t)(end_dec - start_dec);
    }

    PerformanceResult result;
    result.enc_us = (uint32_t)(enc_total / iterations);
    result.dec_us = (uint32_t)(dec_total / iterations);
    return result;
}

static void run_all_performance_tests() {
    const int ITERATIONS = 100;

    Serial.println();
    Serial.println("============================================================");
    Serial.println("          ĐÁNH GIÁ HIỆU NĂNG TRÊN ESP32");
    Serial.println("============================================================");
    Serial.printf("Số lần đo: %d (sau 5 lần warm-up)\n", ITERATIONS);
    Serial.println("Bản rõ: 5 byte, AD: 14 byte, thời gian trung bình mỗi lần (us)\n");

    Serial.printf("%-15s %20s %20s\n",
                  "Phiên bản", "Mã hóa TB (us)", "Giải mã TB (us)");
    Serial.println("-----------------------------------------------------------");

    for (int i = 0; i < NUM_VARIANTS; ++i) {
        PerformanceResult r = run_performance_test(ALL_VARIANTS[i], ITERATIONS);

        Serial.printf("%-15s %20lu %20lu\n",
                      sbox_display_name(ALL_VARIANTS[i]),
                      (unsigned long)r.enc_us,
                      (unsigned long)r.dec_us);

        g_perf5[i] = r;
    }
    g_perf5_valid = true;
}

// ============================================================
// ĐO HIỆU NĂNG THEO NHIỀU KÍCH THƯỚC BẢN RÕ
// - Tái sử dụng run_performance_test(): cùng micros(), cùng 5 lần warm-up,
//   cùng 100 lần lặp, cùng AD 14 byte, nonce đổi theo từng lần đo.
// - Kích thước 5 byte dùng lại kết quả bài đo cũ (g_perf5), không đo trùng.
// - Bảng dùng nhãn ASCII không dấu để printf căn cột chính xác.
// - Thời gian đo là cả hàm ascon_encrypt()/ascon_decrypt() (gồm std::vector,
//   padding, initialization, finalization), KHÔNG phải thời gian riêng của S-box.
// - Thông lượng (KB/s) = số byte bản rõ * 1e6 / thời gian mã hóa TB (us) / 1024,
//   với 1 KB = 1024 byte; chỉ tính byte bản rõ, không tính AD và tag.
// ============================================================

static const size_t PERF_SIZES[] = {5, 64, 256, 1024, 2048};
static const int PERF_SIZE_COUNT = (int)(sizeof(PERF_SIZES) / sizeof(PERF_SIZES[0]));
static const size_t PERF_AD_LEN = 14;      // = sizeof(ad) trong run_performance_test()
static const int PERF_ITERATIONS = 100;    // = ITERATIONS của run_all_performance_tests()

static const char* sbox_ascii_name(SBoxVariant v) {
    switch (v) {
        case SBOX_ASCON:  return "Ascon";
        case SBOX_ASCON2: return "Ascon2";
        case SBOX_ASCON3: return "Ascon3";
        case SBOX_ASCON4: return "Ascon4";
        case SBOX_ASCON5: return "Ascon5";
        default:          return "Unknown";
    }
}

static void format_throughput_kbps(char *buf, size_t buf_size,
                                   size_t plaintext_len, uint32_t enc_us) {
    if (enc_us == 0) {
        snprintf(buf, buf_size, "n/a");
        return;
    }
    double kbps = ((double)plaintext_len * 1000000.0 / (double)enc_us) / 1024.0;
    snprintf(buf, buf_size, "%.2f", kbps);
}

static void print_perf_table_header() {
    Serial.printf("%-9s | %22s | %23s | %25s\n",
                  "Phien ban",
                  "Ma hoa trung binh (us)",
                  "Giai ma trung binh (us)",
                  "Thong luong ma hoa (KB/s)");
    Serial.println("----------+------------------------+-------------------------+--------------------------");
}

static void print_perf_table_row(SBoxVariant v, size_t plaintext_len,
                                 const PerformanceResult& r) {
    char tp[24];
    format_throughput_kbps(tp, sizeof(tp), plaintext_len, r.enc_us);

    Serial.printf("%-9s | %22lu | %23lu | %25s\n",
                  sbox_ascii_name(v),
                  (unsigned long)r.enc_us,
                  (unsigned long)r.dec_us,
                  tp);
}

static void run_size_performance_report() {
    PerformanceResult results[PERF_SIZE_COUNT][NUM_VARIANTS] = {};
    bool measured[PERF_SIZE_COUNT];

    Serial.println();
    Serial.println("========== DANH GIA HIEU NANG ASCON-AEAD ==========");
    Serial.printf("Moi cau hinh: %d lan do sau 5 lan khoi dong, AD co dinh %u byte, trung binh bang micros().\n",
                  PERF_ITERATIONS, (unsigned)PERF_AD_LEN);
    Serial.println("Luu y: thoi gian gom ca cap phat vector, padding, khoi tao, finalization;");
    Serial.println("       day KHONG phai thoi gian rieng cua S-box.");

    for (int s = 0; s < PERF_SIZE_COUNT; ++s) {
        const size_t len = PERF_SIZES[s];
        measured[s] = false;

        Serial.println();
        Serial.printf("Kich thuoc ban ro: %u byte | AD: %u byte\n",
                      (unsigned)len, (unsigned)PERF_AD_LEN);

        if (len == 5 && g_perf5_valid) {
            for (int v = 0; v < NUM_VARIANTS; ++v) {
                results[s][v] = g_perf5[v];
            }
            measured[s] = true;
            Serial.println("(Dung lai ket qua bai do 5 byte o tren de doi chieu, khong do lai)");
        } else {
            // Ước lượng thận trọng heap cần: bản rõ + bản mã (có thể cấp phát lại)
            // + bản giải mã + vector tạm trong ascon_encrypt().
            const size_t heap_needed = len * 8 + 4096;
            const size_t heap_free = (size_t)ESP.getFreeHeap();
            if (heap_free < heap_needed) {
                // Thiếu heap chỉ là hạn chế tài nguyên của riêng bài đo này, không phải
                // lỗi tính đúng đắn của thuật toán => KHÔNG gọi mark_failure().
                Serial.printf("BO QUA: khong du heap cho kich thuoc nay (can ~%u byte, con %u byte).\n",
                              (unsigned)heap_needed, (unsigned)heap_free);
                Serial.println("(Day khong phai loi thuat toan; cac kiem tra tinh dung dan khong bi anh huong.)");
                continue;
            }

            for (int v = 0; v < NUM_VARIANTS; ++v) {
                results[s][v] = run_performance_test(ALL_VARIANTS[v], PERF_ITERATIONS, len);
            }
            measured[s] = true;
        }

        print_perf_table_header();
        for (int v = 0; v < NUM_VARIANTS; ++v) {
            print_perf_table_row(ALL_VARIANTS[v], len, results[s][v]);
        }
    }

    // Khối CSV để dán vào Excel (Data > Text to Columns, tách theo dấu phẩy).
    Serial.println();
    Serial.println("--- CSV (copy vao Excel, tach cot theo dau phay) ---");
    Serial.println("ban_ro_byte,phien_ban,ma_hoa_us,giai_ma_us,thong_luong_KBps");
    for (int s = 0; s < PERF_SIZE_COUNT; ++s) {
        if (!measured[s]) {
            Serial.printf("%u,BO_QUA_THIEU_HEAP,,,\n", (unsigned)PERF_SIZES[s]);
            continue;
        }
        for (int v = 0; v < NUM_VARIANTS; ++v) {
            char tp[24];
            format_throughput_kbps(tp, sizeof(tp), PERF_SIZES[s], results[s][v].enc_us);
            Serial.printf("%u,%s,%lu,%lu,%s\n",
                          (unsigned)PERF_SIZES[s],
                          sbox_ascii_name(ALL_VARIANTS[v]),
                          (unsigned long)results[s][v].enc_us,
                          (unsigned long)results[s][v].dec_us,
                          tp);
        }
    }
    Serial.println("--- Het CSV ---");

    int measured_count = 0;
    for (int s = 0; s < PERF_SIZE_COUNT; ++s) {
        if (measured[s]) ++measured_count;
    }
    Serial.printf("So kich thuoc do day du: %d/%d%s\n",
                  measured_count, PERF_SIZE_COUNT,
                  measured_count == PERF_SIZE_COUNT ? "" : "  (CO KICH THUOC BI BO QUA, xem o tren)");
}

// ============================================================
// ĐO SỐ CHU KỲ CPU (giống cách đo của bộ đếm chu kỳ ESP32)
// Đo riêng: lớp S-box (1 lần), hoán vị p[12], hoán vị p[8] và mã hóa 64 byte.
// - Dùng ESP.getCycleCount() (bộ đếm CCOUNT của lõi Xtensa, 1 chu kỳ = 1/240 MHz).
// - Mỗi đại lượng lặp CYCLE_ITERS lần; trạng thái nối tiếp qua các lần lặp và
//   được ghi vào biến volatile để trình biên dịch không bỏ qua phép tính.
// - Báo cả trung bình và nhỏ nhất (giá trị nhỏ nhất ít bị ngắt hệ thống làm nhiễu).
// - Chỉ đo, không ảnh hưởng tới các kiểm tra tính đúng đắn ở trên.
// ============================================================

static const int CYCLE_ITERS = 1000;
static volatile uint64_t g_cycle_sink = 0;

struct CycleResult {
    uint32_t avg;
    uint32_t min;
};

enum CycleTarget { CYC_SBOX, CYC_P12, CYC_P8, CYC_ENC64 };

static CycleResult measure_cycles(CycleTarget target, SBoxVariant v) {
    uint64_t S[5] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL,
                     0x0f1e2d3c4b5a6978ULL, 0x8796a5b4c3d2e1f0ULL,
                     0x13579bdf2468ace0ULL};
    uint8_t pt[64];
    for (int i = 0; i < 64; ++i) pt[i] = (uint8_t)i;
    const uint8_t ad[] = {'a','s','s','o','c','i','a','t','e','-','d','a','t','a'};

    uint64_t total = 0;
    uint32_t best = 0xFFFFFFFFUL;

    for (int it = 0; it < CYCLE_ITERS + 10; ++it) {       // 10 lần đầu để khởi động
        uint32_t t0 = 0, t1 = 0;
        switch (target) {
            case CYC_SBOX:                                 // 16 lần liên tiếp, chia 16
                t0 = ESP.getCycleCount();
                for (int k = 0; k < 16; ++k) apply_substitution_layer(S, v);
                t1 = ESP.getCycleCount();
                t1 = t0 + (t1 - t0) / 16;
                break;
            case CYC_P12:
                t0 = ESP.getCycleCount();
                ascon_permutation(S, ROUNDS_A, v);
                t1 = ESP.getCycleCount();
                break;
            case CYC_P8:
                t0 = ESP.getCycleCount();
                ascon_permutation(S, ROUNDS_B, v);
                t1 = ESP.getCycleCount();
                break;
            case CYC_ENC64: {
                t0 = ESP.getCycleCount();
                std::vector<uint8_t> ct = ascon_encrypt(TEST_KEY, TEST_NONCE, ad, sizeof(ad),
                                                        pt, sizeof(pt), v);
                t1 = ESP.getCycleCount();
                S[0] ^= ct[0];
                break;
            }
        }
        if (it >= 10) {
            uint32_t d = t1 - t0;
            total += d;
            if (d < best) best = d;
        }
    }
    g_cycle_sink ^= S[0] ^ S[1] ^ S[2] ^ S[3] ^ S[4];

    CycleResult r;
    r.avg = (uint32_t)(total / CYCLE_ITERS);
    r.min = best;
    return r;
}

static void print_cycle_row(const char *label, const CycleResult r[NUM_VARIANTS]) {
    Serial.printf("%-24s", label);
    for (int v = 0; v < NUM_VARIANTS; ++v) {
        Serial.printf(" | %8lu", (unsigned long)r[v].avg);
    }
    Serial.println();
    Serial.printf("%-24s", "  (so voi Ascon goc)");
    Serial.printf(" | %8s", "-");
    for (int v = 1; v < NUM_VARIANTS; ++v) {
        double pct = 100.0 * ((double)r[v].avg - (double)r[0].avg) / (double)r[0].avg;
        Serial.printf(" | %+7.1f%%", pct);
    }
    Serial.println();
    Serial.printf("%-24s", "  (nho nhat)");
    for (int v = 0; v < NUM_VARIANTS; ++v) {
        Serial.printf(" | %8lu", (unsigned long)r[v].min);
    }
    Serial.println();
}

static void run_cycle_report() {
    const CycleTarget targets[4] = {CYC_SBOX, CYC_P12, CYC_P8, CYC_ENC64};
    const char *labels[4] = {"Lop S-box (1 lan, TB 16)", "Hoan vi p[12]", "Hoan vi p[8]",
                             "Ma hoa 64 byte"};
    CycleResult res[4][NUM_VARIANTS];

    for (int t = 0; t < 4; ++t) {
        for (int v = 0; v < NUM_VARIANTS; ++v) {
            res[t][v] = measure_cycles(targets[t], ALL_VARIANTS[v]);
        }
    }

    Serial.println();
    Serial.println("========== SO CHU KY CPU (ESP.getCycleCount) ==========");
    Serial.printf("CPU %u MHz, moi dai luong do %d lan (sau 10 lan khoi dong), so chu ky trung binh.\n",
                  ESP.getCpuFreqMHz(), CYCLE_ITERS);
    Serial.println("Ma hoa 64 byte: AD 14 byte, gom ca cap phat vector nhu phan do micros().");
    Serial.printf("%-24s | %8s | %8s | %8s | %8s | %8s\n", "Dai luong (chu ky)",
                  "Ascon", "Ascon2", "Ascon3", "Ascon4", "Ascon5");
    Serial.println("-------------------------+----------+----------+----------+----------+----------");
    for (int t = 0; t < 4; ++t) {
        print_cycle_row(labels[t], res[t]);
    }

    Serial.println();
    Serial.println("--- CSV chu ky (dai_luong,phien_ban,trung_binh,nho_nhat) ---");
    const char *keys[4] = {"sbox", "p12", "p8", "enc64"};
    for (int t = 0; t < 4; ++t) {
        for (int v = 0; v < NUM_VARIANTS; ++v) {
            Serial.printf("%s,%s,%lu,%lu\n", keys[t], sbox_ascii_name(ALL_VARIANTS[v]),
                          (unsigned long)res[t][v].avg, (unsigned long)res[t][v].min);
        }
    }
    Serial.println("--- Het CSV ---");
}

// ============================================================
// IN THÔNG TIN ESP32
// ============================================================

static void print_system_info() {
    Serial.println();
    Serial.println("============================================================");
    Serial.println("                 THÔNG TIN THỰC NGHIỆM");
    Serial.println("============================================================");

    Serial.printf("Chip: %s\n", ESP.getChipModel());
    Serial.printf("CPU frequency: %u MHz\n", ESP.getCpuFreqMHz());
    Serial.printf("Flash size: %u bytes\n", (unsigned)ESP.getFlashChipSize());
    Serial.printf("Free heap: %u bytes\n", (unsigned)ESP.getFreeHeap());

    Serial.printf("LED_PIN: GPIO%d\n", LED_PIN);
#if RELAY_ENABLED
    Serial.printf("RELAY_PIN: GPIO%d\n", RELAY_PIN);
    Serial.printf("Relay kích mức: %s\n",
                  RELAY_ACTIVE_HIGH ? "HIGH" : "LOW");
    Serial.printf("LED/relay giữ BẬT sau mỗi tình huống xác thực thành công: %d ms\n", RELAY_HOLD_MS);
#else
    Serial.println("Relay: disabled");
#endif
}

// ============================================================
// CHỜ NHẤN NÚT BOOT ĐỂ BẮT ĐẦU
// ============================================================

static void wait_for_start_button() {
    pinMode(START_BUTTON_PIN, INPUT_PULLUP);

    // Nếu vừa thức dậy bằng BOOT, đợi thả nút ra trước.
    while (digitalRead(START_BUTTON_PIN) == LOW) {
        delay(10);
    }
    delay(50);

    Serial.println();
    Serial.println(">>> Nhấn nút BOOT trên board để bắt đầu...");

    while (digitalRead(START_BUTTON_PIN) == HIGH) {
        delay(10);
    }

    delay(200);
    Serial.println(">>> Bắt đầu!");
}

// ============================================================
// TỔNG KẾT
// ============================================================

static void print_summary() {
    Serial.println();
    Serial.println("============================================================");
    Serial.println("                 TỔNG KẾT KIỂM TRA");
    Serial.println("============================================================");
    Serial.printf("KAT Ascon-AEAD128 (vector từ file KAT chính thức): %s\n",
                  g_kat_ok ? "PASS" : "FAIL");
    Serial.printf("S-box gốc khớp LUT chính thức:                  %s\n",
                  g_sbox_orig_ok ? "ĐẠT" : "KHÔNG ĐẠT");
    for (int i = 0; i < NUM_VARIANTS; ++i) {
        Serial.printf("Song ánh %-10s:                             %s\n",
                      sbox_display_name(ALL_VARIANTS[i]),
                      g_sbox_bij[i] ? "ĐẠT" : "KHÔNG ĐẠT");
    }
    // Kết quả đối chiếu LUT tham chiếu của Ascon2/3/4/5
    for (int i = 1; i < NUM_VARIANTS; ++i) {
        Serial.printf("LUT tham chiếu %s: %s\n",
                      sbox_display_name(ALL_VARIANTS[i]),
                      ref_state_text(g_sbox_ref_state[i]));
    }
    // Kết quả các tình huống LED/relay, tách biệt với kiểm tra KAT/S-box ở trên.
    if (g_scn_ran) {
        for (int i = 0; i < NUM_VARIANTS; ++i) {
            Serial.printf("%-30s %-7s: %s\n", "Tinh huong 1 (thanh cong)",
                          sbox_ascii_name(ALL_VARIANTS[i]),
                          g_scn_success_ok[i] ? "DAT (LED/relay da bat)" : "KHONG DAT (LED/relay giu TAT)");
        }
        for (int i = 0; i < NUM_VARIANTS; ++i) {
            Serial.printf("%-30s %-7s: %s\n", "Tinh huong 2 (sua ciphertext)",
                          sbox_ascii_name(ALL_VARIANTS[i]),
                          g_scn_ct_rejected[i] ? "DAT (bi tu choi dung nhu mong doi)" : "KHONG DAT");
        }
        for (int i = 0; i < NUM_VARIANTS; ++i) {
            Serial.printf("%-30s %-7s: %s\n", "Tinh huong 3 (sua tag)",
                          sbox_ascii_name(ALL_VARIANTS[i]),
                          g_scn_tag_rejected[i] ? "DAT (bi tu choi dung nhu mong doi)" : "KHONG DAT");
        }
    }
    Serial.printf("Mã hóa/giải mã/xác thực/lật bit:                %s\n",
                  g_all_ok ? "TẤT CẢ ĐẠT" : "CÓ LỖI");
    Serial.println("Lưu ý: 4 S-box mới là biến thể nghiên cứu, không còn là Ascon-AEAD128 chuẩn.");
}

// ============================================================
// KẾT QUẢ CHUNG PHẢN ÁNH CẢ KAT VÀ S-BOX
// g_all_ok chỉ gom lỗi chức năng (mã hóa/giải mã/xác thực/lật bit, LUT Ascon gốc, LUT
// tham chiếu). KAT sai hoặc S-box không song ánh KHÔNG đổi g_all_ok và KHÔNG tắt relay.
// Hàm dưới đây chỉ thay đổi nội dung thông báo, không đổi logic LED/relay.
// ============================================================

static bool reported_checks_ok() {
    if (!g_kat_ok || !g_sbox_orig_ok) {
        return false;
    }

    for (int i = 0; i < NUM_VARIANTS; ++i) {
        if (!g_sbox_bij[i]) {
            return false;
        }

        // 0 = chưa có LUT tham chiếu; 2 = LUT không khớp.
        // (i = 0 là Ascon gốc, đã được kiểm tra bằng ASCON_LUT_OFFICIAL.)
        if (g_sbox_ref_state[i] != 1 && i != 0) {
            return false;
        }
    }

    return true;
}

// true nếu điều duy nhất còn thiếu là LUT tham chiếu của Ascon2/3/4/5 chưa được điền.
static bool only_ref_lut_missing() {
    if (!g_kat_ok || !g_sbox_orig_ok) {
        return false;
    }

    bool missing = false;
    for (int i = 0; i < NUM_VARIANTS; ++i) {
        if (!g_sbox_bij[i]) {
            return false;
        }
        if (i != 0) {
            if (g_sbox_ref_state[i] == 2) {
                return false;
            }
            if (g_sbox_ref_state[i] == 0) {
                missing = true;
            }
        }
    }
    return missing;
}

static const char* overall_result_text() {
    if (!g_all_ok) {
        return "CÓ LỖI";
    }
    if (reported_checks_ok()) {
        return "TẤT CẢ ĐẠT";
    }
    if (only_ref_lut_missing()) {
        return "CHỨC NĂNG ĐẠT; CHƯA ĐỐI CHIẾU LUT THAM CHIẾU CỦA ASCON2/3/4/5 (xem TỔNG KẾT)";
    }
    return "CHỨC NĂNG ĐẠT, NHƯNG CÓ CẢNH BÁO KAT/S-BOX (xem TỔNG KẾT)";
}

// ============================================================
// 3 TINH HUONG XAC THUC DIEU KHIEN LED/RELAY (KICH BAN A)
//   TH1: du lieu hop le        -> giai ma OK + plaintext khop -> LED/relay BAT
//   TH2: sua 1 bit ciphertext  -> bi tu choi                  -> LED/relay TAT
//   TH3: sua 1 bit tag         -> bi tu choi                  -> LED/relay TAT
// Moi tinh huong tu dua vao ket qua THUC TE cua chinh no (khong dung g_all_ok).
// Bi tu choi dung nhu mong doi = PASS, khong goi mark_failure().
// Chi khi he thong chap nhan du lieu bi sua, hoac tu choi du lieu hop le
// thi moi mark_failure(). Cung bo du lieu voi demo: PT "ASCON", AD "associate-data".
// ============================================================

static const char* led_state_text() {
    return g_led_on ? "BAT" : "TAT";
}

static const char* relay_state_text() {
    return g_relay_on ? "KICH HOAT" : "KHONG KICH HOAT";
}

// Lam sai 1 bit tai vi tri tamper_pos roi giai ma. Tra ve true (PASS) neu bi tu choi
// va khong co plaintext dau ra.
static bool run_tamper_scenario(SBoxVariant variant,
                                const uint8_t *ad, size_t ad_len,
                                const std::vector<uint8_t>& ct_tag,
                                size_t tamper_pos,
                                const char *case_label,
                                const char *fail_message) {
    indicator_off();    // moi ca bat dau o trang thai an toan

    std::vector<uint8_t> tampered = ct_tag;
    tampered[tamper_pos] ^= 0x01;

    std::vector<uint8_t> out;
    bool auth_ok =
        ascon_decrypt(TEST_KEY, TEST_NONCE,
                      ad, ad_len,
                      tampered.data(), tampered.size(),
                      variant, out);

    bool rejected = !auth_ok;
    bool no_plaintext = out.empty();
    bool pass = rejected && no_plaintext;

    indicator_off();    // that bai xac thuc (hoac loi) => LED/relay TAT ngay

    if (rejected) {
        Serial.println(fail_message);
    } else {
        Serial.printf("[LOI] %s: du lieu bi sua nhung xac thuc van THANH CONG!\n", case_label);
    }
    Serial.printf("      LED GPIO2: %s | Relay GPIO26: %s\n", led_state_text(), relay_state_text());
    Serial.printf("      Mong doi: TU CHOI | Thuc te: %s | Plaintext dau ra: %s | %s\n",
                  rejected ? "TU CHOI" : "CHAP NHAN",
                  no_plaintext ? "RONG" : "KHONG RONG",
                  pass ? "PASS" : "FAIL");

    if (!pass) {
        mark_failure();
    }
    return pass;
}

static void run_auth_scenarios() {
    const uint8_t plaintext[] = {'A','S','C','O','N'};
    const uint8_t ad[] = {
        'a','s','s','o','c','i','a','t','e','-','d','a','t','a'
    };

    indicator_off();

    Serial.println();
    Serial.println("============================================================");
    Serial.println("   3 TINH HUONG XAC THUC (hop le / sua ciphertext / sua tag)");
    Serial.println("============================================================");

    for (int i = 0; i < NUM_VARIANTS; ++i) {
        SBoxVariant v = ALL_VARIANTS[i];

        Serial.println();
        Serial.printf("--- %s ---\n", sbox_ascii_name(v));

        std::vector<uint8_t> ct_tag =
            ascon_encrypt(TEST_KEY, TEST_NONCE,
                          ad, sizeof(ad),
                          plaintext, sizeof(plaintext),
                          v);

        // ---- TH1: du lieu hop le ----
        indicator_off();

        std::vector<uint8_t> out1;
        bool auth1 =
            ascon_decrypt(TEST_KEY, TEST_NONCE,
                          ad, sizeof(ad),
                          ct_tag.data(), ct_tag.size(),
                          v, out1);
        bool ok1 = auth1 &&
                   out1.size() == sizeof(plaintext) &&
                   memcmp(out1.data(), plaintext, sizeof(plaintext)) == 0;
        g_scn_success_ok[i] = ok1;

        if (ok1) {
            led_set(true);          // chi bat sau khi xac thuc thanh cong + plaintext khop
            relay_set(true);        // dong bo voi LED
            Serial.println("[TH1] AUTHENTICATION SUCCESS");
            Serial.printf("      LED GPIO2: %s | Relay GPIO26: %s\n", led_state_text(), relay_state_text());
            Serial.printf("      Mong doi: THANH CONG | Thuc te: THANH CONG | PASS\n");
            delay(RELAY_HOLD_MS);   // giu de quan sat
            indicator_off();
        } else {
            indicator_off();
            Serial.println("[TH1] AUTHENTICATION FAILED: DU LIEU HOP LE BI TU CHOI (LOI)");
            Serial.printf("      LED GPIO2: %s | Relay GPIO26: %s\n", led_state_text(), relay_state_text());
            Serial.printf("      Mong doi: THANH CONG | Thuc te: THAT BAI | FAIL\n");
            mark_failure();
        }

        // ---- TH2: sua ciphertext (giu nguyen tag) ----
        Serial.println("[TH2] Lat bit 0 cua ciphertext[0], giu nguyen tag");
        g_scn_ct_rejected[i] =
            run_tamper_scenario(v, ad, sizeof(ad), ct_tag,
                                0,
                                "TH2",
                                "[TH2] AUTHENTICATION FAILED: CIPHERTEXT TAMPERED");

        // ---- TH3: sua tag (giu nguyen ciphertext) ----
        Serial.println("[TH3] Lat bit 0 cua byte cuoi cung cua tag, giu nguyen ciphertext");
        g_scn_tag_rejected[i] =
            run_tamper_scenario(v, ad, sizeof(ad), ct_tag,
                                ct_tag.size() - 1,
                                "TH3",
                                "[TH3] AUTHENTICATION FAILED: TAG TAMPERED");
    }

    indicator_off();
    g_scn_ran = true;

    Serial.println();
    Serial.println("Luu y: 'AUTHENTICATION FAILED' o TH2/TH3 la ket qua MONG DOI (co chu dich sua du lieu),");
    Serial.println("       khong phai loi thuat toan. Chi bao FAIL khi he thong chap nhan du lieu bi sua.");
}

// ============================================================
// KICH BAN B - KIEM THU XAC THUC THAT BAI (GON)
// Chi duoc goi khi AUTH_FAIL_TEST = 1.
// Moi phien ban chi in 2 dong: sua ciphertext va sua tag deu bi tu choi.
// Cuoi cung nhac nguoi dung bam Ctrl+C de tat.
// ============================================================

static bool run_auth_failure_test(SBoxVariant variant) {
    const uint8_t plaintext[] = {'A','S','C','O','N'};
    const uint8_t ad[] = {
        'a','s','s','o','c','i','a','t','e','-','d','a','t','a'
    };

    std::vector<uint8_t> ct_tag =
        ascon_encrypt(TEST_KEY, TEST_NONCE, ad, sizeof(ad),
                      plaintext, sizeof(plaintext), variant);

    // Sua ciphertext (giu nguyen tag)
    std::vector<uint8_t> t1 = ct_tag;
    t1[0] ^= 0x01;
    std::vector<uint8_t> o1;
    bool ct_rejected = !ascon_decrypt(TEST_KEY, TEST_NONCE, ad, sizeof(ad),
                                      t1.data(), t1.size(), variant, o1);

    // Sua tag (giu nguyen ciphertext)
    std::vector<uint8_t> t2 = ct_tag;
    t2[t2.size() - 1] ^= 0x01;
    std::vector<uint8_t> o2;
    bool tag_rejected = !ascon_decrypt(TEST_KEY, TEST_NONCE, ad, sizeof(ad),
                                       t2.data(), t2.size(), variant, o2);

    const char *name = sbox_ascii_name(variant);

    if (ct_rejected) Serial.printf("[%s] AUTHENTICATION FAILED: CIPHERTEXT TAMPERED\n", name);
    else             Serial.printf("[%s] LOI: ciphertext bi sua nhung van xac thuc OK!\n", name);

    if (tag_rejected) Serial.printf("[%s] AUTHENTICATION FAILED: TAG TAMPERED\n", name);
    else              Serial.printf("[%s] LOI: tag bi sua nhung van xac thuc OK!\n", name);

    bool pass = ct_rejected && tag_rejected && o1.empty() && o2.empty();
    if (!pass) mark_failure();
    return pass;
}

// __attribute__((unused)): o kich ban A ham nay khong duoc goi, tranh canh bao bien dich.
__attribute__((unused)) static void run_auth_failure_scenario() {
    indicator_off();

    Serial.println();
    Serial.println("=== KICH BAN B: KIEM THU XAC THUC THAT BAI ===");

    for (int i = 0; i < NUM_VARIANTS; ++i) {
        run_auth_failure_test(ALL_VARIANTS[i]);
    }

    Serial.println();
    Serial.println("Nhan Ctrl+C de tat.");
}

// ============================================================
// SETUP
// ============================================================

void setup() {
    relay_init_off();

    pinMode(LED_PIN, OUTPUT);
    led_set(false);

    Serial.begin(115200);
    delay(1500);

    g_all_ok = true;

    Serial.println();
    Serial.println("============================================================");
    Serial.println("      ASCON-AEAD128 (NIST SP 800-232) ESP32 - S-BOX EVALUATION");
    Serial.println("============================================================");
    Serial.println("Ascon gốc + Ascon2 + Ascon3 + Ascon4 + Ascon5");
    Serial.println("Kiểm tra mã hóa, giải mã, xác thực, dữ liệu bị sửa");
    Serial.println("và đo hiệu năng trên ESP32.");

    print_system_info();

    wait_for_start_button();

    // CHẾ ĐỘ KAT_DUMP (chỉ khi KAT_DUMP = 1): in 1089 vector KAT của 5 phiên bản rồi dừng.
#if KAT_DUMP
    run_kat_dump();
    Serial.flush();
    while (true) {
        delay(1000);
    }
#endif

    // KICH BAN B (chi khi AUTH_FAIL_TEST = 1): chi in dong bao loi, LED/relay luon TAT,
    // roi dung yen (khong deep sleep) de monitor khong bi ngat; bam Ctrl+C de tat.
    // Luong A ben duoi KHONG duoc bien dich/chay trong truong hop nay.
#if AUTH_FAIL_TEST
    run_auth_failure_scenario();
    indicator_off();
    Serial.flush();
    while (true) {
        delay(1000);
    }
#endif
    wifi_receive_data();

    // KHÔNG bật LED/relay ở đầu chương trình: giữ trạng thái an toàn (TẮT),
    // chỉ bật khi một tình huống xác thực thành công được xác nhận (run_auth_scenarios).
    indicator_off();

#if RELAY_ENABLED
    Serial.printf("DEBUG: relay GPIO%d level = %d (mong đợi %d khi TẮT / không kích hoạt)\n",
                  RELAY_PIN, digitalRead(RELAY_PIN), RELAY_ACTIVE_HIGH ? 0 : 1);
#endif

    // -1. BA TÌNH HUỐNG XÁC THỰC: hợp lệ / sửa ciphertext / sửa tag
    run_auth_scenarios();

    // 0. KAT và kiểm tra S-box
    run_kat_check();
    run_sbox_checks();

    // 1. DEMO
    for (int i = 0; i < NUM_VARIANTS; ++i) run_demo(ALL_VARIANTS[i]);

    // 2. KIỂM THỬ CHỨC NĂNG
    for (int i = 0; i < NUM_VARIANTS; ++i) run_functional_tests(ALL_VARIANTS[i]);

    // 3. HIỆU NĂNG
    run_all_performance_tests();

    // 3b. HIỆU NĂNG THEO NHIỀU KÍCH THƯỚC BẢN RÕ (5/64/256/1024/2048 byte)
    run_size_performance_report();

    // 3c. SỐ CHU KỲ CPU: riêng lớp S-box, hoán vị p[12], p[8] và mã hóa 64 byte
    run_cycle_report();

    indicator_off();

    print_summary();

    Serial.println();
    Serial.println("============================================================");
    Serial.println("                 HOÀN TẤT THỰC NGHIỆM");
    Serial.println("============================================================");
    Serial.printf("Kết quả chung: %s\n", overall_result_text());
    Serial.println("LED: TẮT (đã hoàn tất)");

    // LED/relay đã được giữ BẬT ngay trong tình huống thành công (RELAY_HOLD_MS),
    // nên cuối chương trình chỉ đưa về trạng thái an toàn trước khi deep sleep.
    indicator_off();
#if RELAY_ENABLED
    Serial.println("Relay: TẮT (đã hoàn tất)");
#endif

    Serial.println("Hoàn tất. ESP32 vào deep sleep (bấm BOOT để chạy lại).");
    Serial.flush();

#if RELAY_ENABLED
    gpio_hold_en((gpio_num_t)RELAY_PIN);
    gpio_deep_sleep_hold_en();
#endif

    esp_sleep_enable_ext0_wakeup(GPIO_NUM_0, 0);
    esp_deep_sleep_start();
}

void loop() {
}