#pragma once
// ============================================================
//  wifi_rx.h - ĐIỆN THOẠI mã hóa, ESP32 NHẬN bản mã qua Wi-Fi rồi giải mã/xác thực
//
//  - ESP32 phát Wi-Fi (SoftAP) và phục vụ một trang web. Điện thoại mở
//    http://192.168.4.1 , nhập bản rõ + AD, chọn S-box. Trang web chạy Ascon
//    NGAY TRONG TRÌNH DUYỆT (JavaScript) để mã hóa; bản rõ KHÔNG được gửi đi.
//  - Chỉ nonce, AD, bản mã và tag được gửi tới ESP32.
//  - ESP32 in "đã nhận dữ liệu", in nonce/AD/bản mã/tag, rồi giải mã + xác thực
//    bằng đúng S-box đã chọn và in kết quả theo khuôn Demo / Kiểm thử chức năng.
//  - Sau đó TẮT HẲN Wi-Fi rồi chạy tiếp các phần cũ (số đo micros không bị nhiễu).
//  - Không đụng tới LED/relay.
//
//  YÊU CẦU: #include "wifi_rx.h" đặt SAU TEST_KEY/TEST_NONCE (trước "KAT TỰ ĐỘNG").
//  Trong setup(): sau  #endif  của AUTH_FAIL_TEST, trước indicator_off();  gọi
//  wifi_receive_data();      Muốn tắt: đặt WIFI_RX_ENABLED = 0.
//  Thuật toán: Ascon-AEAD128 theo NIST SP 800-232 (cùng cách cài đặt với main.cpp).
//  Nonce: để trống ô nonce thì trình duyệt tự sinh nonce NGẪU NHIÊN 16 byte bằng
//  crypto.getRandomValues() (bộ sinh số ngẫu nhiên an toàn của trình duyệt) cho MỖI lần
//  gửi, nên nonce không lặp lại (yêu cầu R3 của SP 800-232). Vẫn có thể tự nhập nonce
//  để thử nghiệm.
//  Lưu ý (thực nghiệm): key dùng chung được nhúng trong trang web, chỉ để thử nghiệm.
//  Dùng thật: khóa sinh theo yêu cầu R1.
// ============================================================

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <string.h>
#include <stdlib.h>
#include <vector>

#define WIFI_RX_ENABLED     1
#define WIFI_RX_SSID        "ESP32_ASCON"
#define WIFI_RX_PASS        "12345678"        // tối thiểu 8 ký tự
#define WIFI_RX_TIMEOUT_MS  180000UL          // chờ tối đa 180 giây
#define WIFI_RX_SKIP_PIN    0                 // nhấn nút BOOT để bỏ qua việc chờ

#define RX_NONCE_LEN  16
#define RX_TAG_LEN    16
#define RX_AD_MAX     64
#define RX_CT_MAX     256

static uint8_t g_rx_nonce[RX_NONCE_LEN];
static uint8_t g_rx_tag[RX_TAG_LEN];
static uint8_t g_rx_ad[RX_AD_MAX];
static uint8_t g_rx_ct[RX_CT_MAX];
static int  g_rx_ad_len = 0;
static int  g_rx_ct_len = 0;
static SBoxVariant g_rx_variant = SBOX_ASCON;
static std::vector<uint8_t> g_rx_pt;          // bản rõ khôi phục sau giải mã
static bool g_rx_auth_ok = false;
static bool g_rx_tamper_ct_ok = false;        // lật bit bản mã -> bị từ chối
static bool g_rx_tamper_tag_ok = false;       // lật bit tag    -> bị từ chối
static bool g_rx_done = false;

static WebServer g_web_server(80);

// Chuỗi hex -> byte. Chấp nhận khoảng trắng và tiền tố 0x. Trả về số byte, -1 nếu lỗi.
static int rx_hex_to_bytes(String s, uint8_t *out, size_t max_len) {
    s.trim();
    s.replace(" ", "");
    s.replace("\r", "");
    s.replace("\n", "");
    if (s.startsWith("0x") || s.startsWith("0X")) {
        s = s.substring(2);
    }
    if (s.length() % 2 != 0) return -1;

    size_t n = s.length() / 2;
    if (n > max_len) return -1;

    for (size_t i = 0; i < n; ++i) {
        char b[3] = { s[2 * i], s[2 * i + 1], 0 };
        char *e = nullptr;
        unsigned long v = strtoul(b, &e, 16);
        if (e == b || *e != 0) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)n;
}

static String rx_to_hex(const uint8_t *d, size_t n) {
    static const char H[] = "0123456789abcdef";
    String s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += H[d[i] >> 4];
        s += H[d[i] & 0x0F];
    }
    return s;
}

static void rx_print_hex(const char *label, const uint8_t *d, size_t n) {
    Serial.printf("%-14s 0x", label);
    for (size_t i = 0; i < n; ++i) {
        Serial.printf("%02x", d[i]);
    }
    Serial.printf(" (%u bytes)\n", (unsigned)n);
}

// ------------------------------------------------------------
// Trang web: Ascon chạy trong trình duyệt (cùng cách cài đặt S-box bitslice với main.cpp)
// ------------------------------------------------------------
static const char RX_PAGE_HEAD[] PROGMEM =
"<meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
"<h3>Dien thoai ma hoa - ESP32 nhan ban ma</h3>"
"<form id=f method=POST action=/send>"
"Ban ro (plaintext):<br><input id=pt style='width:95%'><br>"
"AD (co the de trong):<br><input id=ad style='width:95%'><br>"
"Nonce hex 16 byte (de trong = tu sinh ngau nhien moi lan gui):<br><input id=nn style='width:95%' placeholder='tu sinh ngau nhien'><br>"
"S-box:<br><select id=sb>"
"<option value=0>Ascon goc</option><option value=1>Ascon2</option>"
"<option value=2>Ascon3</option><option value=3>Ascon4</option><option value=4>Ascon5</option></select><br><br>"
"<input type=hidden name=nonce id=h_n><input type=hidden name=ad id=h_a>"
"<input type=hidden name=ct id=h_c><input type=hidden name=tag id=h_t>"
"<input type=hidden name=sbox id=h_s>"
"<button style='font-size:1.2em'>Ma hoa va gui</button></form>"
"<p id=m style='color:#b00'></p>";

static const char RX_PAGE_JS[] PROGMEM = R"ASCJS(
var M=(1n<<64n)-1n;
function rotr(x,r){r=BigInt(r);return((x>>r)|(x<<(64n-r)))&M;}
// S-box bitslice: ca 5 S-box cung khuon voi cai dat chuan Ascon (giong main.cpp va Python):
// lop XOR vao -> t = (~)xa & xb -> x ^= t -> lop XOR ra -> NOT. Trong JS, ~x viet la x^M.
function sb0(S){var x0=S[0],x1=S[1],x2=S[2],x3=S[3],x4=S[4],t0,t1,t2,t3,t4;
x0^=x4;x2^=x1;x4^=x3;
t0=(x0^M)&x1;t1=(x1^M)&x2;t2=(x2^M)&x3;t3=(x3^M)&x4;t4=(x4^M)&x0;
x0^=t1;x1^=t2;x2^=t3;x3^=t4;x4^=t0;
x3^=x2;x1^=x0;x0^=x4;x2^=M;
S[0]=x0;S[1]=x1;S[2]=x2;S[3]=x3;S[4]=x4;}
function sb2(S){var x0=S[0],x1=S[1],x2=S[2],x3=S[3],x4=S[4];
x0^=x4;x1^=x2;x0^=x1;
var t0=x0&x1,t1=x0&x2,t2=x0&x3,t3=x0&x4,t4=x1&x2,t5=x1&x3,t6=x1&x4,t7=x2&x3,t8=x2&x4,t9=x3&x4;
x0^=t5;x0^=t6;x0^=t8;
x1^=t1;x1^=t3;x1^=t7;
x2^=t0;x2^=t2;x2^=t4;x2^=t5;x2^=t9;
x3^=t1;x3^=t2;x3^=t6;x3^=t9;
x4^=t2;x4^=t4;x4^=t5;x4^=t8;
x1^=x3;x3^=x0;x4^=x3;x2^=x3;
S[0]=x1;S[1]=x2;S[2]=x3;S[3]=x0;S[4]=x4;}
function sb3(S){var x0=S[0],x1=S[1],x2=S[2],x3=S[3],x4=S[4];
x1^=x3;x0^=x1;x2^=x0;x3^=x2;x3^=x4;x4^=x1;x1^=x3;
x0^=M;x4^=M;
var t0=x0&x1,t1=x0&x4,t2=x1&x2,t3=x1&x3,t4=x1&x4,t5=(x2^M)&x0,t6=x2&x3,t7=x3&x4;
x0^=t6;x0^=t7;
x1^=t5;
x2^=t1;x2^=t4;x2^=t7;
x3^=t0;x3^=t1;x3^=t2;x3^=t3;x3^=t5;
x4^=t3;x4^=t4;
x3^=x4;
S[0]=x2;S[1]=x0;S[2]=x1;S[3]=x3;S[4]=x4;}
function sb4(S){var x0=S[0],x1=S[1],x2=S[2],x3=S[3],x4=S[4];
x0^=x3;x3^=x1;x1^=x4;x2^=x3;
x2^=M;x4^=M;
var t0=x0&x2,t1=x0&x3,t2=(x1^M)&x0,t3=x1&x3,t4=x1&x4,t5=x2&x3,t6=x2&x4,t7=x3&x4;
x0^=t3;x0^=t4;x0^=t6;x0^=t7;
x1^=t5;x1^=t6;
x2^=t1;x2^=t5;
x3^=t0;x3^=t4;
x4^=t0;x4^=t2;
x2^=x3;x1^=x2;x4^=x1;x1^=x0;x3^=x1;
S[0]=x4;S[1]=x3;S[2]=x2;S[3]=x1;S[4]=x0;}
function sb5(S){var x0=S[0],x1=S[1],x2=S[2],x3=S[3],x4=S[4];
x1^=x4;x2^=x1;x3^=x0;x3^=x4;
x1^=M;
var t0=x0&x2,t1=x0&x3,t2=x0&x4,t3=x1&x2,t4=x1&x3,t5=(x2^M)&x4,t6=x3&x4;
x0^=t6;
x1^=t5;
x2^=t1;x2^=t2;
x3^=t3;
x4^=t0;x4^=t2;x4^=t3;x4^=t4;
x4^=x2;x1^=x3;x0^=x2;
S[0]=x4;S[1]=x2;S[2]=x3;S[3]=x0;S[4]=x1;}
var SB=[sb0,sb2,sb3,sb4,sb5];
// Ascon-p[rnd] (SP 800-232): vong i dung hang so const_(16-rnd+i)
var RC=[0x3c,0x2d,0x1e,0x0f,0xf0,0xe1,0xd2,0xc3,0xb4,0xa5,0x96,0x87,0x78,0x69,0x5a,0x4b];
function perm(S,rounds,v){for(var i=0;i<rounds;i++){S[2]^=BigInt(RC[16-rounds+i]);SB[v](S);
S[0]^=rotr(S[0],19)^rotr(S[0],28);S[1]^=rotr(S[1],61)^rotr(S[1],39);S[2]^=rotr(S[2],1)^rotr(S[2],6);S[3]^=rotr(S[3],10)^rotr(S[3],17);S[4]^=rotr(S[4],7)^rotr(S[4],41);}}
// Ascon-AEAD128 (NIST SP 800-232): little-endian, rate 16 byte, p[12]/p[8], padding 0x01
function ld(b,o){var v=0n;for(var i=7;i>=0;i--)v=(v<<8n)|BigInt(b[o+i]);return v;}
function st(v){var o=[];for(var i=0;i<8;i++)o.push(Number((v>>BigInt(8*i))&0xFFn));return o;}
function pad16(a,p){var buf=[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],rem=a.length-p;for(var i=0;i<rem;i++)buf[i]=a[p+i];buf[rem]=0x01;return buf;}
function ascon_encrypt(key,nonce,ad,pt,v){
var k0=ld(key,0),k1=ld(key,8);var S=[0x00001000808c0001n,k0,k1,ld(nonce,0),ld(nonce,8)];
perm(S,12,v);S[3]^=k0;S[4]^=k1;
var p,buf;
if(ad.length>0){p=0;while(ad.length-p>=16){S[0]^=ld(ad,p);S[1]^=ld(ad,p+8);perm(S,8,v);p+=16;}
buf=pad16(ad,p);S[0]^=ld(buf,0);S[1]^=ld(buf,8);perm(S,8,v);}
S[4]^=0x8000000000000000n;
var ct=[];p=0;while(pt.length-p>=16){S[0]^=ld(pt,p);S[1]^=ld(pt,p+8);ct=ct.concat(st(S[0]),st(S[1]));perm(S,8,v);p+=16;}
var rem=pt.length-p;buf=pad16(pt,p);S[0]^=ld(buf,0);S[1]^=ld(buf,8);ct=ct.concat(st(S[0]).concat(st(S[1])).slice(0,rem));
S[2]^=k0;S[3]^=k1;perm(S,12,v);S[3]^=k0;S[4]^=k1;
return {ct:ct,tag:st(S[3]).concat(st(S[4]))};}


// Nonce ngau nhien 16 byte tu bo sinh so ngau nhien an toan cua trinh duyet
function rnd_nonce(){var a=new Uint8Array(16);crypto.getRandomValues(a);return b2h(Array.from(a));}
function h2b(s){var o=[];for(var i=0;i<s.length;i+=2)o.push(parseInt(s.substr(i,2),16));return o;}
function b2h(a){return a.map(function(b){return('0'+b.toString(16)).slice(-2)}).join('');}
function u8(s){return Array.from(new TextEncoder().encode(s));}
document.getElementById('f').onsubmit=function(){
 var m=document.getElementById('m');
 try{
  var pt=u8(document.getElementById('pt').value),ad=u8(document.getElementById('ad').value);
  var nn=document.getElementById('nn').value.replace(/\s/g,'').replace(/^0x/i,'');
  if(nn==='')nn=rnd_nonce();
  if(!/^[0-9a-fA-F]{32}$/.test(nn)){m.textContent='Nonce phai dung 32 ky tu hex';return false;}
  if(pt.length<1||pt.length>256||ad.length>64){m.textContent='Ban ro 1-256 byte, AD toi da 64 byte';return false;}
  var v=parseInt(document.getElementById('sb').value);
  var r=ascon_encrypt(h2b(KEY),h2b(nn),ad,pt,v);
  document.getElementById('h_n').value=nn;
  document.getElementById('h_a').value=b2h(ad);
  document.getElementById('h_c').value=b2h(r.ct);
  document.getElementById('h_t').value=b2h(r.tag);
  document.getElementById('h_s').value=v;
  return true;
 }catch(e){m.textContent='Loi: '+e;return false;}
};
)ASCJS";

static void rx_handle_root() {
    String page = FPSTR(RX_PAGE_HEAD);
    page += "<script>var KEY='";
    page += rx_to_hex(TEST_KEY, 16);
    page += "';";
    page += FPSTR(RX_PAGE_JS);
    page += "</script>";
    g_web_server.send(200, "text/html", page);
}

static void rx_handle_send() {
    int n_len  = rx_hex_to_bytes(g_web_server.arg("nonce"), g_rx_nonce, RX_NONCE_LEN);
    int t_len  = rx_hex_to_bytes(g_web_server.arg("tag"),   g_rx_tag,   RX_TAG_LEN);
    int ad_len = rx_hex_to_bytes(g_web_server.arg("ad"),    g_rx_ad,    RX_AD_MAX);
    int ct_len = rx_hex_to_bytes(g_web_server.arg("ct"),    g_rx_ct,    RX_CT_MAX);
    int sb     = g_web_server.arg("sbox").toInt();

    if (n_len != RX_NONCE_LEN || t_len != RX_TAG_LEN || ad_len < 0 ||
        ct_len < 1 || sb < 0 || sb > 4) {
        g_web_server.send(400, "text/plain",
            "Du lieu khong hop le: nonce va tag phai dung 16 byte; "
            "AD toi da 64 byte; ban ma 1-256 byte.");
        return;
    }

    g_rx_ad_len = ad_len;
    g_rx_ct_len = ct_len;
    g_rx_variant = (SBoxVariant)sb;

    // Giải mã + xác thực bản mã nhận được.
    std::vector<uint8_t> ct_tag(g_rx_ct, g_rx_ct + g_rx_ct_len);
    ct_tag.insert(ct_tag.end(), g_rx_tag, g_rx_tag + RX_TAG_LEN);

    g_rx_auth_ok = ascon_decrypt(TEST_KEY, g_rx_nonce, g_rx_ad, g_rx_ad_len,
                                 ct_tag.data(), ct_tag.size(),
                                 g_rx_variant, g_rx_pt);

    // Kiểm tra sai hỏng: lật 1 bit bản mã và 1 bit tag -> phải bị từ chối.
    std::vector<uint8_t> t1 = ct_tag;
    t1[0] ^= 0x01;
    std::vector<uint8_t> o1;
    g_rx_tamper_ct_ok = !ascon_decrypt(TEST_KEY, g_rx_nonce, g_rx_ad, g_rx_ad_len,
                                       t1.data(), t1.size(), g_rx_variant, o1);

    std::vector<uint8_t> t2 = ct_tag;
    t2[t2.size() - 1] ^= 0x01;
    std::vector<uint8_t> o2;
    g_rx_tamper_tag_ok = !ascon_decrypt(TEST_KEY, g_rx_nonce, g_rx_ad, g_rx_ad_len,
                                        t2.data(), t2.size(), g_rx_variant, o2);

    String reply = "ESP32 da nhan ban ma (";
    reply += sbox_name(g_rx_variant);
    reply += ")\nnonce: "      + rx_to_hex(g_rx_nonce, RX_NONCE_LEN);
    reply += "\nad: "          + rx_to_hex(g_rx_ad, g_rx_ad_len);
    reply += "\nciphertext: "  + rx_to_hex(g_rx_ct, g_rx_ct_len);
    reply += "\ntag: "         + rx_to_hex(g_rx_tag, RX_TAG_LEN);
    reply += g_rx_auth_ok ? "\nXac thuc: DAT" : "\nXac thuc: KHONG DAT";
    g_web_server.send(200, "text/plain", reply);
    g_rx_done = true;
}

// In kết quả theo khuôn run_demo() và run_functional_tests(), chỉ cho S-box đã chọn.
static void rx_report_results() {
    bool overall = g_rx_auth_ok && g_rx_tamper_ct_ok && g_rx_tamper_tag_ok;

    Serial.println();
    Serial.printf("=== Demo giải mã dùng Ascon-AEAD128 (NIST SP 800-232) với %s (dữ liệu nhận từ điện thoại) ===\n",
                  sbox_name(g_rx_variant));
    rx_print_hex("key:",        TEST_KEY, 16);
    rx_print_hex("nonce:",      g_rx_nonce, RX_NONCE_LEN);
    rx_print_hex("ass.data:",   g_rx_ad, (size_t)g_rx_ad_len);
    rx_print_hex("ciphertext:", g_rx_ct, (size_t)g_rx_ct_len);
    rx_print_hex("tag:",        g_rx_tag, RX_TAG_LEN);
    rx_print_hex("received:",   g_rx_pt.data(), g_rx_pt.size());
    Serial.printf("Authentication: %s\n", g_rx_auth_ok ? "ĐẠT" : "KHÔNG ĐẠT");
    if (g_rx_auth_ok) {
        Serial.print(">>> Bản rõ khôi phục (điện thoại đã nhập): ");
        Serial.write(g_rx_pt.data(), g_rx_pt.size());
        Serial.println();
    }

    Serial.println();
    Serial.printf("=== Kiểm thử chức năng cho Ascon-AEAD128 (NIST SP 800-232) với %s (dữ liệu nhận) ===\n",
                  sbox_display_name(g_rx_variant));
    Serial.printf("%-30s %6s %6s %10s %11s %12s %9s\n",
                  "Trường hợp", "CT(B)", "AD(B)",
                  "Tag đúng", "Lật bit CT", "Lật bit tag", "Tổng thể");
    Serial.println("--------------------------------------------------------------------------------------------");
    Serial.printf("%-30s %6u %6u %10s %11s %12s %9s\n",
                  "Dữ liệu từ điện thoại",
                  (unsigned)g_rx_ct_len, (unsigned)g_rx_ad_len,
                  g_rx_auth_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                  g_rx_tamper_ct_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                  g_rx_tamper_tag_ok ? "ĐẠT" : "KHÔNG ĐẠT",
                  overall ? "ĐẠT" : "KHÔNG ĐẠT");
    Serial.println();
    Serial.println("Vị trí gây sai hỏng được sử dụng:");
    Serial.println("- Lật 1 bit bản mã: ciphertext[0] ^= 0x01");
    Serial.println("- Lật 1 bit thẻ xác thực: tag[-1] ^= 0x01");
    Serial.printf("\nKết quả tổng thể: %s\n", overall ? "ĐẠT" : "KHÔNG ĐẠT");
}

// Trả về true nếu đã nhận được dữ liệu.
static bool wifi_receive_data() {
#if WIFI_RX_ENABLED
    Serial.println();
    Serial.println("============================================================");
    Serial.println("     NHẬN BẢN MÃ TỪ ĐIỆN THOẠI QUA WI-FI (điện thoại mã hóa)");
    Serial.println("============================================================");

    WiFi.mode(WIFI_AP);
    if (!WiFi.softAP(WIFI_RX_SSID, WIFI_RX_PASS)) {
        Serial.println("[WiFi] Không khởi động được Wi-Fi. Bỏ qua, chạy tiếp các phần kiểm thử.");
        WiFi.mode(WIFI_OFF);
        return false;
    }

    Serial.printf("[WiFi] Mạng: %s | Mật khẩu: %s\n", WIFI_RX_SSID, WIFI_RX_PASS);
    Serial.printf("[WiFi] Mở trình duyệt trên điện thoại: http://%s\n",
                  WiFi.softAPIP().toString().c_str());
    Serial.printf("[WiFi] Đang chờ dữ liệu (tối đa %lu giây, nhấn BOOT để bỏ qua)...\n",
                  (unsigned long)(WIFI_RX_TIMEOUT_MS / 1000));

    g_web_server.on("/", HTTP_GET, rx_handle_root);
    g_web_server.on("/send", HTTP_POST, rx_handle_send);
    g_web_server.begin();

    // Nút BOOT vừa được dùng để bắt đầu: đợi nhả ra rồi mới coi là "bỏ qua".
    pinMode(WIFI_RX_SKIP_PIN, INPUT_PULLUP);
    while (digitalRead(WIFI_RX_SKIP_PIN) == LOW) {
        delay(10);
    }
    delay(50);

    g_rx_done = false;
    bool skipped = false;
    uint32_t t0 = millis();
    while (!g_rx_done) {
        g_web_server.handleClient();
        if (millis() - t0 >= WIFI_RX_TIMEOUT_MS) break;
        if (digitalRead(WIFI_RX_SKIP_PIN) == LOW) { skipped = true; break; }
        delay(2);
    }

    delay(200);                        // để điện thoại nhận xong phản hồi
    g_web_server.stop();
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_OFF);               // tắt hẳn Wi-Fi trước khi chạy các phần cũ
    delay(100);

    if (g_rx_done) {
        Serial.println("[WiFi] ESP32 ĐÃ NHẬN DỮ LIỆU từ điện thoại (nonce, AD, bản mã, tag).");
        rx_print_hex("nonce nhận:",      g_rx_nonce, RX_NONCE_LEN);
        rx_print_hex("ass.data nhận:",   g_rx_ad, (size_t)g_rx_ad_len);
        rx_print_hex("ciphertext nhận:", g_rx_ct, (size_t)g_rx_ct_len);
        rx_print_hex("tag nhận:",        g_rx_tag, RX_TAG_LEN);
        rx_report_results();
    } else if (skipped) {
        Serial.println("[WiFi] Đã bỏ qua (nhấn BOOT), không nhận dữ liệu.");
    } else {
        Serial.println("[WiFi] Hết thời gian chờ, không nhận được dữ liệu.");
    }

    Serial.printf("[WiFi] Wi-Fi đã TẮT. Free heap: %u bytes\n", (unsigned)ESP.getFreeHeap());
    Serial.println("[WiFi] Tiếp tục các phần kiểm thử như cũ...");
    return g_rx_done;
#else
    return false;
#endif
}