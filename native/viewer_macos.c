// BloodDesk Native macOS (Apple Silicon & Intel) Hardware H.264 Viewer — Zero external dependencies.
// Pure C11 loading AppKit, CoreGraphics, CoreFoundation, VideoToolbox, CoreMedia, CoreVideo,
// Security.framework (TLS wss://), and libobjc via dlopen at runtime.
// Features: Apple VideoToolbox HW H.264 decode -> CoreAnimation Metal CALayer presentation,
// E2EE v2 (RFC 7748 X25519 + pure C11 AES-256-GCM), ws:// & wss://, full macOS keyboard/shortcut
// forwarding (Option+Tab, Cmd/Win, F11/Ctrl+Cmd+F fullscreen), automatic pbpaste sync before Cmd+V/Ctrl+V,
// incoming pbcopy sync, precise trackpad scroll accumulation, and focus-loss key/button auto-release.

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    MV_KIND_AUTH_CHALLENGE = 3,
    MV_KIND_AUTH_PROOF     = 4,
    MV_KIND_AUTH_OK        = 5,
    MV_KIND_AUTH_REJECT    = 6,
    MV_KIND_JPEG_FRAME     = 12,
    MV_KIND_FRAME_ACK      = 13,
    MV_KIND_H264_FRAME     = 14,
    MV_KIND_ENCRYPTED      = 15,
    MV_KIND_MONITOR_INFO   = 16,
    MV_KIND_UDP_INFO       = 18,
    MV_KIND_MOUSE_MOVE     = 20,
    MV_KIND_MOUSE_BUTTON   = 21,
    MV_KIND_MOUSE_WHEEL    = 22,
    MV_KIND_KEY_EVENT      = 23,
    MV_KIND_CLIPBOARD      = 24,
    MV_KIND_SET_QUALITY    = 26,
    MV_KIND_SWITCH_MONITOR = 27,
    MV_KIND_KEY_REQ        = 29,
    MV_KIND_CLIPBOARD_IMAGE = 39,
    MV_KIND_PING           = 40,
    MV_KIND_PONG           = 41
};

static inline uint16_t mv_u16le(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static inline uint32_t mv_u32le(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static inline void mv_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu); }
static inline void mv_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static inline void mv_put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu); }
static inline void mv_put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint64_t mv_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static void mv_rand_bytes(uint8_t *out, size_t len) {
    if (out && len > 0) arc4random_buf(out, len);
}

static void mv_b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63u];
        out[o++] = tbl[(v >> 12) & 63u];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63u] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63u] : '=';
    }
    out[o] = '\0';
}

static inline uint32_t mv_rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void mv_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    uint64_t bits = (uint64_t)len * 8u;
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t sbuf[256];
    uint8_t *buf = total <= sizeof(sbuf) ? sbuf : (uint8_t *)malloc(total);
    if (!buf) { memset(out, 0, 20); return; }
    if (len > 0) memcpy(buf, data, len);
    buf[len] = 0x80u;
    memset(buf + len + 1, 0, total - len - 1);
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + i * 4;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 80; i++) w[i] = mv_rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;            k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;            k = 0xCA62C1D6u; }
            uint32_t tmp = mv_rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = mv_rotl32(b, 30); b = a; a = tmp;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
    }
    if (buf != sbuf) free(buf);
    for (int i = 0; i < 5; i++) {
        out[i*4+0] = (uint8_t)(h[i] >> 24); out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);  out[i*4+3] = (uint8_t)(h[i]);
    }
}

static int mv_host_is_safe(const char *h) {
    if (!h || !h[0]) return 0;
    for (const unsigned char *p = (const unsigned char *)h; *p; p++) {
        if (*p <= 0x20u || *p >= 0x7Fu || *p == '/' || *p == '\\' ||
            *p == '@' || *p == '?' || *p == '#') return 0;
    }
    return 1;
}

static int mv_ws_accept_ok(const char *resp, const char *ws_key) {
    if (!resp || !ws_key) return 0;
    if (strncmp(resp, "HTTP/1.1 101", 12) != 0 || (resp[12] != ' ' && resp[12] != '\r')) return 0;
    char concat[128];
    int n = snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", ws_key);
    if (n <= 0 || (size_t)n >= sizeof(concat)) return 0;
    uint8_t dig[20];
    char want[32];
    mv_sha1((const uint8_t *)concat, (size_t)n, dig);
    mv_b64_encode(dig, 20, want);
    size_t wlen = strlen(want);
    const char *line = strstr(resp, "\r\n");
    while (line) {
        line += 2;
        if (line[0] == '\r' && line[1] == '\n') break;
        const char *eol = strstr(line, "\r\n");
        if (!eol) break;
        if (strncasecmp(line, "Sec-WebSocket-Accept:", 21) == 0) {
            const char *v = line + 21;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            const char *e = eol;
            while (e > v && (e[-1] == ' ' || e[-1] == '\t')) e--;
            if ((size_t)(e - v) == wlen && memcmp(v, want, wlen) == 0) return 1;
            return 0;
        }
        line = eol;
    }
    return 0;
}

// ============================================================================
// 1. PURE C11 SHA-256 / HMAC / HKDF / RFC 7748 X25519 / FIPS-197 AES-256-GCM
// ============================================================================

static const uint32_t MV_SHA_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t mv_rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void mv_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t bits = (uint64_t)len * 8u;
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t sbuf[512];
    uint8_t *buf = total <= sizeof(sbuf) ? sbuf : (uint8_t *)malloc(total);
    if (!buf) { memset(out, 0, 32); return; }
    if (len > 0) memcpy(buf, data, len);
    buf[len] = 0x80u;
    memset(buf + len + 1, 0, total - len - 1);
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + i * 4;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = mv_rotr(w[i-15], 7) ^ mv_rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = mv_rotr(w[i-2], 17) ^ mv_rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], k=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = mv_rotr(e, 6) ^ mv_rotr(e, 11) ^ mv_rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = k + S1 + ch + MV_SHA_K[i] + w[i];
            uint32_t S0 = mv_rotr(a, 2) ^ mv_rotr(a, 13) ^ mv_rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            k=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }
    if (buf != sbuf) free(buf);
    for (int i = 0; i < 8; i++) {
        out[i*4+0]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
        out[i*4+2]=(uint8_t)(h[i]>>8);  out[i*4+3]=(uint8_t)(h[i]);
    }
}

static void mv_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64];
    memset(k0, 0, 64);
    if (klen > 64) mv_sha256(key, klen, k0);
    else if (klen > 0) memcpy(k0, key, klen);
    uint8_t *inb = (uint8_t *)malloc(64 + mlen);
    if (!inb) { memset(out, 0, 32); return; }
    for (int i = 0; i < 64; i++) inb[i] = k0[i] ^ 0x36u;
    if (mlen > 0) memcpy(inb + 64, msg, mlen);
    uint8_t inn[32];
    mv_sha256(inb, 64 + mlen, inn);
    free(inb);
    uint8_t outb[96];
    for (int i = 0; i < 64; i++) outb[i] = k0[i] ^ 0x5cu;
    memcpy(outb + 64, inn, 32);
    mv_sha256(outb, 96, out);
}

static void mv_hkdf_expand32(const uint8_t prk[32], const char *info, uint8_t out[32]) {
    size_t ilen = strlen(info);
    uint8_t buf[96];
    if (ilen > 90) ilen = 90;
    memcpy(buf, info, ilen);
    buf[ilen] = 1u;
    mv_hmac_sha256(prk, 32, buf, ilen + 1, out);
}

typedef int64_t mv_fe[16];
static void mv_car(mv_fe o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void mv_sel(mv_fe p, mv_fe q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
static void mv_unp(mv_fe o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}
static void mv_pck(uint8_t o[32], const mv_fe n) {
    mv_fe m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    mv_car(t); mv_car(t); mv_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1); m[i-1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        mv_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) { o[2*i] = (uint8_t)(t[i] & 0xff); o[2*i+1] = (uint8_t)(t[i] >> 8); }
}
static void mv_add(mv_fe o, const mv_fe a, const mv_fe b) { for (int i=0;i<16;i++) o[i]=a[i]+b[i]; }
static void mv_sub(mv_fe o, const mv_fe a, const mv_fe b) { for (int i=0;i<16;i++) o[i]=a[i]-b[i]; }
static void mv_mul(mv_fe o, const mv_fe a, const mv_fe b) {
    int64_t t[31] = {0};
    for (int i=0;i<16;i++) for (int j=0;j<16;j++) t[i+j] += a[i]*b[j];
    for (int i=0;i<15;i++) t[i] += 38 * t[i+16];
    for (int i=0;i<16;i++) o[i] = t[i];
    mv_car(o); mv_car(o);
}
static void mv_sq(mv_fe o, const mv_fe a) { mv_mul(o, a, a); }
static void mv_inv(mv_fe o, const mv_fe i) {
    mv_fe c; for (int a=0;a<16;a++) c[a]=i[a];
    for (int a=253;a>=0;a--) { mv_sq(c,c); if (a!=2 && a!=4) mv_mul(c,c,i); }
    for (int a=0;a<16;a++) o[a]=c[a];
}
static void mv_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    uint8_t z[32]; memcpy(z, n, 32);
    z[0] &= 248u; z[31] = (z[31] & 127u) | 64u;
    mv_fe x, a={1}, b={0}, c={0}, d={1}, e, f;
    static const mv_fe C121665 = {0xdb41,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    mv_unp(x, p);
    for (int i=0;i<16;i++) b[i]=x[i];
    for (int i=254;i>=0;i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        mv_sel(a,b,r); mv_sel(c,d,r);
        mv_add(e,a,c); mv_sub(a,a,c);
        mv_add(c,b,d); mv_sub(b,b,d);
        mv_sq(d,e); mv_sq(f,a);
        mv_mul(a,c,a); mv_mul(c,b,e);
        mv_add(e,a,c); mv_sub(a,a,c);
        mv_sq(b,a); mv_sub(c,d,f);
        mv_mul(a,c,C121665); mv_add(a,a,d);
        mv_mul(c,c,a); mv_mul(a,d,f);
        mv_mul(d,b,x); mv_sq(b,e);
        mv_sel(a,b,r); mv_sel(c,d,r);
    }
    mv_inv(c, c); mv_mul(a, a, c); mv_pck(q, a);
}

// Self-contained FIPS-197 AES-256 + NIST SP 800-38D GCM (zero OpenSSL dependency!)
static const uint8_t MV_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t mv_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u)); }

static void mv_aes256_expand(const uint8_t key[32], uint8_t rk[240]) {
    static const uint8_t rcon[8] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80};
    memcpy(rk, key, 32);
    size_t i = 32;
    int rc = 0;
    while (i < 240) {
        uint8_t t[4] = { rk[i-4], rk[i-3], rk[i-2], rk[i-1] };
        if (i % 32 == 0) {
            uint8_t tmp = t[0];
            t[0] = MV_AES_SBOX[t[1]] ^ rcon[rc++];
            t[1] = MV_AES_SBOX[t[2]];
            t[2] = MV_AES_SBOX[t[3]];
            t[3] = MV_AES_SBOX[tmp];
        } else if (i % 32 == 16) {
            t[0] = MV_AES_SBOX[t[0]]; t[1] = MV_AES_SBOX[t[1]];
            t[2] = MV_AES_SBOX[t[2]]; t[3] = MV_AES_SBOX[t[3]];
        }
        for (int j = 0; j < 4; j++) { rk[i] = rk[i - 32] ^ t[j]; i++; }
    }
}

static void mv_aes256_enc_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 14; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) s[i] = MV_AES_SBOX[s[i]];
        t[0]=s[0];  t[1]=s[5];  t[2]=s[10]; t[3]=s[15];
        t[4]=s[4];  t[5]=s[9];  t[6]=s[14]; t[7]=s[3];
        t[8]=s[8];  t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12];t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        if (r < 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = t + c * 4;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                uint8_t xo = a0 ^ a1 ^ a2 ^ a3;
                p[0] ^= xo ^ mv_xtime(a0 ^ a1);
                p[1] ^= xo ^ mv_xtime(a1 ^ a2);
                p[2] ^= xo ^ mv_xtime(a2 ^ a3);
                p[3] ^= xo ^ mv_xtime(a3 ^ a0);
            }
        }
        const uint8_t *k = rk + r * 16;
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ k[i];
    }
    memcpy(out, s, 16);
}

static void mv_gf_mul(uint8_t x[16], const uint8_t y[16]) {
    uint8_t z[16] = {0}, v[16];
    memcpy(v, y, 16);
    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1u) {
            for (int j = 0; j < 16; j++) z[j] ^= v[j];
        }
        uint8_t lsb = v[15] & 1u;
        for (int j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1u;
    }
    memcpy(x, z, 16);
}

static void mv_ghash_update(uint8_t acc[16], const uint8_t h[16], const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t take = len - off; if (take > 16) take = 16;
        for (size_t i = 0; i < take; i++) acc[i] ^= data[off + i];
        mv_gf_mul(acc, h);
        off += take;
    }
}

static void mv_gcm_crypt(const uint8_t rk[240], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, uint8_t *out, size_t len,
                         int is_enc, uint8_t tag_out[16]) {
    uint8_t zero[16] = {0}, h[16], j0[16], ctr[16], ks[16], s[16] = {0};
    mv_aes256_enc_block(rk, zero, h);
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(ctr, j0, 16);

    mv_ghash_update(s, h, aad, aad_len);

    size_t off = 0;
    while (off < len) {
        uint32_t c = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) | ((uint32_t)ctr[14] << 8) | ctr[15];
        c++;
        mv_put32be(ctr + 12, c);
        mv_aes256_enc_block(rk, ctr, ks);
        size_t take = len - off; if (take > 16) take = 16;
        uint8_t cblk[16] = {0};
        for (size_t i = 0; i < take; i++) {
            uint8_t b = in[off + i];
            uint8_t o = b ^ ks[i];
            out[off + i] = o;
            cblk[i] = is_enc ? o : b;
        }
        for (int i = 0; i < 16; i++) s[i] ^= cblk[i];
        mv_gf_mul(s, h);
        off += take;
    }

    uint8_t lens[16];
    uint64_t abits = (uint64_t)aad_len * 8u, cbits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t)(abits >> (56 - i * 8));
        lens[8 + i] = (uint8_t)(cbits >> (56 - i * 8));
    }
    for (int i = 0; i < 16; i++) s[i] ^= lens[i];
    mv_gf_mul(s, h);
    mv_aes256_enc_block(rk, j0, ks);
    for (int i = 0; i < 16; i++) tag_out[i] = s[i] ^ ks[i];
}

typedef struct {
    uint8_t c2h_rk[240];
    uint8_t h2c_rk[240];
    uint64_t tx_seq;
    uint64_t rx_max_seq;
    uint64_t rx_bitmap;
    int active;
} MvGcm;

static void mv_gcm_init(MvGcm *g, const uint8_t c2h[32], const uint8_t h2c[32]) {
    memset(g, 0, sizeof(*g));
    mv_aes256_expand(c2h, g->c2h_rk);
    mv_aes256_expand(h2c, g->h2c_rk);
    g->tx_seq = 1;
    g->active = 1;
}

static int mv_gcm_seal(MvGcm *g, const uint8_t *pt, size_t len, uint8_t *out, uint64_t *seq_out) {
    if (!g->active) return -1;
    uint64_t sq = g->tx_seq++;
    uint8_t nonce[12] = {'B','D','2', 2};
    mv_put64(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    mv_gcm_crypt(g->c2h_rk, nonce, aad, 4, pt, out, len, 1, out + len);
    if (seq_out) *seq_out = sq;
    return (int)(len + 16);
}

static int mv_gcm_open(MvGcm *g, uint64_t sq, const uint8_t *ct, size_t len, uint8_t *pt_out) {
    if (!g->active || len < 16 || sq == 0) return -1;
    if (sq <= g->rx_max_seq) {
        uint64_t diff = g->rx_max_seq - sq;
        if (diff >= 64u || ((g->rx_bitmap >> diff) & 1ULL)) return -2;
    }
    uint8_t nonce[12] = {'B','D','2', 1};
    mv_put64(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    size_t body = len - 16;
    uint8_t tag[16];
    mv_gcm_crypt(g->h2c_rk, nonce, aad, 4, ct, pt_out, body, 0, tag);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(tag[i] ^ ct[body + i]);
    if (diff != 0) return -3;
    if (sq > g->rx_max_seq) {
        uint64_t sh = sq - g->rx_max_seq;
        g->rx_bitmap = (sh >= 64u) ? 1ULL : ((g->rx_bitmap << sh) | 1ULL);
        g->rx_max_seq = sq;
    } else {
        g->rx_bitmap |= (1ULL << (g->rx_max_seq - sq));
    }
    return (int)body;
}

// ============================================================================
// 2. TARGET PARSER + WEBSOCKET CLIENT (ws:// & Security.framework wss://)
// ============================================================================

typedef struct { char host[192]; uint16_t port; char pin[128]; int tls; } MvTarget;

static int mv_b32(char c) {
    if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    if (c == 'O') return 0;
    if (c == 'I' || c == 'L') return 1;
    const char *a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const char *p = strchr(a, c);
    return p ? (int)(p - a) : -1;
}

static uint16_t mv_crc16_ccitt(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = (uint16_t)(crc ^ ((uint16_t)data[i] << 8));
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static void mv_split_host_port(const char *in, char *host_out, size_t host_cap, uint16_t *port_io) {
    if (in[0] == '[') {
        const char *rb = strchr(in + 1, ']');
        if (rb) {
            size_t hl = (size_t)(rb - (in + 1));
            if (hl >= host_cap) hl = host_cap - 1;
            memcpy(host_out, in + 1, hl);
            host_out[hl] = '\0';
            if (rb[1] == ':' && rb[2]) {
                int pv = atoi(rb + 2);
                if (pv > 0 && pv <= 65535) *port_io = (uint16_t)pv;
            }
            return;
        }
    }
    const char *col = strrchr(in, ':');
    if (col && col == strchr(in, ':') && col[1]) {
        size_t hl = (size_t)(col - in);
        if (hl >= host_cap) hl = host_cap - 1;
        memcpy(host_out, in, hl);
        host_out[hl] = '\0';
        int pv = atoi(col + 1);
        if (pv > 0 && pv <= 65535) *port_io = (uint16_t)pv;
        return;
    }
    snprintf(host_out, host_cap, "%s", in);
}

// WAN codes and links leave out ".trycloudflare.com"; a name without a dot gets it back.
static void mv_set_wan_host(const char *name, MvTarget *out) {
    char full[224];
    int short_name = !strchr(name, '.') && !strchr(name, ':');
    snprintf(full, sizeof(full), "%s%s", name, short_name ? ".trycloudflare.com" : "");
    mv_split_host_port(full, out->host, sizeof(out->host), &out->port);
}

// Decodes a WAN pairing code ("W..."): mode bit, 6-bit length, 20-bit PIN, host name, 10-bit CRC (see
// format_wan_pair_code in src/qr.blood). The CRC keeps plain computer names that start with W out of here.
static int mv_parse_wan_code(const char *clean, int cn, MvTarget *out) {
    if (cn <= 8 || clean[0] != 'W') return 0;
    uint8_t bits[660] = {0};
    int nb = 0;
    for (int i = 1; i < cn && nb + 5 <= 660; i++) {
        int v = mv_b32(clean[i]);
        if (v < 0) return 0;
        for (int b = 4; b >= 0; b--) bits[nb++] = (uint8_t)((v >> b) & 1);
    }
    if (nb < 37) return 0;
    int mode = bits[0], tlen = 0;
    for (int i = 0; i < 6; i++) tlen = (tlen << 1) | bits[1 + i];
    uint32_t pv = 0;
    for (int i = 0; i < 20; i++) pv = (pv << 1) | bits[7 + i];
    int width = mode ? 8 : 5, pos = 27, end = pos + tlen * width;
    if (tlen <= 0 || pv > 999999u || end + 10 > nb) return 0;
    uint8_t packed[83] = {0};
    for (int i = 0; i < end; i++) packed[i >> 3] |= (uint8_t)(bits[i] << (7 - (i & 7)));
    uint32_t got = 0;
    for (int i = 0; i < 10; i++) got = (got << 1) | bits[end + i];
    if (got != (mv_crc16_ccitt(packed, (size_t)(end + 7) / 8u) & 0x03FFu)) return 0;
    char slug[64] = {0};
    for (int i = 0; i < tlen; i++) {
        int v = 0;
        for (int b = 0; b < width; b++) v = (v << 1) | bits[pos++];
        if (mode ? (v <= 0x20 || v >= 0x7F) : (v > 26)) return 0;
        slug[i] = mode ? (char)v : (v == 26 ? '-' : (char)('a' + v));
    }
    out->port = 443; out->tls = 1;
    mv_set_wan_host(slug, out);
    if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", (unsigned)pv);
    return 1;
}

static int mv_parse_target(const char *raw, const char *opt_pin, MvTarget *out) {
    memset(out, 0, sizeof(*out));
    out->port = 21118;
    if (opt_pin && opt_pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", opt_pin);
    if (!raw || !raw[0]) return -1;
    char s[320];
    snprintf(s, sizeof(s), "%s", raw);
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\r' || p[len - 1] == '\n')) p[--len] = '\0';
    if (!len) return -1;

    if (strncasecmp(p, "https://", 8) == 0 || strncasecmp(p, "wss://", 6) == 0 ||
        strncasecmp(p, "http://", 7) == 0  || strncasecmp(p, "ws://", 5) == 0) {
        int tls = (strncasecmp(p, "https://", 8) == 0 || strncasecmp(p, "wss://", 6) == 0);
        char *rest = strstr(p, "://") + 3;
        out->tls = tls; out->port = tls ? 443 : 21118;
        char *hash = strchr(rest, '#');
        if (hash) {
            *hash++ = '\0';
            if (strncasecmp(hash, "pin=", 4) == 0) hash += 4;
            if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash);
        }
        char *q = strchr(rest, '?');
        if (q) {
            *q++ = '\0';
            char *pp = strstr(q, "pin=");
            if (pp && !out->pin[0]) {
                pp += 4; size_t k = 0;
                while (pp[k] && pp[k] != '&' && k + 1 < sizeof(out->pin)) { out->pin[k] = pp[k]; k++; }
                out->pin[k] = '\0';
            }
        }
        char *sl = strchr(rest, '/'); if (sl) *sl = '\0';
        mv_split_host_port(rest, out->host, sizeof(out->host), &out->port);
        return mv_host_is_safe(out->host) ? 0 : -1;
    }
    if (strncasecmp(p, "blooddesk://w/", 14) == 0) {
        char *rest = p + 14;
        char *q = strchr(rest, '?'); if (q) *q = '\0';
        char *sl = strchr(rest, '/'); if (!sl) return -1;
        *sl++ = '\0';
        if (*sl && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", sl);
        out->tls = 1; out->port = 443;
        mv_set_wan_host(rest, out);
        return mv_host_is_safe(out->host) ? 0 : -1;
    }
    if (strncasecmp(p, "bdk@", 4) == 0) {
        char *rest = p + 4, *hash = strchr(rest, '#');
        if (hash) { *hash++ = '\0'; if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash); }
        out->tls = 1; out->port = 443;
        if (strchr(rest, '.')) snprintf(out->host, sizeof(out->host), "%s", rest);
        else snprintf(out->host, sizeof(out->host), "%s.trycloudflare.com", rest);
        return mv_host_is_safe(out->host) ? 0 : -1;
    }
    if (strncasecmp(p, "blooddesk://p/", 14) == 0) {
        p += 14;
        char *q = strchr(p, '?'); if (q) *q = '\0';
    }
    const char *bstart = p;
    if (strncasecmp(bstart, "BDK-", 4) == 0) bstart += 4;
    char clean[140]; int cn = 0;
    for (size_t i = 0; bstart[i] && cn < 132; i++) {
        char ch = bstart[i];
        if (ch != ' ' && ch != '-') clean[cn++] = (ch >= 'a' && ch <= 'z') ? (char)(ch - 32) : ch;
    }
    clean[cn] = '\0';
    if (cn == 12 && !strchr(p, '.') && !strchr(p, ':')) {
        uint64_t v60 = 0; int ok = 1;
        for (int i = 0; i < 12; i++) { int v = mv_b32(clean[i]); if (v < 0) { ok = 0; break; } v60 = (v60 << 5) | (uint64_t)v; }
        if (ok) {
            uint8_t ip0 = (uint8_t)((v60 >> 52) & 0xFFu);
            uint8_t ip1 = (uint8_t)((v60 >> 44) & 0xFFu);
            uint8_t ip2 = (uint8_t)((v60 >> 36) & 0xFFu);
            uint8_t ip3 = (uint8_t)((v60 >> 28) & 0xFFu);
            uint32_t pin = (uint32_t)((v60 >> 8) & 0xFFFFFu);
            uint16_t got_crc = (uint16_t)(v60 & 0xFFu);
            uint8_t chk[7] = { ip0, ip1, ip2, ip3, (uint8_t)((pin >> 16) & 0x0Fu), (uint8_t)((pin >> 8) & 0xFFu), (uint8_t)(pin & 0xFFu) };
            // Verify CRC-8 & PIN range so ordinary 12-char hostnames like "workstation1" resolve via DNS!
            if (pin <= 999999u && (mv_crc16_ccitt(chk, 7) & 0xFFu) == got_crc) {
                snprintf(out->host, sizeof(out->host), "%u.%u.%u.%u", ip0, ip1, ip2, ip3);
                out->port = 21118; out->tls = 0;
                if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", pin);
                return 0;
            }
        }
    }
    if (cn == 20 && !strchr(p, '.') && !strchr(p, ':')) {
        uint8_t vals[20]; int ok = 1;
        for (int i = 0; i < 20; i++) { int v = mv_b32(clean[i]); if (v < 0) { ok = 0; break; } vals[i] = (uint8_t)v; }
        if (ok) {
            uint8_t raw12[12] = {0};
            uint32_t acc = 0; int bits = 0, oi = 0;
            for (int i = 0; i < 20; i++) {
                acc = (acc << 5) | vals[i];
                bits += 5;
                if (bits >= 8 && oi < 12) {
                    bits -= 8;
                    raw12[oi++] = (uint8_t)((acc >> bits) & 0xFFu);
                }
            }
            uint16_t want_crc = (uint16_t)(((uint16_t)raw12[10] << 8) | raw12[11]);
            uint16_t port = (uint16_t)(((uint16_t)raw12[4] << 8) | raw12[5]);
            uint32_t pin = ((uint32_t)raw12[6] << 24) | ((uint32_t)raw12[7] << 16) |
                           ((uint32_t)raw12[8] << 8) | raw12[9];
            if (oi == 12 && mv_crc16_ccitt(raw12, 10) == want_crc) {
                snprintf(out->host, sizeof(out->host), "%u.%u.%u.%u", raw12[0], raw12[1], raw12[2], raw12[3]);
                out->port = port ? port : 21118;
                out->tls = (out->port == 443);
                if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", pin);
                return 0;
            }
        }
    }
    if (!strchr(p, '.') && !strchr(p, ':') && mv_parse_wan_code(clean, cn, out)) return mv_host_is_safe(out->host) ? 0 : -1;
    mv_split_host_port(p, out->host, sizeof(out->host), &out->port);
    if (out->port == 443) out->tls = 1;
    return mv_host_is_safe(out->host) ? 0 : -1;
}

// Apple Security.framework SecureTransport (built-in TLS for wss://)
typedef void *MvSSLContextRef;
static int mv_load_nw_api(void);

#if defined(__BLOCKS__)
// Apple Network.framework TLS 1.3 client (via dlopen + -fblocks) for wss:// / https://.
typedef void (^mv_nw_cfg_blk)(void *);
typedef void (^mv_nw_verify_done)(bool);
typedef void (^mv_nw_verify_blk)(void *, void *, mv_nw_verify_done);
typedef void (^mv_nw_state_blk)(int, void *);
typedef void (^mv_nw_send_blk)(void *);
typedef void (^mv_nw_recv_blk)(dispatch_data_t, void *, bool, void *);

typedef struct {
    int loaded;
    void *(*fEndpoint)(const char *, const char *);
    void *(*fParamsTls)(mv_nw_cfg_blk, mv_nw_cfg_blk);
    void *(*fCopySec)(void *);
    void (*fSetSni)(void *, const char *);
    void (*fSetVerify)(void *, mv_nw_verify_blk, dispatch_queue_t);
    void *(*fCreate)(void *, void *);
    void (*fSetQueue)(void *, dispatch_queue_t);
    void (*fSetState)(void *, mv_nw_state_blk);
    void (*fStart)(void *);
    void (*fSend)(void *, dispatch_data_t, void *, bool, mv_nw_send_blk);
    void (*fRecv)(void *, uint32_t, uint32_t, mv_nw_recv_blk);
    void (*fCancel)(void *);
    void *(*fMakeCtx)(const char *);
    void (*fRelease)(void *);
    void *(*fCopyTrust)(void *);
    bool (*fEvalTrust)(void *, void **);
    void *(*fCopyChain)(void *);
    void *(*fCertData)(void *);
    long (*fArrCount)(void *);
    const void *(*fArrVal)(void *, long);
    const uint8_t *(*fDataPtr)(void *);
    long (*fDataLen)(void *);
    void (*fCFRelease)(const void *);
} MvNwApi;

static MvNwApi g_mvnw;

static int mv_load_nw_api(void) {
    if (g_mvnw.loaded) return g_mvnw.fCreate ? 0 : -1;
    g_mvnw.loaded = 1;
    void *nw = dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY);
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!nw) return -1;
    g_mvnw.fEndpoint = (void *(*)(const char *, const char *))dlsym(nw, "nw_endpoint_create_host");
    g_mvnw.fParamsTls = (void *(*)(mv_nw_cfg_blk, mv_nw_cfg_blk))dlsym(nw, "nw_parameters_create_secure_tcp");
    g_mvnw.fCopySec = (void *(*)(void *))dlsym(nw, "nw_tls_copy_sec_protocol_options");
    g_mvnw.fSetSni = (void (*)(void *, const char *))dlsym(nw, "sec_protocol_options_set_tls_server_name");
    g_mvnw.fSetVerify = (void (*)(void *, mv_nw_verify_blk, dispatch_queue_t))dlsym(nw, "sec_protocol_options_set_verify_block");
    g_mvnw.fCreate = (void *(*)(void *, void *))dlsym(nw, "nw_connection_create");
    g_mvnw.fSetQueue = (void (*)(void *, dispatch_queue_t))dlsym(nw, "nw_connection_set_queue");
    g_mvnw.fSetState = (void (*)(void *, mv_nw_state_blk))dlsym(nw, "nw_connection_set_state_changed_handler");
    g_mvnw.fStart = (void (*)(void *))dlsym(nw, "nw_connection_start");
    g_mvnw.fSend = (void (*)(void *, dispatch_data_t, void *, bool, mv_nw_send_blk))dlsym(nw, "nw_connection_send");
    g_mvnw.fRecv = (void (*)(void *, uint32_t, uint32_t, mv_nw_recv_blk))dlsym(nw, "nw_connection_receive");
    g_mvnw.fCancel = (void (*)(void *))dlsym(nw, "nw_connection_cancel");
    g_mvnw.fMakeCtx = (void *(*)(const char *))dlsym(nw, "nw_content_context_create");
    g_mvnw.fRelease = (void (*)(void *))dlsym(nw, "nw_release");
    if (sec) {
        g_mvnw.fCopyTrust = (void *(*)(void *))dlsym(sec, "sec_trust_copy_ref");
        g_mvnw.fEvalTrust = (bool (*)(void *, void **))dlsym(sec, "SecTrustEvaluateWithError");
        g_mvnw.fCopyChain = (void *(*)(void *))dlsym(sec, "SecTrustCopyCertificateChain");
        g_mvnw.fCertData = (void *(*)(void *))dlsym(sec, "SecCertificateCopyData");
    }
    if (cf) {
        g_mvnw.fArrCount = (long (*)(void *))dlsym(cf, "CFArrayGetCount");
        g_mvnw.fArrVal = (const void *(*)(void *, long))dlsym(cf, "CFArrayGetValueAtIndex");
        g_mvnw.fDataPtr = (const uint8_t *(*)(void *))dlsym(cf, "CFDataGetBytePtr");
        g_mvnw.fDataLen = (long (*)(void *))dlsym(cf, "CFDataGetLength");
        g_mvnw.fCFRelease = (void (*)(const void *))dlsym(cf, "CFRelease");
    }
    return (g_mvnw.fEndpoint && g_mvnw.fParamsTls && g_mvnw.fCopySec && g_mvnw.fSetVerify &&
            g_mvnw.fCreate && g_mvnw.fSetQueue && g_mvnw.fSetState && g_mvnw.fStart &&
            g_mvnw.fSend && g_mvnw.fRecv && g_mvnw.fCancel && g_mvnw.fMakeCtx) ? 0 : -1;
}

typedef struct {
    void *nw_conn;
    void *nw_ctx;
    dispatch_queue_t q;
    dispatch_semaphore_t state_sem;
    int state_ok;
    int closed;
    uint8_t rx_buf[65536];
    size_t rx_pos;
    size_t rx_len;
} MvNwState;
#else
typedef struct { int unused; } MvNwState;
static int mv_load_nw_api(void) { return -1; }
#endif

typedef struct {
    int fd;
    MvNwState *nw;
    pthread_mutex_t tx_mu;
} MvConn;

static int mv_conn_write_all(MvConn *c, const uint8_t *buf, size_t len) {
#if defined(__BLOCKS__)
    if (c->nw) {
        if (c->nw->closed) return -1;
        dispatch_data_t dd = dispatch_data_create(buf, len, c->nw->q, NULL);
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        int *rc_box = (int *)malloc(sizeof(int));
        if (!rc_box) { dispatch_release(dd); dispatch_release(sem); return -1; }
        *rc_box = -1;
        int *ok_p = rc_box;
        dispatch_semaphore_t done = sem;
        g_mvnw.fSend(c->nw->nw_conn, dd, c->nw->nw_ctx, true, ^(void *err) {
            *ok_p = err ? -1 : 0;
            dispatch_semaphore_signal(done);
        });
        dispatch_release(dd);
        long wait_rc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10000000000LL));
        if (wait_rc == 0) {
            int ok = *rc_box;
            free(rc_box);
            dispatch_release(sem);
            return ok;
        }
        // Leave rc_box and sem alive if the async send block is still pending so timeout never UAFs.
        c->nw->closed = 1;
        g_mvnw.fCancel(c->nw->nw_conn);
        return -1;
    }
#endif
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(c->fd, buf + off, len - off, 0);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -1; }
        off += (size_t)n;
    }
    return 0;
}

static int mv_conn_read_exact(MvConn *c, uint8_t *buf, size_t len) {
#if defined(__BLOCKS__)
    if (c->nw) {
        size_t off = 0;
        while (off < len) {
            if (c->nw->closed) return -1;
            if (c->nw->rx_pos < c->nw->rx_len) {
                size_t avail = c->nw->rx_len - c->nw->rx_pos;
                size_t take = (len - off) < avail ? (len - off) : avail;
                memcpy(buf + off, c->nw->rx_buf + c->nw->rx_pos, take);
                c->nw->rx_pos += take;
                off += take;
                continue;
            }
            c->nw->rx_pos = 0;
            c->nw->rx_len = 0;
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            MvNwState *ns = c->nw;
            int *st_box = (int *)malloc(sizeof(int));
            if (!st_box) { dispatch_release(sem); return -1; }
            *st_box = -1;
            dispatch_semaphore_t done = sem;
            g_mvnw.fRecv(ns->nw_conn, 1, (uint32_t)sizeof(ns->rx_buf), ^(dispatch_data_t content, void *ctx, bool is_complete, void *err) {
                (void)ctx;
                if (err || ns->closed) {
                    *st_box = -1;
                } else if (content) {
                    __block size_t copied = 0;
                    dispatch_data_apply(content, ^bool(dispatch_data_t region, size_t offset, const void *buffer, size_t size) {
                        (void)region; (void)offset;
                        size_t rem = sizeof(ns->rx_buf) - copied;
                        size_t cp = size < rem ? size : rem;
                        if (cp > 0) { memcpy(ns->rx_buf + copied, buffer, cp); copied += cp; }
                        return copied < sizeof(ns->rx_buf);
                    });
                    ns->rx_len = copied;
                    *st_box = copied > 0 ? 0 : (is_complete ? -1 : 0);
                } else {
                    *st_box = is_complete ? -1 : 0;
                }
                dispatch_semaphore_signal(done);
            });
            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
            int st = *st_box;
            free(st_box);
            dispatch_release(sem);
            if (st != 0 || ns->closed) return -1;
        }
        return 0;
    }
#endif
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(c->fd, buf + off, len - off, 0);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -1; }
        off += (size_t)n;
    }
    return 0;
}

static int mv_ws_send_frame(MvConn *c, uint8_t opcode, const uint8_t *pl, size_t len) {
    uint8_t hdr[14];
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    size_t hlen = 2;
    if (len < 126) hdr[1] = (uint8_t)(0x80u | len);
    else if (len <= 65535) { hdr[1] = 0x80u | 126u; hdr[2] = (uint8_t)(len >> 8); hdr[3] = (uint8_t)len; hlen = 4; }
    else {
        hdr[1] = 0x80u | 127u;
        memset(hdr + 2, 0, 4);
        mv_put32be(hdr + 6, (uint32_t)len);
        hlen = 10;
    }
    uint8_t mask[4];
    mv_rand_bytes(mask, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;
    uint8_t sbuf[256];
    uint8_t *frame = (hlen + len <= sizeof(sbuf)) ? sbuf : (uint8_t *)malloc(hlen + len);
    if (!frame) return -1;
    memcpy(frame, hdr, hlen);
    for (size_t i = 0; i < len; i++) frame[hlen + i] = pl[i] ^ mask[i & 3];
    pthread_mutex_lock(&c->tx_mu);
    int rc = mv_conn_write_all(c, frame, hlen + len);
    pthread_mutex_unlock(&c->tx_mu);
    if (frame != sbuf) free(frame);
    return rc;
}

static int mv_is_ip_literal(const char *h) {
    struct in_addr a4; struct in6_addr a6;
    return inet_pton(AF_INET, h, &a4) == 1 || inet_pton(AF_INET6, h, &a6) == 1;
}

static int mv_is_private_or_loopback_ipv4(const char *host) {
    if (!host || !host[0]) return 0;
    char clean[196];
    const char *s = host;
    size_t len = strlen(s);
    if (s[0] == '[' && len >= 2 && s[len - 1] == ']') {
        s++;
        len -= 2;
    }
    if (len == 0 || len >= sizeof(clean)) return 0;
    memcpy(clean, s, len);
    clean[len] = '\0';
    if (strchr(clean, ':')) {
        char *pct = strchr(clean, '%');
        if (pct) *pct = '\0';
    }
    struct in_addr v4;
    if (inet_pton(AF_INET, clean, &v4) == 1) {
        const uint8_t *x = (const uint8_t *)&v4;
        unsigned a = x[0], b = x[1];
        return (a == 127)
            || (a == 10)
            || (a == 192 && b == 168)
            || (a == 172 && b >= 16 && b <= 31)
            || (a == 100 && b >= 64 && b <= 127)
            || (a == 169 && b == 254);
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, clean, &v6) == 1) {
        const uint8_t *bytes = v6.s6_addr;
        if (IN6_IS_ADDR_LOOPBACK(&v6)) return 1;
        if ((bytes[0] & 0xFEu) == 0xFCu) return 1; // fc00::/7
        if (bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0x80u) return 1; // fe80::/10
        if (IN6_IS_ADDR_V4MAPPED(&v6)) {
            unsigned a = bytes[12], b = bytes[13];
            return (a == 127)
                || (a == 10)
                || (a == 192 && b == 168)
                || (a == 172 && b >= 16 && b <= 31)
                || (a == 100 && b >= 64 && b <= 127)
                || (a == 169 && b == 254);
        }
    }
    return 0;
}

static int mv_tofu_known_hosts_path(char *out, size_t cap) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[512];
    if (xdg && xdg[0] == '/') {
        int n = snprintf(dir, sizeof(dir), "%s/blooddesk", xdg);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return -1;
    } else if (home && home[0]) {
        int n = snprintf(dir, sizeof(dir), "%s/.config", home);
        if (n > 0 && (size_t)n < sizeof(dir)) mkdir(dir, 0700);
        n = snprintf(dir, sizeof(dir), "%s/.config/blooddesk", home);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return -1;
    } else {
        return -1;
    }
    mkdir(dir, 0700);
    int n = snprintf(out, cap, "%s/known_hosts", dir);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static void mv_canon_tofu_host(const char *host, char out[196]) {
    out[0] = '\0';
    if (!host || !host[0]) return;
    const char *s = host;
    size_t len = strlen(s);
    if (s[0] == '[' && len >= 2 && s[len - 1] == ']') { s++; len -= 2; }
    if (len == 0 || len >= 196) return;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    out[len] = '\0';
    if (strchr(out, ':')) {
        char *pct = strchr(out, '%');
        if (pct) *pct = '\0';
        struct in6_addr a6;
        if (inet_pton(AF_INET6, out, &a6) == 1) {
            char norm[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, &a6, norm, sizeof(norm))) {
                snprintf(out, 196, "%s", norm);
            }
        }
    }
}

static int mv_tofu_check_der(const uint8_t *der, size_t dlen, const char *host, uint16_t port) {
    if (!der || dlen == 0) return 0;
    uint8_t dig[32];
    mv_sha256(der, dlen, dig);
    char fp[65];
    for (int i = 0; i < 32; i++) snprintf(fp + i * 2, 3, "%02x", dig[i]);

    char chost[196], key[220];
    mv_canon_tofu_host(host, chost);
    snprintf(key, sizeof(key), "%s:%u", chost[0] ? chost : host, (unsigned)port);
    size_t klen = strlen(key);
    char path[560];
    if (mv_tofu_known_hosts_path(path, sizeof(path)) != 0) return 0;
    int rfd = open(path, O_RDONLY | O_NOFOLLOW);
    if (rfd >= 0) {
        struct stat st;
        if (fstat(rfd, &st) != 0 || !S_ISREG(st.st_mode)) { close(rfd); return 0; }
        FILE *f = fdopen(rfd, "rb");
        if (!f) { close(rfd); return 0; }
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, key, klen) == 0 && line[klen] == ' ') {
                const char *saved = line + klen + 1;
                if (strlen(saved) >= 64) {
                    int match = (strncasecmp(saved, fp, 64) == 0);
                    fclose(f);
                    if (match) return 1;
                    fprintf(stderr,
                        "[blooddesk] ERROR: TLS pin mismatch for %s (saved %.16s... != got %.16s...).\n"
                        "[blooddesk] If you regenerated the host certificate, remove its line from %s.\n",
                        key, saved, fp, path);
                    return 0;
                }
            }
        }
        fclose(f);
    } else if (errno != ENOENT) {
        fprintf(stderr, "[blooddesk] TLS error: cannot open %s (%s)\n", path, strerror(errno));
        return 0;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "[blooddesk] TLS error: cannot write %s (%s)\n", path, strerror(errno));
        return 0;
    }
    int pinned = 0;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        fchmod(fd, 0600);
        char rec[320];
        int rn = snprintf(rec, sizeof(rec), "%s %s\n", key, fp);
        if (rn > 0 && (size_t)rn < sizeof(rec)) {
            ssize_t w = write(fd, rec, (size_t)rn);
            if (w == (ssize_t)rn) pinned = 1;
        }
    }
    close(fd);
    if (!pinned) {
        fprintf(stderr, "[blooddesk] TLS error: failed to write TOFU pin to %s\n", path);
        return 0;
    }
    fprintf(stderr, "[blooddesk] TOFU pinned %s -> sha256:%.16s... (%s)\n", key, fp, path);
    return 1;
}

#if defined(__BLOCKS__)
static int mv_nw_connect(MvConn *c, const MvTarget *t) {
    if (mv_load_nw_api() != 0) return -1;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)t->port);
    void *ep = g_mvnw.fEndpoint(t->host, port_s);
    if (!ep) return -2;
    MvNwState *ns = (MvNwState *)calloc(1, sizeof(MvNwState));
    if (!ns) { if (g_mvnw.fRelease) g_mvnw.fRelease(ep); return -3; }
    ns->q = dispatch_queue_create("com.blooddesk.nw", NULL);
    ns->state_sem = dispatch_semaphore_create(0);
    ns->nw_ctx = g_mvnw.fMakeCtx("bdk");
    const char *sni = mv_is_ip_literal(t->host) ? NULL : t->host;
    char sni_copy[192] = {0};
    if (sni) snprintf(sni_copy, sizeof(sni_copy), "%s", sni);
    const char *sni_ptr = sni_copy[0] ? sni_copy : NULL;
    dispatch_queue_t vq = ns->q;
    int allow_self_signed = mv_is_private_or_loopback_ipv4(t->host);
    struct { char s[192]; } host_box = {{0}};
    snprintf(host_box.s, sizeof(host_box.s), "%s", t->host);
    uint16_t port_copy = t->port;
    void *params = g_mvnw.fParamsTls(^(void *tls_opts) {
        void *sec = g_mvnw.fCopySec(tls_opts);
        if (!sec) return;
        if (sni_ptr && g_mvnw.fSetSni) g_mvnw.fSetSni(sec, sni_ptr);
        // TOFU-pin self-signed LAN/Tailscale TLS 1.3 certs; strictly verify public domains via SecTrustEvaluateWithError.
        g_mvnw.fSetVerify(sec, ^(void *meta, void *trust, mv_nw_verify_done complete) {
            (void)meta;
            if (!trust || !g_mvnw.fCopyTrust) { complete(false); return; }
            void *ref = g_mvnw.fCopyTrust(trust);
            if (!ref) { complete(false); return; }
            if (allow_self_signed) {
                bool ok = false;
                if (g_mvnw.fCopyChain && g_mvnw.fCertData && g_mvnw.fArrCount && g_mvnw.fArrVal &&
                    g_mvnw.fDataPtr && g_mvnw.fDataLen && g_mvnw.fCFRelease) {
                    void *chain = g_mvnw.fCopyChain(ref);
                    if (chain && g_mvnw.fArrCount(chain) > 0) {
                        void *leaf = (void *)(uintptr_t)g_mvnw.fArrVal(chain, 0);
                        void *der_obj = leaf ? g_mvnw.fCertData(leaf) : NULL;
                        if (der_obj) {
                            const uint8_t *dp = g_mvnw.fDataPtr(der_obj);
                            long dl = g_mvnw.fDataLen(der_obj);
                            if (dp && dl > 0) {
                                ok = (mv_tofu_check_der(dp, (size_t)dl, host_box.s, port_copy) != 0);
                            }
                            g_mvnw.fCFRelease(der_obj);
                        }
                    }
                    if (chain) g_mvnw.fCFRelease(chain);
                }
                if (g_mvnw.fCFRelease) g_mvnw.fCFRelease(ref);
                complete(ok);
                return;
            }
            if (!g_mvnw.fEvalTrust) {
                if (g_mvnw.fCFRelease) g_mvnw.fCFRelease(ref);
                complete(false);
                return;
            }
            void *cf_err = NULL;
            bool ok = g_mvnw.fEvalTrust(ref, &cf_err);
            if (cf_err && g_mvnw.fCFRelease) g_mvnw.fCFRelease(cf_err);
            if (g_mvnw.fCFRelease) g_mvnw.fCFRelease(ref);
            complete(ok);
        }, vq);
        if (g_mvnw.fRelease) g_mvnw.fRelease(sec);
    }, ^(void *tcp_opts) { (void)tcp_opts; });
    if (!params) {
        if (g_mvnw.fRelease) g_mvnw.fRelease(ep);
        dispatch_release(ns->state_sem);
        dispatch_release(ns->q);
        free(ns);
        return -4;
    }
    ns->nw_conn = g_mvnw.fCreate(ep, params);
    if (g_mvnw.fRelease) { g_mvnw.fRelease(ep); g_mvnw.fRelease(params); }
    if (!ns->nw_conn) {
        dispatch_release(ns->state_sem);
        dispatch_release(ns->q);
        free(ns);
        return -5;
    }
    g_mvnw.fSetQueue(ns->nw_conn, ns->q);
    g_mvnw.fSetState(ns->nw_conn, ^(int state, void *err) {
        (void)err;
        if (state == 3 /* ready */) {
            ns->state_ok = 1;
            dispatch_semaphore_signal(ns->state_sem);
        } else if (state == 4 /* failed */ || state == 5 /* cancelled */) {
            ns->closed = 1;
            if (!ns->state_ok) dispatch_semaphore_signal(ns->state_sem);
        }
    });
    g_mvnw.fStart(ns->nw_conn);
    long wr = dispatch_semaphore_wait(ns->state_sem, dispatch_time(DISPATCH_TIME_NOW, 10000000000LL));
    if (wr != 0 || !ns->state_ok) {
        ns->closed = 1;
        g_mvnw.fCancel(ns->nw_conn);
        return -6;
    }
    c->nw = ns;
    return 0;
}

#else
static int mv_nw_connect(MvConn *c, const MvTarget *t) { (void)c; (void)t; return -1; }
#endif

static int mv_ws_connect(MvConn *c, const MvTarget *t) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    pthread_mutex_init(&c->tx_mu, NULL);
    if (!mv_host_is_safe(t->host)) return -1;

    if (t->tls) {
        // Fail closed when Network.framework TLS 1.3 is unavailable (never fall back to unverified SecureTransport).
        if (mv_load_nw_api() != 0) return -3;
        if (mv_nw_connect(c, t) != 0) return -2;
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        char port_s[16];
        snprintf(port_s, sizeof(port_s), "%u", (unsigned)t->port);
        if (getaddrinfo(t->host, port_s, &hints, &res) != 0 || !res) return -1;
        int fd = -1;
        for (struct addrinfo *it = res; it; it = it->ai_next) {
            fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
            if (fd < 0) continue;
            int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
            // Non-blocking connect with 10 s timeout so unreachable hosts never hang.
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            int cr = connect(fd, it->ai_addr, it->ai_addrlen);
            if (cr != 0 && errno == EINPROGRESS) {
                struct pollfd pfd; pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
                if (poll(&pfd, 1, 10000) > 0) {
                    int so_err = 0; socklen_t slen = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) cr = 0;
                }
            }
            if (cr == 0) {
                if (fl >= 0) fcntl(fd, F_SETFL, fl);
                break;
            }
            close(fd); fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) return -2;
        struct timeval tv = { 10, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        c->fd = fd;
    }

    uint8_t ws_nonce[16];
    char ws_key[32];
    mv_rand_bytes(ws_nonce, sizeof(ws_nonce));
    mv_b64_encode(ws_nonce, sizeof(ws_nonce), ws_key);
    char req[512];
    int v6 = strchr(t->host, ':') != NULL; // an IPv6 address goes back into brackets in the Host header
    int rlen = snprintf(req, sizeof(req),
        "GET /ws HTTP/1.1\r\nHost: %s%s%s:%u\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
        v6 ? "[" : "", t->host, v6 ? "]" : "", (unsigned)t->port, ws_key);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) return -6;
    if (mv_conn_write_all(c, (const uint8_t *)req, (size_t)rlen) != 0) return -6;

    char resp[1024];
    size_t got = 0;
    while (got + 1 < sizeof(resp)) {
        uint8_t ch = 0;
        if (mv_conn_read_exact(c, &ch, 1) != 0) return -7;
        resp[got++] = (char)ch;
        resp[got] = '\0';
        if (got >= 4 && memcmp(resp + got - 4, "\r\n\r\n", 4) == 0) break;
    }
    if (!mv_ws_accept_ok(resp, ws_key)) return -8;
    if (c->fd >= 0) {
        struct timeval ztv = { 0, 0 };
        setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &ztv, sizeof(ztv));
    }
    return 0;
}

static void mv_conn_close(MvConn *c) {
#if defined(__BLOCKS__)
    if (c->nw) {
        c->nw->closed = 1;
        g_mvnw.fCancel(c->nw->nw_conn);
        // Intentionally leak tiny MvNwState wrapper until process exit so in-flight GCD blocks never UAF.
        c->nw = NULL;
    }
#endif
    if (c->fd >= 0) { shutdown(c->fd, SHUT_RDWR); close(c->fd); c->fd = -1; }
}

// ============================================================================
// 3. APPLE SILICON VIDEOTOOLBOX HARDWARE H.264 DECODER (BGRA OUTPUT)
// ============================================================================

typedef const void *MvCFTypeRef;
typedef const void *MvCFAllocatorRef;
typedef void *MvCFMutableDictionaryRef;
typedef const void *MvCFDictionaryRef;
typedef const void *MvCFNumberRef;
typedef void *MvVTDecompressionSessionRef;
typedef void *MvCMVideoFormatDescriptionRef;
typedef void *MvCMBlockBufferRef;
typedef void *MvCMSampleBufferRef;
typedef void *MvCVImageBufferRef;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } MvCMTime;
typedef struct { MvCMTime duration; MvCMTime pts; MvCMTime dts; } MvCMSampleTimingInfo;
typedef void (*MvVTOutputCallback)(void *, void *, int32_t, uint32_t, MvCVImageBufferRef, MvCMTime, MvCMTime);
typedef struct { MvVTOutputCallback cb; void *refcon; } MvVTOutputCallbackRecord;

typedef int32_t (*pCMVideoFmtH264)(MvCFAllocatorRef, size_t, const uint8_t * const *, const size_t *, int, MvCMVideoFormatDescriptionRef *);
typedef int32_t (*pVTDecompCreate)(MvCFAllocatorRef, MvCMVideoFormatDescriptionRef, MvCFDictionaryRef, MvCFDictionaryRef, const MvVTOutputCallbackRecord *, MvVTDecompressionSessionRef *);
typedef int32_t (*pVTDecompDecode)(MvVTDecompressionSessionRef, MvCMSampleBufferRef, uint32_t, void *, uint32_t *);
typedef void (*pVTDecompInval)(MvVTDecompressionSessionRef);
typedef int32_t (*pCMBlockCreate)(MvCFAllocatorRef, void *, size_t, MvCFAllocatorRef, const void *, size_t, size_t, uint32_t, MvCMBlockBufferRef *);
typedef int32_t (*pCMSampleCreate)(MvCFAllocatorRef, MvCMBlockBufferRef, MvCMVideoFormatDescriptionRef, long, long, const MvCMSampleTimingInfo *, long, const size_t *, MvCMSampleBufferRef *);
typedef int32_t (*pCVLock)(MvCVImageBufferRef, uint64_t);
typedef int32_t (*pCVUnlock)(MvCVImageBufferRef, uint64_t);
typedef void *(*pCVBase)(MvCVImageBufferRef);
typedef size_t (*pCVDim)(MvCVImageBufferRef);
typedef MvCFMutableDictionaryRef (*pCFDictCreate)(MvCFAllocatorRef, long, const void *, const void *);
typedef void (*pCFDictSet)(MvCFMutableDictionaryRef, const void *, const void *);
typedef MvCFNumberRef (*pCFNumCreate)(MvCFAllocatorRef, long, const void *);
typedef void (*pCFRel)(MvCFTypeRef);

typedef struct {
    int loaded;
    pCMVideoFmtH264 fFmtH264;
    pVTDecompCreate fVTCreate;
    pVTDecompDecode fVTDecode;
    pVTDecompInval fVTInval;
    pCMBlockCreate fBlockCreate;
    pCMSampleCreate fSampleCreate;
    pCVLock fCVLock;
    pCVUnlock fCVUnlock;
    pCVBase fCVBase;
    pCVDim fCVWidth, fCVHeight, fCVStride;
    pCFDictCreate fDictCreate;
    pCFDictSet fDictSet;
    pCFNumCreate fNumCreate;
    pCFRel fCFRelease;
    const void *kPixelFmtKey;
    const void *kCFKeyCB;
    const void *kCFValCB;
    MvCFAllocatorRef kCFAllocNull;
} MvVtApi;

static MvVtApi g_vt;

static int mv_load_vt_api(void) {
    if (g_vt.loaded) return g_vt.fVTCreate ? 0 : -1;
    g_vt.loaded = 1;
    void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
    void *cm = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
    void *cv = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!vt || !cm || !cv || !cf) return -1;
    g_vt.fFmtH264 = (pCMVideoFmtH264)dlsym(cm, "CMVideoFormatDescriptionCreateFromH264ParameterSets");
    g_vt.fVTCreate = (pVTDecompCreate)dlsym(vt, "VTDecompressionSessionCreate");
    g_vt.fVTDecode = (pVTDecompDecode)dlsym(vt, "VTDecompressionSessionDecodeFrame");
    g_vt.fVTInval = (pVTDecompInval)dlsym(vt, "VTDecompressionSessionInvalidate");
    g_vt.fBlockCreate = (pCMBlockCreate)dlsym(cm, "CMBlockBufferCreateWithMemoryBlock");
    g_vt.fSampleCreate = (pCMSampleCreate)dlsym(cm, "CMSampleBufferCreateReady");
    g_vt.fCVLock = (pCVLock)dlsym(cv, "CVPixelBufferLockBaseAddress");
    g_vt.fCVUnlock = (pCVUnlock)dlsym(cv, "CVPixelBufferUnlockBaseAddress");
    g_vt.fCVBase = (pCVBase)dlsym(cv, "CVPixelBufferGetBaseAddress");
    g_vt.fCVWidth = (pCVDim)dlsym(cv, "CVPixelBufferGetWidth");
    g_vt.fCVHeight = (pCVDim)dlsym(cv, "CVPixelBufferGetHeight");
    g_vt.fCVStride = (pCVDim)dlsym(cv, "CVPixelBufferGetBytesPerRow");
    g_vt.fDictCreate = (pCFDictCreate)dlsym(cf, "CFDictionaryCreateMutable");
    g_vt.fDictSet = (pCFDictSet)dlsym(cf, "CFDictionarySetValue");
    g_vt.fNumCreate = (pCFNumCreate)dlsym(cf, "CFNumberCreate");
    g_vt.fCFRelease = (pCFRel)dlsym(cf, "CFRelease");
    const void **pk = (const void **)dlsym(cv, "kCVPixelBufferPixelFormatTypeKey");
    g_vt.kPixelFmtKey = pk ? *pk : NULL;
    g_vt.kCFKeyCB = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
    g_vt.kCFValCB = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
    const void **an = (const void **)dlsym(cf, "kCFAllocatorNull");
    g_vt.kCFAllocNull = an ? *an : NULL;
    return (g_vt.fFmtH264 && g_vt.fVTCreate && g_vt.fVTDecode && g_vt.fBlockCreate && g_vt.fSampleCreate && g_vt.fCVLock) ? 0 : -1;
}

typedef struct {
    MvVTDecompressionSessionRef sess;
    MvCMVideoFormatDescriptionRef fmt;
    uint8_t sps[256], pps[256];
    size_t sps_len, pps_len;
    pthread_mutex_t frame_mu;
    uint8_t *bgra[2];
    size_t bgra_cap[2];
    uint8_t *avcc_buf;
    size_t avcc_cap;
    uint32_t w, h;
    uint64_t frame_seq;
} MvVtDec;

static void mv_vt_on_frame(void *refcon, void *src_ref, int32_t status, uint32_t flags,
                           MvCVImageBufferRef pb, MvCMTime pts, MvCMTime dur) {
    (void)src_ref; (void)flags; (void)pts; (void)dur;
    if (status != 0 || !pb || !refcon) return;
    MvVtDec *d = (MvVtDec *)refcon;
    if (g_vt.fCVLock(pb, 1 /* kCVPixelBufferLock_ReadOnly */) != 0) return;
    size_t w = g_vt.fCVWidth(pb), h = g_vt.fCVHeight(pb), stride = g_vt.fCVStride(pb);
    const uint8_t *src = (const uint8_t *)g_vt.fCVBase(pb);
    if (src && w > 0 && h > 0 && w <= 8192 && h <= 4320) {
        size_t need = w * h * 4u;
        // Write into private back buffer (slot 0) without holding frame_mu.
        if (d->bgra_cap[0] < need) {
            uint8_t *nb = (uint8_t *)realloc(d->bgra[0], need);
            if (nb) { d->bgra[0] = nb; d->bgra_cap[0] = need; }
        }
        if (d->bgra[0] && d->bgra_cap[0] >= need) {
            for (size_t y = 0; y < h; y++) {
                memcpy(d->bgra[0] + y * w * 4u, src + y * stride, w * 4u);
            }
            pthread_mutex_lock(&d->frame_mu);
            uint8_t *tmp_p = d->bgra[1]; d->bgra[1] = d->bgra[0]; d->bgra[0] = tmp_p;
            size_t tmp_c = d->bgra_cap[1]; d->bgra_cap[1] = d->bgra_cap[0]; d->bgra_cap[0] = tmp_c;
            d->w = (uint32_t)w;
            d->h = (uint32_t)h;
            d->frame_seq++;
            pthread_mutex_unlock(&d->frame_mu);
        }
    }
    g_vt.fCVUnlock(pb, 1);
}

static void mv_vt_close(MvVtDec *d) {
    if (d->sess) { g_vt.fVTInval(d->sess); g_vt.fCFRelease(d->sess); d->sess = NULL; }
    if (d->fmt) { g_vt.fCFRelease(d->fmt); d->fmt = NULL; }
}

static int mv_vt_rebuild(MvVtDec *d) {
    if (!d->sps_len || !d->pps_len || mv_load_vt_api() != 0) return -1;
    mv_vt_close(d);
    const uint8_t *ps[2] = { d->sps, d->pps };
    size_t ps_len[2] = { d->sps_len, d->pps_len };
    if (g_vt.fFmtH264(NULL, 2, ps, ps_len, 4, &d->fmt) != 0 || !d->fmt) return -2;

    MvCFMutableDictionaryRef attrs = g_vt.fDictCreate(NULL, 2, g_vt.kCFKeyCB, g_vt.kCFValCB);
    int32_t bgra_fmt = 0x42475241; // kCVPixelFormatType_32BGRA
    MvCFNumberRef num = g_vt.fNumCreate(NULL, 3 /* kCFNumberSInt32Type */, &bgra_fmt);
    if (attrs && num && g_vt.kPixelFmtKey) g_vt.fDictSet(attrs, g_vt.kPixelFmtKey, num);

    MvVTOutputCallbackRecord cb = { mv_vt_on_frame, d };
    int32_t st = g_vt.fVTCreate(NULL, d->fmt, NULL, attrs, &cb, &d->sess);
    if (num) g_vt.fCFRelease(num);
    if (attrs) g_vt.fCFRelease(attrs);
    return (st == 0 && d->sess) ? 0 : -3;
}

static int mv_vt_decode_annexb(MvVtDec *d, const uint8_t *data, size_t len) {
    if (!data || len < 5 || len > (SIZE_MAX - 64u) / 2u) return -1;
    size_t need_cap = len * 2u + 64u;
    if (d->avcc_cap < need_cap) {
        uint8_t *nb = (uint8_t *)realloc(d->avcc_buf, need_cap);
        if (!nb) return -1;
        d->avcc_buf = nb;
        d->avcc_cap = need_cap;
    }
    uint8_t *avcc = d->avcc_buf;
    size_t avcc_cap = d->avcc_cap;
    size_t avcc_len = 0;
    int ps_changed = 0;

    size_t i = 0;
    while (i + 3 < len) {
        size_t sc = 0;
        if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) sc = 3;
        else if (i + 4 < len && data[i] == 0 && data[i+1] == 0 && data[i+2] == 0 && data[i+3] == 1) sc = 4;
        if (!sc) { i++; continue; }
        size_t nstart = i + sc;
        size_t nend = nstart;
        while (nend + 3 < len) {
            if (data[nend] == 0 && data[nend+1] == 0 && (data[nend+2] == 1 || (nend + 3 < len && data[nend+2] == 0 && data[nend+3] == 1))) break;
            nend++;
        }
        if (nend + 3 >= len) nend = len;
        size_t nlen = nend - nstart;
        if (nlen > 0) {
            uint8_t ntype = data[nstart] & 0x1Fu;
            if (ntype == 7 && nlen <= sizeof(d->sps)) {
                if (nlen != d->sps_len || memcmp(d->sps, data + nstart, nlen) != 0) {
                    memcpy(d->sps, data + nstart, nlen); d->sps_len = nlen; ps_changed = 1;
                }
            } else if (ntype == 8 && nlen <= sizeof(d->pps)) {
                if (nlen != d->pps_len || memcmp(d->pps, data + nstart, nlen) != 0) {
                    memcpy(d->pps, data + nstart, nlen); d->pps_len = nlen; ps_changed = 1;
                }
            } else if (ntype == 1 || ntype == 5) {
                if (nlen > avcc_cap || 4u > avcc_cap - nlen || avcc_len > avcc_cap - 4u - nlen) {
                    return -4;
                }
                mv_put32be(avcc + avcc_len, (uint32_t)nlen);
                memcpy(avcc + avcc_len + 4, data + nstart, nlen);
                avcc_len += 4 + nlen;
            }
        }
        i = nend;
    }

    if (ps_changed || !d->sess) {
        if (mv_vt_rebuild(d) != 0) return -2;
    }
    if (avcc_len == 0 || !d->sess) return 0;

    MvCMBlockBufferRef bb = NULL;
    MvCMSampleBufferRef sb = NULL;
    int rc = -3;
    if (g_vt.fBlockCreate(NULL, avcc, avcc_len, g_vt.kCFAllocNull, NULL, 0, avcc_len, 0, &bb) == 0 && bb) {
        size_t ssz = avcc_len;
        if (g_vt.fSampleCreate(NULL, bb, d->fmt, 1, 0, NULL, 1, &ssz, &sb) == 0 && sb) {
            uint32_t oflags = 0;
            if (g_vt.fVTDecode(d->sess, sb, 0 /* synchronous low-latency */, NULL, &oflags) == 0) rc = 0;
            g_vt.fCFRelease(sb);
        }
        g_vt.fCFRelease(bb);
    }
    return rc;
}

// ============================================================================
// 4. SHARED VIEWER STATE, NETWORK THREAD & MACOS CLIPBOARD / KEYBOARD HELPERS
// ============================================================================

typedef struct {
    MvTarget tgt;
    MvConn conn;
    MvGcm gcm;
    MvVtDec vt;
    pthread_mutex_t send_mu;
    volatile int running;
    volatile int authed;
    volatile int need_reconnect;
    volatile int jpeg_warned;
    volatile int title_dirty;
    uint64_t last_rx_us;
    uint16_t monitor_info; // Atomic [count, active] from the authenticated host
    uint32_t tx_seq;
    uint32_t remote_w, remote_h;
    uint8_t *rx_buf;
    size_t rx_cap;
    uint8_t *dec_buf;
    size_t dec_cap;
    char status_msg[128];
} MvApp;

static const char *const MV_JPEG_MSG = "This host sends JPEG instead of H.264 (install ffmpeg on Linux or use the web viewer)";

static int mv_send_bdk(MvApp *a, uint8_t kind, uint8_t flags, const uint8_t *pl, size_t len) {
    uint8_t raw_sbuf[256];
    uint8_t *raw = (16 + len <= sizeof(raw_sbuf)) ? raw_sbuf : (uint8_t *)malloc(16 + len);
    if (!raw) return -1;
    pthread_mutex_lock(&a->send_mu);
    memcpy(raw, "BDK1", 4);
    raw[4] = kind; raw[5] = flags; raw[6] = 0; raw[7] = 0;
    mv_put32(raw + 8, ++a->tx_seq);
    mv_put32(raw + 12, (uint32_t)len);
    if (len > 0) memcpy(raw + 16, pl, len);

    int rc;
    if (a->gcm.active) {
        size_t enc_need = 16 + 16 + len + 16;
        uint8_t enc_sbuf[256];
        uint8_t *enc = (enc_need <= sizeof(enc_sbuf)) ? enc_sbuf : (uint8_t *)malloc(enc_need);
        if (!enc) {
            pthread_mutex_unlock(&a->send_mu);
            if (raw != raw_sbuf) free(raw);
            return -1;
        }
        uint64_t sq = 0;
        int elen = mv_gcm_seal(&a->gcm, raw, 16 + len, enc + 16, &sq);
        if (raw != raw_sbuf) free(raw);
        if (elen < 0) {
            pthread_mutex_unlock(&a->send_mu);
            if (enc != enc_sbuf) free(enc);
            return -1;
        }
        memcpy(enc, "BDK1", 4);
        enc[4] = MV_KIND_ENCRYPTED; enc[5] = 1; enc[6] = 0; enc[7] = 0;
        mv_put32(enc + 8, (uint32_t)sq);
        mv_put32(enc + 12, (uint32_t)elen);
        rc = mv_ws_send_frame(&a->conn, 0x2, enc, 16 + (size_t)elen);
        if (enc != enc_sbuf) free(enc);
    } else {
        rc = mv_ws_send_frame(&a->conn, 0x2, raw, 16 + len);
        if (raw != raw_sbuf) free(raw);
    }
    pthread_mutex_unlock(&a->send_mu);
    return rc;
}

static void mv_monitor_info(MvApp *a, const uint8_t *body, size_t len) {
    // DeskPlatform.monitor_count() is bounded to 1..16.
    uint16_t info = 0;
    if (a->authed && a->gcm.active && len == 2 && body[0] <= 16 && body[1] < body[0])
        info = (uint16_t)((body[0] << 8) | body[1]);
    __atomic_store_n(&a->monitor_info, info, __ATOMIC_RELEASE);
}

static void mv_switch_monitor(MvApp *a, uint16_t shown, int64_t idx) {
    // Recheck after AppKit finishes tracking the click. Only MonitorInfo changes the selection.
    if (!a->running || !a->authed || !a->gcm.active || __atomic_load_n(&a->jpeg_warned, __ATOMIC_RELAXED) ||
        shown != __atomic_load_n(&a->monitor_info, __ATOMIC_ACQUIRE) ||
        idx < 0 || idx >= (shown >> 8) || idx == (shown & 255)) return;
    uint64_t rx = __atomic_load_n(&a->last_rx_us, __ATOMIC_RELAXED);
    if (mv_now_us() - rx >= 5000000ULL) return;
    uint8_t target = (uint8_t)idx;
    mv_send_bdk(a, MV_KIND_SWITCH_MONITOR, 0, &target, 1);
}

// Direct NSPasteboard UTF-8 clipboard (zero subprocess forks, skips password-manager concealed items, adapted from MIT vein).
static int mv_pb_load(void **out_pb, void **out_nsstr, void *(**out_sel)(const char *), void **out_send, void *(**out_pp)(void), void (**out_pop)(void *)) {
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    if (!lo || !ak) return 0;
    void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
    void *(*fSel)(const char *) = (void *(*)(const char *))dlsym(lo, "sel_registerName");
    void *fSend = dlsym(lo, "objc_msgSend");
    if (!fCls || !fSel || !fSend) return 0;
    void *pbCls = fCls("NSPasteboard");
    void *nsCls = fCls("NSString");
    if (!pbCls || !nsCls) return 0;
    void *pb = ((void *(*)(void *, void *))fSend)(pbCls, fSel("generalPasteboard"));
    if (!pb) return 0;
    *out_pb = pb; *out_nsstr = nsCls; *out_sel = fSel; *out_send = fSend;
    *out_pp = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
    *out_pop = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
    return 1;
}

static pthread_mutex_t g_mv_pb_mu = PTHREAD_MUTEX_INITIALIZER;

// Same limit as the host (CLIPBOARD_MAX_BYTES). Longer text is cut before a UTF-8 character, never inside it.
#define MV_CLIP_TEXT_MAX (1024u * 1024u)
static size_t mv_clip_text_len(const uint8_t *s, size_t n) {
    if (n <= MV_CLIP_TEXT_MAX) return n;
    n = MV_CLIP_TEXT_MAX;
    while (n > 0 && (s[n] & 0xC0u) == 0x80u) n--;
    return n;
}

static void mv_pbcopy(const uint8_t *data, size_t len) {
    if (!data || len == 0 || len > MV_CLIP_TEXT_MAX) return;
    pthread_mutex_lock(&g_mv_pb_mu);
    void *pb = NULL, *nsCls = NULL, *fSend = NULL;
    void *(*fSel)(const char *) = NULL;
    void *(*fPP)(void) = NULL;
    void (*fPop)(void *) = NULL;
    if (!mv_pb_load(&pb, &nsCls, &fSel, &fSend, &fPP, &fPop)) {
        pthread_mutex_unlock(&g_mv_pb_mu);
        return;
    }
    void *pool = fPP ? fPP() : NULL;
    void *ptype = ((void *(*)(void *, void *, const char *))fSend)(nsCls, fSel("stringWithUTF8String:"), "public.utf8-plain-text");
    void *ns = ((void *(*)(void *, void *))fSend)(nsCls, fSel("alloc"));
    ns = ns ? ((void *(*)(void *, void *, const void *, unsigned long, unsigned long))fSend)(ns, fSel("initWithBytes:length:encoding:"), data, (unsigned long)len, 4UL) : NULL;
    if (ptype && ns) {
        ((long (*)(void *, void *))fSend)(pb, fSel("clearContents"));
        ((uint8_t (*)(void *, void *, void *, void *))fSend)(pb, fSel("setString:forType:"), ns, ptype);
    }
    if (ns) ((void (*)(void *, void *))fSend)(ns, fSel("release"));
    if (pool && fPop) fPop(pool);
    pthread_mutex_unlock(&g_mv_pb_mu);
}

static void mv_pbcopy_png(const uint8_t *data, size_t len) {
    static const uint8_t PNG_MAGIC[8] = { 0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au };
    if (!data || len < 8 || len > 16u * 1024u * 1024u || memcmp(data, PNG_MAGIC, 8) != 0) return;
    pthread_mutex_lock(&g_mv_pb_mu);
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *pb = NULL, *nsCls = NULL, *fSend = NULL;
    void *(*fSel)(const char *) = NULL;
    void *(*fPP)(void) = NULL;
    void (*fPop)(void *) = NULL;
    if (!lo || !mv_pb_load(&pb, &nsCls, &fSel, &fSend, &fPP, &fPop)) {
        pthread_mutex_unlock(&g_mv_pb_mu);
        return;
    }
    void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
    void *ndCls = fCls ? fCls("NSData") : NULL;
    if (!ndCls) {
        pthread_mutex_unlock(&g_mv_pb_mu);
        return;
    }
    void *pool = fPP ? fPP() : NULL;
    void *ptype = ((void *(*)(void *, void *, const char *))fSend)(nsCls, fSel("stringWithUTF8String:"), "public.png");
    void *nd = ((void *(*)(void *, void *, const void *, unsigned long))fSend)(ndCls, fSel("dataWithBytes:length:"), data, (unsigned long)len);
    if (ptype && nd) {
        ((long (*)(void *, void *))fSend)(pb, fSel("clearContents"));
        ((uint8_t (*)(void *, void *, void *, void *))fSend)(pb, fSel("setData:forType:"), nd, ptype);
    }
    if (pool && fPop) fPop(pool);
    pthread_mutex_unlock(&g_mv_pb_mu);
}

#define MV_CLIP_IMAGE_MAX (4u * 1024u * 1024u) // MAX_CLIPBOARD_IMAGE_BYTES on the host

// PNG data of the image on the pasteboard (TIFF, which some Mac apps copy, is converted). Autoreleased, or NULL.
static void *mv_pb_png(void *pb, void *nsCls, void *(*fSel)(const char *), void *fSend) {
    void *(*str)(void *, void *, const char *) = (void *(*)(void *, void *, const char *))fSend;
    void *(*msg1)(void *, void *, void *) = (void *(*)(void *, void *, void *))fSend;
    void *png = msg1(pb, fSel("dataForType:"), str(nsCls, fSel("stringWithUTF8String:"), "public.png"));
    if (png) return png;
    void *tiff = msg1(pb, fSel("dataForType:"), str(nsCls, fSel("stringWithUTF8String:"), "public.tiff"));
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *(*fCls)(const char *) = lo ? (void *(*)(const char *))dlsym(lo, "objc_getClass") : NULL;
    if (!tiff || !fCls) return NULL;
    void *rep = msg1(fCls("NSBitmapImageRep"), fSel("imageRepWithData:"), tiff);
    void *props = ((void *(*)(void *, void *))fSend)(fCls("NSDictionary"), fSel("dictionary"));
    return rep ? ((void *(*)(void *, void *, unsigned long, void *))fSend)(rep, fSel("representationUsingType:properties:"), 4UL /* PNG */, props) : NULL;
}

// Returns 0 when the copied image is too large to send: pasting would insert older content on the host.
static int mv_sync_pbpaste_to_host(MvApp *a) {
    int can_paste = 1;
    uint8_t kind = MV_KIND_CLIPBOARD;
    uint8_t *copy = NULL;
    size_t copy_len = 0;
    pthread_mutex_lock(&g_mv_pb_mu);
    void *pb = NULL, *nsCls = NULL, *fSend = NULL;
    void *(*fSel)(const char *) = NULL;
    void *(*fPP)(void) = NULL;
    void (*fPop)(void *) = NULL;
    if (!mv_pb_load(&pb, &nsCls, &fSel, &fSend, &fPP, &fPop)) {
        pthread_mutex_unlock(&g_mv_pb_mu);
        return 1;
    }
    void *pool = fPP ? fPP() : NULL;
    void *types = ((void *(*)(void *, void *))fSend)(pb, fSel("types"));
    int concealed = 0;
    if (types) {
        unsigned long cnt = ((unsigned long (*)(void *, void *))fSend)(types, fSel("count"));
        for (unsigned long i = 0; i < cnt; i++) {
            void *t = ((void *(*)(void *, void *, unsigned long))fSend)(types, fSel("objectAtIndex:"), i);
            const char *u = t ? ((const char *(*)(void *, void *))fSend)(t, fSel("UTF8String")) : NULL;
            if (u && (strcmp(u, "org.nspasteboard.ConcealedType") == 0 || strcmp(u, "org.nspasteboard.TransientType") == 0)) { concealed = 1; break; }
        }
    }
    if (!concealed) {
        void *ptype = ((void *(*)(void *, void *, const char *))fSend)(nsCls, fSel("stringWithUTF8String:"), "public.utf8-plain-text");
        void *ns = ptype ? ((void *(*)(void *, void *, void *))fSend)(pb, fSel("stringForType:"), ptype) : NULL;
        const char *u = ns ? ((const char *(*)(void *, void *))fSend)(ns, fSel("UTF8String")) : NULL;
        if (u && u[0]) {
            size_t n = strlen(u);
            if (n > 0) {
                n = mv_clip_text_len((const uint8_t *)u, n);
                copy = (uint8_t *)malloc(n);
                if (copy) {
                    memcpy(copy, u, n);
                    copy_len = n;
                }
            }
        } else {
            void *png = mv_pb_png(pb, nsCls, fSel, fSend);
            unsigned long n = png ? ((unsigned long (*)(void *, void *))fSend)(png, fSel("length")) : 0;
            if (n > MV_CLIP_IMAGE_MAX) {
                fprintf(stderr, "[blooddesk] Copied image is too large to paste (max 4 MB)\n");
                can_paste = 0;
            } else if (n >= 8 && (copy = (uint8_t *)malloc(n)) != NULL) {
                memcpy(copy, ((const void *(*)(void *, void *))fSend)(png, fSel("bytes")), n);
                copy_len = n;
                kind = MV_KIND_CLIPBOARD_IMAGE;
            }
        }
    }
    if (pool && fPop) fPop(pool);
    pthread_mutex_unlock(&g_mv_pb_mu);
    if (copy && copy_len > 0) {
        mv_send_bdk(a, kind, 0, copy, copy_len);
    }
    free(copy);
    return can_paste;
}

static void mv_pbkdf2_hmac_sha256(const uint8_t *pw, size_t pw_len, const char *salt_hex, uint32_t iter, uint8_t out[32]) {
    size_t sh_len = strlen(salt_hex);
    uint8_t sbuf[256];
    size_t s_prefix = 12;
    if (s_prefix + sh_len + 4 > sizeof(sbuf)) sh_len = sizeof(sbuf) - s_prefix - 4;
    memcpy(sbuf, "BDK-PASS-V2:", s_prefix);
    memcpy(sbuf + s_prefix, salt_hex, sh_len);
    sbuf[s_prefix + sh_len + 0] = 0;
    sbuf[s_prefix + sh_len + 1] = 0;
    sbuf[s_prefix + sh_len + 2] = 0;
    sbuf[s_prefix + sh_len + 3] = 1;
    const uint8_t zero = 0;
    const uint8_t *kp = (pw_len > 0) ? pw : &zero;
    size_t kl = (pw_len > 0) ? pw_len : 1;
    uint8_t u[32], t[32];
    mv_hmac_sha256(kp, kl, sbuf, s_prefix + sh_len + 4, u);
    memcpy(t, u, 32);
    for (uint32_t i = 2; i <= iter; i++) {
        uint8_t next[32];
        mv_hmac_sha256(kp, kl, u, 32, next);
        memcpy(u, next, 32);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
}

static int mv_parse_pbkdf2_salt(const char *salt, char salt_hex[128], uint32_t *out_iter) {
    const char *d = strchr(salt, '$');
    if (!d || d == salt) return 0;
    size_t sh_len = (size_t)(d - salt);
    if (sh_len == 0 || sh_len >= 128) return 0;
    const char *it = d + 1;
    if (!it[0]) return 0;
    uint64_t val = 0;
    for (const char *p = it; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        val = val * 10ULL + (uint64_t)(*p - '0');
        if (val > 1000000ULL) return 0;
    }
    if (val < 10000ULL || val > 1000000ULL) return 0;
    memcpy(salt_hex, salt, sh_len);
    salt_hex[sh_len] = '\0';
    *out_iter = (uint32_t)val;
    return 1;
}

static void mv_auth_proof_v4(const uint8_t nonce[32], const uint8_t host_pk[32], const uint8_t cli_pk[32],
                             const uint8_t *sec, size_t slen, uint8_t out[32]) {
    size_t tot = 12 + 1 + 32 + 32 + 32 + slen;
    uint8_t *b = (uint8_t *)malloc(tot);
    if (!b) { memset(out, 0, 32); return; }
    memcpy(b, "BDK-AUTH-V4:", 12);
    b[12] = 0x02;
    memcpy(b + 13, nonce, 32);
    memcpy(b + 45, host_pk, 32);
    memcpy(b + 77, cli_pk, 32);
    if (slen > 0) memcpy(b + 109, sec, slen);
    mv_sha256(b, tot, out);
    free(b);
}

static void mv_derive_keys_v4(const uint8_t shared[32], const uint8_t nonce[32], const uint8_t proof[32],
                              const uint8_t host_pk[32], const uint8_t cli_pk[32],
                              uint8_t c2h[32], uint8_t h2c[32]) {
    uint8_t salt[128], prk[32];
    memcpy(salt, nonce, 32);
    memcpy(salt + 32, proof, 32);
    memcpy(salt + 64, host_pk, 32);
    memcpy(salt + 96, cli_pk, 32);
    mv_hmac_sha256(salt, 128, shared, 32, prk);
    mv_hkdf_expand32(prk, "bdk4-c2h", c2h);
    mv_hkdf_expand32(prk, "bdk4-h2c", h2c);
}

static void *mv_net_thread(void *arg) {
    const char *choice = getenv("BDK_MAC_VIEW_QUALITY");
    const uint8_t quality = choice && strcmp(choice, "smooth") == 0 ? 2 : 1;
    MvApp *a = (MvApp *)arg;
    uint8_t cli_sk[32], cli_pk[32], base9[32] = {9};
    mv_rand_bytes(cli_sk, 32);
    mv_x25519(cli_pk, cli_sk, base9);

    uint8_t pending_c2h[32] = {0}, pending_h2c[32] = {0};
    uint8_t pending_c2h_pw[32] = {0}, pending_h2c_pw[32] = {0};
    int have_keys = 0, have_pw_keys = 0, tried_pw_fallback = 0, pending_init_send = 0;
    int challenged = 0;

    while (a->running) {
        uint8_t hdr2[2];
        if (mv_conn_read_exact(&a->conn, hdr2, 2) != 0) break;
        uint8_t op = hdr2[0] & 0x0Fu;
        int masked = (hdr2[1] & 0x80u) != 0;
        uint64_t plen = hdr2[1] & 0x7Fu;
        if (plen == 126) {
            uint8_t ext[2]; if (mv_conn_read_exact(&a->conn, ext, 2) != 0) break;
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8]; if (mv_conn_read_exact(&a->conn, ext, 8) != 0) break;
            plen = 0; for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
        }
        uint8_t mkey[4] = {0};
        if (masked && mv_conn_read_exact(&a->conn, mkey, 4) != 0) break;
        if (plen > 8u * 1024u * 1024u) break;
        size_t rx_need = plen > 0 ? (size_t)plen : 1u;
        if (a->rx_cap < rx_need) {
            uint8_t *nb = (uint8_t *)realloc(a->rx_buf, rx_need);
            if (!nb) break;
            a->rx_buf = nb;
            a->rx_cap = rx_need;
        }
        uint8_t *buf = a->rx_buf;
        if (plen > 0 && mv_conn_read_exact(&a->conn, buf, (size_t)plen) != 0) break;
        if (masked) for (size_t i = 0; i < plen; i++) buf[i] ^= mkey[i & 3];

        if (op == 0x8) break;
        if (op == 0x9) {
            __atomic_store_n(&a->last_rx_us, mv_now_us(), __ATOMIC_RELAXED);
            mv_ws_send_frame(&a->conn, 0xA, buf, (size_t)plen);
            continue;
        }
        if (op == 0xA) {
            __atomic_store_n(&a->last_rx_us, mv_now_us(), __ATOMIC_RELAXED);
            continue;
        }
        if (op != 0x2 || plen < 16 || memcmp(buf, "BDK1", 4) != 0) continue;

        uint8_t *pkt = buf;
        size_t pkt_len = (size_t)plen;
        if (a->gcm.active && pkt[4] != MV_KIND_ENCRYPTED) {
            snprintf(a->status_msg, sizeof(a->status_msg), "Rejected unencrypted packet after E2EE started");
            break;
        }
        if (pkt[4] == MV_KIND_ENCRYPTED) {
            if (!a->gcm.active) continue;
            uint32_t seq = mv_u32le(pkt + 8);
            uint32_t clen = mv_u32le(pkt + 12);
            if (16u + clen > pkt_len || clen < 16u) continue;
            if (a->dec_cap < clen) {
                uint8_t *nb = (uint8_t *)realloc(a->dec_buf, clen);
                if (!nb) continue;
                a->dec_buf = nb;
                a->dec_cap = clen;
            }
            uint8_t *dec_buf = a->dec_buf;
            int dl = mv_gcm_open(&a->gcm, seq, pkt + 16, clen, dec_buf);
            if (dl < 0 && pending_init_send && have_pw_keys && !tried_pw_fallback) {
                tried_pw_fallback = 1;
                MvGcm tmp_gcm;
                memset(&tmp_gcm, 0, sizeof(tmp_gcm));
                mv_gcm_init(&tmp_gcm, pending_c2h_pw, pending_h2c_pw);
                dl = mv_gcm_open(&tmp_gcm, seq, pkt + 16, clen, dec_buf);
                if (dl >= 16 && memcmp(dec_buf, "BDK1", 4) == 0) {
                    pthread_mutex_lock(&a->send_mu);
                    a->gcm = tmp_gcm;
                    pthread_mutex_unlock(&a->send_mu);
                }
            }
            if (dl >= 16 && memcmp(dec_buf, "BDK1", 4) == 0) {
                pkt = dec_buf; pkt_len = (size_t)dl;
                // Defer SET_QUALITY / KEY_REQ until first host packet confirms PIN vs permanent password key!
                if (pending_init_send) {
                    pending_init_send = 0;
                    a->authed = 1;
                    mv_send_bdk(a, MV_KIND_SET_QUALITY, 0, &quality, 1);
                    mv_send_bdk(a, MV_KIND_KEY_REQ, 0, NULL, 0);
                }
            } else { continue; }
        } else if (pkt[4] != MV_KIND_AUTH_CHALLENGE && pkt[4] != MV_KIND_AUTH_OK && pkt[4] != MV_KIND_AUTH_REJECT) {
            snprintf(a->status_msg, sizeof(a->status_msg), "Rejected unencrypted packet before E2EE");
            break;
        }

        uint8_t kind = pkt[4];
        uint8_t flags = pkt[5];
        uint32_t seq = mv_u32le(pkt + 8);
        uint32_t blen = mv_u32le(pkt + 12);
        if (16u + blen > pkt_len) continue;
        const uint8_t *body = pkt + 16;
        __atomic_store_n(&a->last_rx_us, mv_now_us(), __ATOMIC_RELAXED);

        if (kind == MV_KIND_AUTH_CHALLENGE && blen >= 65) {
            if (a->authed || challenged || a->gcm.active || pending_init_send) {
                snprintf(a->status_msg, sizeof(a->status_msg), "Rejected duplicate auth challenge");
                break;
            }
            challenged = 1;
            const uint8_t *hnonce = body;
            const uint8_t *hpk = body + 32;
            uint8_t slen = body[64];
            uint8_t pin_p[32], pass_p[32];
            memset(pass_p, 0, 32);
            int pw_ok = 0;
            mv_auth_proof_v4(hnonce, hpk, cli_pk, (const uint8_t *)a->tgt.pin, strlen(a->tgt.pin), pin_p);
            if (slen > 0 && 65u + slen <= blen && slen < 128) {
                char salt[128] = {0};
                memcpy(salt, body + 65, slen);
                uint8_t pwh[32];
                if (strchr(salt, '$') != NULL) {
                    char salt_hex[128];
                    uint32_t iter = 0;
                    if (mv_parse_pbkdf2_salt(salt, salt_hex, &iter)) {
                        mv_pbkdf2_hmac_sha256((const uint8_t *)a->tgt.pin, strlen(a->tgt.pin), salt_hex, iter, pwh);
                        pw_ok = 1;
                    }
                } else {
                    size_t pslen = 12 + slen + 1 + strlen(a->tgt.pin);
                    uint8_t *psb = (uint8_t *)malloc(pslen);
                    if (psb) {
                        memcpy(psb, "BDK-PASS-V1:", 12);
                        memcpy(psb + 12, body + 65, slen);
                        psb[12 + slen] = ':';
                        memcpy(psb + 13 + slen, a->tgt.pin, strlen(a->tgt.pin));
                        mv_sha256(psb, pslen, pwh);
                        free(psb);
                        pw_ok = 1;
                    }
                }
                if (pw_ok) {
                    char hex[65]; static const char H[] = "0123456789abcdef";
                    for (int k = 0; k < 32; k++) { hex[k*2] = H[pwh[k] >> 4]; hex[k*2+1] = H[pwh[k] & 15]; }
                    hex[64] = '\0';
                    mv_auth_proof_v4(hnonce, hpk, cli_pk, (const uint8_t *)hex, 64, pass_p);
                }
            }
            uint8_t shared[32];
            mv_x25519(shared, cli_sk, hpk);
            mv_derive_keys_v4(shared, hnonce, pin_p, hpk, cli_pk, pending_c2h, pending_h2c);
            have_keys = 1;
            if (pw_ok) {
                mv_derive_keys_v4(shared, hnonce, pass_p, hpk, cli_pk, pending_c2h_pw, pending_h2c_pw);
                have_pw_keys = 1;
            }

            // Use challenge-response over wss:// or full E2EE v2 over LAN ws://
            uint8_t proof96[96];
            memcpy(proof96, cli_pk, 32);
            memcpy(proof96 + 32, pin_p, 32);
            memcpy(proof96 + 64, pass_p, 32);
            mv_send_bdk(a, MV_KIND_AUTH_PROOF, 2, proof96, 96);
        } else if (kind == MV_KIND_AUTH_OK) {
            if ((flags & 1) == 0 || !have_keys) {
                snprintf(a->status_msg, sizeof(a->status_msg), "Host refused E2EE encryption");
                fprintf(stderr, "[blooddesk] %s\n", a->status_msg);
                a->running = 0;
                break;
            }
            pthread_mutex_lock(&a->send_mu);
            mv_gcm_init(&a->gcm, pending_c2h, pending_h2c);
            pthread_mutex_unlock(&a->send_mu);
            if (have_pw_keys) {
                pending_init_send = 1;
            } else {
                a->authed = 1;
                mv_send_bdk(a, MV_KIND_SET_QUALITY, 0, &quality, 1);
                mv_send_bdk(a, MV_KIND_KEY_REQ, 0, NULL, 0);
            }
        } else if (kind == MV_KIND_AUTH_REJECT) {
            size_t cl = blen < sizeof(a->status_msg) - 1 ? blen : sizeof(a->status_msg) - 1;
            memcpy(a->status_msg, body, cl);
            a->status_msg[cl] = '\0';
            fprintf(stderr, "[blooddesk] Connection rejected: %s\n", a->status_msg[0] ? a->status_msg : "auth failed");
            a->running = 0;
            break;
        } else if (kind == MV_KIND_MONITOR_INFO) {
            mv_monitor_info(a, body, blen);
        } else if (kind == MV_KIND_PONG) {
            // Keepalive reply already refreshed last_rx_us above.
        } else if (kind == MV_KIND_JPEG_FRAME) {
            if (__atomic_exchange_n(&a->jpeg_warned, 1, __ATOMIC_RELAXED) == 0) {
                snprintf(a->status_msg, sizeof(a->status_msg), "%s", MV_JPEG_MSG);
                fprintf(stderr, "[blooddesk] %s\n", MV_JPEG_MSG);
                __atomic_store_n(&a->title_dirty, 1, __ATOMIC_RELEASE);
            }
        } else if (kind == MV_KIND_H264_FRAME && blen >= 10) {
            uint16_t fw = mv_u16le(body);
            uint16_t fh = mv_u16le(body + 2);
            uint32_t nlen = mv_u32le(body + 6);
            if (fw >= 64 && fh >= 64) { a->remote_w = fw; a->remote_h = fh; }
            if (10u + nlen <= blen) {
                mv_vt_decode_annexb(&a->vt, body + 10, nlen);
                uint8_t ack[4]; mv_put32(ack, seq);
                mv_send_bdk(a, MV_KIND_FRAME_ACK, 0, ack, 4);
            }
        } else if (kind == MV_KIND_CLIPBOARD && blen > 0) {
            mv_pbcopy(body, blen);
        } else if (kind == MV_KIND_CLIPBOARD_IMAGE && blen > 0) {
            mv_pbcopy_png(body, blen);
        }
    }
    a->running = 0;
    return NULL;
}

// macOS hardware kVK_* -> Windows Virtual-Key (VK_*) map
static uint16_t mv_mac_keycode_to_vk(uint16_t kc) {
    switch (kc) {
        case 0: return 'A'; case 11: return 'B'; case 8: return 'C'; case 2: return 'D';
        case 14: return 'E'; case 3: return 'F'; case 5: return 'G'; case 4: return 'H';
        case 34: return 'I'; case 38: return 'J'; case 40: return 'K'; case 37: return 'L';
        case 46: return 'M'; case 45: return 'N'; case 31: return 'O'; case 35: return 'P';
        case 12: return 'Q'; case 15: return 'R'; case 1: return 'S'; case 17: return 'T';
        case 32: return 'U'; case 9: return 'V'; case 13: return 'W'; case 7: return 'X';
        case 16: return 'Y'; case 6: return 'Z';
        case 29: return '0'; case 18: return '1'; case 19: return '2'; case 20: return '3';
        case 21: return '4'; case 23: return '5'; case 22: return '6'; case 26: return '7';
        case 28: return '8'; case 25: return '9';
        case 36: return 0x0D; // Return
        case 48: return 0x09; // Tab
        case 49: return 0x20; // Space
        case 51: return 0x08; // Backspace
        case 53: return 0x1B; // Escape
        case 117: return 0x2E; // Forward Delete
        case 115: return 0x24; // Home
        case 119: return 0x23; // End
        case 116: return 0x21; // PageUp
        case 121: return 0x22; // PageDown
        case 123: return 0x25; // Left
        case 124: return 0x27; // Right
        case 125: return 0x28; // Down
        case 126: return 0x26; // Up
        case 122: return 0x70; case 120: return 0x71; case 99: return 0x72; case 118: return 0x73;
        case 96: return 0x74; case 97: return 0x75; case 98: return 0x76; case 100: return 0x77;
        case 101: return 0x78; case 109: return 0x79; case 103: return 0x7A; case 111: return 0x7B;
        case 27: return 0xBD; case 24: return 0xBB; case 33: return 0xDB; case 30: return 0xDD;
        case 42: return 0xDC; case 41: return 0xBA; case 39: return 0xDE; case 43: return 0xBC;
        case 47: return 0xBE; case 44: return 0xBF; case 50: return 0xC0;
        case 10: return 0xE2; // ISO section key (VK_OEM_102)
        case 57: return 0x14; // Caps Lock (VK_CAPITAL)
        case 65: return 0x6E; case 67: return 0x6A; case 69: return 0x6B; case 71: return 0x90;
        case 75: return 0x6F; case 76: return 0x0D; case 78: return 0x6D; case 81: return 0xBB;
        case 82: return 0x60; case 83: return 0x61; case 84: return 0x62; case 85: return 0x63;
        case 86: return 0x64; case 87: return 0x65; case 88: return 0x66; case 89: return 0x67;
        case 91: return 0x68; case 92: return 0x69;
        case 56: case 60: return 0x10; // Shift
        case 59: case 62: return 0x11; // Control
        case 58: return 0x12; // Left Option -> Alt
        case 61: return 0xA5; // Right Option -> AltGr (VK_RMENU)
        case 55: case 54: return 0x5B; // Command
        default: return 0;
    }
}

static void mv_send_key(MvApp *a, uint16_t vk, int down) {
    if (!vk) return;
    uint8_t b[6] = {0};
    mv_put16(b, vk);
    b[4] = (uint8_t)(down ? 1 : 0);
    mv_send_bdk(a, MV_KIND_KEY_EVENT, 0, b, 6);
}

// ============================================================================
// 5. NATIVE COCOA NSWINDOW + COREANIMATION CALAYER DISPLAY (PURE C11 OBJC)
// ============================================================================

typedef void *MvId;
typedef void *MvSel;
typedef struct { double x, y; } MvPoint;
typedef struct { double w, h; } MvSize;
typedef struct { MvPoint origin; MvSize size; } MvRect;

typedef MvId (*pObjcGetClass)(const char *);
typedef MvSel (*pSelRegister)(const char *);
typedef void *(*pPoolPush)(void);
typedef void (*pPoolPop)(void *);

typedef MvId (*fn_msg0)(MvId, MvSel);
typedef MvId (*fn_msg1)(MvId, MvSel, MvId);
typedef MvId (*fn_msg_cstr)(MvId, MvSel, const char *);
typedef void (*fn_msg_v0)(MvId, MvSel);
typedef void (*fn_msg_v1)(MvId, MvSel, MvId);
typedef void (*fn_msg_vi64)(MvId, MvSel, int64_t);
typedef void (*fn_msg_vbool)(MvId, MvSel, uint8_t);
typedef uint8_t (*fn_msg_bool)(MvId, MvSel);
typedef uint16_t (*fn_msg_u16)(MvId, MvSel);
typedef uint64_t (*fn_msg_u64)(MvId, MvSel);
typedef int64_t (*fn_msg_i64)(MvId, MvSel);
typedef double (*fn_msg_f64)(MvId, MvSel);
typedef MvPoint (*fn_msg_pt)(MvId, MvSel);
typedef MvRect (*fn_msg_rect)(MvId, MvSel);
typedef MvId (*fn_msg_win_init)(MvId, MvSel, MvRect, uint64_t, uint64_t, uint8_t);
typedef MvId (*fn_msg_next_ev)(MvId, MvSel, uint64_t, MvId, MvId, uint8_t);
typedef MvId (*fn_msg_date)(MvId, MvSel, double);

// A window-owned titlebar accessory keeps display selection outside the remote picture.
static MvId mv_monitor_picker(MvId win, MvId picker, uint16_t info,
                              pObjcGetClass cls, pSelRegister sel, void *send) {
    int count = info >> 8;
    if (count < 2) {
        if (picker) ((fn_msg_vbool)send)(picker, sel("setHidden:"), 1);
        return picker;
    }
    if (!picker) {
        MvId accessory = ((fn_msg0)send)(((fn_msg0)send)(cls("NSTitlebarAccessoryViewController"), sel("alloc")), sel("init"));
        if (!accessory) return NULL;
        picker = ((fn_msg0)send)(((fn_msg0)send)(cls("NSSegmentedControl"), sel("alloc")), sel("init"));
        if (picker) {
            ((fn_msg_vi64)send)(picker, sel("setControlSize:"), 1 /* Small */);
            ((fn_msg_vbool)send)(picker, sel("setRefusesFirstResponder:"), 1);
            MvId label = ((fn_msg_cstr)send)(cls("NSString"), sel("stringWithUTF8String:"), "Remote display");
            ((fn_msg_v1)send)(picker, sel("setToolTip:"), label);
            ((fn_msg_v1)send)(picker, sel("setAccessibilityLabel:"), label);
            ((fn_msg_vi64)send)(accessory, sel("setLayoutAttribute:"), 2 /* Right */);
            ((fn_msg_v1)send)(accessory, sel("setView:"), picker);
            ((fn_msg_v1)send)(win, sel("addTitlebarAccessoryViewController:"), accessory);
            ((fn_msg_v0)send)(picker, sel("release"));
        }
        ((fn_msg_v0)send)(accessory, sel("release"));
        if (!picker) return NULL;
    }
    if (((fn_msg_i64)send)(picker, sel("segmentCount")) != count) {
        ((fn_msg_vi64)send)(picker, sel("setSegmentCount:"), count);
        for (int i = 0; i < count; ++i) {
            char text[16];
            snprintf(text, sizeof(text), count <= 3 ? "Display %d" : "%d", i + 1);
            MvId label = ((fn_msg_cstr)send)(cls("NSString"), sel("stringWithUTF8String:"), text);
            ((void (*)(MvId, MvSel, MvId, int64_t))send)(picker, sel("setLabel:forSegment:"), label, i);
        }
        ((fn_msg_v0)send)(picker, sel("sizeToFit"));
    }
    ((fn_msg_vi64)send)(picker, sel("setSelectedSegment:"), info & 255);
    ((fn_msg_vbool)send)(picker, sel("setHidden:"), 0);
    return picker;
}

static int mv_monitor_hit(MvId picker, MvId ev, pSelRegister sel, void *send) {
    MvId w = ((fn_msg0)send)(picker, sel("window"));
    if (!w || ((fn_msg0)send)(ev, sel("window")) != w) return 0;
    MvId parent = ((fn_msg0)send)(picker, sel("superview"));
    if (!parent) return 0;
    MvPoint pt = ((fn_msg_pt)send)(ev, sel("locationInWindow"));
    pt = ((MvPoint (*)(MvId, MvSel, MvPoint, MvId))send)(parent, sel("convertPoint:fromView:"), pt, NULL);
    return ((MvId (*)(MvId, MvSel, MvPoint))send)(picker, sel("hitTest:"), pt) != NULL;
}

typedef void *(*pCGDataProviderCreateWithData)(void *, const void *, size_t, void *);
typedef void *(*pCGColorSpaceCreateDeviceRGB)(void);
typedef void *(*pCGImageCreate)(size_t, size_t, size_t, size_t, size_t, void *, uint32_t, void *, const double *, uint8_t, int);
typedef void (*pCGRelease)(void *);

// Maps a window point to the remote screen. Returns 1 when it is on the picture, 0 on the black bars around it.
static int mv_map_pointer(uint32_t rw, uint32_t rh, MvPoint pt, MvRect bounds, uint16_t *px, uint16_t *py) {
    *px = 0; *py = 0;
    double vw = bounds.size.w, vh = bounds.size.h;
    if (vw <= 1.0 || vh <= 1.0) return 0;
    // Aspect-fitted sub-rect matching kCAGravityResizeAspect
    double scale = fmin(vw / (double)rw, vh / (double)rh);
    double dw = (double)rw * scale, dh = (double)rh * scale;
    double ox = (vw - dw) * 0.5, oy = (vh - dh) * 0.5;
    double rx = (pt.x - ox) / dw;
    // Cocoa Y origin is bottom-left; PC screen Y origin is top-left!
    double ry = 1.0 - ((pt.y - oy) / dh);
    int inside = rx >= 0.0 && rx <= 1.0 && ry >= 0.0 && ry <= 1.0;
    if (rx < 0.0) rx = 0.0; else if (rx > 1.0) rx = 1.0;
    if (ry < 0.0) ry = 0.0; else if (ry > 1.0) ry = 1.0;
    *px = (uint16_t)(rx * (double)(rw - 1));
    *py = (uint16_t)(ry * (double)(rh - 1));
    return inside;
}

// Moves the remote pointer; with only_inside, does nothing on the black bars. Returns 1 when on the picture.
static int mv_map_and_send_move(MvApp *a, MvPoint pt, MvRect bounds, int only_inside) {
    uint32_t rw = a->remote_w ? a->remote_w : 1920u;
    uint32_t rh = a->remote_h ? a->remote_h : 1080u;
    uint16_t px, py;
    int inside = mv_map_pointer(rw, rh, pt, bounds, &px, &py);
    if (only_inside && !inside) return 0;
    uint8_t b[8];
    mv_put16(b, px); mv_put16(b + 2, py); mv_put16(b + 4, (uint16_t)rw); mv_put16(b + 6, (uint16_t)rh);
    mv_send_bdk(a, MV_KIND_MOUSE_MOVE, 0, b, 8);
    return inside;
}

static int mv_run_selftest(void) {
    // 1. Official NIST SP 800-38D AES-256-GCM test vector (key=0, iv=0, pt=0x00*16, aad=empty)
    uint8_t key[32] = {0}, iv[12] = {0}, pt[16] = {0}, ct[16] = {0}, dec[16] = {0}, tag[16] = {0}, tag2[16] = {0};
    uint8_t rk[240];
    mv_aes256_expand(key, rk);
    mv_gcm_crypt(rk, iv, NULL, 0, pt, ct, 16, 1, tag);
    static const uint8_t exp_ct[16] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    static const uint8_t exp_tag[16] = {0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    if (memcmp(ct, exp_ct, 16) != 0 || memcmp(tag, exp_tag, 16) != 0) {
        fprintf(stderr, "[blooddesk] macOS viewer AES-256-GCM NIST vector FAILED\n");
        return -1;
    }
    mv_gcm_crypt(rk, iv, NULL, 0, ct, dec, 16, 0, tag2);
    if (memcmp(dec, pt, 16) != 0 || memcmp(tag2, exp_tag, 16) != 0) return -2;

    // 2. Target parser check (URL, IP:port, IPv6 brackets, hostname vs CRC-8/CRC-16 pair codes)
    MvTarget t;
    if (mv_parse_target("https://demo.trycloudflare.com#pin=482917", NULL, &t) != 0) return -3;
    if (!t.tls || t.port != 443 || strcmp(t.pin, "482917") != 0) return -4;
    if (mv_parse_target("192.168.1.50:21118", "123456", &t) != 0) return -4;
    if (t.tls || t.port != 21118 || strcmp(t.host, "192.168.1.50") != 0 || strcmp(t.pin, "123456") != 0) return -4;
    if (mv_parse_target("[fe80::1]", "123456", &t) != 0 || strcmp(t.host, "fe80::1") != 0 || t.port != 21118) return -4;
    if (mv_parse_target("[fe80::1]:21234", "123456", &t) != 0 || strcmp(t.host, "fe80::1") != 0 || t.port != 21234) return -4;
    if (mv_parse_target("workstation1", "123456", &t) != 0 || strcmp(t.host, "workstation1") != 0) {
        fprintf(stderr, "selftest: workstation1 parsed as host=%s port=%u\n", t.host, (unsigned)t.port);
        return -4;
    }
    // 20-char custom-port code for 192.168.1.50:22222 PIN 482917
    {
        uint8_t raw12[12] = { 192, 168, 1, 50, (22222 >> 8) & 0xFF, 22222 & 0xFF, 0, (482917 >> 16) & 0xFF, (482917 >> 8) & 0xFF, 482917 & 0xFF, 0, 0 };
        uint16_t crc = mv_crc16_ccitt(raw12, 10);
        raw12[10] = (uint8_t)(crc >> 8); raw12[11] = (uint8_t)(crc & 0xFF);
        static const char B32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        char code20[21]; uint32_t acc = 0; int bits = 0, ei = 0;
        for (int i = 0; i < 12; i++) { acc = (acc << 8) | raw12[i]; bits += 8; while (bits >= 5) { bits -= 5; code20[ei++] = B32[(acc >> bits) & 31]; } }
        if (bits > 0) code20[ei++] = B32[(acc << (5 - bits)) & 31];
        code20[ei] = '\0';
        if (mv_parse_target(code20, NULL, &t) != 0 || strcmp(t.host, "192.168.1.50") != 0 || t.port != 22222 || strcmp(t.pin, "482917") != 0) return -4;
    }
    // WAN code for big-red-fox-jumps.trycloudflare.com PIN 482917, then the same code with one wrong character
    if (mv_parse_target("W4BN WS8A 1PM9 0YHB NYJD 33WP 88", NULL, &t) != 0 || !t.tls || t.port != 443 ||
        strcmp(t.host, "big-red-fox-jumps.trycloudflare.com") != 0 || strcmp(t.pin, "482917") != 0) return -4;
    // A bad WAN code with spaces must be rejected (neither decoded as WAN TLS nor accepted as a hostname with spaces).
    if (mv_parse_target("W4BN WS8A 1PM9 0YHB NYJD 33W0 88", NULL, &t) == 0) return -4;
    // A 1000x1000 window showing a 16:9 screen: the middle is on the picture, the bars above and below are not
    {
        MvRect bw = { {0, 0}, {1000, 1000} };
        uint16_t bx, by;
        if (mv_map_pointer(1920, 1080, (MvPoint){ 500, 500 }, bw, &bx, &by) != 1 || bx != 959 || by != 539) return -4;
        if (mv_map_pointer(1920, 1080, (MvPoint){ 500, 990 }, bw, &bx, &by) != 0 || by != 0) return -4;
        if (mv_map_pointer(1920, 1080, (MvPoint){ 500, 10 }, bw, &bx, &by) != 0 || by != 1079) return -4;
    }
    if (mv_mac_keycode_to_vk(61) != 0xA5 || mv_mac_keycode_to_vk(58) != 0x12 ||
        mv_mac_keycode_to_vk(10) != 0xE2 || mv_mac_keycode_to_vk(57) != 0x14 ||
        mv_mac_keycode_to_vk(82) != 0x60 || mv_mac_keycode_to_vk(92) != 0x69 ||
        mv_mac_keycode_to_vk(76) != 0x0D || mv_mac_keycode_to_vk(75) != 0x6F) return -4;

    // 3. RFC 7748 X25519 basepoint smoke check (deterministic non-zero output)
    uint8_t sk[32] = {0}, pk[32] = {0}, base[32] = {9};
    sk[0] = 0x77; sk[31] = 0x55;
    mv_x25519(pk, sk, base);
    uint8_t acc = 0; for (int i = 0; i < 32; i++) acc |= pk[i];
    if (acc == 0) return -4;

    // 3b. v4.0.0 BDK-AUTH-V4 + PBKDF2-HMAC-SHA256 + HKDF bdk4-* smoke checks
    {
        uint8_t hn[32], hpk[32], cpk[32], sh[32], p4[32], exp4[32], c2h[32], h2c[32], dk1[32], dk2[32];
        for (int i = 0; i < 32; i++) { hn[i] = (uint8_t)(i + 1); hpk[i] = (uint8_t)(i + 33); cpk[i] = (uint8_t)(i + 65); sh[i] = (uint8_t)(i + 97); }
        mv_auth_proof_v4(hn, hpk, cpk, (const uint8_t *)"482917", 6, p4);
        uint8_t raw[115];
        memcpy(raw, "BDK-AUTH-V4:", 12); raw[12] = 0x02;
        memcpy(raw + 13, hn, 32); memcpy(raw + 45, hpk, 32); memcpy(raw + 77, cpk, 32);
        memcpy(raw + 109, "482917", 6);
        mv_sha256(raw, 115, exp4);
        if (memcmp(p4, exp4, 32) != 0) { fprintf(stderr, "[blooddesk] BDK-AUTH-V4 check FAILED\n"); return -9; }
        mv_pbkdf2_hmac_sha256((const uint8_t *)"hunter2", 7, "00112233445566778899aabbccddeeff", 10000, dk1);
        mv_pbkdf2_hmac_sha256((const uint8_t *)"hunter2", 7, "00112233445566778899aabbccddeeff", 10000, dk2);
        if (memcmp(dk1, dk2, 32) != 0) { fprintf(stderr, "[blooddesk] PBKDF2-HMAC-SHA256 determinism FAILED\n"); return -10; }
        char shx[128]; uint32_t it = 0;
        if (mv_parse_pbkdf2_salt("aabb$9999", shx, &it) != 0) return -11;
        mv_derive_keys_v4(sh, hn, p4, hpk, cpk, c2h, h2c);
        if (memcmp(c2h, h2c, 32) == 0) return -12;
    }

    // 4. Verify Apple frameworks load on this Mac (VideoToolbox + Network/Security + AppKit + CoreGraphics + QuartzCore + libobjc)
    if (mv_load_vt_api() != 0) { fprintf(stderr, "[blooddesk] VideoToolbox load failed\n"); return -5; }
    if (mv_load_nw_api() != 0) { fprintf(stderr, "[blooddesk] Network.framework load failed\n"); return -6; }
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    void *qc = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_LAZY);
    if (!lo || !ak || !cg || !qc) { fprintf(stderr, "[blooddesk] AppKit/CG/QC load failed\n"); return -7; }
    pObjcGetClass fCls = (pObjcGetClass)dlsym(lo, "objc_getClass");
    if (!fCls || !fCls("NSApplication") || !fCls("NSWindow")) { fprintf(stderr, "[blooddesk] Cocoa classes missing\n"); return -8; }
    // Only an authenticated, valid monitor report may keep the picker visible.
    MvApp viewer = {0};
    const uint8_t monitors[] = {2, 1};
    mv_monitor_info(&viewer, monitors, sizeof monitors);
    if (viewer.monitor_info) return -9;
    viewer.authed = 1;
    mv_monitor_info(&viewer, monitors, sizeof monitors);
    if (viewer.monitor_info) return -9;
    viewer.gcm.active = 1;
    const uint8_t invalid[][2] = {{2, 1}, {2, 2}, {0, 0}, {17, 0}};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        mv_monitor_info(&viewer, monitors, sizeof monitors);
        if (viewer.monitor_info != 0x0201) return -9;
        mv_monitor_info(&viewer, invalid[i], i == 0 ? 1 : 2);
        if (viewer.monitor_info) return -9;
    }
    // Clipboard text: more than 64 KB goes whole, over 1 MiB it ends before a character that does not fit
    {
        uint8_t *txt = (uint8_t *)malloc(MV_CLIP_TEXT_MAX + 1);
        if (!txt) return -13;
        memset(txt, 'a', MV_CLIP_TEXT_MAX + 1);
        memcpy(txt + MV_CLIP_TEXT_MAX - 1, "\xC8\x99", 2); // U+0219 across the limit
        int ok = mv_clip_text_len(txt, 70000) == 70000 && mv_clip_text_len(txt, MV_CLIP_TEXT_MAX + 1) == MV_CLIP_TEXT_MAX - 1;
        free(txt);
        if (!ok) { fprintf(stderr, "[blooddesk] clipboard text limit check FAILED\n"); return -13; }
    }
    printf("PASS: macOS native viewer self-test (NIST AES-256-GCM + X25519 + TargetParser + VideoToolbox + Security + AppKit/CG/QuartzCore + MonitorInfo)\n");
    return 0;
}

static void mv_free_cg_buf(void *info, const void *data, size_t size) {
    (void)info; (void)size;
    free((void *)data);
}

static void mv_show_alert(const char *heading, const char *detail) {
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    if (!lo || !ak) return;
    pObjcGetClass fCls = (pObjcGetClass)dlsym(lo, "objc_getClass");
    pSelRegister fSel = (pSelRegister)dlsym(lo, "sel_registerName");
    void *fSend = dlsym(lo, "objc_msgSend");
    pPoolPush fPP = (pPoolPush)dlsym(lo, "objc_autoreleasePoolPush");
    pPoolPop fPop = (pPoolPop)dlsym(lo, "objc_autoreleasePoolPop");
    if (!fCls || !fSel || !fSend) return;
    void *pool = fPP ? fPP() : NULL;
    MvId nsApp = ((fn_msg0)fSend)(fCls("NSApplication"), fSel("sharedApplication"));
    ((fn_msg_vi64)fSend)(nsApp, fSel("setActivationPolicy:"), 0);
    MvId al = ((fn_msg0)fSend)(((fn_msg0)fSend)(fCls("NSAlert"), fSel("alloc")), fSel("init"));
    if (al) {
        MvId h = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), heading ? heading : "BloodDesk");
        MvId d = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), detail ? detail : "Connection failed.");
        ((fn_msg_v1)fSend)(al, fSel("setMessageText:"), h);
        ((fn_msg_v1)fSend)(al, fSel("setInformativeText:"), d);
        ((fn_msg_vbool)fSend)(nsApp, fSel("activateIgnoringOtherApps:"), 1u);
        ((fn_msg_i64)fSend)(al, fSel("runModal"));
    }
    if (pool && fPop) fPop(pool);
}

int32_t bd_viewer_run(const uint8_t *target, size_t target_len, const uint8_t *pin, size_t pin_len) {
    char tbuf[320] = {0}, pbuf[128] = {0};
    if (target && target_len > 0) {
        size_t n = target_len < sizeof(tbuf) - 1 ? target_len : sizeof(tbuf) - 1;
        memcpy(tbuf, target, n);
    }
    if (pin && pin_len > 0) {
        size_t n = pin_len < sizeof(pbuf) - 1 ? pin_len : sizeof(pbuf) - 1;
        memcpy(pbuf, pin, n);
    }
    if (strcmp(tbuf, "__selftest__") == 0) return mv_run_selftest();

    MvApp app;
    memset(&app, 0, sizeof(app));
    pthread_mutex_init(&app.vt.frame_mu, NULL);
    pthread_mutex_init(&app.send_mu, NULL);
    if (mv_parse_target(tbuf, pbuf, &app.tgt) != 0) {
        fprintf(stderr, "[blooddesk] invalid viewer target: %s\n", tbuf);
        mv_show_alert("Invalid address", "Check the pair code, IP address, or URL.");
        return -1;
    }
    if (mv_load_vt_api() != 0) {
        fprintf(stderr, "[blooddesk] VideoToolbox unavailable on this macOS host\n");
        mv_show_alert("VideoToolbox unavailable", "Hardware video decoding could not be loaded on this Mac.");
        return -2;
    }
    if (mv_ws_connect(&app.conn, &app.tgt) != 0) {
        char emsg[256];
        snprintf(emsg, sizeof(emsg), "Could not reach %s:%u (timed out after 10 s or refused).", app.tgt.host, (unsigned)app.tgt.port);
        fprintf(stderr, "[blooddesk] %s\n", emsg);
        mv_show_alert("Connection failed", emsg);
        return -3;
    }

    void *libobjc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *appkit = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    void *qc = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_LAZY);
    if (!libobjc || !appkit || !cg) {
        mv_conn_close(&app.conn);
        fprintf(stderr, "[blooddesk] failed to load macOS AppKit/CoreGraphics\n");
        return -4;
    }
    pObjcGetClass fCls = (pObjcGetClass)dlsym(libobjc, "objc_getClass");
    pSelRegister fSel = (pSelRegister)dlsym(libobjc, "sel_registerName");
    void *fSend = dlsym(libobjc, "objc_msgSend");
#if defined(__x86_64__)
    void *fSendStret = dlsym(libobjc, "objc_msgSend_stret");
#endif
    pPoolPush fPoolPush = (pPoolPush)dlsym(libobjc, "objc_autoreleasePoolPush");
    pPoolPop fPoolPop = (pPoolPop)dlsym(libobjc, "objc_autoreleasePoolPop");
    pCGDataProviderCreateWithData fCGProv = (pCGDataProviderCreateWithData)dlsym(cg, "CGDataProviderCreateWithData");
    pCGColorSpaceCreateDeviceRGB fCGCS = (pCGColorSpaceCreateDeviceRGB)dlsym(cg, "CGColorSpaceCreateDeviceRGB");
    pCGImageCreate fCGImg = (pCGImageCreate)dlsym(cg, "CGImageCreate");
    pCGRelease fCGImgRel = (pCGRelease)dlsym(cg, "CGImageRelease");
    pCGRelease fCGProvRel = (pCGRelease)dlsym(cg, "CGDataProviderRelease");
    pCGRelease fCGCSRel = (pCGRelease)dlsym(cg, "CGColorSpaceRelease");
    const void **kRunLoopDef = (const void **)dlsym(appkit, "NSDefaultRunLoopMode");
    const void **kGravAspect = qc ? (const void **)dlsym(qc, "kCAGravityResizeAspect") : NULL;
    if (!fCls || !fSel || !fSend || !fCGProv || !fCGCS || !fCGImg) {
        mv_conn_close(&app.conn);
        return -5;
    }

    void *init_pool = fPoolPush ? fPoolPush() : NULL;
    MvId nsApp = ((fn_msg0)fSend)(fCls("NSApplication"), fSel("sharedApplication"));
    ((fn_msg_vi64)fSend)(nsApp, fSel("setActivationPolicy:"), 0 /* Regular */);

    MvRect frame = { { 120.0, 120.0 }, { 1280.0, 720.0 } };
    MvId win = ((fn_msg0)fSend)(fCls("NSWindow"), fSel("alloc"));
    win = ((fn_msg_win_init)fSend)(win, fSel("initWithContentRect:styleMask:backing:defer:"),
                                   frame, 15ULL, 2ULL, 0u);
    char title[256];
    snprintf(title, sizeof(title), "BloodDesk · %s:%u (macOS VideoToolbox)", app.tgt.host, (unsigned)app.tgt.port);
    MvId nsTitle = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), title);
    ((fn_msg_v1)fSend)(win, fSel("setTitle:"), nsTitle);
    ((fn_msg_vbool)fSend)(win, fSel("setReleasedWhenClosed:"), 0u);
    ((fn_msg_vbool)fSend)(win, fSel("setAcceptsMouseMovedEvents:"), 1u);

    MvId contentView = ((fn_msg0)fSend)(win, fSel("contentView"));
    ((fn_msg_vbool)fSend)(contentView, fSel("setWantsLayer:"), 1u);
    MvId layer = ((fn_msg0)fSend)(contentView, fSel("layer"));
    if (layer && kGravAspect && *kGravAspect) {
        ((fn_msg_v1)fSend)(layer, fSel("setContentsGravity:"), (MvId)*kGravAspect);
    }
    ((fn_msg_v1)fSend)(win, fSel("makeKeyAndOrderFront:"), NULL);
    ((fn_msg_vbool)fSend)(nsApp, fSel("activateIgnoringOtherApps:"), 1u);
    ((fn_msg_v0)fSend)(nsApp, fSel("finishLaunching"));
    if (init_pool && fPoolPop) fPoolPop(init_pool);

    app.running = 1;
    __atomic_store_n(&app.last_rx_us, mv_now_us(), __ATOMIC_RELAXED);
    pthread_t net_tid;
    pthread_create(&net_tid, NULL, mv_net_thread, &app);

    void *cs = fCGCS();
    uint8_t *present_buf = NULL;
    size_t present_cap = 0;
    uint64_t last_seq = 0;
    uint64_t last_mods = 0;
    int cmd_held = 0, cmd_sent_ctrl = 0, ctrl_held = 0, user_closed = 0;
    int conn_lost_shown = 0, jpeg_label_shown = 0;
    MvId jpeg_label = NULL;
    MvId monitor_picker = NULL;
    uint16_t shown_monitors = 0;
    uint8_t held_vks[256] = {0};
    double wheel_acc = 0.0;
    uint64_t last_ping_us = mv_now_us();
    uint64_t fps_since = last_ping_us;
    uint32_t presented = 0, shown_fps = UINT32_MAX;
    int held_btns[3] = {0, 0, 0};
    MvId runLoopMode = (kRunLoopDef && *kRunLoopDef) ? (MvId)*kRunLoopDef
        : ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), "kCFRunLoopDefaultMode");

    while (app.running) {
        void *pool = fPoolPush ? fPoolPush() : NULL;
        // Minimising or hiding (Cmd+H) must keep the session alive; only closing ends it.
        if (!((fn_msg_bool)fSend)(win, fSel("isVisible")) &&
            !((fn_msg_bool)fSend)(win, fSel("isMiniaturized")) &&
            !((fn_msg_bool)fSend)(nsApp, fSel("isHidden"))) {
            user_closed = 1;
            app.running = 0;
            if (pool && fPoolPop) fPoolPop(pool);
            break;
        }

        uint16_t info = conn_lost_shown || jpeg_label_shown ? 0 : __atomic_load_n(&app.monitor_info, __ATOMIC_ACQUIRE);
        if (info != shown_monitors) {
            monitor_picker = mv_monitor_picker(win, monitor_picker, info, fCls, fSel, fSend);
            shown_monitors = info;
        }

        // Drain all pending Cocoa events without blocking VideoToolbox presentation
        MvId untilDate = ((fn_msg_date)fSend)(fCls("NSDate"), fSel("dateWithTimeIntervalSinceNow:"), 0.004);
        for (;;) {
            MvId ev = ((fn_msg_next_ev)fSend)(nsApp, fSel("nextEventMatchingMask:untilDate:inMode:dequeue:"),
                                              ~0ULL, untilDate, runLoopMode, 1u);
            if (!ev) break;
            untilDate = NULL; // Subsequent drains are immediate

            uint64_t etype = ((fn_msg_u64)fSend)(ev, fSel("type"));
            if (monitor_picker && (shown_monitors >> 8) > 1 &&
                (etype == 1 || (etype == 2 && !held_btns[0]) || etype == 3 || etype == 22 || etype == 25) &&
                mv_monitor_hit(monitor_picker, ev, fSel, fSend)) {
                ((fn_msg_v1)fSend)(nsApp, fSel("sendEvent:"), ev);
                if (etype == 1 || etype == 2) {
                    int64_t idx = ((fn_msg_i64)fSend)(monitor_picker, fSel("selectedSegment"));
                    ((fn_msg_vi64)fSend)(monitor_picker, fSel("setSelectedSegment:"), shown_monitors & 255);
                    mv_switch_monitor(&app, shown_monitors, idx);
                }
                continue;
            }
            MvRect bnds;
#if defined(__x86_64__)
            if (fSendStret) ((void (*)(MvRect *, MvId, MvSel))fSendStret)(&bnds, contentView, fSel("bounds"));
            else bnds = (MvRect){ {0,0}, {1280,720} };
#else
            bnds = ((fn_msg_rect)fSend)(contentView, fSel("bounds"));
#endif
            int forward_to_app = 1;
            if (app.authed) {
                if (etype == 5 || etype == 6 || etype == 7 || etype == 27) { // MouseMoved / Dragged
                    MvPoint pt = ((fn_msg_pt)fSend)(ev, fSel("locationInWindow"));
                    if (pt.x >= 0.0 && pt.y >= 0.0 && pt.x < bnds.size.w && pt.y < bnds.size.h) {
                        (void)mv_map_and_send_move(&app, pt, bnds, 0);
                    }
                } else if (etype == 1 || etype == 2 || etype == 3 || etype == 4 || etype == 25 || etype == 26) {
                    int btn = (etype == 1 || etype == 2) ? 0 : ((etype == 3 || etype == 4) ? 1 : 2);
                    int down = (etype == 1 || etype == 3 || etype == 25) ? 1 : 0;
                    if (etype == 25 || etype == 26) {
                        int64_t bn = ((fn_msg_i64)fSend)(ev, fSel("buttonNumber"));
                        if (bn != 2) btn = -1; // Ignore Back/Forward buttons (>2)
                    }
                    if (btn >= 0) {
                        MvPoint pt = ((fn_msg_pt)fSend)(ev, fSel("locationInWindow"));
                        int in_view = (pt.x >= 0.0 && pt.y >= 0.0 && pt.x < bnds.size.w && pt.y < bnds.size.h);
                        // Ignore clicks on the title bar, window frame and black bars; still allow releasing held drag buttons.
                        if ((down && in_view && mv_map_and_send_move(&app, pt, bnds, 1)) || (!down && held_btns[btn])) {
                            if (in_view && !down) (void)mv_map_and_send_move(&app, pt, bnds, 0);
                            held_btns[btn] = down;
                            uint8_t mb[2] = { (uint8_t)btn, (uint8_t)down };
                            mv_send_bdk(&app, MV_KIND_MOUSE_BUTTON, 0, mb, 2);
                        }
                    }
                } else if (etype == 22) { // ScrollWheel
                    double dy = ((fn_msg_f64)fSend)(ev, fSel("scrollingDeltaY"));
                    int precise = ((fn_msg_bool)fSend)(ev, fSel("hasPreciseScrollingDeltas")) != 0;
                    if (dy != 0.0) {
                        double scaled = precise ? dy : (dy * 34.0);
                        if ((scaled > 0.0 && wheel_acc < 0.0) || (scaled < 0.0 && wheel_acc > 0.0)) wheel_acc = 0.0;
                        wheel_acc += scaled;
                        int steps = (int)(wheel_acc / 100.0);
                        if (steps != 0) {
                            wheel_acc -= (double)steps * 100.0;
                            int32_t out_y = steps * 120;
                            if (out_y > 32760) out_y = 32760;
                            if (out_y < -32760) out_y = -32760;
                            uint8_t wb[4] = {0};
                            mv_put16(wb + 2, (uint16_t)(int16_t)out_y);
                            mv_send_bdk(&app, MV_KIND_MOUSE_WHEEL, 0, wb, 4);
                        }
                    }
                } else if (etype == 10 || etype == 11) { // KeyDown / KeyUp
                    uint16_t kc = ((fn_msg_u16)fSend)(ev, fSel("keyCode"));
                    uint64_t mf = ((fn_msg_u64)fSend)(ev, fSel("modifierFlags"));
                    int is_down = (etype == 10);
                    int has_cmd = cmd_held || ((mf & (1ULL << 20)) != 0);
                    int has_ctrl = ctrl_held || ((mf & (1ULL << 18)) != 0);
                    // F11 (103) or Ctrl+Cmd+F (3) toggles native macOS fullscreen
                    if (is_down && (kc == 103 || (kc == 3 && has_cmd && has_ctrl))) {
                        ((fn_msg_v1)fSend)(win, fSel("toggleFullScreen:"), NULL);
                        forward_to_app = 0;
                    } else if (is_down && has_cmd) {
                        // Defer Cmd as Ctrl only when paired with another key (never sends lone Win tap / Start menu!).
                        int can_paste = kc != 9 /* V */ || mv_sync_pbpaste_to_host(&app);
                        if (!cmd_sent_ctrl && !ctrl_held) {
                            mv_send_key(&app, 0x11, 1);
                            cmd_sent_ctrl = 1;
                        }
                        uint16_t vk = mv_mac_keycode_to_vk(kc);
                        if (vk && vk != 0x5B && can_paste) {
                            held_vks[vk & 0xFFu] = 1;
                            mv_send_key(&app, vk, 1);
                        }
                        forward_to_app = 0;
                    } else {
                        int can_paste = !(is_down && kc == 9 && has_ctrl) || mv_sync_pbpaste_to_host(&app);
                        uint16_t vk = mv_mac_keycode_to_vk(kc);
                        if (vk && vk != 0x5B && can_paste) {
                            held_vks[vk & 0xFFu] = (uint8_t)(is_down ? 1 : 0);
                            mv_send_key(&app, vk, is_down);
                            forward_to_app = 0;
                        }
                    }
                } else if (etype == 12) { // FlagsChanged (Shift/Ctrl/L-Option/R-Option AltGr/Caps/Command)
                    uint64_t mf = ((fn_msg_u64)fSend)(ev, fSel("modifierFlags"));
                    // Combine L/R Shift (0x06) and L/R Ctrl (0x2001) into VK_SHIFT/VK_CONTROL; keep L-Opt (0x20 -> Alt) and R-Opt (0x40 -> AltGr) distinct!
                    static const uint64_t masks[4] = { 0x06u, 0x2001u, 0x20u, 0x40u };
                    static const uint16_t vks[4]   = { 0x10,  0x11,    0x12,  0xA5  };
                    int new_ctrl = (mf & (1ULL << 18)) != 0 || (mf & 0x2001u) != 0;
                    for (int m = 0; m < 4; m++) {
                        int was = (last_mods & masks[m]) != 0;
                        int now = (mf & masks[m]) != 0;
                        if (was != now) {
                            if (vks[m] == 0x11 && !now && cmd_sent_ctrl) continue;
                            mv_send_key(&app, vks[m], now);
                            held_vks[vks[m] & 0xFFu] = (uint8_t)(now ? 1 : 0);
                        }
                    }
                    int was_caps = (last_mods & (1ULL << 16)) != 0;
                    int now_caps = (mf & (1ULL << 16)) != 0;
                    if (was_caps != now_caps) { mv_send_key(&app, 0x14, 1); mv_send_key(&app, 0x14, 0); }
                    int now_cmd = (mf & (1ULL << 20)) != 0;
                    if (cmd_held && !now_cmd) {
                        if (cmd_sent_ctrl) {
                            if (!new_ctrl) { mv_send_key(&app, 0x11, 0); held_vks[0x11] = 0; }
                            cmd_sent_ctrl = 0;
                        }
                    }
                    cmd_held = now_cmd;
                    ctrl_held = new_ctrl;
                    last_mods = mf;
                }
            }
            if (forward_to_app) ((fn_msg_v1)fSend)(nsApp, fSel("sendEvent:"), ev);
        }

        // Release all held keys, modifiers, and buttons if macOS app lost focus (Cmd+Tab / Mission Control)
        if (!((fn_msg_bool)fSend)(win, fSel("isKeyWindow"))) {
            for (int vk = 1; vk < 256; vk++) {
                if (held_vks[vk]) {
                    held_vks[vk] = 0;
                    mv_send_key(&app, (uint16_t)vk, 0);
                }
            }
            if (cmd_sent_ctrl) { mv_send_key(&app, 0x11, 0); cmd_sent_ctrl = 0; }
            cmd_held = 0; ctrl_held = 0; last_mods = 0;
            for (int b = 0; b < 3; b++) {
                if (held_btns[b]) {
                    held_btns[b] = 0;
                    uint8_t mb[2] = { (uint8_t)b, 0 };
                    mv_send_bdk(&app, MV_KIND_MOUSE_BUTTON, 0, mb, 2);
                }
            }
        }

        // Present latest VideoToolbox decoded BGRA frame via CoreAnimation CALayer (owned copy avoids async CA race!)
        uint32_t pf_w = 0, pf_h = 0;
        int have_frame = 0;
        pthread_mutex_lock(&app.vt.frame_mu);
        if (app.vt.bgra[1] && app.vt.frame_seq != last_seq && app.vt.w > 0 && app.vt.h > 0 && layer) {
            uint8_t *tmp_p = present_buf; present_buf = app.vt.bgra[1]; app.vt.bgra[1] = tmp_p;
            size_t tmp_c = present_cap; present_cap = app.vt.bgra_cap[1]; app.vt.bgra_cap[1] = tmp_c;
            pf_w = app.vt.w;
            pf_h = app.vt.h;
            last_seq = app.vt.frame_seq;
            have_frame = 1;
        }
        pthread_mutex_unlock(&app.vt.frame_mu);
        if (have_frame && present_buf) {
            size_t sz = (size_t)pf_w * (size_t)pf_h * 4u;
            uint8_t *copy = (uint8_t *)malloc(sz);
            if (copy) {
                memcpy(copy, present_buf, sz);
                void *prov = fCGProv(NULL, copy, sz, (void *)mv_free_cg_buf);
                if (prov) {
                    void *img = fCGImg(pf_w, pf_h, 8, 32, (size_t)pf_w * 4u, cs,
                                       0x2006u /* kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst */,
                                       prov, NULL, 0u, 0);
                    if (img) {
                        ((fn_msg_v1)fSend)(layer, fSel("setContents:"), img);
                        presented++;
                        fCGImgRel(img);
                    }
                    fCGProvRel(prov);
                } else {
                    free(copy);
                }
            }
            if (jpeg_label) {
                ((fn_msg_vbool)fSend)(jpeg_label, fSel("setHidden:"), 1u);
            }
        }

        if (__atomic_exchange_n(&app.title_dirty, 0, __ATOMIC_ACQUIRE) && !jpeg_label_shown) {
            jpeg_label_shown = 1;
            char jtitle[320];
            snprintf(jtitle, sizeof(jtitle), "BloodDesk — %s", MV_JPEG_MSG);
            MvId jt = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), jtitle);
            if (jt) ((fn_msg_v1)fSend)(win, fSel("setTitle:"), jt);
            MvId tfCls = fCls("NSTextField");
            MvId colCls = fCls("NSColor");
            if (tfCls && colCls && contentView) {
                MvId jmsg = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), MV_JPEG_MSG);
                MvId lbl = ((fn_msg1)fSend)(tfCls, fSel("labelWithString:"), jmsg);
                if (lbl) {
                    MvId white = ((fn_msg0)fSend)(colCls, fSel("whiteColor"));
                    if (white) ((fn_msg_v1)fSend)(lbl, fSel("setTextColor:"), white);
                    ((fn_msg_vi64)fSend)(lbl, fSel("setAlignment:"), 2 /* NSTextAlignmentCenter */);
                    MvRect lrect = { { 40.0, 340.0 }, { 1200.0, 40.0 } };
                    ((void (*)(MvId, MvSel, MvRect))fSend)(lbl, fSel("setFrame:"), lrect);
                    ((fn_msg_v1)fSend)(contentView, fSel("addSubview:"), lbl);
                    jpeg_label = lbl;
                }
            }
        }

        uint64_t now_us = mv_now_us();
        // Count frames submitted to the layer, excluding superseded decodes.
        if (now_us - fps_since >= 1000000ULL) {
            uint64_t elapsed = now_us - fps_since;
            uint32_t fps = (uint32_t)((presented * 1000000ULL + elapsed / 2) / elapsed);
            presented = 0;
            fps_since = now_us;
            if (last_seq && !conn_lost_shown && !jpeg_label_shown && fps != shown_fps) {
                char stats[288];
                snprintf(stats, sizeof(stats), "%s · %u FPS", title, fps);
                MvId label = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), stats);
                if (label) ((fn_msg_v1)fSend)(win, fSel("setTitle:"), label);
                shown_fps = fps;
            }
        }
        if (app.authed && now_us - last_ping_us >= 2000000ULL) {
            last_ping_us = now_us;
            uint8_t p8[8]; mv_put64(p8, now_us);
            mv_send_bdk(&app, MV_KIND_PING, 0, p8, 8);
        }

        uint64_t last_rx = __atomic_load_n(&app.last_rx_us, __ATOMIC_RELAXED);
        uint64_t idle_us = (now_us >= last_rx) ? (now_us - last_rx) : 0ULL;
        if (idle_us >= 15000000ULL) {
            app.need_reconnect = 1;
            snprintf(app.status_msg, sizeof(app.status_msg), "Connection lost, reconnecting...");
            fprintf(stderr, "[blooddesk] Connection lost (no response for 15 s), closing socket.\n");
            app.running = 0;
#if defined(__BLOCKS__)
            if (app.conn.nw) { app.conn.nw->closed = 1; g_mvnw.fCancel(app.conn.nw->nw_conn); }
#endif
            if (app.conn.fd >= 0) shutdown(app.conn.fd, SHUT_RDWR);
            if (pool && fPoolPop) fPoolPop(pool);
            break;
        } else if (idle_us >= 5000000ULL && !conn_lost_shown) {
            conn_lost_shown = 1;
            char ltitle[320];
            snprintf(ltitle, sizeof(ltitle), "BloodDesk · %s:%u — Connection lost, reconnecting...", app.tgt.host, (unsigned)app.tgt.port);
            MvId lt = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"), ltitle);
            if (lt) ((fn_msg_v1)fSend)(win, fSel("setTitle:"), lt);
            fprintf(stderr, "[blooddesk] Connection lost, reconnecting...\n");
        } else if (idle_us < 5000000ULL && conn_lost_shown) {
            conn_lost_shown = 0;
            shown_fps = UINT32_MAX;
            MvId rt = ((fn_msg_cstr)fSend)(fCls("NSString"), fSel("stringWithUTF8String:"),
                jpeg_label_shown ? MV_JPEG_MSG : title);
            if (rt) ((fn_msg_v1)fSend)(win, fSel("setTitle:"), rt);
        }

        if (pool && fPoolPop) fPoolPop(pool);
    }

    mv_conn_close(&app.conn);
    pthread_join(net_tid, NULL);
    mv_vt_close(&app.vt);
    free(present_buf);
    free(app.vt.bgra[0]);
    free(app.vt.bgra[1]);
    free(app.vt.avcc_buf);
    free(app.rx_buf);
    free(app.dec_buf);
    pthread_mutex_destroy(&app.send_mu);
    pthread_mutex_destroy(&app.vt.frame_mu);
    if (cs && fCGCSRel) fCGCSRel(cs);
    if (!user_closed) {
        if (app.need_reconnect) {
            mv_show_alert("Connection lost", "No response from host for 15 s. Please reconnect.");
            return 3;
        }
        const char *msg = app.status_msg[0] ? app.status_msg : (app.authed ? "The host closed the session." : "Authentication failed or host disconnected.");
        mv_show_alert("Session ended", msg);
        return 1;
    }
    return 0;
}

#ifdef BD_MAC_VIEWER_STANDALONE
int main(int argc, char **argv) {
    const char *target = NULL;
    const char *env_pin = getenv("BDK_PIN");
    const char *pin = env_pin ? env_pin : "";
    int stop_flags = 0;
    for (int i = 1; i < argc; i++) {
        if (!stop_flags && strcmp(argv[i], "--") == 0) { stop_flags = 1; continue; }
        if (!stop_flags && (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "help") == 0)) {
            printf("BloodDesk Native macOS Viewer (Universal arm64 + x86_64 · VideoToolbox H.264 · E2EE v2)\n");
            printf("Usage: %s [view] <code|url|host:port> [--pin 482917]\n", argv[0]);
            return 0;
        }
        if (!stop_flags && strcmp(argv[i], "view") == 0 && !target) continue;
        if (!stop_flags && strcmp(argv[i], "--pin") == 0) {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                fprintf(stderr, "[blooddesk] missing value for --pin\n");
                return 2;
            }
            pin = argv[++i];
            continue;
        }
        if (!stop_flags && argv[i][0] == '-') {
            fprintf(stderr, "[blooddesk] unknown flag: %s\n", argv[i]);
            return 2;
        }
        if (!target) target = argv[i];
    }
    if (!target) {
        fprintf(stderr, "Usage: %s [view] <code|url|host:port> [--pin 482917]\n", argv[0]);
        return 2;
    }
    return bd_viewer_run((const uint8_t *)target, strlen(target), (const uint8_t *)pin, strlen(pin));
}
#endif
#endif
