// BloodDesk Native Windows GPU Viewer — Zero-browser PC-to-PC remote client (<5 ms decode+present).
// Built on pure C11 + WinHTTP WebSocket (ws:// LAN & TLS 1.3 wss:// 4G) + BDU1 UDP Cauchy RS-FEC
// + X25519/HKDF-SHA256/CNG AES-256-GCM E2EE v2 + Media Foundation Low-Latency H.264 Decoder
// + Direct3D 11 Flip-Model VideoProcessor GPU NV12->BGRA presentation + WH_KEYBOARD_LL global shortcuts.

#if defined(_WIN32)
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windowsx.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <dwmapi.h>
#include <mmsystem.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <strmif.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__SSE2__)
#include <emmintrin.h>
#endif

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_TEXT_COLOR
#define DWMWA_TEXT_COLOR 36
#endif

// Explicit GUIDs so MinGW & MSVC link cleanly without extra headers
static const GUID BD_IID_IDXGIDevice1 = {
    0x77db970f, 0x6276, 0x48ba, {0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c}
};
#ifndef DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
#define DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING 0x00000800u
#endif
#ifndef DXGI_PRESENT_ALLOW_TEARING
#define DXGI_PRESENT_ALLOW_TEARING 0x00000200u
#endif
static const GUID BD_CLSID_MSH264_DEC = {
    0x62ce7e72, 0x4c71, 0x4d20, {0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d}
};
static const GUID BD_IID_ID3D11VideoDevice = {
    0x10ec4d5b, 0x975a, 0x4689, {0xb9, 0xe4, 0xd0, 0xaa, 0xc3, 0x0f, 0xe3, 0x33}
};
static const GUID BD_IID_ID3D11VideoContext = {
    0x61f21c45, 0x3c0e, 0x4a74, {0x9c, 0xea, 0x67, 0x10, 0x0d, 0x9a, 0xd5, 0xe4}
};
static const GUID BD_IID_IMFDXGIBuffer = {
    0xe7174cfa, 0x1c9e, 0x48b1, {0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58}
};
static const GUID BD_IID_ID3D10Multithread = {
    0x9b7e4e00, 0x342c, 0x4106, {0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0}
};
static const GUID BD_IID_ICodecAPI = {
    0x901db4c7, 0x31ce, 0x41a2, {0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda}
};
static const GUID BD_CODECAPI_AVLowLatencyMode = {
    0x9c27891a, 0xed7a, 0x40e1, {0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}
};
static const GUID BD_MF_LOW_LATENCY = {
    0x9c27891a, 0xed7a, 0x40e1, {0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}
};
static const GUID BD_MFSampleExtension_CleanPoint = {
    0x9cdf01d8, 0xa0f0, 0x43ba, {0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a}
};

// BDK1 packet kinds (matches src/proto.blood)
enum {
    BD_KIND_AUTH_CHALLENGE = 3,
    BD_KIND_AUTH_PROOF     = 4,
    BD_KIND_AUTH_OK        = 5,
    BD_KIND_AUTH_REJECT    = 6,
    BD_KIND_KEYFRAME       = 10,
    BD_KIND_TILE_DELTA     = 11,
    BD_KIND_JPEG_FRAME     = 12,
    BD_KIND_FRAME_ACK      = 13,
    BD_KIND_H264_FRAME     = 14,
    BD_KIND_ENCRYPTED      = 15,
    BD_KIND_MONITOR_INFO   = 16,
    BD_KIND_AUDIO_FRAME    = 17,
    BD_KIND_UDP_INFO       = 18,
    BD_KIND_MOUSE_MOVE     = 20,
    BD_KIND_MOUSE_BUTTON   = 21,
    BD_KIND_MOUSE_WHEEL    = 22,
    BD_KIND_KEY_EVENT      = 23,
    BD_KIND_CLIPBOARD      = 24,
    BD_KIND_CLIPBOARD_IMAGE = 39,
    BD_KIND_SET_QUALITY    = 26,
    BD_KIND_SWITCH_MONITOR = 27,
    BD_KIND_SET_AUDIO      = 28,
    BD_KIND_KEY_REQ        = 29,
    BD_KIND_PING           = 40,
    BD_KIND_PONG           = 41
};

#define WM_BD_HUD_UPDATE   (WM_USER + 40)
#define WM_BD_STATUS       (WM_USER + 41)
#define WM_BD_QUIT         (WM_USER + 42)
#define WM_BD_DISCONNECTED (WM_USER + 43)
#define WM_BD_HIDE_OVERLAY (WM_USER + 44)
#define WM_BD_LL_KEY       (WM_USER + 45)
#define WM_BD_TOGGLE_GRAB  (WM_USER + 46)
#define WM_BD_MONITOR_INFO (WM_USER + 47)
#define ID_TIMER_VIEW      4101
#define AUD_RING_SLOTS     10
#define AUD_MAX_SAMPLES    2048
#define UPLOAD_QUEUE_CAP   32

static inline uint16_t rd_u16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t rd_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void wr_u16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
}
static inline void wr_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static inline void wr_u64le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static uint64_t qpc_now_us(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000LL) / (freq.QuadPart ? freq.QuadPart : 1LL));
}

// ============================================================================
// 1. PURE C11 CRYPTO: SHA-256, HMAC-SHA256, HKDF-SHA256, RFC 7748 X25519, CNG AES-256-GCM
// ============================================================================

static const uint32_t SHA_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void bd_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t bitlen = (uint64_t)len * 8u;
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t stack_buf[512];
    uint8_t *buf = total <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total);
    if (!buf) { memset(out, 0, 32); return; }
    if (len > 0) memcpy(buf, data, len);
    buf[len] = 0x80u;
    memset(buf + len + 1, 0, total - len - 1);
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (uint8_t)(bitlen >> (i * 8));

    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + i * 4;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], k=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = k + S1 + ch + SHA_K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            k = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }
    if (buf != stack_buf) free(buf);
    for (int i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(h[i] >> 24); out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);  out[i*4+3] = (uint8_t)(h[i]);
    }
}

static void bd_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64];
    memset(k0, 0, 64);
    if (klen > 64) bd_sha256(key, klen, k0);
    else if (klen > 0) memcpy(k0, key, klen);

    uint8_t *inbuf = (uint8_t *)malloc(64 + mlen);
    if (!inbuf) { memset(out, 0, 32); return; }
    for (int i = 0; i < 64; i++) inbuf[i] = k0[i] ^ 0x36u;
    if (mlen > 0) memcpy(inbuf + 64, msg, mlen);
    uint8_t inner[32];
    bd_sha256(inbuf, 64 + mlen, inner);
    free(inbuf);

    uint8_t outbuf[96];
    for (int i = 0; i < 64; i++) outbuf[i] = k0[i] ^ 0x5cu;
    memcpy(outbuf + 64, inner, 32);
    bd_sha256(outbuf, 96, out);
}

static void bd_hkdf_expand32(const uint8_t prk[32], const char *info, uint8_t out[32]) {
    size_t ilen = strlen(info);
    uint8_t buf[96];
    if (ilen > 90) ilen = 90;
    memcpy(buf, info, ilen);
    buf[ilen] = 1u;
    bd_hmac_sha256(prk, 32, buf, ilen + 1, out);
}

// Constant-time RFC 7748 X25519 (TweetNaCl 16-limb GF(2^255-19) field arithmetic)
typedef int64_t fe25519[16];

static void fe_car(fe25519 o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void fe_sel(fe25519 p, fe25519 q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t; q[i] ^= t;
    }
}
static void fe_unpack(fe25519 o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}
static void fe_pack(uint8_t o[32], const fe25519 n) {
    fe25519 m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    fe_car(t); fe_car(t); fe_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1);
            m[i-1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        fe_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2*i] = (uint8_t)(t[i] & 0xff);
        o[2*i+1] = (uint8_t)(t[i] >> 8);
    }
}
static void fe_add(fe25519 o, const fe25519 a, const fe25519 b) { for (int i=0;i<16;i++) o[i]=a[i]+b[i]; }
static void fe_sub(fe25519 o, const fe25519 a, const fe25519 b) { for (int i=0;i<16;i++) o[i]=a[i]-b[i]; }
static void fe_mul(fe25519 o, const fe25519 a, const fe25519 b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) t[i+j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i+16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    fe_car(o); fe_car(o);
}
static void fe_sq(fe25519 o, const fe25519 a) { fe_mul(o, a, a); }
static void fe_inv(fe25519 o, const fe25519 i) {
    fe25519 c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

static void bd_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    uint8_t z[32];
    memcpy(z, n, 32);
    z[0] &= 248u; z[31] = (z[31] & 127u) | 64u;
    fe25519 x, a = {1}, b = {0}, c = {0}, d = {1}, e, f;
    static const fe25519 C121665 = {0xdb41, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    fe_unpack(x, p);
    for (int i = 0; i < 16; i++) b[i] = x[i];
    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        fe_sel(a, b, r); fe_sel(c, d, r);
        fe_add(e, a, c); fe_sub(a, a, c);
        fe_add(c, b, d); fe_sub(b, b, d);
        fe_sq(d, e); fe_sq(f, a);
        fe_mul(a, c, a); fe_mul(c, b, e);
        fe_add(e, a, c); fe_sub(a, a, c);
        fe_sq(b, a); fe_sub(c, d, f);
        fe_mul(a, c, C121665); fe_add(a, a, d);
        fe_mul(c, c, a); fe_mul(a, d, f);
        fe_mul(d, b, x); fe_sq(b, e);
        fe_sel(a, b, r); fe_sel(c, d, r);
    }
    fe_inv(c, c);
    fe_mul(a, a, c);
    fe_pack(q, a);
}

static void bd_x25519_pub(uint8_t pk[32], const uint8_t sk[32]) {
    uint8_t base[32] = {9};
    bd_x25519(pk, sk, base);
}

// Hardware AES-NI AES-256-GCM via Windows CNG (bcrypt.lib) with 1024-bit sliding anti-replay window
typedef struct {
    BCRYPT_ALG_HANDLE hAlg;
    BCRYPT_KEY_HANDLE hTx;
    BCRYPT_KEY_HANDLE hRx;
    uint64_t tx_seq;
    uint64_t udp_tx_seq;
    uint64_t rx_max_seq;
    uint64_t rx_bitmap[16];
    int active;
} AesGcmCtx;

static void gcm_close(AesGcmCtx *ctx) {
    if (ctx->hTx) { BCryptDestroyKey(ctx->hTx); ctx->hTx = NULL; }
    if (ctx->hRx) { BCryptDestroyKey(ctx->hRx); ctx->hRx = NULL; }
    if (ctx->hAlg) { BCryptCloseAlgorithmProvider(ctx->hAlg, 0); ctx->hAlg = NULL; }
    ctx->rx_max_seq = 0;
    memset(ctx->rx_bitmap, 0, sizeof(ctx->rx_bitmap));
    ctx->active = 0;
}

static int gcm_init(AesGcmCtx *ctx, const uint8_t c2h[32], const uint8_t h2c[32]) {
    memset(ctx, 0, sizeof(*ctx));
    if (BCryptOpenAlgorithmProvider(&ctx->hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return -1;
    if (BCryptSetProperty(ctx->hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
            (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) { gcm_close(ctx); return -2; }
    if (BCryptGenerateSymmetricKey(ctx->hAlg, &ctx->hTx, NULL, 0, (PUCHAR)c2h, 32, 0) != 0) { gcm_close(ctx); return -3; }
    if (BCryptGenerateSymmetricKey(ctx->hAlg, &ctx->hRx, NULL, 0, (PUCHAR)h2c, 32, 0) != 0) { gcm_close(ctx); return -4; }
    ctx->tx_seq = 1;
    ctx->udp_tx_seq = 1;
    ctx->rx_max_seq = 0;
    memset(ctx->rx_bitmap, 0, sizeof(ctx->rx_bitmap));
    ctx->active = 1;
    return 0;
}

static int gcm_seal(AesGcmCtx *ctx, const uint8_t *pt, size_t pt_len, uint8_t *out, uint64_t *seq_out) {
    if (!ctx->active) return -1;
    uint64_t sq = ctx->tx_seq++;
    uint8_t nonce[12] = {'B','D','2', 2}; // client->host dir = 2
    wr_u64le(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    uint8_t tag[16] = {0};

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad; info.cbAuthData = 4;
    info.pbTag = tag; info.cbTag = 16;

    ULONG out_len = 0;
    NTSTATUS st = BCryptEncrypt(ctx->hTx, (PUCHAR)pt, (ULONG)pt_len, &info, NULL, 0, out, (ULONG)pt_len, &out_len, 0);
    if (st != 0) return -2;
    memcpy(out + out_len, tag, 16);
    if (seq_out) *seq_out = sq;
    return (int)(out_len + 16);
}

static int gcm_seal_udp(AesGcmCtx *ctx, const uint8_t *pt, size_t pt_len, uint8_t *out, uint64_t *seq_out) {
    if (!ctx->active) return -1;
    uint64_t sq = ctx->udp_tx_seq++;
    uint8_t nonce[12] = {'B','D','2', 0x82u}; // client->host UDP input dir = 2 | 0x80
    wr_u64le(nonce + 4, sq);
    static const uint8_t aad[6] = {'B','D','U','-','I','N'};
    uint8_t tag[16] = {0};

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad; info.cbAuthData = 6;
    info.pbTag = tag; info.cbTag = 16;

    ULONG out_len = 0;
    NTSTATUS st = BCryptEncrypt(ctx->hTx, (PUCHAR)pt, (ULONG)pt_len, &info, NULL, 0, out, (ULONG)pt_len, &out_len, 0);
    if (st != 0) return -2;
    memcpy(out + out_len, tag, 16);
    if (seq_out) *seq_out = sq;
    return (int)(out_len + 16);
}

static int gcm_open(AesGcmCtx *ctx, uint64_t sq, const uint8_t *ct, size_t ct_len, uint8_t *pt_out) {
    if (!ctx->active || ct_len < 16 || sq == 0) return -1;
    // 1024-bit sliding anti-replay check (supports out-of-order UDP delivery while blocking replays)
    if (sq <= ctx->rx_max_seq) {
        uint64_t diff = ctx->rx_max_seq - sq;
        if (diff >= 1024u || ((ctx->rx_bitmap[diff >> 6] >> (diff & 63u)) & 1ULL)) return -2;
    }
    uint8_t nonce[12] = {'B','D','2', 1}; // host->client dir = 1
    wr_u64le(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    size_t body = ct_len - 16;
    uint8_t tag[16];
    memcpy(tag, ct + body, 16);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad; info.cbAuthData = 4;
    info.pbTag = tag; info.cbTag = 16;

    ULONG out_len = 0;
    NTSTATUS st = BCryptDecrypt(ctx->hRx, (PUCHAR)ct, (ULONG)body, &info, NULL, 0, pt_out, (ULONG)body, &out_len, 0);
    if (st != 0) return -3;

    if (sq > ctx->rx_max_seq) {
        uint64_t shift = sq - ctx->rx_max_seq;
        if (shift >= 1024u) {
            memset(ctx->rx_bitmap, 0, sizeof(ctx->rx_bitmap));
            ctx->rx_bitmap[0] = 1ULL;
        } else {
            int ws = (int)(shift >> 6);
            unsigned int bs = (unsigned int)(shift & 63u);
            for (int i = 15; i >= 0; i--) {
                uint64_t val = 0;
                if (i >= ws) {
                    val = ctx->rx_bitmap[i - ws] << bs;
                    if (bs > 0 && i - ws - 1 >= 0) {
                        val |= ctx->rx_bitmap[i - ws - 1] >> (64u - bs);
                    }
                }
                ctx->rx_bitmap[i] = val;
            }
            ctx->rx_bitmap[0] |= 1ULL;
        }
        ctx->rx_max_seq = sq;
    } else {
        uint64_t diff = ctx->rx_max_seq - sq;
        ctx->rx_bitmap[diff >> 6] |= (1ULL << (diff & 63u));
    }
    return (int)out_len;
}

// ============================================================================
// 2. CAUCHY GF(256) REED-SOLOMON FEC (64 KB LUT, 0 ms RTT recovery)
// ============================================================================

static uint8_t g_gf_exp[512];
static uint8_t g_gf_log[256];
static uint8_t g_gf_mul[65536];
static int     g_gf_ready = 0;

static void gf_init(void) {
    if (g_gf_ready) return;
    int x = 1;
    for (int i = 0; i < 255; i++) {
        g_gf_exp[i] = (uint8_t)x;
        g_gf_exp[i + 255] = (uint8_t)x;
        g_gf_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) x = (x ^ 0x11d) & 0xff;
    }
    g_gf_exp[510] = g_gf_exp[0];
    g_gf_exp[511] = g_gf_exp[1];
    memset(g_gf_mul, 0, sizeof(g_gf_mul));
    for (int a = 1; a < 256; a++) {
        int la = g_gf_log[a];
        uint8_t *row = g_gf_mul + a * 256;
        for (int b = 1; b < 256; b++) row[b] = g_gf_exp[la + g_gf_log[b]];
    }
    g_gf_ready = 1;
}

static inline uint8_t gf_inv(uint8_t a) { return a ? g_gf_exp[255 - g_gf_log[a]] : 0; }
static inline uint8_t gf_mul(uint8_t a, uint8_t b) { return g_gf_mul[((int)a << 8) | b]; }

static int rs_reconstruct(uint8_t *const *shards, int k, int m, int shard_len, int total_len, uint8_t *out) {
    int total = k + m;
    if (k <= 0 || k > 96 || m < 0 || m > 32 || shard_len <= 0) return -1;
    int all_data = 1;
    for (int i = 0; i < k; i++) if (!shards[i]) { all_data = 0; break; }
    if (all_data) {
        int pos = 0;
        for (int i = 0; i < k && pos < total_len; i++) {
            int cp = total_len - pos < shard_len ? total_len - pos : shard_len;
            memcpy(out + pos, shards[i], (size_t)cp);
            pos += cp;
        }
        return total_len;
    }
    int pick[96];
    int np = 0;
    for (int s = 0; s < total && np < k; s++) if (shards[s]) pick[np++] = s;
    if (np < k) return -1;

    uint8_t mat[96 * 96];
    uint8_t inv[96 * 96];
    memset(mat, 0, (size_t)(k * k));
    memset(inv, 0, (size_t)(k * k));
    for (int r = 0; r < k; r++) {
        inv[r * k + r] = 1;
        int sid = pick[r];
        if (sid < k) mat[r * k + sid] = 1;
        else {
            int p = sid - k;
            for (int c = 0; c < k; c++) mat[r * k + c] = gf_inv((uint8_t)((k + p) ^ c));
        }
    }
    for (int col = 0; col < k; col++) {
        int piv = col;
        while (piv < k && mat[piv * k + col] == 0) piv++;
        if (piv == k) return -1;
        if (piv != col) {
            for (int j = 0; j < k; j++) {
                uint8_t t1 = mat[col * k + j]; mat[col * k + j] = mat[piv * k + j]; mat[piv * k + j] = t1;
                uint8_t t2 = inv[col * k + j]; inv[col * k + j] = inv[piv * k + j]; inv[piv * k + j] = t2;
            }
        }
        uint8_t sc = gf_inv(mat[col * k + col]);
        if (sc != 1) {
            for (int j = 0; j < k; j++) {
                mat[col * k + j] = gf_mul(mat[col * k + j], sc);
                inv[col * k + j] = gf_mul(inv[col * k + j], sc);
            }
        }
        for (int r = 0; r < k; r++) {
            if (r == col) continue;
            uint8_t f = mat[r * k + col];
            if (!f) continue;
            for (int j = 0; j < k; j++) {
                mat[r * k + j] ^= gf_mul(f, mat[col * k + j]);
                inv[r * k + j] ^= gf_mul(f, inv[col * k + j]);
            }
        }
    }
    int pos = 0;
    uint8_t tmp[1280];
    for (int i = 0; i < k && pos < total_len; i++) {
        int cp = total_len - pos < shard_len ? total_len - pos : shard_len;
        if (shards[i]) {
            memcpy(out + pos, shards[i], (size_t)cp);
        } else {
            memset(tmp, 0, (size_t)cp);
            for (int r = 0; r < k; r++) {
                uint8_t coeff = inv[i * k + r];
                if (!coeff) continue;
                const uint8_t *row = g_gf_mul + ((int)coeff << 8);
                const uint8_t *src = shards[pick[r]];
                for (int b = 0; b < cp; b++) tmp[b] ^= row[src[b]];
            }
            memcpy(out + pos, tmp, (size_t)cp);
        }
        pos += cp;
    }
    return total_len;
}

// ============================================================================
// 3. TARGET PARSER (LAN 12-char, WAN W..., BDK@slug#pin, blooddesk://w/..., http(s)://)
// ============================================================================

typedef struct {
    char host[192];
    uint16_t port;
    char pin[128];
    int tls;
} ParsedTarget;

static int vw_b32_val(char c) {
    if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    if (c == 'O') return 0;
    if (c == 'I' || c == 'L') return 1;
    const char *a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const char *p = strchr(a, c);
    return p ? (int)(p - a) : -1;
}

static uint16_t vw_crc16_ccitt(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (int b = 0; b < 8; b++) crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
    }
    return crc;
}

static int vw_parse_port_strict(const char *s, uint16_t *port_io) {
    if (!s || !s[0]) return -1;
    unsigned long pv = 0;
    for (const char *q = s; *q; q++) {
        if (*q < '0' || *q > '9') return -1;
        pv = pv * 10ul + (unsigned long)(*q - '0');
        if (pv > 65535ul) return -1;
    }
    if (pv == 0) return -1;
    *port_io = (uint16_t)pv;
    return 0;
}

static int vw_split_host_port(const char *in, char *host_out, size_t host_cap, uint16_t *port_io) {
    if (in[0] == '[') {
        const char *rb = strchr(in + 1, ']');
        if (!rb || rb == in + 1) return -1;
        size_t hl = (size_t)(rb - (in + 1));
        if (hl >= host_cap) hl = host_cap - 1;
        memcpy(host_out, in + 1, hl);
        host_out[hl] = '\0';
        if (rb[1] == '\0') return 0;
        if (rb[1] == ':') return vw_parse_port_strict(rb + 2, port_io);
        return -1;
    }
    const char *col = strrchr(in, ':');
    if (col && col == strchr(in, ':')) {
        if (col == in) return -1;
        if (vw_parse_port_strict(col + 1, port_io) != 0) return -1;
        size_t hl = (size_t)(col - in);
        if (hl >= host_cap) hl = host_cap - 1;
        memcpy(host_out, in, hl);
        host_out[hl] = '\0';
        return 0;
    }
    snprintf(host_out, host_cap, "%s", in);
    return host_out[0] ? 0 : -1;
}

// WAN codes and links leave out ".trycloudflare.com"; a name without a dot gets it back.
static int vw_set_wan_host(const char *name, ParsedTarget *out) {
    char full[224];
    int short_name = !strchr(name, '.') && !strchr(name, ':');
    snprintf(full, sizeof(full), "%s%s", name, short_name ? ".trycloudflare.com" : "");
    return vw_split_host_port(full, out->host, sizeof(out->host), &out->port);
}

// Decodes a WAN pairing code ("W..."): mode bit, 6-bit length, 20-bit PIN, host name, 10-bit CRC (see
// format_wan_pair_code in src/qr.blood). The CRC keeps plain computer names that start with W out of here.
static int vw_parse_wan_code(const char *clean, int cn, ParsedTarget *out) {
    if (cn <= 8 || clean[0] != 'W') return 0;
    uint8_t bits[660] = {0};
    int nb = 0;
    for (int i = 1; i < cn && nb + 5 <= 660; i++) {
        int v = vw_b32_val(clean[i]);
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
    if (got != (vw_crc16_ccitt(packed, (size_t)(end + 7) / 8u) & 0x03FFu)) return 0;
    char slug[64] = {0};
    for (int i = 0; i < tlen; i++) {
        int v = 0;
        for (int b = 0; b < width; b++) v = (v << 1) | bits[pos++];
        if (mode) {
            int safe = (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9') ||
                       v == '.' || v == '-' || v == ':' || v == '[' || v == ']';
            if (!safe) return 0;
        } else if (v > 26) {
            return 0;
        }
        slug[i] = mode ? (char)v : (v == 26 ? '-' : (char)('a' + v));
    }
    out->port = 443; out->tls = 1;
    if (vw_set_wan_host(slug, out) != 0) return 0;
    if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", (unsigned)pv);
    return 1;
}

static int parse_viewer_target(const char *raw_target, const char *opt_pin, ParsedTarget *out) {
    memset(out, 0, sizeof(*out));
    out->port = 21118;
    if (opt_pin && opt_pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", opt_pin);
    if (!raw_target || !raw_target[0]) return -1;

    char s[320];
    snprintf(s, sizeof(s), "%s", raw_target);
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\r' || p[len - 1] == '\n')) p[--len] = '\0';
    if (len == 0) return -1;

    // 1. http(s):// or ws(s)://
    if (_strnicmp(p, "https://", 8) == 0 || _strnicmp(p, "wss://", 6) == 0 ||
        _strnicmp(p, "http://", 7) == 0  || _strnicmp(p, "ws://", 5) == 0) {
        int tls = (_strnicmp(p, "https://", 8) == 0 || _strnicmp(p, "wss://", 6) == 0);
        char *rest = strstr(p, "://") + 3;
        out->tls = tls;
        out->port = tls ? 443 : 21118;
        char *hash = strchr(rest, '#');
        if (hash) {
            *hash++ = '\0';
            if (_strnicmp(hash, "pin=", 4) == 0) hash += 4;
            if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash);
        }
        char *q = strchr(rest, '?');
        if (q) {
            *q++ = '\0';
            if (!out->pin[0]) {
                char *qp = q;
                while (*qp) {
                    char *amp = strchr(qp, '&');
                    size_t ql = amp ? (size_t)(amp - qp) : strlen(qp);
                    if (ql > 4 && _strnicmp(qp, "pin=", 4) == 0) {
                        size_t k = ql - 4;
                        if (k >= sizeof(out->pin)) k = sizeof(out->pin) - 1;
                        memcpy(out->pin, qp + 4, k);
                        out->pin[k] = '\0';
                        break;
                    }
                    if (!amp) break;
                    qp = amp + 1;
                }
            }
        }
        char *sl = strchr(rest, '/');
        if (sl) *sl = '\0';
        if (vw_split_host_port(rest, out->host, sizeof(out->host), &out->port) != 0) return -1;
        return out->host[0] ? 0 : -1;
    }

    // 2. blooddesk://w/<host[:port]>/<pin>
    if (_strnicmp(p, "blooddesk://w/", 14) == 0) {
        char *rest = p + 14;
        char *q = strchr(rest, '?');
        if (q) *q = '\0';
        char *sl = strchr(rest, '/');
        if (!sl) return -1;
        *sl++ = '\0';
        if (*sl && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", sl);
        out->tls = 1; out->port = 443;
        if (vw_set_wan_host(rest, out) != 0) return -1;
        return out->host[0] ? 0 : -1;
    }

    // 2b. blooddesk://p/<code>?id=...
    if (_strnicmp(p, "blooddesk://p/", 14) == 0) {
        p += 14;
        char *q = strchr(p, '?');
        if (q) *q = '\0';
        len = strlen(p);
    }

    // 3. BDK@<slug-or-host>#<pin>
    if (_strnicmp(p, "bdk@", 4) == 0) {
        char *rest = p + 4;
        char *hash = strchr(rest, '#');
        if (hash) {
            *hash++ = '\0';
            if (_strnicmp(hash, "pin=", 4) == 0) hash += 4;
            if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash);
        }
        out->tls = 1; out->port = 443;
        if (vw_set_wan_host(rest, out) != 0) return -1;
        return out->host[0] ? 0 : -1;
    }

    // 4. Clean 12-char LAN or W... WAN pairing codes
    char clean[140];
    int cn = 0;
    for (size_t i = 0; i < len && cn < 132; i++) {
        if (p[i] != ' ' && p[i] != '-') {
            clean[cn++] = (p[i] >= 'a' && p[i] <= 'z') ? (char)(p[i] - 32) : p[i];
        }
    }
    clean[cn] = '\0';
    const char *c12 = (cn == 15 && strncmp(clean, "BDK", 3) == 0) ? (clean + 3) : clean;
    if ((cn == 12 || c12 != clean) && !strchr(p, '.') && !strchr(p, ':')) {
        uint64_t v60 = 0;
        int ok = 1;
        for (int i = 0; i < 12; i++) {
            int v = vw_b32_val(c12[i]);
            if (v < 0) { ok = 0; break; }
            v60 = (v60 << 5) | (uint64_t)v;
        }
        uint32_t pv = (uint32_t)((v60 >> 8) & 0xFFFFFu);
        uint8_t chk[7] = { (uint8_t)(v60 >> 52), (uint8_t)(v60 >> 44), (uint8_t)(v60 >> 36), (uint8_t)(v60 >> 28),
                           (uint8_t)(pv >> 16), (uint8_t)(pv >> 8), (uint8_t)pv };
        // The CRC-8 and PIN range tell a code from a 12-letter computer name such as "workstation1".
        if (ok && pv <= 999999u && (vw_crc16_ccitt(chk, 7) & 0xFFu) == (uint32_t)(v60 & 0xFFu)) {
            snprintf(out->host, sizeof(out->host), "%u.%u.%u.%u",
                (unsigned)chk[0], (unsigned)chk[1], (unsigned)chk[2], (unsigned)chk[3]);
            out->port = 21118; out->tls = 0;
            if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", (unsigned)pv);
            return 0;
        }
    }
    if ((cn == 20 || (cn == 23 && strncmp(clean, "BDK", 3) == 0)) && !strchr(p, '.') && !strchr(p, ':')) {
        const char *c20 = (cn == 23) ? (clean + 3) : clean;
        uint8_t raw[12] = {0};
        uint32_t acc = 0;
        int bits = 0, out_i = 0, ok = 1;
        for (int i = 0; i < 20; i++) {
            int v = vw_b32_val(c20[i]);
            if (v < 0) { ok = 0; break; }
            acc = (acc << 5) | (uint32_t)v; bits += 5;
            if (bits >= 8 && out_i < 12) { bits -= 8; raw[out_i++] = (uint8_t)((acc >> bits) & 0xFF); }
        }
        if (ok) {
            uint16_t crc = vw_crc16_ccitt(raw, 10);
            uint16_t want = (uint16_t)(((uint16_t)raw[10] << 8) | raw[11]);
            uint16_t port = (uint16_t)(((uint16_t)raw[4] << 8) | raw[5]);
            uint32_t pv = ((uint32_t)raw[6] << 24) | ((uint32_t)raw[7] << 16) | ((uint32_t)raw[8] << 8) | raw[9];
            if (crc == want && port > 0 && pv <= 999999999u) {
                snprintf(out->host, sizeof(out->host), "%u.%u.%u.%u", raw[0], raw[1], raw[2], raw[3]);
                out->port = port; out->tls = (port == 443);
                if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", pv);
                return 0;
            }
        }
    }
    if (!strchr(p, '.') && !strchr(p, ':') && vw_parse_wan_code(clean, cn, out)) return 0;

    // 5. Bare host[:port]
    if (vw_split_host_port(p, out->host, sizeof(out->host), &out->port) != 0) return -1;
    if (out->port == 443) out->tls = 1;
    return out->host[0] ? 0 : -1;
}

// ============================================================================
// 4. MEDIA FOUNDATION LOW-LATENCY H.264 DECODER + D3D11 FLIP-MODEL PRESENTER
// ============================================================================

typedef struct {
    ID3D11Device                *dev;
    ID3D11DeviceContext         *ctx;
    IDXGISwapChain              *sc;
    ID3D11VideoDevice           *vdev;
    ID3D11VideoContext          *vctx;
    ID3D11VideoProcessorEnumerator *vpenum;
    ID3D11VideoProcessor        *vp;
    ID3D11Texture2D             *nv12_tex;
    ID3D11VideoProcessorInputView  *in_view;
    ID3D11VideoProcessorOutputView *out_view;
    IMFDXGIDeviceManager        *dxgi_mgr;
    UINT                         dxgi_token;
    uint32_t vp_w, vp_h;
    uint32_t sc_w, sc_h;
    int gpu_ready;
    int hw_dec_active;
    int allow_tearing;

    // Cached zero-copy NVDEC VideoProcessorInputViews (avoids per-frame COM create/release spikes!)
    ID3D11Texture2D                *zv_tex[16];
    UINT                            zv_sub[16];
    ID3D11VideoProcessorInputView  *zv_view[16];
    int                             zv_count;

    // Pooled MF input sample/buffer (avoids per-frame MFCreateSample/MFCreateMemoryBuffer!)
    IMFSample                      *in_samp;
    IMFMediaBuffer                 *in_buf;
    size_t                          in_buf_cap;

    // Media Foundation H.264 / H.265 (HEVC) decoder
    IMFTransform *dec;
    uint32_t dec_w, dec_h;
    int dec_is_hevc;
    int hevc_unavail;
    uint32_t out_stride;
    uint32_t out_h;
    int in_full_range; // 1 = 0..255 full range, 0 = 16..235 studio swing
    int in_bt709;      // 1 = BT.709, 0 = BT.601
    int cs_dirty;
    int mf_started;
    int64_t pts;

    // Dedicated CPU NV12 repack scratch (never aliases bgra)
    uint8_t *nv12_pack;
    size_t nv12_pack_cap;

    // CPU fallback BGRA buffer (for headless/WARP VMs or screenshot capture)
    uint8_t *bgra;
    uint32_t bgra_w, bgra_h;
    size_t bgra_cap;
    int has_bgra;

    // Current video rect inside client window (for 1:1 mouse coordinate mapping)
    RECT video_rc;
} VideoPipeline;

static void vp_clear_zv_cache(VideoPipeline *v) {
    for (int i = 0; i < v->zv_count; i++) {
        if (v->zv_view[i]) { ID3D11VideoProcessorInputView_Release(v->zv_view[i]); v->zv_view[i] = NULL; }
        if (v->zv_tex[i])  { ID3D11Texture2D_Release(v->zv_tex[i]); v->zv_tex[i] = NULL; }
        v->zv_sub[i] = 0;
    }
    v->zv_count = 0;
}

static void vp_release_views(VideoPipeline *v) {
    vp_clear_zv_cache(v);
    if (v->in_view)  { ID3D11VideoProcessorInputView_Release(v->in_view); v->in_view = NULL; }
    if (v->nv12_tex) { ID3D11Texture2D_Release(v->nv12_tex); v->nv12_tex = NULL; }
    if (v->vp)       { ID3D11VideoProcessor_Release(v->vp); v->vp = NULL; }
    if (v->vpenum)   { ID3D11VideoProcessorEnumerator_Release(v->vpenum); v->vpenum = NULL; }
    v->vp_w = 0; v->vp_h = 0;
}

static void vp_release_outview(VideoPipeline *v) {
    if (v->out_view) { ID3D11VideoProcessorOutputView_Release(v->out_view); v->out_view = NULL; }
}

static void vp_destroy_d3d(VideoPipeline *v) {
    vp_release_views(v);
    vp_release_outview(v);
    if (v->dxgi_mgr) { IMFDXGIDeviceManager_Release(v->dxgi_mgr); v->dxgi_mgr = NULL; }
    if (v->vctx) { ID3D11VideoContext_Release(v->vctx); v->vctx = NULL; }
    if (v->vdev) { ID3D11VideoDevice_Release(v->vdev); v->vdev = NULL; }
    if (v->sc)   { IDXGISwapChain_Release(v->sc); v->sc = NULL; }
    if (v->ctx)  { ID3D11DeviceContext_Release(v->ctx); v->ctx = NULL; }
    if (v->dev)  { ID3D11Device_Release(v->dev); v->dev = NULL; }
    v->gpu_ready = 0;
    v->hw_dec_active = 0;
}

static void vp_destroy_dec(VideoPipeline *v) {
    vp_clear_zv_cache(v);
    if (v->in_buf)  { IMFMediaBuffer_Release(v->in_buf); v->in_buf = NULL; }
    if (v->in_samp) { IMFSample_Release(v->in_samp); v->in_samp = NULL; }
    v->in_buf_cap = 0;
    if (v->dec) {
        IMFTransform_ProcessMessage(v->dec, MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        IMFTransform_ProcessMessage(v->dec, MFT_MESSAGE_COMMAND_FLUSH, 0);
        IMFTransform_Release(v->dec);
        v->dec = NULL;
    }
    v->dec_w = 0; v->dec_h = 0;
    v->dec_is_hevc = 0;
}

static int vp_create_outview(VideoPipeline *v) {
    vp_release_outview(v);
    if (!v->sc || !v->vdev || !v->vpenum) return -1;
    ID3D11Texture2D *bb = NULL;
    if (FAILED(IDXGISwapChain_GetBuffer(v->sc, 0, &IID_ID3D11Texture2D, (void **)&bb))) return -1;
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovd;
    memset(&ovd, 0, sizeof(ovd));
    ovd.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    HRESULT hr = ID3D11VideoDevice_CreateVideoProcessorOutputView(
        v->vdev, (ID3D11Resource *)bb, v->vpenum, &ovd, &v->out_view);
    ID3D11Texture2D_Release(bb);
    return SUCCEEDED(hr) ? 0 : -1;
}

static int vp_init_d3d(VideoPipeline *v, HWND hwnd, uint32_t w, uint32_t h) {
    vp_destroy_d3d(v);
    if (w < 64) w = 64;
    if (h < 64) h = 64;
    DXGI_SWAP_CHAIN_DESC sd;
    memset(&sd, 0, sizeof(sd));
    sd.BufferCount = 2;
    sd.BufferDesc.Width = w;
    sd.BufferDesc.Height = h;
    sd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING;

    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    v->allow_tearing = 1;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        &fl, 1, D3D11_SDK_VERSION, &sd, &v->sc, &v->dev, NULL, &v->ctx);
    if (FAILED(hr)) {
        sd.Flags = 0;
        v->allow_tearing = 0;
        hr = D3D11CreateDeviceAndSwapChain(
            NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            &fl, 1, D3D11_SDK_VERSION, &sd, &v->sc, &v->dev, NULL, &v->ctx);
    }
    if (FAILED(hr)) {
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
        sd.Flags = 0;
        v->allow_tearing = 0;
        hr = D3D11CreateDeviceAndSwapChain(
            NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            &fl, 1, D3D11_SDK_VERSION, &sd, &v->sc, &v->dev, NULL, &v->ctx);
    }
    if (FAILED(hr)) return -1;

    // Cap GPU frame queue latency to 1 frame (eliminates 2-3 frames / 16-50 ms of hidden DWM flip latency!).
    IDXGIDevice1 *dxgi1 = NULL;
    if (SUCCEEDED(ID3D11Device_QueryInterface(v->dev, &BD_IID_IDXGIDevice1, (void **)&dxgi1)) && dxgi1) {
        IDXGIDevice1_SetMaximumFrameLatency(dxgi1, 1);
        IDXGIDevice1_Release(dxgi1);
    }

    if (FAILED(ID3D11Device_QueryInterface(v->dev, &BD_IID_ID3D11VideoDevice, (void **)&v->vdev)) ||
        FAILED(ID3D11DeviceContext_QueryInterface(v->ctx, &BD_IID_ID3D11VideoContext, (void **)&v->vctx))) {
        vp_destroy_d3d(v);
        return -2;
    }
    ID3D10Multithread *mt = NULL;
    if (SUCCEEDED(ID3D11Device_QueryInterface(v->dev, &BD_IID_ID3D10Multithread, (void **)&mt)) && mt) {
        ID3D10Multithread_SetMultithreadProtected(mt, TRUE);
        ID3D10Multithread_Release(mt);
    }
    if (SUCCEEDED(MFCreateDXGIDeviceManager(&v->dxgi_token, &v->dxgi_mgr)) && v->dxgi_mgr) {
        if (FAILED(IMFDXGIDeviceManager_ResetDevice(v->dxgi_mgr, (IUnknown *)v->dev, v->dxgi_token))) {
            IMFDXGIDeviceManager_Release(v->dxgi_mgr);
            v->dxgi_mgr = NULL;
        }
    }
    v->sc_w = w; v->sc_h = h;
    v->gpu_ready = 1;
    return 0;
}

static void vp_resize_swapchain(VideoPipeline *v, uint32_t w, uint32_t h) {
    if (!v->gpu_ready || !v->sc || w < 16 || h < 16) return;
    if (v->sc_w == w && v->sc_h == h) return;
    vp_release_outview(v);
    UINT rflags = v->allow_tearing ? DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING : 0u;
    if (SUCCEEDED(IDXGISwapChain_ResizeBuffers(v->sc, 0, w, h, DXGI_FORMAT_UNKNOWN, rflags))) {
        v->sc_w = w; v->sc_h = h;
        if (v->vpenum) vp_create_outview(v);
    }
}

static void vp_apply_colorspace(VideoPipeline *v) {
    if (!v->vctx || !v->vp) return;
    // D3D11_VIDEO_PROCESSOR_COLOR_SPACE: Nominal_Range 1=16..235 (studio), 2=0..255 (full); YCbCr_Matrix 0=BT.601, 1=BT.709.
    // Note: opposite numbering from MFNominalRange (1=0..255, 2=16..235).
    D3D11_VIDEO_PROCESSOR_COLOR_SPACE in_cs;
    memset(&in_cs, 0, sizeof(in_cs));
    in_cs.Nominal_Range = v->in_full_range ? 2u : 1u;
    in_cs.YCbCr_Matrix = v->in_bt709 ? 1u : 0u;
    ID3D11VideoContext_VideoProcessorSetStreamColorSpace(v->vctx, v->vp, 0, &in_cs);
    D3D11_VIDEO_PROCESSOR_COLOR_SPACE out_cs;
    memset(&out_cs, 0, sizeof(out_cs));
    out_cs.RGB_Range = 0u; // full-range RGB 0..255 output to swapchain
    ID3D11VideoContext_VideoProcessorSetOutputColorSpace(v->vctx, v->vp, &out_cs);
    v->cs_dirty = 0;
}

static int vp_ensure_nv12_pipeline(VideoPipeline *v, uint32_t fw, uint32_t fh) {
    if (!v->gpu_ready) return -1;
    if (v->vp && v->vp_w == fw && v->vp_h == fh && v->nv12_tex && v->in_view) {
        if (v->cs_dirty) vp_apply_colorspace(v);
        if (!v->out_view) return vp_create_outview(v);
        return 0;
    }
    vp_release_views(v);
    vp_release_outview(v);

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd;
    memset(&cd, 0, sizeof(cd));
    cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    cd.InputWidth = fw; cd.InputHeight = fh;
    cd.OutputWidth = v->sc_w ? v->sc_w : fw;
    cd.OutputHeight = v->sc_h ? v->sc_h : fh;
    cd.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;

    if (FAILED(ID3D11VideoDevice_CreateVideoProcessorEnumerator(v->vdev, &cd, &v->vpenum))) return -1;
    if (FAILED(ID3D11VideoDevice_CreateVideoProcessor(v->vdev, v->vpenum, 0, &v->vp))) { vp_release_views(v); return -2; }

    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = fw; td.Height = fh; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_NV12;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_DECODER;
    if (FAILED(ID3D11Device_CreateTexture2D(v->dev, &td, NULL, &v->nv12_tex))) {
        td.BindFlags = 0;
        if (FAILED(ID3D11Device_CreateTexture2D(v->dev, &td, NULL, &v->nv12_tex))) {
            vp_release_views(v);
            return -3;
        }
    }

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd;
    memset(&ivd, 0, sizeof(ivd));
    ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    if (FAILED(ID3D11VideoDevice_CreateVideoProcessorInputView(
            v->vdev, (ID3D11Resource *)v->nv12_tex, v->vpenum, &ivd, &v->in_view))) {
        vp_release_views(v);
        return -4;
    }
    if (vp_create_outview(v) != 0) { vp_release_views(v); return -5; }

    vp_apply_colorspace(v);
    D3D11_VIDEO_COLOR bg;
    memset(&bg, 0, sizeof(bg));
    bg.RGBA.R = 0.043f; bg.RGBA.G = 0.047f; bg.RGBA.B = 0.055f; bg.RGBA.A = 1.0f;
    ID3D11VideoContext_VideoProcessorSetOutputBackgroundColor(v->vctx, v->vp, FALSE, &bg);

    v->vp_w = fw; v->vp_h = fh;
    return v->out_view ? 0 : -6;
}

static RECT compute_fit_rect(int win_w, int win_h, int src_w, int src_h) {
    RECT r = {0, 0, win_w, win_h};
    if (win_w <= 0 || win_h <= 0 || src_w <= 0 || src_h <= 0) return r;
    double sa = (double)src_w / (double)src_h;
    double wa = (double)win_w / (double)win_h;
    int dw = win_w, dh = win_h;
    if (wa > sa) dw = (int)(win_h * sa + 0.5);
    else         dh = (int)(win_w / sa + 0.5);
    r.left = (win_w - dw) / 2;
    r.top  = (win_h - dh) / 2;
    r.right = r.left + dw;
    r.bottom = r.top + dh;
    return r;
}

// NV12 -> BGRA fallback honoring decoded nominal range (studio 16..235 vs full 0..255) and matrix (BT.601 vs BT.709).
static void nv12_to_bgra(const uint8_t *nv12, uint32_t stride, uint32_t aligned_h, uint32_t w, uint32_t h, uint8_t *bgra, int full_range, int bt709) {
    const uint8_t *y_plane = nv12;
    const uint8_t *uv_plane = nv12 + (size_t)stride * (size_t)aligned_h;
    int cy, crv, cgu, cgv, cbu, y_off;
    if (full_range) {
        y_off = 0; cy = 256;
        if (bt709) { crv = 403; cgu = 48;  cgv = 120; cbu = 475; }
        else       { crv = 359; cgu = 88;  cgv = 183; cbu = 454; }
    } else {
        y_off = 16; cy = 298;
        if (bt709) { crv = 459; cgu = 55;  cgv = 136; cbu = 541; }
        else       { crv = 409; cgu = 100; cgv = 208; cbu = 516; }
    }
    for (uint32_t y = 0; y < h; y++) {
        const uint8_t *yr = y_plane + (size_t)y * stride;
        const uint8_t *uvr = uv_plane + (size_t)(y >> 1) * stride;
        uint8_t *dst = bgra + (size_t)y * w * 4u;
        for (uint32_t x = 0; x < w; x++) {
            int Y = (int)yr[x] - y_off;
            int U = (int)uvr[(x & ~1u)] - 128;
            int V = (int)uvr[(x & ~1u) + 1] - 128;
            if (Y < 0) Y = 0;
            int C = cy * Y + 128;
            int r = (C + crv * V) >> 8;
            int g = (C - cgu * U - cgv * V) >> 8;
            int b = (C + cbu * U) >> 8;
            dst[x * 4 + 0] = (uint8_t)(b < 0 ? 0 : (b > 255 ? 255 : b));
            dst[x * 4 + 1] = (uint8_t)(g < 0 ? 0 : (g > 255 ? 255 : g));
            dst[x * 4 + 2] = (uint8_t)(r < 0 ? 0 : (r > 255 ? 255 : r));
            dst[x * 4 + 3] = 255;
        }
    }
}

static void mf_read_output_colorspace(VideoPipeline *v, IMFMediaType *ot) {
    UINT32 nom = 0, mtx = 0;
    int full_r = 0;
    int bt709 = (v->dec_h >= 720u) ? 1 : 0;
    IMFMediaType *cur = NULL;
    if (SUCCEEDED(IMFTransform_GetOutputCurrentType(v->dec, 0, &cur)) && cur) {
        IMFMediaType_GetUINT32(cur, &MF_MT_VIDEO_NOMINAL_RANGE, &nom);
        IMFMediaType_GetUINT32(cur, &MF_MT_YUV_MATRIX, &mtx);
        IMFMediaType_Release(cur);
    }
    if (nom == 0 && ot) IMFMediaType_GetUINT32(ot, &MF_MT_VIDEO_NOMINAL_RANGE, &nom);
    if (mtx == 0 && ot) IMFMediaType_GetUINT32(ot, &MF_MT_YUV_MATRIX, &mtx);
    if (nom == MFNominalRange_0_255) full_r = 1;
    else if (nom == MFNominalRange_16_235) full_r = 0;
    if (mtx == MFVideoTransferMatrix_BT709) bt709 = 1;
    else if (mtx == MFVideoTransferMatrix_BT601) bt709 = 0;
    if (full_r != v->in_full_range || bt709 != v->in_bt709 || !v->vp) {
        v->in_full_range = full_r;
        v->in_bt709 = bt709;
        v->cs_dirty = 1;
    }
}

static int mf_configure_nv12_out(VideoPipeline *v) {
    for (DWORD i = 0; i < 16; i++) {
        IMFMediaType *ot = NULL;
        HRESULT hr = IMFTransform_GetOutputAvailableType(v->dec, 0, i, &ot);
        if (FAILED(hr)) break;
        GUID sub = {0};
        IMFMediaType_GetGUID(ot, &MF_MT_SUBTYPE, &sub);
        if (memcmp(&sub, &MFVideoFormat_NV12, sizeof(GUID)) == 0) {
            hr = IMFTransform_SetOutputType(v->dec, 0, ot, 0);
            if (SUCCEEDED(hr)) {
                UINT64 fsz = 0;
                if (SUCCEEDED(IMFMediaType_GetUINT64(ot, &MF_MT_FRAME_SIZE, &fsz))) {
                    v->out_h = (uint32_t)(fsz & 0xFFFFFFFFu);
                    uint32_t ow = (uint32_t)(fsz >> 32);
                    v->out_stride = ow;
                }
                UINT32 st = 0;
                if (SUCCEEDED(IMFMediaType_GetUINT32(ot, &MF_MT_DEFAULT_STRIDE, &st)) && (int32_t)st > 0) {
                    v->out_stride = (uint32_t)(int32_t)st;
                }
                if (v->out_stride < v->dec_w) v->out_stride = v->dec_w;
                if (v->out_h < v->dec_h) v->out_h = v->dec_h;
                mf_read_output_colorspace(v, ot);
                IMFMediaType_Release(ot);
                return 0;
            }
        }
        IMFMediaType_Release(ot);
    }
    return -1;
}

static int vp_detect_hevc_nal(const uint8_t *nal, size_t nlen) {
    // Check first few Annex-B start codes for HEVC VPS(32)/SPS(33)/PPS(34) with nuh_layer_id=0, temporal_id>=1
    int checked = 0;
    for (size_t i = 0; i + 5 < nlen && checked < 6; ) {
        if (nal[i] == 0 && nal[i + 1] == 0) {
            size_t sc = 0;
            if (nal[i + 2] == 1) sc = 3;
            else if (i + 6 < nlen && nal[i + 2] == 0 && nal[i + 3] == 1) sc = 4;
            if (sc) {
                uint8_t b0 = nal[i + sc];
                uint8_t b1 = nal[i + sc + 1];
                uint8_t htype = (uint8_t)((b0 >> 1) & 0x3Fu);
                if ((b0 & 0x81u) == 0 && b1 == 0x01u && (htype == 32u || htype == 33u || htype == 34u)) return 1;
                if ((b0 & 0x80u) == 0 && ((b0 & 0x1Fu) == 7u || (b0 & 0x1Fu) == 8u || (b0 & 0x1Fu) == 5u)) return 0;
                checked++;
                i += sc + 2;
                continue;
            }
        }
        i++;
    }
    return 0;
}

static IMFTransform *vp_create_hevc_mft(void) {
    MFT_REGISTER_TYPE_INFO in_info = { MFMediaType_Video, MFVideoFormat_HEVC };
    MFT_REGISTER_TYPE_INFO out_info = { MFMediaType_Video, MFVideoFormat_NV12 };
    UINT32 flags = MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER;
    IMFActivate **acts = NULL;
    UINT32 count = 0;
    IMFTransform *ret = NULL;
    if (SUCCEEDED(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, flags, &in_info, &out_info, &acts, &count)) && acts) {
        for (UINT32 i = 0; i < count && !ret; i++) {
            IMFTransform *cand = NULL;
            if (SUCCEEDED(IMFActivate_ActivateObject(acts[i], &IID_IMFTransform, (void **)&cand)) && cand) {
                UINT32 is_async = 0;
                IMFAttributes *attr = NULL;
                if (SUCCEEDED(IMFTransform_GetAttributes(cand, &attr)) && attr) {
                    IMFAttributes_GetUINT32(attr, &MF_TRANSFORM_ASYNC, &is_async);
                    IMFAttributes_Release(attr);
                }
                if (!is_async) ret = cand;
                else IMFTransform_Release(cand);
            }
        }
        for (UINT32 i = 0; i < count; i++) IMFActivate_Release(acts[i]);
        CoTaskMemFree(acts);
    }
    return ret;
}

static int vp_init_h264_decoder(VideoPipeline *v, uint32_t w, uint32_t h, int is_hevc) {
    if (is_hevc && v->hevc_unavail) is_hevc = 0;
    if (v->dec && v->dec_w == w && v->dec_h == h && v->dec_is_hevc == is_hevc) return 0;
    vp_destroy_dec(v);
    if (!v->mf_started) {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_LITE))) return -1;
        v->mf_started = 1;
    }

    int try_hevc = is_hevc;
retry_codec:
    if (try_hevc) {
        v->dec = vp_create_hevc_mft();
        if (!v->dec) {
            v->hevc_unavail = 1;
            try_hevc = 0;
            goto retry_codec;
        }
    } else {
        HRESULT hr = CoCreateInstance(&BD_CLSID_MSH264_DEC, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&v->dec);
        if (FAILED(hr) || !v->dec) return -2;
    }

    // Enable zero-reordering low-latency decode mode (<2 ms frame delay!)
    IMFAttributes *attr = NULL;
    if (SUCCEEDED(IMFTransform_GetAttributes(v->dec, &attr)) && attr) {
        IMFAttributes_SetUINT32(attr, &BD_MF_LOW_LATENCY, 1);
        IMFAttributes_Release(attr);
    }
    ICodecAPI *capi = NULL;
    if (SUCCEEDED(IMFTransform_QueryInterface(v->dec, &BD_IID_ICodecAPI, (void **)&capi)) && capi) {
        VARIANT vt;
        VariantInit(&vt);
        vt.vt = VT_BOOL;
        vt.boolVal = VARIANT_TRUE;
        ICodecAPI_SetValue(capi, &BD_CODECAPI_AVLowLatencyMode, &vt);
        ICodecAPI_Release(capi);
    }

    // Attach D3D11 DXGI device manager so MFT decodes 100% on GPU hardware (NVDEC/QSV/VCN)!
    v->hw_dec_active = 0;
    if (v->dxgi_mgr) {
        if (SUCCEEDED(IMFTransform_ProcessMessage(v->dec, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)v->dxgi_mgr))) {
            v->hw_dec_active = 1;
        }
    }

    IMFMediaType *in_t = NULL;
    if (FAILED(MFCreateMediaType(&in_t))) { vp_destroy_dec(v); return -3; }
    IMFMediaType_SetGUID(in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_t, &MF_MT_SUBTYPE, try_hevc ? &MFVideoFormat_HEVC : &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(in_t, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | (UINT64)h);
    IMFMediaType_SetUINT32(in_t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    HRESULT hr = IMFTransform_SetInputType(v->dec, 0, in_t, 0);
    IMFMediaType_Release(in_t);
    if (FAILED(hr)) {
        vp_destroy_dec(v);
        if (try_hevc) { v->hevc_unavail = 1; try_hevc = 0; goto retry_codec; }
        return -4;
    }

    v->dec_w = w; v->dec_h = h;
    v->dec_is_hevc = try_hevc;
    v->out_stride = w; v->out_h = h;
    v->in_full_range = 0;
    v->in_bt709 = (h >= 720u) ? 1 : 0;
    v->cs_dirty = 1;
    if (mf_configure_nv12_out(v) != 0) {
        vp_destroy_dec(v);
        if (try_hevc) { v->hevc_unavail = 1; try_hevc = 0; goto retry_codec; }
        return -5;
    }

    IMFTransform_ProcessMessage(v->dec, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    IMFTransform_ProcessMessage(v->dec, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    v->pts = 0;
    return 0;
}

// ============================================================================
// 5. GLOBAL VIEWER STATE, NETWORKING (WinHTTP WS + BDU1 UDP FEC), INPUT & HUD
// ============================================================================

typedef struct {
    uint32_t frame_id;
    uint32_t aead_seq;
    uint32_t total_len;
    uint16_t shard_len;
    uint8_t  k, m, flags;
    int      received;
    int      data_received;
    int      decoded;
    uint64_t first_us;
    uint8_t *shards[128];
} UdpSlot;

typedef struct {
    WAVEHDR  hdr;
    int16_t  pcm[AUD_MAX_SAMPLES];
    int      prepared;
} AudSlot;

typedef struct {
    ParsedTarget tgt;
    HWND hwnd;
    HWND hud_hwnd;
    HWND overlay_hwnd;
    HFONT f_ui;
    HFONT f_mono;
    HBRUSH bg_brush;
    CRITICAL_SECTION rx_cs;
    CRITICAL_SECTION tx_cs;
    CRITICAL_SECTION vid_cs;
    CRITICAL_SECTION aud_cs;
    CRITICAL_SECTION status_cs;
    CRITICAL_SECTION upload_cs;

    HINTERNET hSession, hConnect, hWs;
    HINTERNET hUpSession, hUpConnect, hUpReq;
    volatile LONG running;
    volatile LONG authed;
    volatile LONG e2ee_on;
    volatile LONG udp_active;
    volatile LONG udp_stop;
    volatile LONG grab_keys;
    volatile LONG fullscreen;
    volatile LONG quality; // 1=HD, 2=4G
    uint8_t mon_count, mon_active; // UI thread, last confirmed MonitorInfo
    int mon_menu_open;
    volatile LONG audio_on;
    volatile LONG connecting;
    volatile LONG disconnected;
    volatile LONG auth_rejected;
    HANDLE reconnect_event;
    int ov_hover; // 0=none, 1=reconnect, 2=close
    int ov_tracking;

    // Saved windowed rect for F11 fullscreen restore
    RECT saved_rect;
    DWORD saved_style;

    // Crypto + session HTTP token for drag-and-drop file upload
    AesGcmCtx gcm;
    AesGcmCtx pend_pin;
    AesGcmCtx pend_pass;
    int has_pend_pin;
    int has_pend_pass;
    uint32_t tx_pkt_seq;
    char http_token[160];

    // UDP
    SOCKET udp_sock;
    uint32_t udp_token;
    struct sockaddr_storage udp_dst;
    int udp_dst_len;
    HANDLE hRxThread;
    HANDLE hUdpThread;

    // Audio playback (24 kHz mono PCM via waveOut)
    HWAVEOUT hwo;
    AudSlot aud_ring[AUD_RING_SLOTS];
    int aud_next;

    // Drag-and-drop upload queue
    wchar_t *upload_q[UPLOAD_QUEUE_CAP];
    LONG upload_q_gen[UPLOAD_QUEUE_CAP];
    int upload_head, upload_tail, upload_count;
    HANDLE hUploadThread;
    volatile LONG session_gen;
    volatile LONG auth_challenged;
    char last_tgt_host[192];
    uint16_t last_tgt_port;

    // Video & metrics
    VideoPipeline vid;
    uint32_t fb_w, fb_h;
    volatile LONG fps;
    volatile LONG rtt_ms;
    volatile LONG frames_total;
    volatile LONG jpeg_warned;
    volatile LONG avg_dec_us;
    volatile LONG max_dec_us;
    volatile LONG hud_visible;
    uint64_t hud_hide_us;
    char status_text[192];
    char upload_text[128];
    volatile LONG last_clip_seq;
    uint64_t last_ping_us;
    int smoke_ms;
    char smoke_shot[260];
    int shot_saved;

    // Mouse coalescing state
    uint16_t last_mx, last_my;
    uint16_t pend_mx, pend_my;
    int mmove_dirty;
    uint64_t last_mmove_us;

    // Global keyboard hook state
    HHOOK kbd_hook;
    uint16_t held_vks[32];
    int held_count;
    int held_btns[3];
} ViewerApp;

static ViewerApp g_vw;

static void vw_set_status(const char *msg) {
    EnterCriticalSection(&g_vw.status_cs);
    snprintf(g_vw.status_text, sizeof(g_vw.status_text), "%s", msg ? msg : "");
    LeaveCriticalSection(&g_vw.status_cs);
}

static void vw_get_status(char *out, size_t cap) {
    EnterCriticalSection(&g_vw.status_cs);
    snprintf(out, cap, "%s", g_vw.status_text);
    LeaveCriticalSection(&g_vw.status_cs);
}

static void vw_set_upload_text(const char *msg) {
    EnterCriticalSection(&g_vw.status_cs);
    snprintf(g_vw.upload_text, sizeof(g_vw.upload_text), "%s", msg ? msg : "");
    LeaveCriticalSection(&g_vw.status_cs);
}

static void vw_get_upload_text(char *out, size_t cap) {
    EnterCriticalSection(&g_vw.status_cs);
    snprintf(out, cap, "%s", g_vw.upload_text);
    LeaveCriticalSection(&g_vw.status_cs);
}

static int vw_send_bdk_ex(uint8_t kind, uint8_t flags, const uint8_t *pl, size_t plen, int force_ws) {
    uint8_t stack_inner[512];
    uint8_t stack_outer[560];
    size_t in_len = 16 + plen;
    uint8_t *inner = in_len <= sizeof(stack_inner) ? stack_inner : (uint8_t *)malloc(in_len);
    if (!inner) return -1;

    EnterCriticalSection(&g_vw.tx_cs);
    uint32_t seq = g_vw.tx_pkt_seq++;
    inner[0]='B'; inner[1]='D'; inner[2]='K'; inner[3]='1';
    inner[4]=kind; inner[5]=flags; inner[6]=0; inner[7]=0;
    wr_u32le(inner + 8, seq);
    wr_u32le(inner + 12, (uint32_t)plen);
    if (plen > 0 && pl) memcpy(inner + 16, pl, plen);

    int rc = -1;
    int is_udp_input = !force_ws && (kind == BD_KIND_MOUSE_MOVE || kind == BD_KIND_MOUSE_BUTTON ||
                        kind == BD_KIND_MOUSE_WHEEL || kind == BD_KIND_KEY_EVENT);
    if (is_udp_input && g_vw.udp_active && g_vw.udp_sock != INVALID_SOCKET && g_vw.udp_dst_len > 0 &&
        g_vw.gcm.active && in_len <= 128) {
        uint8_t upkt[192];
        uint64_t useq = 0;
        int slen = gcm_seal_udp(&g_vw.gcm, inner, in_len, upkt + 16, &useq);
        if (slen > 0 && (size_t)(16 + slen) <= sizeof(upkt)) {
            upkt[0]='B'; upkt[1]='D'; upkt[2]='U'; upkt[3]='1';
            wr_u32le(upkt + 4, g_vw.udp_token);
            upkt[8] = 4; // UDP_KIND_INPUT
            upkt[9] = 0;
            wr_u16le(upkt + 10, (uint16_t)slen);
            wr_u32le(upkt + 12, (uint32_t)useq);
            int copies = (kind == BD_KIND_MOUSE_BUTTON || kind == BD_KIND_KEY_EVENT) ? 2 : 1;
            int sent = 0;
            for (int c = 0; c < copies; c++) {
                if (sendto(g_vw.udp_sock, (const char *)upkt, 16 + slen, 0,
                        (struct sockaddr *)&g_vw.udp_dst, g_vw.udp_dst_len) > 0) {
                    sent = 1;
                }
            }
            if (sent) {
                rc = 0;
                LeaveCriticalSection(&g_vw.tx_cs);
                if (inner != stack_inner) free(inner);
                return rc;
            }
        }
    }
    if (g_vw.hWs && g_vw.running) {
        if (g_vw.gcm.active && kind != BD_KIND_AUTH_PROOF) {
            size_t out_need = 16 + in_len + 16;
            uint8_t *outer = out_need <= sizeof(stack_outer) ? stack_outer : (uint8_t *)malloc(out_need);
            if (outer) {
                uint64_t aseq = 0;
                int slen = gcm_seal(&g_vw.gcm, inner, in_len, outer + 16, &aseq);
                if (slen > 0) {
                    outer[0]='B'; outer[1]='D'; outer[2]='K'; outer[3]='1';
                    outer[4]=BD_KIND_ENCRYPTED; outer[5]=1; outer[6]=0; outer[7]=0;
                    wr_u32le(outer + 8, (uint32_t)aseq);
                    wr_u32le(outer + 12, (uint32_t)slen);
                    DWORD err = WinHttpWebSocketSend(g_vw.hWs, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, outer, (DWORD)(16 + slen));
                    rc = (err == ERROR_SUCCESS) ? 0 : -1;
                }
                if (outer != stack_outer) free(outer);
            }
        } else {
            DWORD err = WinHttpWebSocketSend(g_vw.hWs, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, inner, (DWORD)in_len);
            rc = (err == ERROR_SUCCESS) ? 0 : -1;
        }
    }
    LeaveCriticalSection(&g_vw.tx_cs);
    if (inner != stack_inner) free(inner);
    return rc;
}

static int vw_send_bdk(uint8_t kind, uint8_t flags, const uint8_t *pl, size_t plen) {
    return vw_send_bdk_ex(kind, flags, pl, plen, 0);
}

static void vw_send_key_ex(uint16_t vk, int down, int force_ws) {
    uint8_t b[6];
    wr_u16le(b, vk); wr_u16le(b + 2, 0);
    b[4] = down ? 1 : 0; b[5] = 0;
    vw_send_bdk_ex(BD_KIND_KEY_EVENT, 0, b, 6, force_ws);
    if (down) {
        for (int i = 0; i < g_vw.held_count; i++) if (g_vw.held_vks[i] == vk) return;
        if (g_vw.held_count < 32) g_vw.held_vks[g_vw.held_count++] = vk;
    } else {
        for (int i = 0; i < g_vw.held_count; i++) {
            if (g_vw.held_vks[i] == vk) {
                g_vw.held_vks[i] = g_vw.held_vks[--g_vw.held_count];
                break;
            }
        }
    }
}

static void vw_send_key(uint16_t vk, int down) {
    vw_send_key_ex(vk, down, 0);
}

static void vw_release_mod_keys(void) {
    static const uint16_t mods[] = { VK_LCONTROL, VK_RCONTROL, VK_CONTROL, VK_LMENU, VK_RMENU, VK_MENU };
    for (size_t i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        uint8_t b[6];
        wr_u16le(b, mods[i]); wr_u16le(b + 2, 0); b[4] = 0; b[5] = 0;
        vw_send_bdk_ex(BD_KIND_KEY_EVENT, 0, b, 6, 1);
    }
}

static void vw_release_held_keys(void) {
    while (g_vw.held_count > 0) {
        uint16_t vk = g_vw.held_vks[--g_vw.held_count];
        uint8_t b[6];
        wr_u16le(b, vk); wr_u16le(b + 2, 0); b[4] = 0; b[5] = 0;
        vw_send_bdk(BD_KIND_KEY_EVENT, 0, b, 6);
    }
}

static int vw_any_held_btn(void) {
    return g_vw.held_btns[0] || g_vw.held_btns[1] || g_vw.held_btns[2];
}

static void vw_send_mouse_button(uint8_t btn, uint8_t down) {
    uint8_t b[2] = { btn, down };
    vw_send_bdk(BD_KIND_MOUSE_BUTTON, 0, b, 2);
}

static void vw_release_held_buttons(int drop_capture) {
    for (int i = 0; i < 3; i++) {
        if (!g_vw.held_btns[i]) continue;
        g_vw.held_btns[i] = 0;
        if (g_vw.authed) vw_send_mouse_button((uint8_t)i, 0);
    }
    if (drop_capture && g_vw.hwnd && GetCapture() == g_vw.hwnd) ReleaseCapture();
}

static void vw_place_disconnect_card(void) {
    if (!g_vw.overlay_hwnd || !g_vw.hwnd) return;
    RECT cr; GetClientRect(g_vw.hwnd, &cr);
    int w = 420, h = 116;
    if (w > cr.right - 24) w = cr.right - 24;
    if (h > cr.bottom - 24) h = cr.bottom - 24;
    if (w < 220) w = 220;
    if (h < 88) h = 88;
    MoveWindow(g_vw.overlay_hwnd, (cr.right - w) / 2, (cr.bottom - h) / 2, w, h, TRUE);
}

static void vw_show_disconnect_overlay(void) {
    if (!g_vw.overlay_hwnd || !g_vw.hwnd) return;
    vw_place_disconnect_card();
    ShowWindow(g_vw.overlay_hwnd, SW_SHOW);
    InvalidateRect(g_vw.overlay_hwnd, NULL, FALSE);
    g_vw.hud_visible = 0;
    if (g_vw.hud_hwnd) ShowWindow(g_vw.hud_hwnd, SW_HIDE);
}

// ============================================================================
// 5b. LIVE AUDIO PLAYBACK (24 kHz mono IMA-ADPCM -> waveOut ring)
// ============================================================================

static const int VW_IMA_STEP[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,
    130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,
    1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,
    5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,
    27086,29794,32767
};
static const int VW_IMA_IDX_TBL[16] = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };

static void vw_audio_close(void) {
    EnterCriticalSection(&g_vw.aud_cs);
    if (g_vw.hwo) {
        waveOutReset(g_vw.hwo);
        for (int i = 0; i < AUD_RING_SLOTS; i++) {
            if (g_vw.aud_ring[i].prepared) {
                waveOutUnprepareHeader(g_vw.hwo, &g_vw.aud_ring[i].hdr, sizeof(WAVEHDR));
                g_vw.aud_ring[i].prepared = 0;
            }
        }
        waveOutClose(g_vw.hwo);
        g_vw.hwo = NULL;
    }
    g_vw.aud_next = 0;
    LeaveCriticalSection(&g_vw.aud_cs);
}

static void vw_audio_submit_pcm(const int16_t *samples, size_t count) {
    if (!samples || count == 0 || !g_vw.audio_on) return;
    EnterCriticalSection(&g_vw.aud_cs);
    if (!g_vw.audio_on) { LeaveCriticalSection(&g_vw.aud_cs); return; }
    if (!g_vw.hwo) {
        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof(wfx));
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 1;
        wfx.nSamplesPerSec = 24000;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 2;
        wfx.nAvgBytesPerSec = 48000;
        if (waveOutOpen(&g_vw.hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) {
            g_vw.hwo = NULL;
            LeaveCriticalSection(&g_vw.aud_cs);
            return;
        }
    }
    size_t off = 0;
    while (off < count) {
        size_t chunk = count - off;
        if (chunk > AUD_MAX_SAMPLES) chunk = AUD_MAX_SAMPLES;
        AudSlot *sl = &g_vw.aud_ring[g_vw.aud_next];
        if (sl->prepared) {
            if (!(sl->hdr.dwFlags & WHDR_DONE)) {
                break; // Ring full; drop chunk rather than stalling video decode
            }
            waveOutUnprepareHeader(g_vw.hwo, &sl->hdr, sizeof(WAVEHDR));
            sl->prepared = 0;
        }
        memcpy(sl->pcm, samples + off, chunk * sizeof(int16_t));
        memset(&sl->hdr, 0, sizeof(WAVEHDR));
        sl->hdr.lpData = (LPSTR)sl->pcm;
        sl->hdr.dwBufferLength = (DWORD)(chunk * sizeof(int16_t));
        if (waveOutPrepareHeader(g_vw.hwo, &sl->hdr, sizeof(WAVEHDR)) == MMSYSERR_NOERROR) {
            if (waveOutWrite(g_vw.hwo, &sl->hdr, sizeof(WAVEHDR)) == MMSYSERR_NOERROR) {
                sl->prepared = 1;
                g_vw.aud_next = (g_vw.aud_next + 1) % AUD_RING_SLOTS;
            } else {
                waveOutUnprepareHeader(g_vw.hwo, &sl->hdr, sizeof(WAVEHDR));
                break;
            }
        } else {
            break;
        }
        off += chunk;
    }
    LeaveCriticalSection(&g_vw.aud_cs);
}

static inline int16_t vw_ima_step(uint8_t code, int *pred, int *idx) {
    int step = VW_IMA_STEP[*idx];
    int diff = step >> 3;
    if (code & 4u) diff += step;
    if (code & 2u) diff += step >> 1;
    if (code & 1u) diff += step >> 2;
    *pred += (code & 8u) ? -diff : diff;
    if (*pred > 32767) *pred = 32767;
    if (*pred < -32768) *pred = -32768;
    *idx += VW_IMA_IDX_TBL[code & 0x0Fu];
    if (*idx < 0) *idx = 0;
    if (*idx > 88) *idx = 88;
    return (int16_t)*pred;
}

static void vw_audio_handle_frame(const uint8_t *pl, size_t plen) {
    if (plen == 0) {
        // Host reports audio unavailable/disabled
        InterlockedExchange(&g_vw.audio_on, 0);
        vw_audio_close();
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
        return;
    }
    if (plen <= 4 || pl[0] != 24u || !g_vw.audio_on) return;
    int pred = (int)(int16_t)rd_u16le(pl + 1);
    int idx = (int)pl[3];
    if (idx < 0) idx = 0;
    if (idx > 88) idx = 88;
    size_t nbytes = plen - 4u;
    size_t max_bytes = ((size_t)AUD_RING_SLOTS * (size_t)AUD_MAX_SAMPLES) / 2u;
    if (nbytes > max_bytes) return;
    size_t nsamples = nbytes * 2u;
    int16_t stack_pcm[2048];
    int16_t *pcm = nsamples <= 2048u ? stack_pcm : (int16_t *)malloc(nsamples * sizeof(int16_t));
    if (!pcm) return;
    for (size_t i = 0; i < nbytes; i++) {
        uint8_t b = pl[4u + i];
        pcm[i * 2u]      = vw_ima_step(b & 0x0Fu, &pred, &idx);
        pcm[i * 2u + 1u] = vw_ima_step((uint8_t)((b >> 4) & 0x0Fu), &pred, &idx);
    }
    vw_audio_submit_pcm(pcm, nsamples);
    if (pcm != stack_pcm) free(pcm);
}

static void vw_toggle_audio(void) {
    if (!g_vw.authed) return;
    LONG next = !InterlockedCompareExchange(&g_vw.audio_on, 0, 0);
    InterlockedExchange(&g_vw.audio_on, next);
    uint8_t b = (uint8_t)(next ? 1 : 0);
    if (!next) vw_audio_close();
    vw_send_bdk_ex(BD_KIND_SET_AUDIO, 0, &b, 1, 1);
    if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
}

static void vw_send_ping(void) {
    uint64_t now = qpc_now_us();
    uint8_t b[8];
    wr_u64le(b, now);
    g_vw.last_ping_us = now;
    vw_send_bdk(BD_KIND_PING, 0, b, 8);
}

static void vw_set_quality(int q) {
    g_vw.quality = q;
    uint8_t b = (uint8_t)q;
    vw_send_bdk(BD_KIND_SET_QUALITY, 0, &b, 1);
}

static void vw_save_bmp(const char *path, const uint8_t *bgra, uint32_t w, uint32_t h) {
    FILE *f = fopen(path, "wb");
    if (!f) return;
    uint32_t img_sz = w * h * 4u;
    uint8_t hdr[54];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'B'; hdr[1] = 'M';
    wr_u32le(hdr + 2, 54u + img_sz);
    wr_u32le(hdr + 10, 54u);
    wr_u32le(hdr + 14, 40u);
    wr_u32le(hdr + 18, w);
    wr_u32le(hdr + 22, (uint32_t)(-(int32_t)h)); // top-down DIB
    wr_u16le(hdr + 26, 1u);
    wr_u16le(hdr + 28, 32u);
    wr_u32le(hdr + 34, img_sz);
    fwrite(hdr, 1, 54, f);
    fwrite(bgra, 1, img_sz, f);
    fclose(f);
}

static uint64_t g_fps_win_us = 0;
static int      g_fps_cnt    = 0;
static uint64_t g_dec_sum_us = 0;
static uint64_t g_dec_cnt    = 0;

static int vp_drain_outputs(VideoPipeline *v, uint32_t w, uint32_t h, int *presented_io) {
    int drained = 0;
    for (int iter = 0; iter < 4; iter++) {
        MFT_OUTPUT_STREAM_INFO osi;
        memset(&osi, 0, sizeof(osi));
        IMFTransform_GetOutputStreamInfo(v->dec, 0, &osi);
        int mft_allocs = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;

        MFT_OUTPUT_DATA_BUFFER odb;
        memset(&odb, 0, sizeof(odb));
        IMFSample *out_s = NULL;
        IMFMediaBuffer *out_b = NULL;
        if (!mft_allocs) {
            DWORD need = osi.cbSize ? osi.cbSize : (w * h * 3u / 2u + 65536u);
            if (FAILED(MFCreateSample(&out_s)) || FAILED(MFCreateMemoryBuffer(need, &out_b))) {
                if (out_b) IMFMediaBuffer_Release(out_b);
                if (out_s) IMFSample_Release(out_s);
                break;
            }
            IMFSample_AddBuffer(out_s, out_b);
            odb.pSample = out_s;
        }
        DWORD status = 0;
        HRESULT hr = IMFTransform_ProcessOutput(v->dec, 0, 1, &odb, &status);
        if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            if (out_b) IMFMediaBuffer_Release(out_b);
            if (out_s) IMFSample_Release(out_s);
            if (odb.pEvents) IMFCollection_Release(odb.pEvents);
            vp_clear_zv_cache(v);
            mf_configure_nv12_out(v);
            continue;
        }
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr)) {
            if (out_b) IMFMediaBuffer_Release(out_b);
            if (out_s) IMFSample_Release(out_s);
            if (odb.pEvents) IMFCollection_Release(odb.pEvents);
            break;
        }
        drained++;

        IMFSample *got_s = odb.pSample;
        IMFMediaBuffer *got_b = NULL;
        int did_present = 0;
        if (got_s && SUCCEEDED(IMFSample_GetBufferByIndex(got_s, 0, &got_b)) && got_b) {
            RECT cr;
            GetClientRect(g_vw.hwnd, &cr);
            int cw = cr.right, ch = cr.bottom;
            IMFDXGIBuffer *dxgi_b = NULL;
            if (cw > 16 && ch > 16 && v->gpu_ready &&
                SUCCEEDED(IMFMediaBuffer_QueryInterface(got_b, &BD_IID_IMFDXGIBuffer, (void **)&dxgi_b)) && dxgi_b) {
                // ZERO-COPY GPU PATH: NVDEC/QSV/VCN decoded D3D11 NV12 texture -> VideoProcessorBlt -> Flip SwapChain!
                ID3D11Texture2D *dec_tex = NULL;
                UINT sub_idx = 0;
                if (SUCCEEDED(IMFDXGIBuffer_GetResource(dxgi_b, &IID_ID3D11Texture2D, (void **)&dec_tex)) && dec_tex) {
                    IMFDXGIBuffer_GetSubresourceIndex(dxgi_b, &sub_idx);
                    D3D11_TEXTURE2D_DESC td;
                    ID3D11Texture2D_GetDesc(dec_tex, &td);
                    v->video_rc = compute_fit_rect(cw, ch, (int)w, (int)h);
                    vp_resize_swapchain(v, (uint32_t)cw, (uint32_t)ch);
                    if (vp_ensure_nv12_pipeline(v, td.Width, td.Height) == 0 && v->out_view) {
                        ID3D11VideoProcessorInputView *zv = NULL;
                        int cached = 0;
                        for (int ci = 0; ci < v->zv_count; ci++) {
                            if (v->zv_tex[ci] == dec_tex && v->zv_sub[ci] == sub_idx) {
                                zv = v->zv_view[ci];
                                cached = 1;
                                break;
                            }
                        }
                        if (!zv) {
                            D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd;
                            memset(&ivd, 0, sizeof(ivd));
                            ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
                            ivd.Texture2D.ArraySlice = sub_idx;
                            if (SUCCEEDED(ID3D11VideoDevice_CreateVideoProcessorInputView(
                                    v->vdev, (ID3D11Resource *)dec_tex, v->vpenum, &ivd, &zv)) && zv) {
                                if (v->zv_count < 16) {
                                    ID3D11Texture2D_AddRef(dec_tex);
                                    v->zv_tex[v->zv_count] = dec_tex;
                                    v->zv_sub[v->zv_count] = sub_idx;
                                    v->zv_view[v->zv_count] = zv;
                                    v->zv_count++;
                                    cached = 1;
                                }
                            }
                        }
                        if (zv) {
                            RECT src_r = {0, 0, (LONG)w, (LONG)h};
                            RECT out_r = {0, 0, cw, ch};
                            ID3D11VideoContext_VideoProcessorSetStreamSourceRect(v->vctx, v->vp, 0, TRUE, &src_r);
                            ID3D11VideoContext_VideoProcessorSetStreamDestRect(v->vctx, v->vp, 0, TRUE, &v->video_rc);
                            ID3D11VideoContext_VideoProcessorSetOutputTargetRect(v->vctx, v->vp, TRUE, &out_r);
                            D3D11_VIDEO_PROCESSOR_STREAM strm;
                            memset(&strm, 0, sizeof(strm));
                            strm.Enable = TRUE;
                            strm.pInputSurface = zv;
                            HRESULT bhr = ID3D11VideoContext_VideoProcessorBlt(v->vctx, v->vp, v->out_view, 0, 1, &strm);
                            if (SUCCEEDED(bhr) && g_vw.smoke_shot[0] && !g_vw.shot_saved && g_vw.frames_total >= 15) {
                                ID3D11Texture2D *bb = NULL;
                                if (SUCCEEDED(IDXGISwapChain_GetBuffer(v->sc, 0, &IID_ID3D11Texture2D, (void **)&bb)) && bb) {
                                    D3D11_TEXTURE2D_DESC bd;
                                    ID3D11Texture2D_GetDesc(bb, &bd);
                                    D3D11_TEXTURE2D_DESC sd2 = bd;
                                    sd2.Usage = D3D11_USAGE_STAGING;
                                    sd2.BindFlags = 0;
                                    sd2.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                                    sd2.MiscFlags = 0;
                                    ID3D11Texture2D *stg = NULL;
                                    if (SUCCEEDED(ID3D11Device_CreateTexture2D(v->dev, &sd2, NULL, &stg)) && stg) {
                                        ID3D11DeviceContext_CopyResource(v->ctx, (ID3D11Resource *)stg, (ID3D11Resource *)bb);
                                        D3D11_MAPPED_SUBRESOURCE ms;
                                        if (SUCCEEDED(ID3D11DeviceContext_Map(v->ctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &ms))) {
                                            size_t sz = (size_t)bd.Width * bd.Height * 4u;
                                            uint8_t *tmp = (uint8_t *)malloc(sz);
                                            if (tmp) {
                                                for (uint32_t yy = 0; yy < bd.Height; yy++) {
                                                    memcpy(tmp + (size_t)yy * bd.Width * 4u, (const uint8_t *)ms.pData + (size_t)yy * ms.RowPitch, (size_t)bd.Width * 4u);
                                                }
                                                vw_save_bmp(g_vw.smoke_shot, tmp, bd.Width, bd.Height);
                                                free(tmp);
                                                g_vw.shot_saved = 1;
                                            }
                                            ID3D11DeviceContext_Unmap(v->ctx, (ID3D11Resource *)stg, 0);
                                        }
                                        ID3D11Texture2D_Release(stg);
                                    }
                                    ID3D11Texture2D_Release(bb);
                                }
                            }
                            HRESULT phr = SUCCEEDED(bhr)
                                ? IDXGISwapChain_Present(v->sc, 0, v->allow_tearing ? DXGI_PRESENT_ALLOW_TEARING : 0u)
                                : bhr;
                            if (!cached) ID3D11VideoProcessorInputView_Release(zv);
                            if (phr == DXGI_ERROR_DEVICE_REMOVED || phr == DXGI_ERROR_DEVICE_RESET) {
                                ID3D11Texture2D_Release(dec_tex);
                                IMFDXGIBuffer_Release(dxgi_b);
                                IMFMediaBuffer_Release(got_b);
                                if (got_s) IMFSample_Release(got_s);
                                if (out_b) IMFMediaBuffer_Release(out_b);
                                if (odb.pEvents) IMFCollection_Release(odb.pEvents);
                                vp_destroy_dec(v);
                                vp_init_d3d(v, g_vw.hwnd, (uint32_t)cw, (uint32_t)ch);
                                return drained;
                            }
                            if (SUCCEEDED(phr)) {
                                did_present = 1;
                                *presented_io = 1;
                            }
                        }
                    }
                    ID3D11Texture2D_Release(dec_tex);
                }
                IMFDXGIBuffer_Release(dxgi_b);
            }
            if (!did_present) {
                IMFMediaBuffer_Release(got_b);
                got_b = NULL;
                if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(got_s, &got_b)) && got_b) {
                    BYTE *nv12 = NULL;
                    DWORD cur_len = 0;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(got_b, &nv12, NULL, &cur_len)) && nv12) {
                        uint32_t stride = v->out_stride >= w ? v->out_stride : w;
                        uint32_t ah = v->out_h >= h ? v->out_h : h;
                        size_t need_y = (size_t)stride * (size_t)ah;
                        size_t uv_rows = (size_t)((h + 1u) / 2u);
                        int ok_nv12 = (ah > 0 && uv_rows > 0 &&
                            need_y <= (size_t)cur_len &&
                            (size_t)stride * (uv_rows - 1u) + w <= (size_t)cur_len - need_y);
                        if (!ok_nv12) {
                            size_t tight_y = (size_t)w * (size_t)h;
                            if (tight_y <= (size_t)cur_len && (size_t)w * uv_rows <= (size_t)cur_len - tight_y) {
                                stride = w; ah = h;
                                ok_nv12 = 1;
                            }
                        }
                        if (ok_nv12 && cw > 16 && ch > 16) {
                            v->video_rc = compute_fit_rect(cw, ch, (int)w, (int)h);
                            if (v->gpu_ready) {
                                vp_resize_swapchain(v, (uint32_t)cw, (uint32_t)ch);
                                if (vp_ensure_nv12_pipeline(v, w, h) == 0 && v->out_view) {
                                    int uploaded = 0;
                                    if (stride == w && ah == h) {
                                        ID3D11DeviceContext_UpdateSubresource(v->ctx, (ID3D11Resource *)v->nv12_tex, 0, NULL, nv12, stride, 0);
                                        uploaded = 1;
                                    } else {
                                        size_t pack_sz = (size_t)w * (size_t)(h + h / 2u);
                                        if (v->nv12_pack_cap < pack_sz) {
                                            uint8_t *nb = (uint8_t *)realloc(v->nv12_pack, pack_sz);
                                            if (nb) { v->nv12_pack = nb; v->nv12_pack_cap = pack_sz; }
                                        }
                                        if (v->nv12_pack) {
                                            for (uint32_t y = 0; y < h; y++) memcpy(v->nv12_pack + (size_t)y * w, nv12 + (size_t)y * stride, w);
                                            const uint8_t *uvs = nv12 + (size_t)stride * ah;
                                            uint8_t *uvd = v->nv12_pack + (size_t)w * h;
                                            for (uint32_t y = 0; y < h / 2u; y++) memcpy(uvd + (size_t)y * w, uvs + (size_t)y * stride, w);
                                            ID3D11DeviceContext_UpdateSubresource(v->ctx, (ID3D11Resource *)v->nv12_tex, 0, NULL, v->nv12_pack, w, 0);
                                            uploaded = 1;
                                        }
                                    }
                                    if (uploaded) {
                                        RECT src_r = {0, 0, (LONG)w, (LONG)h};
                                        RECT out_r = {0, 0, cw, ch};
                                        ID3D11VideoContext_VideoProcessorSetStreamSourceRect(v->vctx, v->vp, 0, TRUE, &src_r);
                                        ID3D11VideoContext_VideoProcessorSetStreamDestRect(v->vctx, v->vp, 0, TRUE, &v->video_rc);
                                        ID3D11VideoContext_VideoProcessorSetOutputTargetRect(v->vctx, v->vp, TRUE, &out_r);

                                        D3D11_VIDEO_PROCESSOR_STREAM strm;
                                        memset(&strm, 0, sizeof(strm));
                                        strm.Enable = TRUE;
                                        strm.pInputSurface = v->in_view;
                                        HRESULT bhr = ID3D11VideoContext_VideoProcessorBlt(v->vctx, v->vp, v->out_view, 0, 1, &strm);
                                        HRESULT phr = SUCCEEDED(bhr)
                                            ? IDXGISwapChain_Present(v->sc, 0, v->allow_tearing ? DXGI_PRESENT_ALLOW_TEARING : 0u)
                                            : bhr;
                                        if (phr == DXGI_ERROR_DEVICE_REMOVED || phr == DXGI_ERROR_DEVICE_RESET) {
                                            IMFMediaBuffer_Unlock(got_b);
                                            IMFMediaBuffer_Release(got_b);
                                            if (got_s) IMFSample_Release(got_s);
                                            if (out_b) IMFMediaBuffer_Release(out_b);
                                            if (odb.pEvents) IMFCollection_Release(odb.pEvents);
                                            vp_destroy_dec(v);
                                            vp_init_d3d(v, g_vw.hwnd, (uint32_t)cw, (uint32_t)ch);
                                            return drained;
                                        }
                                        if (SUCCEEDED(phr)) {
                                            did_present = 1;
                                            *presented_io = 1;
                                        }
                                    }
                                }
                            }
                            if (!did_present || (g_vw.smoke_shot[0] && !g_vw.shot_saved && g_vw.frames_total >= 10)) {
                                size_t need_bgra = (size_t)w * (size_t)h * 4u;
                                if (v->bgra_cap < need_bgra) {
                                    uint8_t *nb = (uint8_t *)realloc(v->bgra, need_bgra);
                                    if (nb) { v->bgra = nb; v->bgra_cap = need_bgra; }
                                }
                                if (v->bgra) {
                                    nv12_to_bgra(nv12, stride, ah, w, h, v->bgra, v->in_full_range, v->in_bt709);
                                    v->bgra_w = w; v->bgra_h = h; v->has_bgra = 1;
                                    if (g_vw.smoke_shot[0] && !g_vw.shot_saved && g_vw.frames_total >= 10) {
                                        vw_save_bmp(g_vw.smoke_shot, v->bgra, w, h);
                                        g_vw.shot_saved = 1;
                                    }
                                    if (!did_present) {
                                        InvalidateRect(g_vw.hwnd, NULL, FALSE);
                                        *presented_io = 1;
                                    }
                                }
                            }
                        }
                        IMFMediaBuffer_Unlock(got_b);
                    }
                }
            }
            if (got_b) IMFMediaBuffer_Release(got_b);
        }
        if (got_s) IMFSample_Release(got_s);
        if (out_b) IMFMediaBuffer_Release(out_b);
        if (odb.pEvents) IMFCollection_Release(odb.pEvents);
    }
    return drained;
}

static void vw_decode_and_present_h264(uint32_t w, uint32_t h, int is_key, uint8_t codec_byte, const uint8_t *nal, size_t nlen) {
    if (w < 16u || w > 7680u || h < 16u || h > 4320u || !nal || nlen == 0) return;
    uint64_t t0 = qpc_now_us();
    EnterCriticalSection(&g_vw.vid_cs);
    VideoPipeline *v = &g_vw.vid;
    g_vw.fb_w = w; g_vw.fb_h = h;

    int is_hevc = v->dec ? v->dec_is_hevc : 0;
    if (codec_byte == 1u) is_hevc = 1;
    else if (codec_byte == 0u && (is_key || !v->dec)) {
        is_hevc = vp_detect_hevc_nal(nal, nlen);
    }
    if (vp_init_h264_decoder(v, w, h, is_hevc) != 0) {
        LeaveCriticalSection(&g_vw.vid_cs);
        return;
    }

    // Reuse pooled MF input sample & buffer (zero COM heap churn per frame!).
    if (!v->in_samp || !v->in_buf || v->in_buf_cap < nlen) {
        if (v->in_buf)  { IMFMediaBuffer_Release(v->in_buf); v->in_buf = NULL; }
        if (v->in_samp) { IMFSample_Release(v->in_samp); v->in_samp = NULL; }
        size_t alloc_cap = nlen < 262144u ? 262144u : (nlen + 65536u);
        if (SUCCEEDED(MFCreateSample(&v->in_samp)) && SUCCEEDED(MFCreateMemoryBuffer((DWORD)alloc_cap, &v->in_buf))) {
            IMFSample_AddBuffer(v->in_samp, v->in_buf);
            v->in_buf_cap = alloc_cap;
        } else {
            if (v->in_buf)  { IMFMediaBuffer_Release(v->in_buf); v->in_buf = NULL; }
            if (v->in_samp) { IMFSample_Release(v->in_samp); v->in_samp = NULL; }
            v->in_buf_cap = 0;
        }
    }

    int presented = 0;
    if (v->in_samp && v->in_buf) {
        BYTE *ptr = NULL;
        if (SUCCEEDED(IMFMediaBuffer_Lock(v->in_buf, &ptr, NULL, NULL))) {
            memcpy(ptr, nal, nlen);
            IMFMediaBuffer_Unlock(v->in_buf);
            IMFMediaBuffer_SetCurrentLength(v->in_buf, (DWORD)nlen);
            IMFSample_SetSampleTime(v->in_samp, v->pts);
            IMFSample_SetSampleDuration(v->in_samp, 166667);
            IMFSample_SetUINT32(v->in_samp, &BD_MFSampleExtension_CleanPoint, is_key ? 1u : 0u);
            v->pts += 166667;
            HRESULT ihr = IMFTransform_ProcessInput(v->dec, 0, v->in_samp, 0);
            if (ihr == MF_E_NOTACCEPTING && v->dec) {
                vp_drain_outputs(v, w, h, &presented);
                if (v->dec) IMFTransform_ProcessInput(v->dec, 0, v->in_samp, 0);
            }
        }
    }
    if (v->dec) vp_drain_outputs(v, w, h, &presented);

    int post_hud = 0;
    if (presented) {
        uint64_t now = qpc_now_us();
        uint64_t dec_us = now - t0;
        InterlockedIncrement(&g_vw.frames_total);
        g_dec_sum_us += dec_us;
        g_dec_cnt++;
        g_vw.avg_dec_us = (LONG)(g_dec_sum_us / g_dec_cnt);
        if ((LONG)dec_us > g_vw.max_dec_us) g_vw.max_dec_us = (LONG)dec_us;
        g_fps_cnt++;
        if (g_fps_win_us == 0) g_fps_win_us = now;
        else if (now - g_fps_win_us >= 500000ULL) {
            g_vw.fps = (LONG)((g_fps_cnt * 1000000ULL) / (now - g_fps_win_us));
            g_fps_cnt = 0;
            g_fps_win_us = now;
            post_hud = 1;
        }
    }
    LeaveCriticalSection(&g_vw.vid_cs);
    if (post_hud && IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
}

static void vw_dispatch_bdk_frame(const uint8_t *pkt, size_t len);

static int is_private_or_loopback_host(const char *host) {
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
    // Strip IPv6 %zone suffix only when checking an IPv6 literal (must contain ':').
    if (strchr(clean, ':')) {
        char *pct = strchr(clean, '%');
        if (pct) *pct = '\0';
    }

    struct in_addr a4;
    if (inet_pton(AF_INET, clean, &a4) == 1) {
        const uint8_t *x = (const uint8_t *)&a4;
        unsigned a = x[0], b = x[1];
        return (a == 127)
            || (a == 10)
            || (a == 192 && b == 168)
            || (a == 172 && b >= 16 && b <= 31)
            || (a == 100 && b >= 64 && b <= 127) // Tailscale CGNAT
            || (a == 169 && b == 254);           // Link-local IPv4
    }

    struct in6_addr a6;
    if (inet_pton(AF_INET6, clean, &a6) == 1) {
        const uint8_t *x = (const uint8_t *)&a6;
        static const uint8_t lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(x, lo, 16) == 0) return 1;                      // ::1
        if ((x[0] & 0xFEu) == 0xFCu) return 1;                     // fc00::/7 (incl. Tailscale fd7a::)
        if (x[0] == 0xFEu && (x[1] & 0xC0u) == 0x80u) return 1;    // fe80::/10 link-local
        // IPv4-mapped IPv6 ::ffff:a.b.c.d
        static const uint8_t v4map[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
        if (memcmp(x, v4map, 12) == 0) {
            unsigned m0 = x[12], m1 = x[13];
            return (m0 == 127) || (m0 == 10) || (m0 == 192 && m1 == 168)
                || (m0 == 172 && m1 >= 16 && m1 <= 31)
                || (m0 == 100 && m1 >= 64 && m1 <= 127)
                || (m0 == 169 && m1 == 254);
        }
    }
    return 0;
}

static void vw_format_winhttp_host(const char *host, wchar_t out[196]) {
    char chost[196];
    snprintf(chost, sizeof(chost), (host[0] != '[' && strchr(host, ':')) ? "[%s]" : "%s", host);
    MultiByteToWideChar(CP_UTF8, 0, chost, -1, out, 196);
}

static void vw_url_encode(const char *src, char *dst, size_t cap) {
    static const char HEX[] = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 4 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            dst[o++] = (char)c;
        } else {
            dst[o++] = '%';
            dst[o++] = HEX[(c >> 4) & 0x0Fu];
            dst[o++] = HEX[c & 0x0Fu];
        }
    }
    dst[o] = '\0';
}

static void vw_close_http_handles(void) {
    EnterCriticalSection(&g_vw.tx_cs);
    if (g_vw.hWs)      { WinHttpCloseHandle(g_vw.hWs); g_vw.hWs = NULL; }
    if (g_vw.hConnect) { WinHttpCloseHandle(g_vw.hConnect); g_vw.hConnect = NULL; }
    if (g_vw.hSession) { WinHttpCloseHandle(g_vw.hSession); g_vw.hSession = NULL; }
    LeaveCriticalSection(&g_vw.tx_cs);
}

static void vw_stop_udp(void) {
    InterlockedExchange(&g_vw.udp_stop, 1);
    EnterCriticalSection(&g_vw.tx_cs);
    HANDLE hUdp = g_vw.hUdpThread;
    g_vw.hUdpThread = NULL;
    if (g_vw.udp_sock != INVALID_SOCKET) {
        closesocket(g_vw.udp_sock);
        g_vw.udp_sock = INVALID_SOCKET;
    }
    g_vw.udp_active = 0;
    g_vw.udp_token = 0;
    g_vw.udp_dst_len = 0;
    LeaveCriticalSection(&g_vw.tx_cs);
    if (hUdp) {
        WaitForSingleObject(hUdp, INFINITE);
        CloseHandle(hUdp);
    }
    InterlockedExchange(&g_vw.udp_stop, 0);
}

static void vw_reset_session_state(void) {
    vw_stop_udp();
    vw_close_http_handles();
    vw_audio_close();

    // Advance session generation and abort any in-flight upload tied to the old session.
    InterlockedIncrement(&g_vw.session_gen);
    EnterCriticalSection(&g_vw.upload_cs);
    if (g_vw.hUpReq)     { WinHttpCloseHandle(g_vw.hUpReq); g_vw.hUpReq = NULL; }
    if (g_vw.hUpConnect) { WinHttpCloseHandle(g_vw.hUpConnect); g_vw.hUpConnect = NULL; }
    if (g_vw.hUpSession) { WinHttpCloseHandle(g_vw.hUpSession); g_vw.hUpSession = NULL; }
    LeaveCriticalSection(&g_vw.upload_cs);

    EnterCriticalSection(&g_vw.rx_cs);
    EnterCriticalSection(&g_vw.tx_cs);
    gcm_close(&g_vw.gcm);
    gcm_close(&g_vw.pend_pin);
    gcm_close(&g_vw.pend_pass);
    g_vw.has_pend_pin = 0;
    g_vw.has_pend_pass = 0;
    g_vw.tx_pkt_seq = 1;
    g_vw.http_token[0] = '\0';
    InterlockedExchange(&g_vw.e2ee_on, 0);
    InterlockedExchange(&g_vw.authed, 0);
    InterlockedExchange(&g_vw.auth_challenged, 0);
    InterlockedExchange(&g_vw.jpeg_warned, 0);
    InterlockedExchange(&g_vw.audio_on, 0);
    LeaveCriticalSection(&g_vw.tx_cs);
    LeaveCriticalSection(&g_vw.rx_cs);

    EnterCriticalSection(&g_vw.vid_cs);
    if (g_vw.last_tgt_port != g_vw.tgt.port || _stricmp(g_vw.last_tgt_host, g_vw.tgt.host) != 0) {
        g_vw.vid.hevc_unavail = 0;
        snprintf(g_vw.last_tgt_host, sizeof(g_vw.last_tgt_host), "%s", g_vw.tgt.host);
        g_vw.last_tgt_port = g_vw.tgt.port;
    }
    vp_destroy_dec(&g_vw.vid);
    LeaveCriticalSection(&g_vw.vid_cs);
}

// Background drag-and-drop file upload thread (POST /api/upload?name=... with X-BloodDesk-Token header)
static int vw_tofu_check_cert(HINTERNET hReq, const char *host, uint16_t port, char *err_out, size_t err_cap);

typedef struct {
    const char *host;
    uint16_t port;
    const wchar_t *tok_hdr;
    int failed;
    char err[256];
} VwUploadTofuCtx;

static void CALLBACK vw_upload_status_cb(HINTERNET hInternet, DWORD_PTR dwContext,
                                         DWORD dwStatus, LPVOID lpvStatusInfo, DWORD dwStatusInfoLength) {
    (void)lpvStatusInfo; (void)dwStatusInfoLength;
    if (dwStatus != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || !dwContext) return;
    VwUploadTofuCtx *ctx = (VwUploadTofuCtx *)dwContext;
    if (!vw_tofu_check_cert(hInternet, ctx->host, ctx->port, ctx->err, sizeof(ctx->err))) {
        ctx->failed = 1;
        return; // Refuse to attach X-BloodDesk-Token on TLS pin mismatch.
    }
    if (ctx->tok_hdr && ctx->tok_hdr[0]) {
        WinHttpAddRequestHeaders(hInternet, ctx->tok_hdr, (DWORD)-1L,
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }
}

static DWORD WINAPI vw_upload_thread(LPVOID param) {
    (void)param;
    for (;;) {
        wchar_t *path = NULL;
        LONG q_gen = 0;
        EnterCriticalSection(&g_vw.upload_cs);
        if (!g_vw.running || g_vw.upload_count == 0) {
            if (g_vw.hUploadThread) {
                CloseHandle(g_vw.hUploadThread);
                g_vw.hUploadThread = NULL;
            }
            while (g_vw.upload_count > 0) {
                free(g_vw.upload_q[g_vw.upload_head]);
                g_vw.upload_q[g_vw.upload_head] = NULL;
                g_vw.upload_q_gen[g_vw.upload_head] = 0;
                g_vw.upload_head = (g_vw.upload_head + 1) % UPLOAD_QUEUE_CAP;
                g_vw.upload_count--;
            }
            LeaveCriticalSection(&g_vw.upload_cs);
            return 0;
        }
        path = g_vw.upload_q[g_vw.upload_head];
        q_gen = g_vw.upload_q_gen[g_vw.upload_head];
        g_vw.upload_q[g_vw.upload_head] = NULL;
        g_vw.upload_q_gen[g_vw.upload_head] = 0;
        g_vw.upload_head = (g_vw.upload_head + 1) % UPLOAD_QUEUE_CAP;
        g_vw.upload_count--;
        LeaveCriticalSection(&g_vw.upload_cs);

        if (!path) continue;
        if (q_gen != InterlockedCompareExchange(&g_vw.session_gen, 0, 0)) {
            free(path);
            continue;
        }
        char host[192] = {0}, tok[160] = {0};
        uint16_t port = 0;
        int tls = 0;
        EnterCriticalSection(&g_vw.tx_cs);
        snprintf(host, sizeof(host), "%s", g_vw.tgt.host);
        port = g_vw.tgt.port;
        tls = g_vw.tgt.tls;
        snprintf(tok, sizeof(tok), "%s", g_vw.http_token);
        LeaveCriticalSection(&g_vw.tx_cs);

        const wchar_t *base_w = wcsrchr(path, L'\\');
        const wchar_t *base_s = wcsrchr(path, L'/');
        if (base_s && (!base_w || base_s > base_w)) base_w = base_s;
        base_w = base_w ? (base_w + 1) : path;
        char name_utf8[260] = {0};
        WideCharToMultiByte(CP_UTF8, 0, base_w, -1, name_utf8, sizeof(name_utf8), NULL, NULL);

        if (!tok[0] || strpbrk(tok, "\r\n") != NULL) {
            vw_set_upload_text("Upload failed: no session token");
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
            free(path);
            continue;
        }

        HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (hf == INVALID_HANDLE_VALUE) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Upload failed: cannot read %.64s", name_utf8);
            vw_set_upload_text(msg);
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
            free(path);
            continue;
        }
        LARGE_INTEGER fsz = {0};
        if (!GetFileSizeEx(hf, &fsz) || fsz.QuadPart < 0 || (uint64_t)fsz.QuadPart > 0xFFFFFFFFULL) {
            CloseHandle(hf);
            vw_set_upload_text("Upload failed: invalid or >4GB file");
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
            free(path);
            continue;
        }
        uint64_t total = (uint64_t)fsz.QuadPart;

        char name_enc[780], req_path_a[1024];
        wchar_t whost[196] = {0}, wpath[1024] = {0}, wtok[160] = {0}, whdr[256] = {0}, wtok_hdr[224] = {0};
        vw_url_encode(name_utf8, name_enc, sizeof(name_enc));
        snprintf(req_path_a, sizeof(req_path_a), "/api/upload?name=%s", name_enc);
        MultiByteToWideChar(CP_UTF8, 0, req_path_a, -1, wpath, 1024);
        MultiByteToWideChar(CP_UTF8, 0, tok, -1, wtok, 160);
        _snwprintf(whdr, 256, L"Content-Type: application/octet-stream\r\nX-BloodDesk-Token: %ls\r\n", wtok);
        _snwprintf(wtok_hdr, 224, L"X-BloodDesk-Token: %ls\r\n", wtok);
        vw_format_winhttp_host(host, whost);

        int is_direct = is_private_or_loopback_host(host);
        int is_lan_tls = tls && is_direct;
        DWORD proxy_mode = is_direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;

        HINTERNET hSes = WinHttpOpen(L"BloodDesk-Native/3.5", proxy_mode, NULL, NULL, 0);
        HINTERNET hCon = hSes ? WinHttpConnect(hSes, whost, port, 0) : NULL;
        HINTERNET hReq = hCon ? WinHttpOpenRequest(hCon, L"POST", wpath, NULL,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, tls ? WINHTTP_FLAG_SECURE : 0) : NULL;
        EnterCriticalSection(&g_vw.upload_cs);
        if (!g_vw.running || q_gen != InterlockedCompareExchange(&g_vw.session_gen, 0, 0)) {
            LeaveCriticalSection(&g_vw.upload_cs);
            if (hReq) WinHttpCloseHandle(hReq);
            if (hCon) WinHttpCloseHandle(hCon);
            if (hSes) WinHttpCloseHandle(hSes);
            CloseHandle(hf);
            free(path);
            continue;
        }
        g_vw.hUpSession = hSes; g_vw.hUpConnect = hCon; g_vw.hUpReq = hReq;
        LeaveCriticalSection(&g_vw.upload_cs);

        DWORD http_sc = 0;
        int ok = 0;
        int tofu_failed = 0;
        if (hSes && hCon && hReq && g_vw.running) {
            DWORD redir = WINHTTP_DISABLE_REDIRECTS;
            WinHttpSetOption(hReq, WINHTTP_OPTION_DISABLE_FEATURE, &redir, sizeof(redir));
            WinHttpSetTimeouts(hSes, 5000, 6000, 15000, 15000);
            VwUploadTofuCtx tofu_ctx;
            memset(&tofu_ctx, 0, sizeof(tofu_ctx));
            const wchar_t *send_hdr = whdr;
            DWORD_PTR send_ctx = 0;
            if (is_lan_tls) {
                DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA
                    | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                    | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
                // Defer X-BloodDesk-Token until SENDING_REQUEST verifies TOFU cert post-handshake.
                tofu_ctx.host = host;
                tofu_ctx.port = port;
                tofu_ctx.tok_hdr = wtok_hdr;
                send_hdr = L"Content-Type: application/octet-stream\r\n";
                send_ctx = (DWORD_PTR)&tofu_ctx;
                EnterCriticalSection(&g_vw.upload_cs);
                if (g_vw.hUpReq != hReq) {
                    LeaveCriticalSection(&g_vw.upload_cs);
                    goto upload_done;
                }
                WinHttpSetStatusCallback(hReq, vw_upload_status_cb, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0);
                LeaveCriticalSection(&g_vw.upload_cs);
            }
            BOOL sent_req = WinHttpSendRequest(hReq, send_hdr, (DWORD)-1L,
                    WINHTTP_NO_REQUEST_DATA, 0, (DWORD)total, send_ctx);
            if (is_lan_tls) {
                EnterCriticalSection(&g_vw.upload_cs);
                if (g_vw.hUpReq == hReq) {
                    WinHttpSetStatusCallback(hReq, NULL, 0, 0);
                }
                LeaveCriticalSection(&g_vw.upload_cs);
            }
            if (is_lan_tls && tofu_ctx.failed) {
                tofu_failed = 1;
                vw_set_status(tofu_ctx.err[0] ? tofu_ctx.err : "TLS TOFU verification failed");
                if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
                ok = 0;
                http_sc = 0;
                goto upload_done;
            }
            if (sent_req) {
                uint8_t chunk[65536];
                uint64_t sent = 0;
                int last_pct = -1;
                ok = 1;
                while (sent < total && g_vw.running && q_gen == InterlockedCompareExchange(&g_vw.session_gen, 0, 0)) {
                    DWORD got = 0, wr = 0;
                    if (!ReadFile(hf, chunk, sizeof(chunk), &got, NULL) || got == 0) { ok = 0; break; }
                    if (!WinHttpWriteData(hReq, chunk, got, &wr) || wr != got) { ok = 0; break; }
                    sent += got;
                    int pct = total > 0 ? (int)((sent * 100ULL) / total) : 100;
                    if (pct != last_pct) {
                        last_pct = pct;
                        char msg[128];
                        snprintf(msg, sizeof(msg), "Uploading %.48s (%d%%)...", name_utf8, pct);
                        vw_set_upload_text(msg);
                        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
                    }
                }
                if (ok && g_vw.running && q_gen == InterlockedCompareExchange(&g_vw.session_gen, 0, 0) &&
                    WinHttpReceiveResponse(hReq, NULL)) {
                    DWORD sz = sizeof(http_sc);
                    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &http_sc, &sz, WINHTTP_NO_HEADER_INDEX);
                    ok = (http_sc >= 200 && http_sc < 300);
                } else {
                    ok = 0;
                }
            }
        }
upload_done:
        EnterCriticalSection(&g_vw.upload_cs);
        if (g_vw.hUpReq)     { WinHttpCloseHandle(g_vw.hUpReq); g_vw.hUpReq = NULL; }
        if (g_vw.hUpConnect) { WinHttpCloseHandle(g_vw.hUpConnect); g_vw.hUpConnect = NULL; }
        if (g_vw.hUpSession) { WinHttpCloseHandle(g_vw.hUpSession); g_vw.hUpSession = NULL; }
        LeaveCriticalSection(&g_vw.upload_cs);
        CloseHandle(hf);
        free(path);

        char res_msg[128];
        if (ok) snprintf(res_msg, sizeof(res_msg), "Uploaded %.64s", name_utf8);
        else if (tofu_failed) snprintf(res_msg, sizeof(res_msg), "Upload aborted: TLS pin mismatch");
        else if (http_sc > 0) snprintf(res_msg, sizeof(res_msg), "Upload failed (HTTP %lu)", (unsigned long)http_sc);
        else snprintf(res_msg, sizeof(res_msg), "Upload failed: %.64s", name_utf8);
        vw_set_upload_text(res_msg);
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
    }
}

static void vw_enqueue_drop(HDROP hdrop) {
    UINT count = DragQueryFileW(hdrop, 0xFFFFFFFFu, NULL, 0);
    int added = 0;
    const wchar_t *error = NULL;
    LONG cur_gen = InterlockedCompareExchange(&g_vw.session_gen, 0, 0);
    EnterCriticalSection(&g_vw.upload_cs);
    for (UINT i = 0; i < count; i++) {
        wchar_t path[MAX_PATH];
        UINT plen = DragQueryFileW(hdrop, i, path, MAX_PATH);
        if (plen == 0 || plen >= MAX_PATH) continue;
        DWORD attr = GetFileAttributesW(path);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (g_vw.upload_count >= UPLOAD_QUEUE_CAP) {
            error = L"Upload queue full. Nothing from this drop was queued. Wait for uploads to finish or drop fewer files.";
            break;
        }
        wchar_t *copy = (wchar_t *)malloc((size_t)(plen + 1u) * sizeof(wchar_t));
        if (!copy) { error = L"Out of memory. Nothing from this drop was queued."; break; }
        memcpy(copy, path, (size_t)(plen + 1u) * sizeof(wchar_t));
        g_vw.upload_q[g_vw.upload_tail] = copy;
        g_vw.upload_q_gen[g_vw.upload_tail] = cur_gen;
        g_vw.upload_tail = (g_vw.upload_tail + 1) % UPLOAD_QUEUE_CAP;
        g_vw.upload_count++;
        added++;
    }
    if (!error && added > 0 && !g_vw.hUploadThread && g_vw.running) {
        g_vw.hUploadThread = CreateThread(NULL, 0, vw_upload_thread, NULL, 0, NULL);
        if (!g_vw.hUploadThread) error = L"Could not start upload. Nothing from this drop was queued.";
    }
    // The worker cannot take a file until we unlock. Roll back only this drop.
    if (error) {
        while (added > 0) {
            g_vw.upload_tail = (g_vw.upload_tail + UPLOAD_QUEUE_CAP - 1) % UPLOAD_QUEUE_CAP;
            free(g_vw.upload_q[g_vw.upload_tail]);
            g_vw.upload_q[g_vw.upload_tail] = NULL;
            g_vw.upload_q_gen[g_vw.upload_tail] = 0;
            g_vw.upload_count--;
            added--;
        }
    }
    LeaveCriticalSection(&g_vw.upload_cs);
    DragFinish(hdrop);
    if (error) {
        MessageBoxW(g_vw.hwnd, error, L"BloodDesk", MB_OK | MB_ICONWARNING);
    } else if (added > 0) {
        vw_set_upload_text("Starting upload...");
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
    }
}

static void vw_upload_abort_and_wait(void) {
    EnterCriticalSection(&g_vw.upload_cs);
    HANDLE hUp = g_vw.hUploadThread;
    g_vw.hUploadThread = NULL;
    if (g_vw.hUpReq)     { WinHttpCloseHandle(g_vw.hUpReq); g_vw.hUpReq = NULL; }
    if (g_vw.hUpConnect) { WinHttpCloseHandle(g_vw.hUpConnect); g_vw.hUpConnect = NULL; }
    if (g_vw.hUpSession) { WinHttpCloseHandle(g_vw.hUpSession); g_vw.hUpSession = NULL; }
    while (g_vw.upload_count > 0) {
        free(g_vw.upload_q[g_vw.upload_head]);
        g_vw.upload_q[g_vw.upload_head] = NULL;
        g_vw.upload_head = (g_vw.upload_head + 1) % UPLOAD_QUEUE_CAP;
        g_vw.upload_count--;
    }
    LeaveCriticalSection(&g_vw.upload_cs);
    if (hUp) {
        WaitForSingleObject(hUp, INFINITE);
        CloseHandle(hUp);
    }
}

// Dedicated UDP BDU1 + Cauchy RS-FEC receiver thread (0 ms RTT loss recovery, zero HoL blocking!)
static DWORD WINAPI vw_udp_thread(LPVOID param) {
    (void)param;
    gf_init();
    SOCKET s = g_vw.udp_sock;
    if (s == INVALID_SOCKET || g_vw.udp_dst_len <= 0) return 0;

    uint8_t hello[12] = {'B','D','U','1'};
    wr_u32le(hello + 4, g_vw.udp_token);
    hello[8] = 0; // UDP_KIND_HELLO
    sendto(s, (const char *)hello, 12, 0, (struct sockaddr *)&g_vw.udp_dst, g_vw.udp_dst_len);
    uint64_t last_hello = qpc_now_us();

    uint8_t ack[16] = {'B','D','U','1'};
    wr_u32le(ack + 4, g_vw.udp_token);
    ack[8] = 2; // UDP_KIND_ACK

    UdpSlot slots[16];
    memset(slots, 0, sizeof(slots));
    // Pre-allocated flat shard slab (16 slots x 128 shards x 1200 B = 2.4 MiB): ZERO malloc/free per UDP packet!
    uint8_t *shard_slab = (uint8_t *)malloc(16u * 128u * 1200u);
    uint8_t rx[2048];
    uint8_t *ct_buf = (uint8_t *)malloc(262144);
    uint8_t *pt_buf = (uint8_t *)malloc(262144);
    uint32_t last_delivered = 0;
    uint64_t win_exp = 0, win_rec = 0;
    uint16_t loss_pm = 0;
    uint64_t last_kreq = 0;

    while (g_vw.running && !g_vw.udp_stop && shard_slab && ct_buf && pt_buf) {
        uint64_t now = qpc_now_us();
        if (!g_vw.udp_active && now - last_hello >= 200000ULL) {
            sendto(s, (const char *)hello, 12, 0, (struct sockaddr *)&g_vw.udp_dst, g_vw.udp_dst_len);
            last_hello = now;
        }
        int n = recvfrom(s, (char *)rx, sizeof(rx), 0, NULL, NULL);
        if (n >= 28 && rx[0]=='B' && rx[1]=='D' && rx[2]=='U' && rx[3]=='1') {
            uint32_t tok = rd_u32le(rx + 4);
            if (tok == g_vw.udp_token && rx[8] == 1) {
                InterlockedExchange(&g_vw.udp_active, 1);
                uint8_t flags = rx[9], k = rx[10], m = rx[11];
                uint32_t fid = rd_u32le(rx + 12);
                uint32_t aseq = rd_u32le(rx + 16);
                uint32_t tlen = rd_u32le(rx + 20);
                uint16_t sidx = rd_u16le(rx + 24);
                uint16_t slen = rd_u16le(rx + 26);

                if (fid > last_delivered && k > 0 && k <= 96 && m <= 32 &&
                    sidx < (uint16_t)(k + m) && slen > 0 && slen <= 1200u &&
                    (size_t)slen <= (size_t)(n - 28) && tlen > 0 && tlen <= 262000u &&
                    (uint64_t)k * (uint64_t)slen >= (uint64_t)tlen) {
                    uint32_t sslot = fid & 15u;
                    UdpSlot *sl = &slots[sslot];
                    if (sl->frame_id != fid) {
                        // Never evict an undecoded newer frame with a late packet from an older frame
                        if (sl->frame_id > fid && !sl->decoded) continue;
                        memset(sl, 0, sizeof(*sl));
                        sl->frame_id = fid; sl->aead_seq = aseq; sl->total_len = tlen;
                        sl->shard_len = slen; sl->k = k; sl->m = m; sl->flags = flags;
                        sl->first_us = qpc_now_us();
                    } else if (sl->decoded || sl->k != k || sl->m != m || sl->shard_len != slen ||
                               sl->total_len != tlen || sl->aead_seq != aseq) {
                        continue;
                    }
                    if (!sl->shards[sidx]) {
                        uint8_t *dst = shard_slab + ((size_t)sslot * 128u + (size_t)sidx) * 1200u;
                        memcpy(dst, rx + 28, slen);
                        sl->shards[sidx] = dst;
                        sl->received++;
                        if (sidx < k) sl->data_received++;
                    }
                    if (!sl->decoded && sl->received >= sl->k) {
                        int got_ct = rs_reconstruct(sl->shards, sl->k, sl->m, sl->shard_len, (int)sl->total_len, ct_buf);
                        int ok_pkt = 0;
                        int got_pt = -1;
                        if (got_ct == (int)sl->total_len) {
                            EnterCriticalSection(&g_vw.rx_cs);
                            got_pt = gcm_open(&g_vw.gcm, sl->aead_seq, ct_buf, (size_t)got_ct, pt_buf);
                            LeaveCriticalSection(&g_vw.rx_cs);
                            if (got_pt >= 16 && pt_buf[0]=='B' && pt_buf[1]=='D' && pt_buf[2]=='K' && pt_buf[3]=='1') {
                                ok_pkt = 1;
                            }
                        }
                        if (ok_pkt) {
                            sl->decoded = 1;
                            wr_u16le(ack + 10, loss_pm);
                            wr_u32le(ack + 12, fid);
                            sendto(s, (const char *)ack, 16, 0, (struct sockaddr *)&g_vw.udp_dst, g_vw.udp_dst_len);

                            win_exp += (uint64_t)(sl->k + sl->m);
                            win_rec += (uint64_t)(sl->received < (sl->k + sl->m) ? sl->received : (sl->k + sl->m));
                            if (win_exp >= 200) {
                                uint64_t lost = win_exp > win_rec ? win_exp - win_rec : 0;
                                loss_pm = (uint16_t)((lost * 1000ULL) / win_exp);
                                win_exp = 0; win_rec = 0;
                            }
                            last_delivered = fid;
                            uint32_t plen = rd_u32le(pt_buf + 12);
                            if ((size_t)plen <= (size_t)(got_pt - 16) && pt_buf[4] == BD_KIND_H264_FRAME && plen >= 10u) {
                                uint16_t fw = rd_u16le(pt_buf + 16);
                                uint16_t fh = rd_u16le(pt_buf + 18);
                                int is_k = (pt_buf[20] & 1) != 0;
                                uint8_t codec = pt_buf[21];
                                uint32_t nl = rd_u32le(pt_buf + 22);
                                if (nl <= plen - 10u && fw >= 16u && fw <= 7680u && fh >= 16u && fh <= 4320u) {
                                    vw_decode_and_present_h264(fw, fh, is_k, codec, pt_buf + 26, nl);
                                }
                            }
                        } else {
                            sl->decoded = 1;
                            sl->received = 0;
                            sl->frame_id = 0;
                        }
                        memset(sl->shards, 0, sizeof(sl->shards));
                    }
                }
            }
        } else {
            // Prune aged-out incomplete frames (>24 ms) and ask for IDR if unrecoverable burst drop
            uint64_t fnow = qpc_now_us();
            for (int i = 0; i < 16; i++) {
                UdpSlot *sl = &slots[i];
                if (sl->frame_id > last_delivered && !sl->decoded && sl->first_us && (fnow - sl->first_us) > 24000ULL) {
                    last_delivered = sl->frame_id;
                    memset(sl->shards, 0, sizeof(sl->shards));
                    sl->frame_id = 0;
                    if (fnow - last_kreq > 500000ULL) {
                        last_kreq = fnow;
                        uint8_t kreq[12] = {'B','D','U','1'};
                        wr_u32le(kreq + 4, g_vw.udp_token);
                        kreq[8] = 3;
                        sendto(s, (const char *)kreq, 12, 0, (struct sockaddr *)&g_vw.udp_dst, g_vw.udp_dst_len);
                    }
                }
            }
        }
    }

    free(shard_slab);
    free(ct_buf); free(pt_buf);
    return 0;
}

static void vw_start_udp(uint16_t uport, uint32_t utoken) {
    if ((g_vw.tgt.tls && !is_private_or_loopback_host(g_vw.tgt.host)) ||
        g_vw.hUdpThread || !g_vw.running || g_vw.udp_stop || uport == 0 || utoken == 0) return;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)uport);
    if (getaddrinfo(g_vw.tgt.host, port_s, &hints, &res) != 0 || !res) return;

    SOCKET s = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { freeaddrinfo(res); return; }
    int rcv = 2 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv, sizeof(rcv));
    DWORD to_ms = 12;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to_ms, sizeof(to_ms));
    EnterCriticalSection(&g_vw.tx_cs);
    if (!g_vw.running || g_vw.udp_stop || g_vw.hUdpThread || res->ai_addrlen > sizeof(g_vw.udp_dst)) {
        LeaveCriticalSection(&g_vw.tx_cs);
        closesocket(s);
        freeaddrinfo(res);
        return;
    }
    memcpy(&g_vw.udp_dst, res->ai_addr, res->ai_addrlen);
    g_vw.udp_dst_len = (int)res->ai_addrlen;
    g_vw.udp_sock = s;
    g_vw.udp_token = utoken;
    g_vw.hUdpThread = CreateThread(NULL, 0, vw_udp_thread, NULL, 0, NULL);
    LeaveCriticalSection(&g_vw.tx_cs);
    freeaddrinfo(res);
}

static int vw_open_clipboard_retry(void) {
    for (int i = 0; i < 10; i++) {
        if (OpenClipboard(NULL)) return 1;
        Sleep(5);
    }
    return 0;
}

static int vw_clipboard_is_private(void) {
    static UINT fmt_ignore = 0, fmt_excl = 0;
    if (!fmt_ignore) {
        fmt_ignore = RegisterClipboardFormatW(L"Clipboard Viewer Ignore");
        fmt_excl = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    }
    return (fmt_ignore && IsClipboardFormatAvailable(fmt_ignore)) ||
           (fmt_excl && IsClipboardFormatAvailable(fmt_excl));
}

static void vw_set_local_clipboard(const char *utf8, size_t len) {
    if (!utf8 || len == 0) return;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8, (int)len, NULL, 0);
    if (wlen <= 0) return;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, (size_t)(wlen + 1) * sizeof(wchar_t));
    if (!hg) return;
    wchar_t *wp = (wchar_t *)GlobalLock(hg);
    if (wp) {
        MultiByteToWideChar(CP_UTF8, 0, utf8, (int)len, wp, wlen);
        wp[wlen] = 0;
        GlobalUnlock(hg);
        if (vw_open_clipboard_retry()) {
            EmptyClipboard();
            if (!SetClipboardData(CF_UNICODETEXT, hg)) {
                CloseClipboard();
                GlobalFree(hg);
                return;
            }
            CloseClipboard();
            InterlockedExchange(&g_vw.last_clip_seq, (LONG)GetClipboardSequenceNumber());
            return;
        }
    }
    GlobalFree(hg);
}

static void vw_push_local_clipboard(void) {
    if (!g_vw.authed) return;
    if (vw_clipboard_is_private()) return;
    DWORD seq = GetClipboardSequenceNumber();
    if ((LONG)seq == InterlockedCompareExchange(&g_vw.last_clip_seq, 0, 0)) return;
    if (!vw_open_clipboard_retry()) return;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    int read_ok = 0;
    if (h) {
        const wchar_t *ws = (const wchar_t *)GlobalLock(h);
        if (ws) {
            int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
            if (n > 1) {
                char *buf = (char *)malloc((size_t)n);
                if (buf) {
                    int wr = WideCharToMultiByte(CP_UTF8, 0, ws, -1, buf, n, NULL, NULL);
                    if (wr > 1) {
                        size_t send_len = (size_t)(wr - 1);
                        if (send_len > 1048576u) {
                            send_len = 1048576u;
                            // Trim back to UTF-8 character boundary
                            while (send_len > 0 && (((unsigned char)buf[send_len]) & 0xC0u) == 0x80u) send_len--;
                        }
                        if (send_len > 0) vw_send_bdk_ex(BD_KIND_CLIPBOARD, 0, (const uint8_t *)buf, send_len, 1);
                        read_ok = 1;
                    }
                    free(buf);
                }
            }
            GlobalUnlock(h);
        }
    } else {
        read_ok = 1;
    }
    CloseClipboard();
    if (read_ok) InterlockedExchange(&g_vw.last_clip_seq, (LONG)seq);
}

static void vw_tofu_path(wchar_t out[MAX_PATH]) {
    out[0] = L'\0';
    wchar_t base[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"APPDATA", base, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 32) {
        n = GetEnvironmentVariableW(L"USERPROFILE", base, MAX_PATH);
        if (n == 0 || n >= MAX_PATH - 32) base[0] = L'\0';
    }
    wchar_t dir[MAX_PATH];
    int dn = _snwprintf(dir, MAX_PATH, L"%ls\\BloodDesk", base[0] ? base : L".");
    if (dn <= 0 || dn >= MAX_PATH) return;
    CreateDirectoryW(dir, NULL);
    int pn = _snwprintf(out, MAX_PATH, L"%ls\\known_hosts", dir);
    if (pn <= 0 || pn >= MAX_PATH) out[0] = L'\0';
}

static void vw_canon_tofu_host(const char *host, char out[196]) {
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

static void vw_free_cert_ctx(PCCERT_CONTEXT pCert) {
    if (!pCert) return;
    typedef BOOL (WINAPI *pCertFree)(PCCERT_CONTEXT);
    static pCertFree fn = NULL;
    static int loaded = 0;
    if (!loaded) {
        loaded = 1;
        HMODULE m = LoadLibraryW(L"crypt32.dll");
        if (m) fn = (pCertFree)(void *)GetProcAddress(m, "CertFreeCertificateContext");
    }
    if (fn) fn(pCert);
}

static int vw_tofu_check_cert(HINTERNET hReq, const char *host, uint16_t port, char *err_out, size_t err_cap) {
    PCCERT_CONTEXT pCert = NULL;
    DWORD cb = sizeof(pCert);
    if (!WinHttpQueryOption(hReq, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &pCert, &cb) || !pCert || !pCert->pbCertEncoded || pCert->cbCertEncoded == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "TLS error: missing server certificate");
        if (pCert) vw_free_cert_ctx(pCert);
        return 0;
    }
    uint8_t dig[32];
    bd_sha256(pCert->pbCertEncoded, (size_t)pCert->cbCertEncoded, dig);
    vw_free_cert_ctx(pCert);
    char fp[65];
    for (int i = 0; i < 32; i++) snprintf(fp + i * 2, 3, "%02x", dig[i]);

    char chost[196], key[220];
    vw_canon_tofu_host(host, chost);
    snprintf(key, sizeof(key), "%s:%u", chost[0] ? chost : host, (unsigned)port);
    size_t klen = strlen(key);

    wchar_t path[MAX_PATH];
    vw_tofu_path(path);
    if (!path[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "TLS error: known_hosts path too long");
        return 0;
    }
    DWORD attr = GetFileAttributesW(path);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "TLS error: known_hosts must not be a reparse point");
        return 0;
    }
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD le = GetLastError();
        if (le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "TLS error: cannot inspect known_hosts");
            return 0;
        }
    }
    FILE *f = (attr != INVALID_FILE_ATTRIBUTES) ? _wfopen(path, L"rb") : NULL;
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, key, klen) == 0 && line[klen] == ' ') {
                const char *saved = line + klen + 1;
                if (strlen(saved) >= 64) {
                    int match = (_strnicmp(saved, fp, 64) == 0);
                    fclose(f);
                    if (match) return 1;
                    char oldp[17], newp[17];
                    memcpy(oldp, saved, 16); oldp[16] = '\0';
                    memcpy(newp, fp, 16); newp[16] = '\0';
                    if (err_out && err_cap) {
                        snprintf(err_out, err_cap,
                            "TLS pin mismatch for %s (saved %s... != got %s...). Remove line from %%APPDATA%%\\BloodDesk\\known_hosts if cert changed.",
                            key, oldp, newp);
                    }
                    return 0;
                }
            }
        }
        fclose(f);
    }
    // TOFU: first seen — record fingerprint
    attr = GetFileAttributesW(path);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "TLS error: known_hosts must not be a reparse point");
        return 0;
    }
    f = _wfopen(path, L"ab");
    if (f) {
        fprintf(f, "%s %s\n", key, fp);
        fclose(f);
    }
    return 1;
}

static void vw_pbkdf2_hmac_sha256(const uint8_t *pw, size_t pw_len, const char *salt_hex, uint32_t iter, uint8_t out[32]) {
    size_t sh_len = strlen(salt_hex);
    uint8_t sbuf[256];
    size_t s_prefix = 12; // "BDK-PASS-V2:"
    if (s_prefix + sh_len + 4 > sizeof(sbuf)) sh_len = sizeof(sbuf) - s_prefix - 4;
    memcpy(sbuf, "BDK-PASS-V2:", s_prefix);
    memcpy(sbuf + s_prefix, salt_hex, sh_len);
    sbuf[s_prefix + sh_len + 0] = 0;
    sbuf[s_prefix + sh_len + 1] = 0;
    sbuf[s_prefix + sh_len + 2] = 0;
    sbuf[s_prefix + sh_len + 3] = 1; // INT(1)
    uint8_t u[32], t[32];
    const uint8_t zero = 0;
    const uint8_t *kp = (pw_len > 0) ? pw : &zero;
    size_t kl = (pw_len > 0) ? pw_len : 1;
    bd_hmac_sha256(kp, kl, sbuf, s_prefix + sh_len + 4, u);
    memcpy(t, u, 32);
    for (uint32_t i = 2; i <= iter; i++) {
        uint8_t next[32];
        bd_hmac_sha256(kp, kl, u, 32, next);
        memcpy(u, next, 32);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
}

static int vw_parse_pbkdf2_salt(const char *salt, char salt_hex[128], uint32_t *out_iter) {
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

static void compute_auth_proof_v4(const uint8_t nonce[32], const uint8_t host_pk[32], const uint8_t cli_pk[32],
                                  const uint8_t *secret, size_t slen, uint8_t out[32]) {
    uint8_t buf[512];
    if (slen > 384) slen = 384;
    memcpy(buf, "BDK-AUTH-V4:", 12);
    buf[12] = 0x02;
    memcpy(buf + 13, nonce, 32);
    memcpy(buf + 45, host_pk, 32);
    memcpy(buf + 77, cli_pk, 32);
    if (slen > 0) memcpy(buf + 109, secret, slen);
    bd_sha256(buf, 109 + slen, out);
}

static void derive_v4_keys(const uint8_t shared[32], const uint8_t nonce[32], const uint8_t proof[32],
                           const uint8_t host_pk[32], const uint8_t cli_pk[32],
                           uint8_t c2h[32], uint8_t h2c[32]) {
    uint8_t salt[128];
    memcpy(salt, nonce, 32);
    memcpy(salt + 32, proof, 32);
    memcpy(salt + 64, host_pk, 32);
    memcpy(salt + 96, cli_pk, 32);
    uint8_t prk[32];
    bd_hmac_sha256(salt, 128, shared, 32, prk);
    bd_hkdf_expand32(prk, "bdk4-c2h", c2h);
    bd_hkdf_expand32(prk, "bdk4-h2c", h2c);
}

static void vw_set_local_clipboard_png(const uint8_t *png, size_t len) {
    static const uint8_t PNG_MAGIC[8] = { 0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au };
    if (!png || len < 8 || len > 16u * 1024u * 1024u || memcmp(png, PNG_MAGIC, 8) != 0) return;
    static UINT cf_png = 0;
    if (!cf_png) cf_png = RegisterClipboardFormatW(L"PNG");
    if (!cf_png) return;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return;
    void *dst = GlobalLock(hg);
    if (!dst) { GlobalFree(hg); return; }
    memcpy(dst, png, len);
    GlobalUnlock(hg);
    if (vw_open_clipboard_retry()) {
        EmptyClipboard();
        if (!SetClipboardData(cf_png, hg)) GlobalFree(hg);
        CloseClipboard();
        InterlockedExchange(&g_vw.last_clip_seq, (LONG)GetClipboardSequenceNumber());
    } else {
        GlobalFree(hg);
    }
}

// The host names the reason in the AuthReject payload (same words the web viewer reads).
static const char *vw_reject_text(const uint8_t *pl, size_t plen) {
    if (plen == 10 && memcmp(pl, "taken_over", 10) == 0) return "Another viewer took over this session";
    if (plen == 6 && memcmp(pl, "denied", 6) == 0) return "Connection declined by the host";
    if (plen == 6 && memcmp(pl, "locked", 6) == 0) return "Too many wrong PINs, wait a moment and try again";
    if (plen == 4 && memcmp(pl, "busy", 4) == 0) return "Another viewer is connected";
    return "Wrong PIN or password";
}

static void vw_dispatch_bdk_frame(const uint8_t *pkt, size_t len) {
    if (len < 16 || pkt[0]!='B' || pkt[1]!='D' || pkt[2]!='K' || pkt[3]!='1') return;
    uint8_t kind = pkt[4];
    uint8_t flags = pkt[5];
    uint32_t seq = rd_u32le(pkt + 8);
    uint32_t plen = rd_u32le(pkt + 12);
    if ((size_t)plen > len - 16u) return;
    const uint8_t *pl = pkt + 16;

    // Transparently open AES-256-GCM EncryptedFrame (15)
    uint8_t *dec_buf = NULL;
    if (kind == BD_KIND_ENCRYPTED) {
        dec_buf = (uint8_t *)malloc((size_t)plen + 16u);
        if (!dec_buf) return;
        int dlen = -1;
        EnterCriticalSection(&g_vw.rx_cs);
        if (g_vw.gcm.active) {
            dlen = gcm_open(&g_vw.gcm, (uint64_t)seq, pl, plen, dec_buf);
        } else if (g_vw.has_pend_pin) {
            dlen = gcm_open(&g_vw.pend_pin, (uint64_t)seq, pl, plen, dec_buf);
            if (dlen > 0) {
                EnterCriticalSection(&g_vw.tx_cs);
                g_vw.gcm = g_vw.pend_pin;
                memset(&g_vw.pend_pin, 0, sizeof(g_vw.pend_pin));
                if (g_vw.has_pend_pass) { gcm_close(&g_vw.pend_pass); g_vw.has_pend_pass = 0; }
                g_vw.has_pend_pin = 0;
                InterlockedExchange(&g_vw.e2ee_on, 1);
                InterlockedExchange(&g_vw.authed, 1);
                InterlockedExchange(&g_vw.disconnected, 0);
                LeaveCriticalSection(&g_vw.tx_cs);
                LeaveCriticalSection(&g_vw.rx_cs);
                // Native PC viewer starts at crisp full-res HD GPU H.264!
                vw_set_quality(1);
                g_vw.last_ping_us = qpc_now_us() - 700000ULL;
                if (IsWindow(g_vw.hwnd)) {
                    PostMessageW(g_vw.hwnd, WM_BD_HIDE_OVERLAY, 0, 0);
                    PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
                }
                goto opened_enc;
            } else if (g_vw.has_pend_pass) {
                dlen = gcm_open(&g_vw.pend_pass, (uint64_t)seq, pl, plen, dec_buf);
                if (dlen > 0) {
                    EnterCriticalSection(&g_vw.tx_cs);
                    g_vw.gcm = g_vw.pend_pass;
                    memset(&g_vw.pend_pass, 0, sizeof(g_vw.pend_pass));
                    gcm_close(&g_vw.pend_pin);
                    g_vw.has_pend_pin = 0;
                    g_vw.has_pend_pass = 0;
                    InterlockedExchange(&g_vw.e2ee_on, 1);
                    InterlockedExchange(&g_vw.authed, 1);
                    InterlockedExchange(&g_vw.disconnected, 0);
                    LeaveCriticalSection(&g_vw.tx_cs);
                    LeaveCriticalSection(&g_vw.rx_cs);
                    vw_set_quality(1);
                    vw_send_ping();
                    if (IsWindow(g_vw.hwnd)) {
                        PostMessageW(g_vw.hwnd, WM_BD_HIDE_OVERLAY, 0, 0);
                        PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
                    }
                    goto opened_enc;
                }
            }
        }
        LeaveCriticalSection(&g_vw.rx_cs);
opened_enc:
        if (dlen < 16 || dec_buf[0]!='B' || dec_buf[1]!='D' || dec_buf[2]!='K' || dec_buf[3]!='1') {
            free(dec_buf);
            return;
        }
        kind = dec_buf[4];
        flags = dec_buf[5];
        seq = rd_u32le(dec_buf + 8);
        plen = rd_u32le(dec_buf + 12);
        if ((size_t)plen > (size_t)(dlen - 16)) { free(dec_buf); return; }
        pl = dec_buf + 16;
    } else if (InterlockedCompareExchange(&g_vw.e2ee_on, 0, 0) != 0) {
        vw_set_status("Rejected unencrypted packet after E2EE started");
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
        vw_close_http_handles();
        return;
    } else if (kind != BD_KIND_AUTH_CHALLENGE && kind != BD_KIND_AUTH_OK && kind != BD_KIND_AUTH_REJECT) {
        vw_set_status("Rejected unencrypted packet before E2EE");
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
        vw_close_http_handles();
        return;
    }

    switch (kind) {
        case BD_KIND_AUTH_CHALLENGE:
            if (g_vw.authed || g_vw.e2ee_on || InterlockedExchange(&g_vw.auth_challenged, 1) != 0) {
                vw_set_status("Rejected duplicate auth challenge");
                if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
                vw_close_http_handles();
                break;
            }
            if (plen >= 65) {
                const uint8_t *host_nonce = pl;
                const uint8_t *host_pk = pl + 32;
                uint8_t slen = pl[64];
                char salt[128] = {0};
                if (slen > 0 && slen <= plen - 65u && slen < sizeof(salt)) {
                    memcpy(salt, pl + 65, slen);
                    salt[slen] = '\0';
                }
                uint8_t cli_sk[32], cli_pk[32], shared[32];
                BCryptGenRandom(NULL, cli_sk, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                bd_x25519_pub(cli_pk, cli_sk);
                bd_x25519(shared, cli_sk, host_pk);

                uint8_t pin_proof[32], pass_proof[32];
                memset(pass_proof, 0, 32);
                int has_pass = 0;
                compute_auth_proof_v4(host_nonce, host_pk, cli_pk,
                    (const uint8_t *)g_vw.tgt.pin, strlen(g_vw.tgt.pin), pin_proof);
                if (salt[0]) {
                    uint8_t pd[32];
                    int pw_ok = 0;
                    if (strchr(salt, '$') != NULL) {
                        char salt_hex[128];
                        uint32_t iter = 0;
                        if (vw_parse_pbkdf2_salt(salt, salt_hex, &iter)) {
                            vw_pbkdf2_hmac_sha256((const uint8_t *)g_vw.tgt.pin, strlen(g_vw.tgt.pin), salt_hex, iter, pd);
                            pw_ok = 1;
                        }
                    } else {
                        char pmsg[280];
                        int pn = snprintf(pmsg, sizeof(pmsg), "BDK-PASS-V1:%s:%s", salt, g_vw.tgt.pin);
                        if (pn < 0) pn = 0;
                        if ((size_t)pn >= sizeof(pmsg)) pn = (int)sizeof(pmsg) - 1;
                        bd_sha256((const uint8_t *)pmsg, (size_t)pn, pd);
                        pw_ok = 1;
                    }
                    if (pw_ok) {
                        char phex[65];
                        for (int i = 0; i < 32; i++) snprintf(phex + i * 2, 3, "%02x", pd[i]);
                        compute_auth_proof_v4(host_nonce, host_pk, cli_pk, (const uint8_t *)phex, 64, pass_proof);
                        has_pass = 1;
                    }
                }

                uint8_t c2h[32], h2c[32];
                EnterCriticalSection(&g_vw.rx_cs);
                derive_v4_keys(shared, host_nonce, pin_proof, host_pk, cli_pk, c2h, h2c);
                gcm_close(&g_vw.pend_pin);
                g_vw.has_pend_pin = (gcm_init(&g_vw.pend_pin, c2h, h2c) == 0);
                if (has_pass) {
                    derive_v4_keys(shared, host_nonce, pass_proof, host_pk, cli_pk, c2h, h2c);
                    gcm_close(&g_vw.pend_pass);
                    g_vw.has_pend_pass = (gcm_init(&g_vw.pend_pass, c2h, h2c) == 0);
                }
                LeaveCriticalSection(&g_vw.rx_cs);

                uint8_t proof_pl[96];
                memcpy(proof_pl, cli_pk, 32);
                memcpy(proof_pl + 32, pin_proof, 32);
                memcpy(proof_pl + 64, pass_proof, 32);
                vw_send_bdk(BD_KIND_AUTH_PROOF, 2, proof_pl, 96);
            }
            break;
        case BD_KIND_AUTH_OK:
            if ((flags & 1) == 0 || !g_vw.has_pend_pin) {
                vw_set_status("Host refused E2EE encryption");
                InterlockedExchange(&g_vw.auth_rejected, 1);
                if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
                vw_close_http_handles();
                break;
            }
            // Host sends http_token in AuthOk payload right before starting E2EE (flags=1).
            if (plen > 0 && plen < sizeof(g_vw.http_token)) {
                EnterCriticalSection(&g_vw.tx_cs);
                memcpy(g_vw.http_token, pl, plen);
                g_vw.http_token[plen] = '\0';
                LeaveCriticalSection(&g_vw.tx_cs);
            }
            break;
        case BD_KIND_AUTH_REJECT:
            vw_set_status(vw_reject_text(pl, plen));
            InterlockedExchange(&g_vw.auth_rejected, 1);
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
            vw_close_http_handles();
            break;
        case BD_KIND_MONITOR_INFO:
            if (plen >= 2 && pl[1] < pl[0] && g_vw.hwnd)
                PostMessageW(g_vw.hwnd, WM_BD_MONITOR_INFO, pl[0], pl[1]);
            break;
        case BD_KIND_AUDIO_FRAME:
            vw_audio_handle_frame(pl, plen);
            break;
        case BD_KIND_UDP_INFO:
            if (plen >= 6) {
                uint16_t uport = rd_u16le(pl);
                uint32_t utok = rd_u32le(pl + 2);
                vw_start_udp(uport, utok);
            }
            break;
        case BD_KIND_CLIPBOARD:
            if (plen > 0) vw_set_local_clipboard((const char *)pl, plen);
            break;
        case BD_KIND_CLIPBOARD_IMAGE:
            if (plen > 0) vw_set_local_clipboard_png(pl, plen);
            break;
        case BD_KIND_PONG:
            if (plen >= 8) {
                uint64_t sent = 0;
                for (int i = 0; i < 8; i++) sent |= ((uint64_t)pl[i]) << (i * 8);
                uint64_t now = qpc_now_us();
                uint64_t rtt_us = now > sent ? (now - sent) : 1000ULL;
                g_vw.rtt_ms = (LONG)((rtt_us + 500ULL) / 1000ULL);
                if (g_vw.rtt_ms < 1) g_vw.rtt_ms = 1;
                if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HUD_UPDATE, 0, 0);
            }
            break;
        case BD_KIND_JPEG_FRAME:
            if (InterlockedExchange(&g_vw.jpeg_warned, 1) == 0) {
                vw_set_status("This host sends JPEG instead of H.264 (install ffmpeg on Linux or use the web viewer)");
                if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
            }
            break;
        case BD_KIND_H264_FRAME:
            if (plen >= 10u) {
                uint8_t ab[4];
                wr_u32le(ab, seq);
                vw_send_bdk(BD_KIND_FRAME_ACK, 0, ab, 4);
                uint16_t fw = rd_u16le(pl);
                uint16_t fh = rd_u16le(pl + 2);
                int is_k = (pl[4] & 1) != 0;
                uint8_t codec = pl[5];
                uint32_t nl = rd_u32le(pl + 6);
                if (nl <= plen - 10u && fw >= 16u && fw <= 7680u && fh >= 16u && fh <= 4320u) {
                    vw_decode_and_present_h264(fw, fh, is_k, codec, pl + 10, nl);
                }
            }
            break;
        default:
            break;
    }
    if (dec_buf) free(dec_buf);
}

static DWORD WINAPI vw_ws_thread(LPVOID param) {
    (void)param;
    wchar_t whost[196] = {0};
    vw_format_winhttp_host(g_vw.tgt.host, whost);

    int is_direct = is_private_or_loopback_host(g_vw.tgt.host);
    int is_lan_tls = g_vw.tgt.tls && is_direct;
    DWORD proxy_mode = is_direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;

    int retry = 0;
    const int max_auto_retries = 5;

    while (g_vw.running) {
        DWORD last_err = 0;
        DWORD last_http = 0;
        int was_authed = 0;
        InterlockedExchange(&g_vw.connecting, 1);
        InterlockedExchange(&g_vw.disconnected, 0);

        HINTERNET hSes = WinHttpOpen(L"BloodDesk-Native/3.5", proxy_mode, NULL, NULL, 0);
        HINTERNET hCon = NULL;
        HINTERNET hWs = NULL;
        int own_ses = 1, own_con = 1, own_ws = 1;
        if (!hSes) { last_err = GetLastError(); goto attempt_done; }
        WinHttpSetTimeouts(hSes, 6000, 8000, 10000, 10000);
        hCon = WinHttpConnect(hSes, whost, g_vw.tgt.port, 0);
        if (!hCon) { last_err = GetLastError(); goto attempt_done; }

        EnterCriticalSection(&g_vw.tx_cs);
        if (!g_vw.running) {
            LeaveCriticalSection(&g_vw.tx_cs);
            WinHttpCloseHandle(hCon);
            WinHttpCloseHandle(hSes);
            break;
        }
        g_vw.hSession = hSes; own_ses = 0;
        g_vw.hConnect = hCon; own_con = 0;
        LeaveCriticalSection(&g_vw.tx_cs);

        // On WAN TLS tunnels, retry transient DNS/502/530 edge-warmup errors inside the connect attempt.
        int max_tries = (g_vw.tgt.tls && !is_lan_tls) ? 3 : 1;
        for (int att = 1; att <= max_tries && g_vw.running; att++) {
            HINTERNET hReq = WinHttpOpenRequest(hCon, L"GET", L"/ws", NULL,
                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, g_vw.tgt.tls ? WINHTTP_FLAG_SECURE : 0);
            if (!hReq) { last_err = GetLastError(); break; }
            if (is_lan_tls) {
                DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA
                    | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                    | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
            }
            WinHttpSetOption(hReq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0);
            last_http = 0;
            if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0)) {
                if (is_lan_tls) {
                    char terr[256] = {0};
                    if (!vw_tofu_check_cert(hReq, g_vw.tgt.host, g_vw.tgt.port, terr, sizeof(terr))) {
                        vw_set_status(terr);
                        InterlockedExchange(&g_vw.auth_rejected, 1);
                        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);
                        WinHttpCloseHandle(hReq);
                        goto attempt_done;
                    }
                }
                if (WinHttpReceiveResponse(hReq, NULL)) {
                    DWORD sc = 0, sc_sz = sizeof(sc);
                    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                            WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sc_sz, WINHTTP_NO_HEADER_INDEX)) {
                        last_http = sc;
                    }
                    if (sc == 101) {
                        hWs = WinHttpWebSocketCompleteUpgrade(hReq, 0);
                        if (!hWs) last_err = GetLastError();
                    }
                } else {
                    last_err = GetLastError();
                }
            } else {
                last_err = GetLastError();
            }
            WinHttpCloseHandle(hReq);
            if (hWs) break;
            if (last_http == 403 || last_http == 409) break;
            if (att < max_tries && g_vw.running) Sleep((DWORD)(1200 * att));
        }
        if (!hWs) goto attempt_done;

        EnterCriticalSection(&g_vw.tx_cs);
        if (!g_vw.running) {
            LeaveCriticalSection(&g_vw.tx_cs);
            WinHttpCloseHandle(hWs);
            goto attempt_done;
        }
        g_vw.hWs = hWs; own_ws = 0;
        LeaveCriticalSection(&g_vw.tx_cs);

        vw_set_status("Authenticating (X25519 + AES-256-GCM)...");
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_STATUS, 0, 0);

        size_t cap = 524288;
        uint8_t *msg = (uint8_t *)malloc(cap);
        size_t mlen = 0;

        while (g_vw.running && msg) {
            if (mlen + 65536 > cap) {
                if (cap >= 16 * 1024 * 1024) break;
                cap *= 2;
                uint8_t *nb = (uint8_t *)realloc(msg, cap);
                if (!nb) break;
                msg = nb;
            }
            DWORD got = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE btype = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            DWORD err = WinHttpWebSocketReceive(hWs, msg + mlen, (DWORD)(cap - mlen), &got, &btype);
            if (err != ERROR_SUCCESS) break;
            if (btype == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) break;
            mlen += got;
            if (btype == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
                vw_dispatch_bdk_frame(msg, mlen);
                if (g_vw.authed) was_authed = 1;
                mlen = 0;
            } else if (btype == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
                mlen = 0;
            }
        }
        free(msg);

attempt_done:
        if (own_ws && hWs) WinHttpCloseHandle(hWs);
        if (own_con && hCon) WinHttpCloseHandle(hCon);
        if (own_ses && hSes) WinHttpCloseHandle(hSes);
        InterlockedExchange(&g_vw.connecting, 0);
        vw_reset_session_state();
        if (!g_vw.running) break;

        if (was_authed) retry = 0;
        if (!g_vw.auth_rejected) {
            char msgbuf[192];
            if (was_authed) {
                snprintf(msgbuf, sizeof(msgbuf), "Disconnected from %s", g_vw.tgt.host);
            } else if (last_http == 409) {
                snprintf(msgbuf, sizeof(msgbuf), "Another viewer is connected (%s:%u)", g_vw.tgt.host, (unsigned)g_vw.tgt.port);
            } else if (last_http == 403) {
                snprintf(msgbuf, sizeof(msgbuf), "Connection rejected (HTTP 403) by %s:%u", g_vw.tgt.host, (unsigned)g_vw.tgt.port);
            } else if (last_http > 0) {
                snprintf(msgbuf, sizeof(msgbuf), "Could not connect to %s:%u (HTTP %lu)", g_vw.tgt.host, (unsigned)g_vw.tgt.port, (unsigned long)last_http);
            } else if (last_err > 0) {
                snprintf(msgbuf, sizeof(msgbuf), "Could not connect to %s:%u (err %lu)", g_vw.tgt.host, (unsigned)g_vw.tgt.port, (unsigned long)last_err);
            } else {
                snprintf(msgbuf, sizeof(msgbuf), "Could not connect to %s:%u", g_vw.tgt.host, (unsigned)g_vw.tgt.port);
            }
            vw_set_status(msgbuf);
        }

        if (g_vw.auth_rejected || retry >= max_auto_retries || last_http == 403 || last_http == 409) {
            InterlockedExchange(&g_vw.disconnected, 1);
            InterlockedExchange(&g_vw.running, 0);
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_DISCONNECTED, 0, 0);
            break;
        }

        DWORD delay_ms = (retry < 3) ? (DWORD)(1000u << retry) : (retry == 3 ? 8000u : 10000u);
        retry++;
        char rbuf[192];
        snprintf(rbuf, sizeof(rbuf), "Disconnected — retrying in %lus (%d/%d)...",
            (unsigned long)(delay_ms / 1000u), retry, max_auto_retries);
        vw_set_status(rbuf);
        InterlockedExchange(&g_vw.disconnected, 1);
        if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_DISCONNECTED, 0, 0);

        DWORD wr = WaitForSingleObject(g_vw.reconnect_event, delay_ms);
        if (!g_vw.running) break;
        if (wr == WAIT_OBJECT_0) {
            retry = 0;
            InterlockedExchange(&g_vw.disconnected, 0);
            if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_BD_HIDE_OVERLAY, 0, 0);
        }
    }
    return 0;
}

static void vw_trigger_reconnect(void) {
    if (g_vw.authed || g_vw.connecting) return;
    if (g_vw.hRxThread) {
        if (WaitForSingleObject(g_vw.hRxThread, 0) == WAIT_OBJECT_0) {
            CloseHandle(g_vw.hRxThread);
            g_vw.hRxThread = NULL;
        } else {
            // Worker is sleeping in backoff wait; wake it immediately
            InterlockedExchange(&g_vw.auth_rejected, 0);
            SetEvent(g_vw.reconnect_event);
            return;
        }
    }
    vw_reset_session_state();
    InterlockedExchange(&g_vw.disconnected, 0);
    InterlockedExchange(&g_vw.auth_rejected, 0);
    InterlockedExchange(&g_vw.running, 1);
    if (g_vw.overlay_hwnd) ShowWindow(g_vw.overlay_hwnd, SW_HIDE);
    char msg[192];
    snprintf(msg, sizeof(msg), "Reconnecting to %s:%u...", g_vw.tgt.host, (unsigned)g_vw.tgt.port);
    vw_set_status(msg);
    InvalidateRect(g_vw.hwnd, NULL, FALSE);
    g_vw.hRxThread = CreateThread(NULL, 0, vw_ws_thread, NULL, 0, NULL);
}

// ============================================================================
// 6. GLOBAL KEYBOARD HOOK (Alt+Tab, Win, Ctrl+Esc -> Remote PC!) + FULLSCREEN
// ============================================================================

static void vw_toggle_fullscreen(void) {
    HWND h = g_vw.hwnd;
    if (!h) return;
    if (!g_vw.fullscreen) {
        g_vw.saved_style = (DWORD)GetWindowLongW(h, GWL_STYLE);
        GetWindowRect(h, &g_vw.saved_rect);
        MONITORINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mi);
        SetWindowLongW(h, GWL_STYLE, (LONG)((g_vw.saved_style & ~(WS_CAPTION | WS_THICKFRAME)) | WS_POPUP));
        SetWindowPos(h, HWND_TOP,
            mi.rcMonitor.left, mi.rcMonitor.top,
            mi.rcMonitor.right - mi.rcMonitor.left,
            mi.rcMonitor.bottom - mi.rcMonitor.top,
            SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        g_vw.fullscreen = 1;
    } else {
        SetWindowLongW(h, GWL_STYLE, (LONG)g_vw.saved_style);
        SetWindowPos(h, NULL,
            g_vw.saved_rect.left, g_vw.saved_rect.top,
            g_vw.saved_rect.right - g_vw.saved_rect.left,
            g_vw.saved_rect.bottom - g_vw.saved_rect.top,
            SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        g_vw.fullscreen = 0;
    }
    PostMessageW(h, WM_BD_HUD_UPDATE, 0, 0);
}

static LRESULT CALLBACK vw_ll_kbd_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_vw.authed && g_vw.hwnd && GetForegroundWindow() == g_vw.hwnd) {
        const KBDLLHOOKSTRUCT *ks = (const KBDLLHOOKSTRUCT *)lp;
        int down = (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN);
        uint16_t vk = (uint16_t)ks->vkCode;
        int ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        int alt  = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0 || ((ks->flags & LLKHF_ALTDOWN) != 0);

        // Local viewer control chords (never block inside WH_KEYBOARD_LL!)
        if (down && (vk == VK_F11 || (ctrl && alt && vk == VK_RETURN))) {
            PostMessageW(g_vw.hwnd, WM_COMMAND, 9001, 0);
            return 1;
        }
        if (down && ctrl && alt && vk == VK_HOME) {
            PostMessageW(g_vw.hwnd, WM_BD_TOGGLE_GRAB, 0, 0);
            return 1;
        }

        // Intercept system-reserved shortcuts when global grab is active and route to UI/TX thread
        if (g_vw.grab_keys) {
            int is_sys = (vk == VK_LWIN || vk == VK_RWIN) ||
                         (alt && (vk == VK_TAB || vk == VK_F4 || vk == VK_ESCAPE || vk == VK_SPACE)) ||
                         (ctrl && vk == VK_ESCAPE) ||
                         (vk == VK_SNAPSHOT);
            if (is_sys) {
                PostMessageW(g_vw.hwnd, WM_BD_LL_KEY, (WPARAM)vk, (LPARAM)down);
                return 1;
            }
        }
    }
    return CallNextHookEx(g_vw.kbd_hook, code, wp, lp);
}

static void vw_update_title(void) {
    wchar_t title[320];
    const wchar_t *tr = g_vw.udp_active ? L"UDP+FEC" : (g_vw.tgt.tls ? L"TLS 1.3" : L"WS");
    const wchar_t *gr = g_vw.grab_keys ? L"Keys: Remote" : L"Keys: Local";
    const wchar_t *gpu = g_vw.vid.gpu_ready ? L"D3D11" : L"SW";
    wchar_t wh[128] = {0};
    MultiByteToWideChar(CP_UTF8, 0, g_vw.tgt.host, -1, wh, 128);
    char st_buf[192], up_buf[128];
    vw_get_status(st_buf, sizeof(st_buf));
    vw_get_upload_text(up_buf, sizeof(up_buf));
    wchar_t wup[128] = {0};
    if (up_buf[0]) MultiByteToWideChar(CP_UTF8, 0, up_buf, -1, wup, 128);

    if (g_vw.jpeg_warned && g_vw.frames_total == 0) {
        wchar_t wmsg[192] = {0};
        MultiByteToWideChar(CP_UTF8, 0, st_buf, -1, wmsg, 192);
        _snwprintf(title, 320, L"BloodDesk — %ls", wmsg);
    } else if (g_vw.authed) {
        if (wup[0]) {
            _snwprintf(title, 320, L"BloodDesk — %ls · %ld FPS · %ld ms · %ls · %ls · %ls · %ls",
                wh, g_vw.fps, g_vw.rtt_ms, tr, gpu, gr, wup);
        } else {
            _snwprintf(title, 320, L"BloodDesk — %ls · %ld FPS · %ld ms · %ls · %ls · %ls (F11 Full · Ctrl+Alt+Home Grab)",
                wh, g_vw.fps, g_vw.rtt_ms, tr, gpu, gr);
        }
    } else if (st_buf[0]) {
        wchar_t st[192] = {0};
        MultiByteToWideChar(CP_UTF8, 0, st_buf, -1, st, 192);
        _snwprintf(title, 320, L"BloodDesk — %ls", st);
    } else {
        _snwprintf(title, 320, L"BloodDesk Viewer — %ls", wh);
    }
    SetWindowTextW(g_vw.hwnd, title);
    if (g_vw.hud_hwnd && IsWindowVisible(g_vw.hud_hwnd)) InvalidateRect(g_vw.hud_hwnd, NULL, FALSE);
    if (g_vw.overlay_hwnd && IsWindowVisible(g_vw.overlay_hwnd)) InvalidateRect(g_vw.overlay_hwnd, NULL, FALSE);
}

static void vw_map_mouse(int x, int y, uint16_t *rx, uint16_t *ry) {
    RECT r = g_vw.vid.video_rc;
    int rw = r.right - r.left, rh = r.bottom - r.top;
    if (rw <= 0 || rh <= 0 || g_vw.fb_w == 0 || g_vw.fb_h == 0) {
        *rx = 0; *ry = 0; return;
    }
    int cx = x - r.left; if (cx < 0) cx = 0; if (cx >= rw) cx = rw - 1;
    int cy = y - r.top;  if (cy < 0) cy = 0; if (cy >= rh) cy = rh - 1;
    *rx = (uint16_t)(((uint64_t)cx * g_vw.fb_w) / (uint64_t)rw);
    *ry = (uint16_t)(((uint64_t)cy * g_vw.fb_h) / (uint64_t)rh);
}

static void vw_send_mouse_pos(uint16_t rx, uint16_t ry) {
    if (!g_vw.authed || g_vw.fb_w == 0 || g_vw.fb_h == 0) return;
    uint8_t b[8];
    wr_u16le(b, rx); wr_u16le(b + 2, ry);
    wr_u16le(b + 4, (uint16_t)g_vw.fb_w); wr_u16le(b + 6, (uint16_t)g_vw.fb_h);
    vw_send_bdk(BD_KIND_MOUSE_MOVE, 0, b, 8);
    g_vw.last_mx = rx;
    g_vw.last_my = ry;
    g_vw.mmove_dirty = 0;
    g_vw.last_mmove_us = qpc_now_us();
}

static void vw_flush_mouse_move(void) {
    if (g_vw.mmove_dirty) vw_send_mouse_pos(g_vw.pend_mx, g_vw.pend_my);
}

enum { HUD_MON = 3, HUD_ARROW_W = 24 };
static const int HUD_BTN_W[7] = { 48, 38, 38, 112, 46, 48, 32 };

static void vw_switch_monitor(HWND hwnd, int arrow, int left, int bottom) {
    int count = g_vw.mon_count;
    if (!g_vw.authed || count < 2) return;
    uint8_t target = 255; // Cycle, as before. Only MonitorInfo changes the selection.
    if (arrow) {
        HMENU menu = CreatePopupMenu();
        if (!menu) return;
        for (int i = 0; i < count; ++i) {
            wchar_t label[24];
            _snwprintf(label, 24, L"Monitor %d", i + 1);
            if (!AppendMenuW(menu, MF_STRING | (i == g_vw.mon_active ? MF_CHECKED : 0), i + 1, label)) {
                DestroyMenu(menu);
                return;
            }
        }
        POINT pt = { left, bottom };
        ClientToScreen(hwnd, &pt);
        g_vw.mon_menu_open = 1;
        int id = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, NULL);
        g_vw.mon_menu_open = 0;
        DestroyMenu(menu);
        g_vw.hud_hide_us = qpc_now_us() + 1800000ULL;
        if (!g_vw.authed || count != g_vw.mon_count || id < 1 || id > count) return;
        if (id - 1 == g_vw.mon_active) return;
        target = (uint8_t)(id - 1);
    }
    vw_send_bdk(BD_KIND_SWITCH_MONITOR, 0, &target, 1);
}

// Slim auto-hiding 32px Obsidian Darkroom HUD overlay at top edge
static LRESULT CALLBACK hud_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HBRUSH bg = CreateSolidBrush(RGB(14, 15, 20));
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);
        HPEN pen = CreatePen(PS_SOLID, 1, RGB(38, 40, 52));
        HGDIOBJ op = SelectObject(hdc, pen);
        MoveToEx(hdc, 0, rc.bottom - 1, NULL);
        LineTo(hdc, rc.right, rc.bottom - 1);
        SelectObject(hdc, op);
        DeleteObject(pen);

        SetBkMode(hdc, TRANSPARENT);
        HGDIOBJ of = SelectObject(hdc, g_vw.f_mono);
        // Live dot
        HBRUSH dot = CreateSolidBrush(g_vw.authed ? RGB(34, 197, 94) : RGB(217, 20, 58));
        HGDIOBJ ob = SelectObject(hdc, dot);
        HPEN np = (HPEN)GetStockObject(NULL_PEN);
        SelectObject(hdc, np);
        Ellipse(hdc, 12, 12, 20, 20);
        SelectObject(hdc, ob);
        DeleteObject(dot);

        const wchar_t *sec_lbl = g_vw.e2ee_on ? L"E2EE" : (g_vw.tgt.tls ? L"TLS" : L"Plain");
        char up_buf[128];
        vw_get_upload_text(up_buf, sizeof(up_buf));
        wchar_t wup[128] = {0};
        if (up_buf[0]) MultiByteToWideChar(CP_UTF8, 0, up_buf, -1, wup, 128);
        wchar_t info[256];
        if (wup[0]) {
            _snwprintf(info, 256, L"%ld FPS · %ld ms · %.1f ms dec · %ls · %ls · %ls · %ls",
                g_vw.fps, g_vw.rtt_ms, (double)g_vw.avg_dec_us / 1000.0,
                g_vw.udp_active ? L"UDP+FEC" : (g_vw.tgt.tls ? L"TLS 1.3" : L"WS"),
                g_vw.vid.gpu_ready ? L"D3D11" : L"SW", sec_lbl, wup);
        } else {
            _snwprintf(info, 256, L"%ld FPS · %ld ms · %.1f ms dec · %ls · %ls · %ls",
                g_vw.fps, g_vw.rtt_ms, (double)g_vw.avg_dec_us / 1000.0,
                g_vw.udp_active ? L"UDP+FEC" : (g_vw.tgt.tls ? L"TLS 1.3" : L"WS"),
                g_vw.vid.gpu_ready ? L"D3D11" : L"SW", sec_lbl);
        }
        SetTextColor(hdc, RGB(238, 240, 245));
        RECT tr = {28, 0, rc.right - 10, rc.bottom};
        for (int i = 0; i < 7; ++i) tr.right -= HUD_BTN_W[i] + 6;
        if (tr.right > tr.left)
            DrawTextW(hdc, info, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        // Right-aligned compact tactile pills: [Audio] [HD] [4G] [Mon] [Full] [Grab] [×]
        wchar_t mon[24] = L"Mon";
        if (g_vw.mon_count)
            _snwprintf(mon, 24, g_vw.mon_count > 99 ? L"%d/%d" : L"Mon %d/%d",
                g_vw.mon_active + 1, g_vw.mon_count);
        const wchar_t *labels[7] = {
            L"Audio", L"HD", L"4G", mon,
            g_vw.fullscreen ? L"Win" : L"Full",
            g_vw.grab_keys ? L"Grab" : L"Free",
            L"×"
        };
        int x = rc.right - 10;
        SelectObject(hdc, g_vw.f_ui);
        for (int i = 6; i >= 0; i--) {
            x -= HUD_BTN_W[i];
            int active = (i == 0 && g_vw.audio_on) ||
                         (i == 1 && g_vw.quality == 1) ||
                         (i == 2 && g_vw.quality == 2) ||
                         (i == 4 && g_vw.fullscreen) ||
                         (i == 5 && g_vw.grab_keys);
            COLORREF fill = (i == 6) ? RGB(175, 22, 52) : (active ? RGB(217, 20, 58) : RGB(26, 28, 38));
            HBRUSH br = CreateSolidBrush(fill);
            RECT br_rc = { x, 5, x + HUD_BTN_W[i], rc.bottom - 5 };
            FillRect(hdc, &br_rc, br);
            DeleteObject(br);
            SetTextColor(hdc, RGB(245, 246, 250));
            if (i == HUD_MON) {
                if (g_vw.mon_count > 1) {
                    br_rc.right -= HUD_ARROW_W;
                    RECT arrow = { br_rc.right, br_rc.top, br_rc.right + HUD_ARROW_W, br_rc.bottom };
                    SetDCBrushColor(hdc, RGB(65, 68, 80));
                    RECT divider = { arrow.left, arrow.top + 3, arrow.left + 1, arrow.bottom - 3 };
                    FillRect(hdc, &divider, (HBRUSH)GetStockObject(DC_BRUSH));
                    DrawTextW(hdc, L"\x25BE", -1, &arrow, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else {
                    SetTextColor(hdc, RGB(156, 160, 174));
                }
            }
            DrawTextW(hdc, labels[i], -1, &br_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            x -= 6;
        }
        SelectObject(hdc, of);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_LBUTTONUP) {
        RECT rc; GetClientRect(hwnd, &rc);
        int mx = GET_X_LPARAM(lp);
        int x = rc.right - 10;
        for (int i = 6; i >= 0; i--) {
            x -= HUD_BTN_W[i];
            if (mx >= x && mx <= x + HUD_BTN_W[i]) {
                if (i == 0) vw_toggle_audio();
                else if (i == 1) vw_set_quality(1);
                else if (i == 2) vw_set_quality(2);
                else if (i == HUD_MON) {
                    int arrow = mx >= x + HUD_BTN_W[i] - HUD_ARROW_W;
                    vw_switch_monitor(hwnd, arrow, x, rc.bottom);
                }
                else if (i == 4) vw_toggle_fullscreen();
                else if (i == 5) {
                    g_vw.grab_keys = !g_vw.grab_keys;
                    if (!g_vw.grab_keys) { vw_release_held_keys(); vw_release_mod_keys(); }
                    vw_update_title();
                }
                else if (i == 6) PostMessageW(g_vw.hwnd, WM_CLOSE, 0, 0);
                InvalidateRect(hwnd, NULL, FALSE);
                break;
            }
            x -= 6;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void ov_get_buttons(const RECT *rc, RECT *rc_reconn, RECT *rc_close) {
    rc_close->right = rc->right - 16;
    rc_close->left = rc_close->right - 76;
    rc_close->bottom = rc->bottom - 14;
    rc_close->top = rc_close->bottom - 28;
    rc_reconn->right = rc_close->left - 10;
    rc_reconn->left = rc_reconn->right - 104;
    rc_reconn->top = rc_close->top;
    rc_reconn->bottom = rc_close->bottom;
}

static int ov_hit(const RECT *rc, int x, int y) {
    RECT r1, r2;
    POINT pt = { x, y };
    ov_get_buttons(rc, &r1, &r2);
    if (PtInRect(&r1, pt)) return 1;
    if (PtInRect(&r2, pt)) return 2;
    return 0;
}

static LRESULT CALLBACK overlay_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_MOUSEMOVE) {
        if (!g_vw.ov_tracking) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            if (TrackMouseEvent(&tme)) g_vw.ov_tracking = 1;
        }
        RECT rc; GetClientRect(hwnd, &rc);
        int h = ov_hit(&rc, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        if (h != g_vw.ov_hover) { g_vw.ov_hover = h; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    }
    if (msg == WM_MOUSELEAVE) {
        g_vw.ov_tracking = 0;
        if (g_vw.ov_hover != 0) { g_vw.ov_hover = 0; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    }
    if (msg == WM_SETCURSOR) {
        if (LOWORD(lp) == HTCLIENT && g_vw.ov_hover != 0) {
            SetCursor(LoadCursorA(NULL, IDC_HAND));
            return TRUE;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    if (msg == WM_LBUTTONUP) {
        RECT rc; GetClientRect(hwnd, &rc);
        int h = ov_hit(&rc, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        if (h == 1) vw_trigger_reconnect();
        else if (h == 2) PostMessageW(g_vw.hwnd, WM_CLOSE, 0, 0);
        return 0;
    }
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);

        HBRUSH bg = CreateSolidBrush(RGB(14, 15, 20));
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);

        HBRUSH accent = CreateSolidBrush(RGB(217, 20, 58));
        RECT bar = { 0, 0, 4, rc.bottom };
        FillRect(hdc, &bar, accent);
        DeleteObject(accent);

        HPEN pen = CreatePen(PS_SOLID, 1, RGB(38, 40, 52));
        HGDIOBJ op = SelectObject(hdc, pen);
        HGDIOBJ ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, 0, 0, rc.right, rc.bottom);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(pen);

        SetBkMode(hdc, TRANSPARENT);
        HGDIOBJ of = SelectObject(hdc, g_vw.f_ui);
        SetTextColor(hdc, RGB(238, 240, 245));
        RECT title = { 20, 12, rc.right - 16, 36 };
        DrawTextW(hdc, L"Disconnected", -1, &title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        SelectObject(hdc, g_vw.f_mono);
        SetTextColor(hdc, RGB(155, 159, 171));
        char st_buf[192];
        vw_get_status(st_buf, sizeof(st_buf));
        wchar_t wsub[192] = {0};
        if (st_buf[0]) MultiByteToWideChar(CP_UTF8, 0, st_buf, -1, wsub, 192);
        else MultiByteToWideChar(CP_UTF8, 0, g_vw.tgt.host, -1, wsub, 192);
        RECT sub = { 20, 38, rc.right - 16, 66 };
        DrawTextW(hdc, wsub, -1, &sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        RECT r_rec, r_cls;
        ov_get_buttons(&rc, &r_rec, &r_cls);
        SelectObject(hdc, g_vw.f_ui);
        HBRUSH br1 = CreateSolidBrush(g_vw.ov_hover == 1 ? RGB(236, 34, 73) : RGB(217, 20, 58));
        FillRect(hdc, &r_rec, br1); DeleteObject(br1);
        SetTextColor(hdc, RGB(255, 255, 255));
        DrawTextW(hdc, L"Reconnect", -1, &r_rec, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        HBRUSH br2 = CreateSolidBrush(g_vw.ov_hover == 2 ? RGB(42, 45, 58) : RGB(26, 28, 38));
        FillRect(hdc, &r_cls, br2); DeleteObject(br2);
        SetTextColor(hdc, RGB(230, 232, 240));
        DrawTextW(hdc, L"Close", -1, &r_cls, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        SelectObject(hdc, of);
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK viewer_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT cr; GetClientRect(hwnd, &cr);
            int has_cpu = 0;
            uint32_t bw = 0, bh = 0;
            RECT dst = {0};
            EnterCriticalSection(&g_vw.vid_cs);
            if (!g_vw.vid.gpu_ready && g_vw.vid.has_bgra && g_vw.vid.bgra && g_vw.vid.bgra_w > 0 && g_vw.vid.bgra_h > 0) {
                has_cpu = 1;
                bw = g_vw.vid.bgra_w;
                bh = g_vw.vid.bgra_h;
                dst = compute_fit_rect(cr.right, cr.bottom, (int)bw, (int)bh);
                g_vw.vid.video_rc = dst;
            }
            LeaveCriticalSection(&g_vw.vid_cs);

            HBRUSH bg = g_vw.bg_brush ? g_vw.bg_brush : (HBRUSH)GetStockObject(BLACK_BRUSH);
            if (has_cpu) {
                FillRect(hdc, &cr, bg);
                BITMAPINFO bmi;
                memset(&bmi, 0, sizeof(bmi));
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = (LONG)bw;
                bmi.bmiHeader.biHeight = -(LONG)bh;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                SetStretchBltMode(hdc, HALFTONE);
                EnterCriticalSection(&g_vw.vid_cs);
                if (!g_vw.vid.gpu_ready && g_vw.vid.has_bgra && g_vw.vid.bgra &&
                    g_vw.vid.bgra_w == bw && g_vw.vid.bgra_h == bh) {
                    StretchDIBits(hdc, dst.left, dst.top, dst.right - dst.left, dst.bottom - dst.top,
                        0, 0, (int)bw, (int)bh, g_vw.vid.bgra, &bmi, DIB_RGB_COLORS, SRCCOPY);
                }
                LeaveCriticalSection(&g_vw.vid_cs);
            } else if (g_vw.frames_total == 0) {
                FillRect(hdc, &cr, bg);
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(200, 204, 214));
                HGDIOBJ of = SelectObject(hdc, g_vw.f_ui);
                char st_buf[192];
                vw_get_status(st_buf, sizeof(st_buf));
                wchar_t wmsg[192] = {0};
                MultiByteToWideChar(CP_UTF8, 0, st_buf, -1, wmsg, 192);
                DrawTextW(hdc, wmsg, -1, &cr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                SelectObject(hdc, of);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DROPFILES:
            vw_enqueue_drop((HDROP)wp);
            return 0;
        case WM_SIZE: {
            int cw = LOWORD(lp), ch = HIWORD(lp);
            if (g_vw.hud_hwnd && cw > 0) MoveWindow(g_vw.hud_hwnd, 0, 0, cw, 32, TRUE);
            if (g_vw.overlay_hwnd && IsWindowVisible(g_vw.overlay_hwnd) && cw > 0 && ch > 0) {
                vw_place_disconnect_card();
            }
            if (cw > 16 && ch > 16) {
                EnterCriticalSection(&g_vw.vid_cs);
                vp_resize_swapchain(&g_vw.vid, (uint32_t)cw, (uint32_t)ch);
                LeaveCriticalSection(&g_vw.vid_cs);
            }
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(wp) == 9001) { vw_toggle_fullscreen(); return 0; }
            break;
        case WM_BD_LL_KEY:
            if (g_vw.authed) vw_send_key((uint16_t)wp, (int)lp);
            return 0;
        case WM_BD_TOGGLE_GRAB:
            g_vw.grab_keys = !g_vw.grab_keys;
            if (!g_vw.grab_keys) {
                vw_release_held_keys();
                vw_release_mod_keys();
            }
            vw_update_title();
            return 0;
        case WM_BD_HIDE_OVERLAY:
            if (g_vw.overlay_hwnd) ShowWindow(g_vw.overlay_hwnd, SW_HIDE);
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) {
                vw_release_held_keys();
                vw_release_held_buttons(1);
            } else vw_push_local_clipboard();
            return 0;
        case WM_CAPTURECHANGED:
            if ((HWND)lp != hwnd) vw_release_held_buttons(0);
            return 0;
        case WM_MOUSEMOVE: {
            int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            if (g_vw.authed && y <= 6 && g_vw.hud_hwnd && !g_vw.hud_visible) {
                g_vw.hud_visible = 1;
                ShowWindow(g_vw.hud_hwnd, SW_SHOWNA);
            }
            if (g_vw.authed && y <= 36) g_vw.hud_hide_us = qpc_now_us() + 1800000ULL;
            if (g_vw.authed && g_vw.fb_w > 0 && g_vw.fb_h > 0) {
                uint16_t rx, ry;
                vw_map_mouse(x, y, &rx, &ry);
                if (rx != g_vw.last_mx || ry != g_vw.last_my || g_vw.mmove_dirty) {
                    uint64_t now = qpc_now_us();
                    if (now - g_vw.last_mmove_us >= 2500ULL) {
                        vw_send_mouse_pos(rx, ry);
                    } else {
                        g_vw.pend_mx = rx;
                        g_vw.pend_my = ry;
                        g_vw.mmove_dirty = 1;
                    }
                }
            }
            return 0;
        }
        case WM_LBUTTONDOWN: case WM_LBUTTONUP:
        case WM_RBUTTONDOWN: case WM_RBUTTONUP:
        case WM_MBUTTONDOWN: case WM_MBUTTONUP: {
            if (!g_vw.authed) return 0;
            uint16_t rx, ry;
            vw_map_mouse(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), &rx, &ry);
            vw_send_mouse_pos(rx, ry);
            uint8_t btn = (msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP) ? 1 :
                          (msg == WM_MBUTTONDOWN || msg == WM_MBUTTONUP) ? 2 : 0;
            uint8_t dn  = (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN) ? 1 : 0;
            if (dn) {
                if (!vw_any_held_btn()) SetCapture(hwnd);
                g_vw.held_btns[btn] = 1;
                vw_send_mouse_button(btn, 1);
            } else if (g_vw.held_btns[btn]) {
                g_vw.held_btns[btn] = 0;
                vw_send_mouse_button(btn, 0);
                if (!vw_any_held_btn()) vw_release_held_buttons(1);
            }
            return 0;
        }
        case WM_MOUSEWHEEL:
            if (g_vw.authed) {
                int16_t dy = (int16_t)GET_WHEEL_DELTA_WPARAM(wp);
                uint8_t b[4];
                wr_u16le(b, 0);
                wr_u16le(b + 2, (uint16_t)dy);
                vw_send_bdk(BD_KIND_MOUSE_WHEEL, 0, b, 4);
            }
            return 0;
        case WM_SYSCHAR:
            if (g_vw.authed) return 0;
            break;
        case WM_KEYDOWN: case WM_SYSKEYDOWN:
        case WM_KEYUP:   case WM_SYSKEYUP: {
            int down = (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
            uint16_t vk = (uint16_t)wp;
            int ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            int alt  = (GetKeyState(VK_MENU) & 0x8000) != 0;
            if (down && !g_vw.authed && g_vw.disconnected && (vk == VK_RETURN || vk == 'R')) {
                vw_trigger_reconnect();
                return 0;
            }
            if (down && (vk == VK_F11 || (ctrl && alt && vk == VK_RETURN))) {
                vw_toggle_fullscreen();
                return 0;
            }
            if (down && ctrl && alt && vk == VK_HOME) {
                g_vw.grab_keys = !g_vw.grab_keys;
                if (!g_vw.grab_keys) {
                    vw_release_held_keys();
                    vw_release_mod_keys();
                }
                vw_update_title();
                return 0;
            }
            if (!g_vw.authed) return 0;
            if (down && vk == 'V' && ctrl) {
                vw_push_local_clipboard();
                vw_send_key_ex(vk, down, 1);
                return 0;
            }
            vw_send_key(vk, down);
            return 0;
        }
        case WM_BD_MONITOR_INFO:
            if (g_vw.mon_count != wp || g_vw.mon_active != lp) {
                if (g_vw.mon_menu_open) EndMenu();
                g_vw.mon_count = (uint8_t)wp;
                g_vw.mon_active = (uint8_t)lp;
                if (g_vw.hud_hwnd) InvalidateRect(g_vw.hud_hwnd, NULL, FALSE);
            }
            return 0;
        case WM_BD_HUD_UPDATE:
            vw_update_title();
            return 0;
        case WM_BD_STATUS:
            vw_update_title();
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        case WM_BD_DISCONNECTED:
            if (g_vw.mon_menu_open) EndMenu();
            g_vw.mon_count = g_vw.mon_active = 0;
            vw_release_held_keys();
            vw_release_held_buttons(1);
            vw_audio_close();
            vw_update_title();
            vw_show_disconnect_overlay();
            return 0;
        case WM_TIMER:
            if (wp == ID_TIMER_VIEW) {
                uint64_t now = qpc_now_us();
                if (g_vw.authed) vw_flush_mouse_move();
                if (g_vw.authed && now - g_vw.last_ping_us >= 1000000ULL) vw_send_ping();
                if (g_vw.hud_visible && !g_vw.mon_menu_open && g_vw.hud_hwnd && g_vw.frames_total > 0 && now > g_vw.hud_hide_us) {
                    g_vw.hud_visible = 0;
                    ShowWindow(g_vw.hud_hwnd, SW_HIDE);
                }
            }
            return 0;
        case WM_DESTROY:
            vw_release_held_buttons(1);
            KillTimer(hwnd, ID_TIMER_VIEW);
            InterlockedExchange(&g_vw.running, 0);
            if (g_vw.reconnect_event) SetEvent(g_vw.reconnect_event);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI smoke_timer_thread(LPVOID param) {
    (void)param;
    Sleep((DWORD)g_vw.smoke_ms);
    if (IsWindow(g_vw.hwnd)) PostMessageW(g_vw.hwnd, WM_CLOSE, 0, 0);
    return 0;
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

    memset(&g_vw, 0, sizeof(g_vw));
    g_fps_win_us = 0; g_fps_cnt = 0; g_dec_sum_us = 0; g_dec_cnt = 0;
    g_vw.udp_sock = INVALID_SOCKET;
    if (parse_viewer_target(tbuf, pbuf, &g_vw.tgt) != 0) {
        fprintf(stderr, "[blooddesk] Invalid viewer target: %s\n", tbuf);
        return -1;
    }

    const char *smoke_env = getenv("BDK_VIEWER_SMOKE_MS");
    if (smoke_env && atoi(smoke_env) > 0) g_vw.smoke_ms = atoi(smoke_env);
    const char *shot_env = getenv("BDK_VIEWER_SHOT");
    if (shot_env && shot_env[0]) snprintf(g_vw.smoke_shot, sizeof(g_vw.smoke_shot), "%s", shot_env);
    if (g_vw.smoke_ms == 0) {
        DWORD pids[2];
        if (GetConsoleProcessList(pids, 2) == 1) FreeConsole();
    }

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    timeBeginPeriod(1);
    SetProcessDPIAware();

    InitializeCriticalSection(&g_vw.rx_cs);
    InitializeCriticalSection(&g_vw.tx_cs);
    InitializeCriticalSection(&g_vw.vid_cs);
    InitializeCriticalSection(&g_vw.aud_cs);
    InitializeCriticalSection(&g_vw.status_cs);
    InitializeCriticalSection(&g_vw.upload_cs);
    snprintf(g_vw.last_tgt_host, sizeof(g_vw.last_tgt_host), "%s", g_vw.tgt.host);
    g_vw.last_tgt_port = g_vw.tgt.port;
    g_vw.reconnect_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_vw.running = 1;
    g_vw.grab_keys = 1;
    g_vw.quality = 1;
    g_vw.tx_pkt_seq = 1;
    {
        char init_st[192];
        snprintf(init_st, sizeof(init_st), "Connecting to %s:%u...", g_vw.tgt.host, (unsigned)g_vw.tgt.port);
        vw_set_status(init_st);
    }

    g_vw.bg_brush = CreateSolidBrush(RGB(11, 12, 14));
    g_vw.f_ui = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_vw.f_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Consolas");

    HINSTANCE hInst = GetModuleHandleW(NULL);
    HICON app_icon_sm = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED);
    HICON app_icon_lg = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR | LR_SHARED);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = viewer_wndproc;
    wc.hInstance = hInst;
    wc.hIcon = app_icon_lg;
    wc.hIconSm = app_icon_sm;
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.lpszClassName = L"BloodDeskViewerWnd";
    RegisterClassExW(&wc);

    WNDCLASSEXW hwc;
    memset(&hwc, 0, sizeof(hwc));
    hwc.cbSize = sizeof(hwc);
    hwc.lpfnWndProc = hud_wndproc;
    hwc.hInstance = hInst;
    hwc.hCursor = LoadCursorA(NULL, IDC_HAND);
    hwc.lpszClassName = L"BloodDeskViewerHud";
    RegisterClassExW(&hwc);

    WNDCLASSEXW owc;
    memset(&owc, 0, sizeof(owc));
    owc.cbSize = sizeof(owc);
    owc.lpfnWndProc = overlay_wndproc;
    owc.hInstance = hInst;
    owc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    owc.lpszClassName = L"BloodDeskViewerOverlay";
    RegisterClassExW(&owc);

    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int ww = sw > 1440 ? 1280 : (sw * 85 / 100);
    int wh = sh > 900 ? 740 : (sh * 82 / 100);
    g_vw.hwnd = CreateWindowExW(0, wc.lpszClassName, L"BloodDesk Viewer",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        (sw - ww) / 2 > 0 ? (sw - ww) / 2 : 40,
        (sh - wh) / 2 > 0 ? (sh - wh) / 2 : 40,
        ww, wh, NULL, NULL, hInst, NULL);
    if (!g_vw.hwnd) {
        if (g_vw.reconnect_event) CloseHandle(g_vw.reconnect_event);
        if (g_vw.bg_brush) DeleteObject(g_vw.bg_brush);
        if (g_vw.f_ui) DeleteObject(g_vw.f_ui);
        if (g_vw.f_mono) DeleteObject(g_vw.f_mono);
        DeleteCriticalSection(&g_vw.upload_cs);
        DeleteCriticalSection(&g_vw.status_cs);
        DeleteCriticalSection(&g_vw.aud_cs);
        DeleteCriticalSection(&g_vw.vid_cs);
        DeleteCriticalSection(&g_vw.tx_cs);
        DeleteCriticalSection(&g_vw.rx_cs);
        timeEndPeriod(1);
        WSACleanup();
        return -2;
    }

    DragAcceptFiles(g_vw.hwnd, TRUE);

    BOOL dark = TRUE;
    COLORREF cap = RGB(11, 12, 14), bdr = RGB(33, 35, 44), txt = RGB(155, 159, 171);
    DwmSetWindowAttribute(g_vw.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    DwmSetWindowAttribute(g_vw.hwnd, DWMWA_CAPTION_COLOR, &cap, sizeof(cap));
    DwmSetWindowAttribute(g_vw.hwnd, DWMWA_BORDER_COLOR, &bdr, sizeof(bdr));
    DwmSetWindowAttribute(g_vw.hwnd, DWMWA_TEXT_COLOR, &txt, sizeof(txt));

    g_vw.hud_hwnd = CreateWindowExW(0, hwc.lpszClassName, L"",
        WS_CHILD, 0, 0, ww, 32, g_vw.hwnd, NULL, hInst, NULL);
    g_vw.overlay_hwnd = CreateWindowExW(0, owc.lpszClassName, L"",
        WS_CHILD, 0, 0, 420, 116, g_vw.hwnd, NULL, hInst, NULL);

    RECT cr; GetClientRect(g_vw.hwnd, &cr);
    vp_init_d3d(&g_vw.vid, g_vw.hwnd, (uint32_t)cr.right, (uint32_t)cr.bottom);

    ShowWindow(g_vw.hwnd, SW_SHOW);
    UpdateWindow(g_vw.hwnd);
    SetTimer(g_vw.hwnd, ID_TIMER_VIEW, 200, NULL);

    // Install global keyboard hook (disabled during automated smoke test so we don't intercept test host keys)
    if (g_vw.smoke_ms == 0) {
        g_vw.kbd_hook = SetWindowsHookExW(WH_KEYBOARD_LL, vw_ll_kbd_proc, hInst, 0);
    }

    g_vw.hRxThread = CreateThread(NULL, 0, vw_ws_thread, NULL, 0, NULL);
    HANDLE hSmoke = NULL;
    if (g_vw.smoke_ms > 0) hSmoke = CreateThread(NULL, 0, smoke_timer_thread, NULL, 0, NULL);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    InterlockedExchange(&g_vw.running, 0);
    if (g_vw.reconnect_event) SetEvent(g_vw.reconnect_event);
    if (g_vw.kbd_hook) { UnhookWindowsHookEx(g_vw.kbd_hook); g_vw.kbd_hook = NULL; }

    vw_close_http_handles();
    EnterCriticalSection(&g_vw.tx_cs);
    if (g_vw.udp_sock != INVALID_SOCKET) { closesocket(g_vw.udp_sock); g_vw.udp_sock = INVALID_SOCKET; }
    LeaveCriticalSection(&g_vw.tx_cs);
    InterlockedExchange(&g_vw.udp_stop, 1);

    if (g_vw.hRxThread) { WaitForSingleObject(g_vw.hRxThread, INFINITE); CloseHandle(g_vw.hRxThread); g_vw.hRxThread = NULL; }
    if (g_vw.hUdpThread) { WaitForSingleObject(g_vw.hUdpThread, INFINITE); CloseHandle(g_vw.hUdpThread); g_vw.hUdpThread = NULL; }
    vw_upload_abort_and_wait();
    if (hSmoke) { WaitForSingleObject(hSmoke, INFINITE); CloseHandle(hSmoke); }

    vw_audio_close();

    if (g_vw.smoke_ms > 0) {
        printf("NATIVE_VIEWER_OK|frames=%ld|fps=%ld|rtt_ms=%ld|avg_dec_us=%ld|max_dec_us=%ld|gpu=%d|hwdec=%d|udp=%d|e2ee=%d|res=%ux%u\n",
            g_vw.frames_total, g_vw.fps, g_vw.rtt_ms, g_vw.avg_dec_us, g_vw.max_dec_us,
            g_vw.vid.gpu_ready, g_vw.vid.hw_dec_active, (int)g_vw.udp_active, (int)g_vw.e2ee_on, g_vw.fb_w, g_vw.fb_h);
        fflush(stdout);
    }

    EnterCriticalSection(&g_vw.vid_cs);
    vp_destroy_dec(&g_vw.vid);
    vp_destroy_d3d(&g_vw.vid);
    free(g_vw.vid.nv12_pack);
    free(g_vw.vid.bgra);
    if (g_vw.vid.mf_started) MFShutdown();
    LeaveCriticalSection(&g_vw.vid_cs);

    gcm_close(&g_vw.gcm);
    gcm_close(&g_vw.pend_pin);
    gcm_close(&g_vw.pend_pass);
    if (g_vw.reconnect_event) { CloseHandle(g_vw.reconnect_event); g_vw.reconnect_event = NULL; }
    if (g_vw.bg_brush) DeleteObject(g_vw.bg_brush);
    DeleteObject(g_vw.f_ui);
    DeleteObject(g_vw.f_mono);
    DeleteCriticalSection(&g_vw.upload_cs);
    DeleteCriticalSection(&g_vw.status_cs);
    DeleteCriticalSection(&g_vw.aud_cs);
    DeleteCriticalSection(&g_vw.vid_cs);
    DeleteCriticalSection(&g_vw.tx_cs);
    DeleteCriticalSection(&g_vw.rx_cs);
    timeEndPeriod(1);
    WSACleanup();
    return (g_vw.smoke_ms > 0 && g_vw.frames_total == 0) ? -3 : 0;
}
#endif
