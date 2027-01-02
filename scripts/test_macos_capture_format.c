// Headless: clang -std=c11 -fblocks -O2 scripts/test_macos_capture_format.c -o /tmp/test_capture
#undef NDEBUG
#include "../native/platform_macos.c"
#include <assert.h>

static bool deny_capture(void) { return false; }

int main(void) {
    enum { W = 64, H = 64 };
    uint8_t rgba[W * H * 4];
    if (!sck_load()) return 77;
    g_CGPreflightScreenCaptureAccess = deny_capture;
    g_sck_state = SCK_RUNNING;
    g_sck_display = 1;
    g_sck_w = W;
    g_sck_h = H;

    // Simulate the first NV12 frame arriving between a direct miss and its RGBA fallback.
    g_sck_direct_miss = g_sck_nv12 = 1;
    g_sck_seq = 1;
    assert(!g_CVPBCreate(NULL, W, H, SCK_420V, NULL, &g_sck_frame));
    memset(rgba, 0xab, sizeof rgba);
    assert(sck_capture_rgba(1, rgba, W, H) == -99);
    assert(g_sck_state == SCK_RUNNING && !g_sck_direct_miss && !g_sck_rgba_seq);
    for (size_t i = 0; i < sizeof rgba; i++) assert(rgba[i] == 0xab);

    // An explicit RAW poll must switch away from NV12. No display access is allowed here.
    assert(sck_capture_rgba(1, rgba, W, H) == -99);
    assert(!g_sck_frame && g_sck_state == SCK_FAILED);
    g_sck_state = SCK_RUNNING;
    g_sck_nv12 = 0;
    g_sck_seq++;
    assert(!g_CVPBCreate(NULL, W, H, SCK_BGRA, NULL, &g_sck_frame));
    assert(!g_CVPBLock(g_sck_frame, 0));
    memcpy(g_CVPBBase(g_sck_frame), "\x11\x22\x33\xff", 4);
    g_CVPBUnlock(g_sck_frame, 0);
    assert(sck_capture_rgba(1, rgba, W, H) == sizeof rgba);
    assert(!memcmp(rgba, "\x33\x22\x11\xff", 4));
    assert(sck_capture_rgba(1, rgba, W, H) == 0);
    puts("PASS: planar fallback, packed RGBA and unchanged-frame detection");
    return 0;
}
