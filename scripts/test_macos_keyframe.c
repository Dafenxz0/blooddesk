// Headless test: clang -std=c11 -O2 scripts/test_macos_keyframe.c native/platform_macos.c -o /tmp/test_macos_keyframe
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int32_t bd_h264_init(uint32_t, uint32_t, uint32_t, uint32_t);
int32_t bd_h264_encode_rgba(const uint8_t *, uint32_t, uint32_t, int32_t,
                            uint32_t, uint8_t *, size_t, uint32_t *);
void bd_h264_close(void);

enum { width = 320, height = 192, bitrate = 2000000 };
static uint8_t pixels[width * height * 4], output[1024 * 1024];

enum { IDLE = 0, NON_IDR = 1, IDR = 5 };

// Skip Annex B parameter sets. A nonempty frame must contain a video slice.
static int slice_type(int32_t n) {
    if (n == 0) return IDLE;
    if (n < 0 || (size_t)n > sizeof output) return -1;
    for (int32_t i = 0; i + 4 < n; i++) {
        if (memcmp(output + i, "\0\0\0\1", 4)) continue;
        int type = output[i + 4] & 31;
        if (type == NON_IDR || type == IDR) return type;
    }
    return -1;
}

static int check_frame(const char *step, int force, int want) {
    uint32_t flags = 0;
    int32_t n = bd_h264_encode_rgba(pixels, width, height, force, bitrate, output, sizeof output, &flags);
    int type = slice_type(n);
    if (type == want && (flags & 1) == (want == IDR)) return 1;
    fprintf(stderr, "FAIL: %s (bytes=%d flags=%#x slice=%d expected=%d)\n", step, n, flags, type, want);
    return 0;
}

int main(void) {
    if (bd_h264_init(width, height, 60, bitrate) != 0) {
        fprintf(stderr, "Cannot initialize VideoToolbox H.264\n");
        return 1;
    }
    // Startup automatically produces a keyframe. Only a later request tests recovery.
    int ok = check_frame("startup", 0, IDR);
    memset(pixels + 32 * width * 4, 255, width * 4);
    ok = ok && check_frame("changed pixels", 0, NON_IDR)
            && check_frame("idle before request", 0, IDLE)
            && check_frame("forced refresh", 1, IDR)
            && check_frame("idle after request", 0, IDLE);
    memset(pixels + 32 * width * 4, 0, width * 4);
    ok = ok && check_frame("changed pixels after request", 0, NON_IDR);

    // A short buffer can fit parameter sets but not the full picture. The
    // following call must resync even if the desktop has not changed.
    uint32_t flags = 0;
    int32_t n = bd_h264_encode_rgba(pixels, width, height, 1, bitrate, output, 64, &flags);
    if (n >= 0 || flags) {
        fprintf(stderr, "FAIL: short buffer returned bytes=%d flags=%#x\n", n, flags);
        ok = 0;
    }
    ok = ok && check_frame("retry after overflow", 0, IDR)
            && check_frame("idle after retry", 0, IDLE);
    bd_h264_close();
    if (!ok) return 1;
    puts("PASS: requested H.264 IDR on an idle desktop");
    return 0;
}
