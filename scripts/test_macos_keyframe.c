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

// Parameter sets also start with an Annex B prefix. Look for an actual IDR slice.
static int has_idr(int32_t n) {
    for (int32_t i = 0; i + 4 < n; i++) {
        if (!memcmp(output + i, "\0\0\0\1", 4) && (output[i + 4] & 31) == 5) return 1;
    }
    return 0;
}

enum expected { FRAME, KEYFRAME, IDLE };

static int check_frame(const char *step, int force, enum expected want) {
    uint32_t flags = 0;
    int32_t n = bd_h264_encode_rgba(pixels, width, height, force, bitrate, output, sizeof output, &flags);
    if (want == IDLE && n == 0) return 1;
    if (want == FRAME && n > 0) return 1;
    if (want == KEYFRAME && (flags & 1) && has_idr(n)) return 1;
    fprintf(stderr, "FAIL: %s (bytes=%d flags=%#x IDR=%d)\n", step, n, flags, has_idr(n));
    return 0;
}

int main(void) {
    if (bd_h264_init(width, height, 60, bitrate) != 0) {
        fprintf(stderr, "Cannot initialize VideoToolbox H.264\n");
        return 1;
    }
    // Startup automatically produces a keyframe. Only a later request tests recovery.
    int ok = check_frame("startup", 0, KEYFRAME);
    memset(pixels + 32 * width * 4, 255, width * 4);
    ok = ok && check_frame("changed pixels", 0, FRAME)
            && check_frame("idle before request", 0, IDLE)
            && check_frame("forced refresh", 1, KEYFRAME)
            && check_frame("idle after request", 0, IDLE);
    bd_h264_close();
    if (!ok) return 1;
    puts("PASS: requested H.264 IDR on an idle desktop");
    return 0;
}
