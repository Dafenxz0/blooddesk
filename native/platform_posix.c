// BloodDesk POSIX/Linux native backend with runtime-loaded X11 MIT-SHM + XTest + persistent config.
// Uses dlopen("libX11.so.6"), dlopen("libXext.so.6"), and dlopen("libXtst.so.6") so BloodDesk
// builds cleanly on any Linux distro or CI without X11 dev headers, and delivers zero-copy MIT-SHM
// screen capture + full keyboard/gaming scancode injection when DISPLAY is active.

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

static void bd_posix_config_path(const char *name, char out[512]) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[448];
    if (xdg && xdg[0]) {
        snprintf(dir, sizeof(dir), "%s/blooddesk", xdg);
    } else if (home && home[0]) {
        char base[400];
        snprintf(base, sizeof(base), "%s/.config", home);
        mkdir(base, 0700);
        snprintf(dir, sizeof(dir), "%s/blooddesk", base);
    } else {
        snprintf(dir, sizeof(dir), ".blooddesk");
    }
    mkdir(dir, 0700);
    snprintf(out, 512, "%s/%s", dir, name);
}

int32_t bd_win_load_identity(uint8_t *out_seed, size_t cap) {
    if (!out_seed || cap < 32u) return 0;
    char path[512];
    bd_posix_config_path("identity.bin", path);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(out_seed, 1, 32u, f);
    fclose(f);
    return n == 32u ? 32 : 0;
}

int32_t bd_win_save_identity(const uint8_t *seed, size_t len) {
    if (!seed || len < 32u) return -1;
    char path[512];
    bd_posix_config_path("identity.bin", path);
    FILE *f = fopen(path, "wb");
    if (!f) return -2;
    size_t n = fwrite(seed, 1, 32u, f);
    fclose(f);
    chmod(path, 0600);
    return n == 32u ? 0 : -3;
}

int32_t bd_win_load_password_hash(uint8_t *dst, size_t cap) {
    if (!dst || cap < 16u) return 0;
    char path[512];
    bd_posix_config_path("config.ini", path);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[256];
    int32_t res = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "pass_hash=", 10) == 0) {
            char *val = line + 10;
            char *nl = strpbrk(val, "\r\n");
            if (nl) *nl = '\0';
            size_t len = strlen(val);
            if (len > 0 && len <= cap) {
                memcpy(dst, val, len);
                res = (int32_t)len;
            }
            break;
        }
    }
    fclose(f);
    return res;
}

int32_t bd_win_file_write_chunk(
    const uint8_t *name, size_t name_len,
    uint64_t offset,
    const uint8_t *data, size_t data_len
) {
    if (!name || name_len == 0 || offset + data_len > (64ull * 1024ull * 1024ull)) return -1;
    char clean[128];
    size_t clen = 0;
    for (size_t i = 0; i < name_len && clen < 110; i++) {
        uint8_t c = name[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            clean[clen++] = (char)c;
        } else if (c == ' ') {
            clean[clen++] = '_';
        }
    }
    size_t start = 0;
    while (start < clen && clean[start] == '.') start++;
    if (start >= clen) { memcpy(clean, "file.bin", 9); }
    else if (start > 0) { memmove(clean, clean + start, clen - start); clean[clen - start] = '\0'; }
    else { clean[clen] = '\0'; }

    const char *home = getenv("HOME");
    char dl[384], dir[448], full[600];
    snprintf(dl, sizeof(dl), "%s/Downloads", (home && home[0]) ? home : ".");
    mkdir(dl, 0755);
    snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    mkdir(dir, 0755);
    snprintf(full, sizeof(full), "%s/%s", dir, clean);

    FILE *f = fopen(full, offset == 0 ? "wb" : "r+b");
    if (!f && offset > 0) f = fopen(full, "wb");
    if (!f) return -2;
    if (offset > 0 && fseek(f, (long)offset, SEEK_SET) != 0) { fclose(f); return -3; }
    size_t wr = (data && data_len > 0) ? fwrite(data, 1, data_len, f) : 0;
    fclose(f);
    return (wr == data_len) ? (int32_t)wr : -4;
}

int32_t bd_win_monitor_count(void) { return 1; }
int32_t bd_win_set_monitor(int32_t idx) { (void)idx; return 0; }
uint32_t bd_win_clipboard_seq(void) { return 0u; }
int32_t bd_audio_start(void) { return -1; }
int32_t bd_audio_read_adpcm(uint8_t *out, size_t out_cap) { (void)out; (void)out_cap; return 0; }
void bd_audio_stop(void) {}

#if defined(__linux__)
#include <dlfcn.h>
#include <sys/ipc.h>
#include <sys/shm.h>

typedef void Display;
typedef void Visual;
typedef unsigned long Window;
typedef unsigned long Drawable;
typedef unsigned long ShmSeg;

typedef struct {
    ShmSeg shmseg;
    int shmid;
    char *shmaddr;
    int readOnly;
} BdXShmSegmentInfo;

typedef struct {
    int width, height;
    int xoffset, format;
    char *data;
    int byte_order, bitmap_unit, bitmap_bit_order, bitmap_pad, depth, bytes_per_line, bits_per_pixel;
    unsigned long red_mask, green_mask, blue_mask;
    void *obdata;
    struct {
        void *create_image;
        int (*destroy_image)(void *);
    } f;
} BdXImage;

typedef Display *(*fn_XOpenDisplay)(const char *);
typedef int (*fn_XDefaultScreen)(Display *);
typedef Window (*fn_XRootWindow)(Display *, int);
typedef Visual *(*fn_XDefaultVisual)(Display *, int);
typedef int (*fn_XDefaultDepth)(Display *, int);
typedef int (*fn_XDisplayWidth)(Display *, int);
typedef int (*fn_XDisplayHeight)(Display *, int);
typedef BdXImage *(*fn_XGetImage)(Display *, Drawable, int, int, unsigned int, unsigned int, unsigned long, int);
typedef int (*fn_XWarpPointer)(Display *, Window, Window, int, int, unsigned int, unsigned int, int, int);
typedef int (*fn_XFlush)(Display *);
typedef int (*fn_XTestFakeButtonEvent)(Display *, unsigned int, int, unsigned long);
typedef int (*fn_XTestFakeKeyEvent)(Display *, unsigned int, int, unsigned long);
typedef unsigned int (*fn_XKeysymToKeycode)(Display *, unsigned long);

typedef int (*fn_XShmQueryExtension)(Display *);
typedef BdXImage *(*fn_XShmCreateImage)(Display *, Visual *, unsigned int, int, char *, BdXShmSegmentInfo *, unsigned int, unsigned int);
typedef int (*fn_XShmAttach)(Display *, BdXShmSegmentInfo *);
typedef int (*fn_XShmDetach)(Display *, BdXShmSegmentInfo *);
typedef int (*fn_XShmGetImage)(Display *, Drawable, BdXImage *, int, int, unsigned long);

static int g_x11_inited = 0;
static Display *g_dpy = NULL;
static int g_scr = 0;
static Window g_root = 0;
static Visual *g_vis = NULL;
static int g_depth = 24;
static fn_XDisplayWidth g_dw = NULL;
static fn_XDisplayHeight g_dh = NULL;
static fn_XGetImage g_get_img = NULL;
static fn_XWarpPointer g_warp = NULL;
static fn_XFlush g_flush = NULL;
static fn_XKeysymToKeycode g_ks2kc = NULL;
static fn_XTestFakeButtonEvent g_btn = NULL;
static fn_XTestFakeKeyEvent g_key = NULL;

// MIT-SHM fast capture state
static int g_shm_avail = 0;
static fn_XShmCreateImage g_shm_create = NULL;
static fn_XShmAttach g_shm_attach = NULL;
static fn_XShmDetach g_shm_detach = NULL;
static fn_XShmGetImage g_shm_get = NULL;
static BdXImage *g_shm_img = NULL;
static BdXShmSegmentInfo g_shm_info;
static int g_shm_w = 0;
static int g_shm_h = 0;

static void swizzle_bgrx_to_rgba_row(const uint8_t *restrict src_row, uint8_t *restrict dst_row, int w) {
    const uint64_t *restrict src64 = (const uint64_t *)src_row;
    uint64_t *restrict dst64 = (uint64_t *)dst_row;
    int pairs = w >> 1;
    for (int i = 0; i < pairs; i++) {
        uint64_t v = src64[i];
        uint64_t rb = ((v & 0x00FF000000FF0000ull) >> 16)
                    | ((v & 0x000000FF000000FFull) << 16);
        uint64_t g  = (v & 0x0000FF000000FF00ull);
        dst64[i] = rb | g | 0xFF000000FF000000ull;
    }
    if (w & 1) {
        uint32_t px = ((const uint32_t *)src_row)[w - 1];
        ((uint32_t *)dst_row)[w - 1] =
            ((px & 0x00FF0000u) >> 16) | (px & 0x0000FF00u) | ((px & 0x000000FFu) << 16) | 0xFF000000u;
    }
}

static void shm_teardown(void) {
    if (g_shm_img) {
        if (g_dpy && g_shm_detach) g_shm_detach(g_dpy, &g_shm_info);
        if (g_shm_info.shmaddr && g_shm_info.shmaddr != (char *)-1) shmdt(g_shm_info.shmaddr);
        g_shm_img->data = NULL;
        if (g_shm_img->f.destroy_image) g_shm_img->f.destroy_image(g_shm_img);
        g_shm_img = NULL;
        g_shm_w = 0;
        g_shm_h = 0;
    }
}

static int ensure_shm_image(int w, int h) {
    if (!g_shm_avail || !g_vis) return 0;
    if (g_shm_img && g_shm_w == w && g_shm_h == h) return 1;
    shm_teardown();
    memset(&g_shm_info, 0, sizeof(g_shm_info));
    g_shm_img = g_shm_create(g_dpy, g_vis, (unsigned int)g_depth, 2 /* ZPixmap */, NULL, &g_shm_info, (unsigned int)w, (unsigned int)h);
    if (!g_shm_img || g_shm_img->bits_per_pixel != 32) {
        if (g_shm_img && g_shm_img->f.destroy_image) g_shm_img->f.destroy_image(g_shm_img);
        g_shm_img = NULL;
        return 0;
    }
    size_t sz = (size_t)g_shm_img->bytes_per_line * (size_t)h;
    g_shm_info.shmid = shmget(IPC_PRIVATE, sz, IPC_CREAT | 0600);
    if (g_shm_info.shmid < 0) {
        if (g_shm_img->f.destroy_image) g_shm_img->f.destroy_image(g_shm_img);
        g_shm_img = NULL;
        return 0;
    }
    g_shm_info.shmaddr = (char *)shmat(g_shm_info.shmid, NULL, 0);
    if (g_shm_info.shmaddr == (char *)-1) {
        shmctl(g_shm_info.shmid, IPC_RMID, NULL);
        if (g_shm_img->f.destroy_image) g_shm_img->f.destroy_image(g_shm_img);
        g_shm_img = NULL;
        return 0;
    }
    g_shm_img->data = g_shm_info.shmaddr;
    g_shm_info.readOnly = 0;
    if (!g_shm_attach(g_dpy, &g_shm_info)) {
        shmdt(g_shm_info.shmaddr);
        shmctl(g_shm_info.shmid, IPC_RMID, NULL);
        g_shm_img->data = NULL;
        if (g_shm_img->f.destroy_image) g_shm_img->f.destroy_image(g_shm_img);
        g_shm_img = NULL;
        return 0;
    }
    // Mark segment for automatic kernel cleanup as soon as process exits.
    shmctl(g_shm_info.shmid, IPC_RMID, NULL);
    g_shm_w = w;
    g_shm_h = h;
    return 1;
}

static int ensure_x11(void) {
    if (g_x11_inited) return g_dpy != NULL;
    g_x11_inited = 1;
    void *libx11 = dlopen("libX11.so.6", RTLD_LAZY);
    if (!libx11) return 0;
    fn_XOpenDisplay open_dpy = (fn_XOpenDisplay)dlsym(libx11, "XOpenDisplay");
    fn_XDefaultScreen def_scr = (fn_XDefaultScreen)dlsym(libx11, "XDefaultScreen");
    fn_XRootWindow root_win = (fn_XRootWindow)dlsym(libx11, "XRootWindow");
    fn_XDefaultVisual def_vis = (fn_XDefaultVisual)dlsym(libx11, "XDefaultVisual");
    fn_XDefaultDepth def_dep = (fn_XDefaultDepth)dlsym(libx11, "XDefaultDepth");
    g_dw = (fn_XDisplayWidth)dlsym(libx11, "XDisplayWidth");
    g_dh = (fn_XDisplayHeight)dlsym(libx11, "XDisplayHeight");
    g_get_img = (fn_XGetImage)dlsym(libx11, "XGetImage");
    g_warp = (fn_XWarpPointer)dlsym(libx11, "XWarpPointer");
    g_flush = (fn_XFlush)dlsym(libx11, "XFlush");
    g_ks2kc = (fn_XKeysymToKeycode)dlsym(libx11, "XKeysymToKeycode");
    if (!open_dpy || !def_scr || !root_win || !g_dw || !g_dh || !g_get_img) return 0;
    g_dpy = open_dpy(NULL);
    if (!g_dpy) return 0;
    g_scr = def_scr(g_dpy);
    g_root = root_win(g_dpy, g_scr);
    if (def_vis) g_vis = def_vis(g_dpy, g_scr);
    if (def_dep) g_depth = def_dep(g_dpy, g_scr);

    void *libxext = dlopen("libXext.so.6", RTLD_LAZY);
    if (libxext) {
        fn_XShmQueryExtension qext = (fn_XShmQueryExtension)dlsym(libxext, "XShmQueryExtension");
        g_shm_create = (fn_XShmCreateImage)dlsym(libxext, "XShmCreateImage");
        g_shm_attach = (fn_XShmAttach)dlsym(libxext, "XShmAttach");
        g_shm_detach = (fn_XShmDetach)dlsym(libxext, "XShmDetach");
        g_shm_get    = (fn_XShmGetImage)dlsym(libxext, "XShmGetImage");
        if (qext && g_shm_create && g_shm_attach && g_shm_detach && g_shm_get && qext(g_dpy)) {
            g_shm_avail = 1;
        }
    }

    void *libxtst = dlopen("libXtst.so.6", RTLD_LAZY);
    if (libxtst) {
        g_btn = (fn_XTestFakeButtonEvent)dlsym(libxtst, "XTestFakeButtonEvent");
        g_key = (fn_XTestFakeKeyEvent)dlsym(libxtst, "XTestFakeKeyEvent");
    }
    return 1;
}

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    if (!ensure_x11()) {
        if (out_w) *out_w = 0;
        if (out_h) *out_h = 0;
        return -1;
    }
    int w = g_dw(g_dpy, g_scr);
    int h = g_dh(g_dpy, g_scr);
    if (w <= 0 || h <= 0) return -1;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    return 0;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    if (!ensure_x11()) return -1;
    int w = g_dw(g_dpy, g_scr);
    int h = g_dh(g_dpy, g_scr);
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need || w <= 0 || h <= 0) return -2;

    // Fast path: zero-socket-copy MIT-SHM capture + 64-bit SWAR swizzle.
    if (ensure_shm_image(w, h) && g_shm_get(g_dpy, g_root, g_shm_img, 0, 0, ~0UL)) {
        for (int y = 0; y < h; y++) {
            const uint8_t *srow = (const uint8_t *)g_shm_img->data + (size_t)y * (size_t)g_shm_img->bytes_per_line;
            swizzle_bgrx_to_rgba_row(srow, dst + (size_t)y * (size_t)w * 4u, w);
        }
        return (int32_t)need;
    }

    BdXImage *img = g_get_img(g_dpy, g_root, 0, 0, (unsigned int)w, (unsigned int)h, ~0UL, 2 /* ZPixmap */);
    if (!img || !img->data) return -3;
    for (int y = 0; y < h; y++) {
        const uint8_t *srow = (const uint8_t *)img->data + (size_t)y * (size_t)img->bytes_per_line;
        swizzle_bgrx_to_rgba_row(srow, dst + (size_t)y * (size_t)w * 4u, w);
    }
    if (img->f.destroy_image) img->f.destroy_image(img);
    return (int32_t)need;
}

int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    (void)w; (void)h;
    if (!ensure_x11() || !g_warp || !g_flush) return -1;
    g_warp(g_dpy, 0, g_root, 0, 0, 0, 0, (int)x, (int)y);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_mouse_button(uint8_t button, uint8_t down) {
    if (!ensure_x11() || !g_btn || !g_flush) return -1;
    unsigned int xbtn = (button == 0) ? 1u : (button == 1 ? 3u : 2u);
    g_btn(g_dpy, xbtn, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    if (!ensure_x11() || !g_btn || !g_flush) return -1;
    unsigned int xbtn = delta_y > 0 ? 4u : 5u;
    g_btn(g_dpy, xbtn, 1, 0);
    g_btn(g_dpy, xbtn, 0, 0);
    g_flush(g_dpy);
    return 0;
}

static unsigned long vk_to_keysym(uint16_t vk) {
    if (vk >= 'A' && vk <= 'Z') return (unsigned long)(vk + 32);
    if (vk >= '0' && vk <= '9') return (unsigned long)vk;
    if (vk >= 0x70 && vk <= 0x7B) return (unsigned long)(0xFFBE + (vk - 0x70)); // F1..F12
    switch (vk) {
        case 0x08: return 0xFF08; // BackSpace
        case 0x09: return 0xFF09; // Tab
        case 0x0D: return 0xFF0D; // Return
        case 0x10: case 0xA0: return 0xFFE1; // Shift_L
        case 0xA1: return 0xFFE2; // Shift_R
        case 0x11: case 0xA2: return 0xFFE3; // Control_L
        case 0xA3: return 0xFFE4; // Control_R
        case 0x12: case 0xA4: return 0xFFE9; // Alt_L
        case 0xA5: return 0xFFEA; // Alt_R
        case 0x14: return 0xFFE5; // Caps_Lock
        case 0x1B: return 0xFF1B; // Escape
        case 0x20: return 0x0020; // space
        case 0x21: return 0xFF55; // Prior (Page_Up)
        case 0x22: return 0xFF56; // Next (Page_Down)
        case 0x23: return 0xFF57; // End
        case 0x24: return 0xFF50; // Home
        case 0x25: return 0xFF51; // Left
        case 0x26: return 0xFF52; // Up
        case 0x27: return 0xFF53; // Right
        case 0x28: return 0xFF54; // Down
        case 0x2D: return 0xFF63; // Insert
        case 0x2E: return 0xFFFF; // Delete
        case 0x5B: return 0xFFEB; // Super_L
        case 0x5C: return 0xFFEC; // Super_R
        case 0xBA: return 0x003B; // ;
        case 0xBB: return 0x003D; // =
        case 0xBC: return 0x002C; // ,
        case 0xBD: return 0x002D; // -
        case 0xBE: return 0x002E; // .
        case 0xBF: return 0x002F; // /
        case 0xC0: return 0x0060; // `
        case 0xDB: return 0x005B; // [
        case 0xDC: return 0x005C; // backslash
        case 0xDD: return 0x005D; // ]
        case 0xDE: return 0x0027; // '
        default: return 0;
    }
}

int32_t bd_win_key_event(uint16_t vk, uint8_t down) {
    if (!ensure_x11() || !g_key || !g_ks2kc || !g_flush) return -1;
    unsigned long ks = vk_to_keysym(vk);
    if (ks == 0) return -1;
    unsigned int kc = g_ks2kc(g_dpy, ks);
    if (kc == 0) return -1;
    g_key(g_dpy, kc, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) {
    if (!ensure_x11() || !g_key || !g_ks2kc || !g_flush) return -1;
    unsigned long ks = (utf16 >= 0x20 && utf16 <= 0x7E) ? (unsigned long)utf16 : (0x01000000UL | (unsigned long)utf16);
    unsigned int kc = g_ks2kc(g_dpy, ks);
    if (kc == 0) return -1;
    g_key(g_dpy, kc, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    FILE *p = popen("xclip -o -selection clipboard 2>/dev/null || wl-paste --no-newline 2>/dev/null", "r");
    if (!p) return -1;
    size_t n = fread(dst, 1, dst_cap, p);
    pclose(p);
    return (int32_t)n;
}

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src) return -1;
    FILE *p = popen("xclip -i -selection clipboard 2>/dev/null || wl-copy 2>/dev/null", "w");
    if (!p) return -1;
    size_t n = fwrite(src, 1, len, p);
    pclose(p);
    return n == len ? 0 : -2;
}

int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    (void)w; (void)h; (void)fps; (void)bitrate_bps;
    return -1;
}

int32_t bd_h264_encode_rgba(
    const uint8_t *rgba, uint32_t src_w, uint32_t src_h,
    int32_t force_key, uint32_t bitrate_bps,
    uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)rgba; (void)src_w; (void)src_h; (void)force_key; (void)bitrate_bps;
    (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -1;
}

int32_t bd_h264_capture_and_encode(
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)force_key; (void)bitrate_bps; (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -99;
}

void bd_h264_close(void) {}

int32_t bd_gui_run(int32_t auto_wan) {
    (void)auto_wan;
    return -1;
}

void bd_win_trim_memory(void) {
    shm_teardown();
#if defined(__GLIBC__)
    malloc_trim(0);
#endif
}

#else

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    return -1;
}
int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    (void)dst; (void)dst_cap;
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    return -1;
}
int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) { (void)x;(void)y;(void)w;(void)h; return -1; }
int32_t bd_win_mouse_button(uint8_t button, uint8_t down) { (void)button;(void)down; return -1; }
int32_t bd_win_mouse_wheel(int16_t delta_y) { (void)delta_y; return -1; }
int32_t bd_win_key_event(uint16_t vk, uint8_t down) { (void)vk;(void)down; return -1; }
int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) { (void)utf16;(void)down; return -1; }
int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) { (void)dst;(void)dst_cap; return -1; }
int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) { (void)src;(void)len; return -1; }
int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { (void)w;(void)h;(void)fps;(void)bitrate_bps; return -1; }
int32_t bd_h264_encode_rgba(
    const uint8_t *rgba, uint32_t src_w, uint32_t src_h,
    int32_t force_key, uint32_t bitrate_bps,
    uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)rgba; (void)src_w; (void)src_h; (void)force_key; (void)bitrate_bps;
    (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -1;
}
int32_t bd_h264_capture_and_encode(
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)force_key; (void)bitrate_bps; (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -99;
}

void bd_h264_close(void) {}

int32_t bd_gui_run(int32_t auto_wan) {
    (void)auto_wan;
    return -1;
}

void bd_win_trim_memory(void) {}

#endif

// ---- Non-blocking IPv4 UDP video transport (shared Linux + macOS POSIX) ----
static int g_udp_fd = -1;

void bd_udp_close(void) {
    if (g_udp_fd >= 0) {
        close(g_udp_fd);
        g_udp_fd = -1;
    }
}

int32_t bd_udp_open(uint16_t port) {
    bd_udp_close();
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int buf_sz = 2 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (port != 0) {
            sa.sin_port = 0;
            if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                close(fd);
                return -2;
            }
        } else {
            close(fd);
            return -2;
        }
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &slen) != 0) {
        close(fd);
        return -3;
    }
    g_udp_fd = fd;
    return (int32_t)ntohs(sa.sin_port);
}

int32_t bd_udp_send(uint32_t dst_ip_be, uint16_t dst_port, const uint8_t *data, size_t len) {
    if (g_udp_fd < 0 || !data || len == 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = dst_ip_be;
    sa.sin_port = htons(dst_port);
    ssize_t rc = sendto(g_udp_fd, data, len, 0, (const struct sockaddr *)&sa, sizeof(sa));
    return rc >= 0 ? (int32_t)rc : -1;
}

int32_t bd_udp_recv(uint8_t *dst, size_t cap, uint32_t *out_ip_be, uint16_t *out_port) {
    if (g_udp_fd < 0 || !dst || cap == 0) return -1;
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    ssize_t rc = recvfrom(g_udp_fd, dst, cap, 0, (struct sockaddr *)&from, &flen);
    if (rc < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }
    if (out_ip_be) *out_ip_be = from.sin_addr.s_addr;
    if (out_port)  *out_port  = ntohs(from.sin_port);
    return (int32_t)rc;
}

// Linux desktop v1 uses a private, single-write pipe, separate from console logs.
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
int32_t bd_desktop_ready(const uint8_t *data, size_t len) {
    const int fd = 3;
    struct stat st;
    if (fstat(fd, &st) || !S_ISFIFO(st.st_mode) || len > 128) return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_WRONLY) return -1;
    if (!len) return fcntl(fd, F_SETFD, FD_CLOEXEC);
    ssize_t n;
    do { n = write(fd, data, len); } while (n < 0 && errno == EINTR);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}
