// BloodDesk POSIX/Linux native backend with runtime-loaded X11 MIT-SHM + XTest + persistent config.
// Uses dlopen("libX11.so.6"), dlopen("libXext.so.6"), and dlopen("libXtst.so.6") so BloodDesk
// builds cleanly on any Linux distro or CI without X11 dev headers, and delivers zero-copy MIT-SHM
// screen capture + full keyboard/gaming scancode injection when DISPLAY is active.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netdb.h>
#include <dlfcn.h>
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

static int posix_is_reserved_name(const char *s, size_t len) {
    size_t stem = len;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '.') { stem = i; break; }
    }
    while (stem > 0 && s[stem - 1] == ' ') stem--;
    if (stem == 3) {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'n') || (a == 'p' && b == 'r' && c == 'n') ||
               (a == 'a' && b == 'u' && c == 'x') || (a == 'n' && b == 'u' && c == 'l');
    }
    if (stem == 4 && s[3] >= '1' && s[3] <= '9') {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'm') || (a == 'l' && b == 'p' && c == 't');
    }
    return 0;
}

static size_t posix_clean_utf8_filename(const uint8_t *name, size_t name_len, char *out, size_t out_cap, size_t max_bytes) {
    char tmp[512];
    size_t tlen = 0;
    if (max_bytes > sizeof(tmp) - 2) max_bytes = sizeof(tmp) - 2;
    if (max_bytes > out_cap - 2) max_bytes = out_cap - 2;
    for (size_t i = 0; i < name_len && tlen + 1 < sizeof(tmp); i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F || c == '\\' || c == '/' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') continue;
        tmp[tlen++] = (char)c;
    }
    size_t start = 0;
    while (start < tlen && (tmp[start] == '.' || tmp[start] == ' ')) start++;
    while (tlen > start && (tmp[tlen - 1] == '.' || tmp[tlen - 1] == ' ')) tlen--;
    if (start >= tlen) { memcpy(out, "file.bin", 9); return 8; }
    size_t len = tlen - start;
    memmove(tmp, tmp + start, len);
    tmp[len] = '\0';

    size_t dot = 0;
    for (size_t i = len; i > 0; i--) {
        if (tmp[i - 1] == '.') { dot = i - 1; break; }
    }
    size_t ext_len = (dot > 0 && (len - dot) <= 20) ? (len - dot) : 0;
    if (posix_is_reserved_name(tmp, len) && len + 1 < sizeof(tmp)) {
        memmove(tmp + 1, tmp, len + 1);
        tmp[0] = '_';
        len++;
        if (ext_len > 0) dot++;
    }
    if (len > max_bytes) {
        if (ext_len > 0 && ext_len < max_bytes) {
            size_t stem_lim = max_bytes - ext_len;
            while (stem_lim > 0 && ((uint8_t)tmp[stem_lim] & 0xC0u) == 0x80u) stem_lim--;
            while (stem_lim > 0 && tmp[stem_lim - 1] == ' ') stem_lim--;
            if (stem_lim == 0) { memcpy(out, "file", 4); memcpy(out + 4, tmp + dot, ext_len); out[4 + ext_len] = '\0'; return 4 + ext_len; }
            memcpy(out, tmp, stem_lim);
            memcpy(out + stem_lim, tmp + dot, ext_len);
            out[stem_lim + ext_len] = '\0';
            return stem_lim + ext_len;
        }
        size_t lim = max_bytes;
        while (lim > 0 && ((uint8_t)tmp[lim] & 0xC0u) == 0x80u) lim--;
        while (lim > 0 && (tmp[lim - 1] == '.' || tmp[lim - 1] == ' ')) lim--;
        if (lim == 0) { memcpy(out, "file.bin", 9); return 8; }
        memcpy(out, tmp, lim);
        out[lim] = '\0';
        return lim;
    }
    memcpy(out, tmp, len + 1);
    return len;
}

static int sanitize_posix_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    char clean[256];
    posix_clean_utf8_filename(name, name_len, clean, sizeof(clean), 180);
    const char *home = getenv("HOME");
    char dl[384], dir[448];
    snprintf(dl, sizeof(dl), "%s/Downloads", (home && home[0]) ? home : ".");
    mkdir(dl, 0755);
    snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    mkdir(dir, 0755);
    int nw = snprintf(full, full_cap, "%s/%s", dir, clean);
    return (nw > 0 && (size_t)nw < full_cap);
}

static int resolve_existing_posix_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    if (name[0] == '.') return 0;
    for (size_t i = 0; i < name_len; i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == '|') return 0;
    }
    if (name_len >= 5 && memcmp(name + name_len - 5, ".part", 5) == 0) return 0;
    const char *home = getenv("HOME");
    char dir[448];
    snprintf(dir, sizeof(dir), "%s/Downloads/BloodDesk", (home && home[0]) ? home : ".");
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen == name_len && memcmp(nm, name, name_len) == 0) {
            int nw = snprintf(full, full_cap, "%s/%s", dir, nm);
            if (nw > 0 && (size_t)nw < full_cap) {
                struct stat st;
                if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) found = 1;
            }
            break;
        }
    }
    closedir(dp);
    return found;
}

static void posix_pick_unique_path(const char *base, char *out, size_t out_cap) {
    struct stat st;
    if (lstat(base, &st) != 0) {
        strncpy(out, base, out_cap - 1);
        out[out_cap - 1] = '\0';
        return;
    }
    const char *slash = strrchr(base, '/');
    const char *fname = slash ? (slash + 1) : base;
    const char *dot = strrchr(fname, '.');
    size_t ext_len = (dot && dot > fname && strlen(dot) <= 20) ? strlen(dot) : 0;
    size_t stem_len = ext_len > 0 ? (size_t)(dot - base) : strlen(base);
    for (int idx = 2; idx < 1000; idx++) {
        int nw = ext_len > 0
            ? snprintf(out, out_cap, "%.*s (%d)%s", (int)stem_len, base, idx, dot)
            : snprintf(out, out_cap, "%s (%d)", base, idx);
        if (nw > 0 && (size_t)nw < out_cap && lstat(out, &st) != 0) return;
    }
    strncpy(out, base, out_cap - 1);
    out[out_cap - 1] = '\0';
}

static FILE    *g_wr_f = NULL;
static char     g_wr_path[624] = {0};
static char     g_wr_tmp[624] = {0};
static uint64_t g_wr_pos = 0;

static int posix_is_disk_full(int e) {
    return e == ENOSPC
#ifdef EDQUOT
        || e == EDQUOT
#endif
        ;
}

static FILE *bd_open_regular_nofollow(const char *path, int flags, mode_t mode, const char *stdio_mode) {
    int fd = open(path, flags | O_NOFOLLOW, mode);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = ELOOP;
        return NULL;
    }
    FILE *fp = fdopen(fd, stdio_mode);
    if (!fp) close(fd);
    return fp;
}

static void posix_wr_abort(void) {
    if (g_wr_f) {
        fclose(g_wr_f);
        g_wr_f = NULL;
    }
    if (g_wr_tmp[0] != '\0') {
        unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
    }
    g_wr_path[0] = '\0';
    g_wr_pos = 0;
}

int32_t bd_win_file_write_chunk(
    const uint8_t *name, size_t name_len,
    uint64_t offset,
    const uint8_t *data, size_t data_len
) {
    if (offset == UINT64_MAX || offset == (UINT64_MAX - 2ull)) {
        posix_wr_abort();
        return 0;
    }
    if (offset == (UINT64_MAX - 1ull)) {
        if (!g_wr_f || g_wr_tmp[0] == '\0' || g_wr_path[0] == '\0') return -5;
        errno = 0;
        int fl = fflush(g_wr_f);
        int fl_err = errno;
        errno = 0;
        int cl = fclose(g_wr_f);
        int cl_err = errno;
        g_wr_f = NULL;
        if (fl != 0 || cl != 0) {
            unlink(g_wr_tmp);
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            g_wr_pos = 0;
            return (posix_is_disk_full(fl_err) || posix_is_disk_full(cl_err)) ? -57 : -5;
        }
        char final_path[640];
        posix_pick_unique_path(g_wr_path, final_path, sizeof(final_path));
        errno = 0;
        int rn = rename(g_wr_tmp, final_path);
        int rn_err = errno;
        if (rn != 0) unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
        g_wr_path[0] = '\0';
        g_wr_pos = 0;
        if (rn != 0) return posix_is_disk_full(rn_err) ? -57 : -5;
        return 0;
    }
    const uint64_t max_file = 4ull * 1024ull * 1024ull * 1024ull;
    if (!name || name_len == 0 || offset > max_file || (uint64_t)data_len > max_file - offset) return -1;
    char full[600];
    if (!sanitize_posix_download(name, name_len, full, sizeof(full))) return -1;

    if (!g_wr_f || offset == 0 || strcmp(full, g_wr_path) != 0) {
        posix_wr_abort();
        int nw = snprintf(g_wr_tmp, sizeof(g_wr_tmp), "%s.part", full);
        if (nw <= 0 || (size_t)nw >= sizeof(g_wr_tmp)) {
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return -2;
        }
        errno = 0;
        int oflags = (offset == 0) ? (O_WRONLY | O_CREAT | O_TRUNC) : (O_RDWR | O_CREAT);
        g_wr_f = bd_open_regular_nofollow(g_wr_tmp, oflags, 0600, offset == 0 ? "wb" : "r+b");
        if (!g_wr_f) {
            int e = errno;
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return posix_is_disk_full(e) ? -57 : -2;
        }
        setvbuf(g_wr_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_wr_path, full, sizeof(g_wr_path) - 1);
        g_wr_path[sizeof(g_wr_path) - 1] = '\0';
        g_wr_pos = 0;
    }
    if (offset != g_wr_pos) {
        if (fseeko(g_wr_f, (off_t)offset, SEEK_SET) != 0) { posix_wr_abort(); return -3; }
        g_wr_pos = offset;
    }
    errno = 0;
    size_t wr = (data && data_len > 0) ? fwrite(data, 1, data_len, g_wr_f) : 0;
    g_wr_pos += wr;
    if (wr != data_len) {
        return posix_is_disk_full(errno) ? -57 : -4;
    }
    return (int32_t)wr;
}

int64_t bd_win_file_size(const uint8_t *name, size_t name_len) {
    if (g_wr_f) { fclose(g_wr_f); g_wr_f = NULL; g_wr_path[0] = '\0'; g_wr_pos = 0; }
    char full[600];
    if (!resolve_existing_posix_download(name, name_len, full, sizeof(full))) return -1;
    struct stat st;
    if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

int32_t bd_win_file_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 2u) return 0;
    const char *home = getenv("HOME");
    char dir[448];
    snprintf(dir, sizeof(dir), "%s/Downloads/BloodDesk", (home && home[0]) ? home : ".");
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    size_t pos = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen >= 5 && strcmp(nm + nlen - 5, ".part") == 0) continue;
        if (strchr(nm, '|') || strchr(nm, '\n') || strchr(nm, '\r')) continue;
        char full[720];
        snprintf(full, sizeof(full), "%s/%s", dir, nm);
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        int wrote = snprintf((char *)dst + pos, cap - pos, "%s|%llu\n", nm, (unsigned long long)st.st_size);
        if (wrote <= 0 || pos + (size_t)wrote >= cap) break;
        pos += (size_t)wrote;
    }
    closedir(dp);
    return (int32_t)pos;
}

static FILE    *g_rd_f = NULL;
static char     g_rd_path[600] = {0};
static uint64_t g_rd_pos = 0;

int32_t bd_win_file_read_chunk(
    const uint8_t *name, size_t name_len,
    uint64_t offset,
    uint8_t *out_buf, size_t out_cap
) {
    if (offset == UINT64_MAX) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
        return 0;
    }
    if (!out_buf || out_cap == 0) return -1;
    char full[600];
    if (!resolve_existing_posix_download(name, name_len, full, sizeof(full))) return -1;
    if (!g_rd_f || strcmp(full, g_rd_path) != 0) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; }
        g_rd_f = bd_open_regular_nofollow(full, O_RDONLY, 0, "rb");
        if (!g_rd_f) { g_rd_path[0] = '\0'; return -2; }
        setvbuf(g_rd_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_rd_path, full, sizeof(g_rd_path) - 1);
        g_rd_path[sizeof(g_rd_path) - 1] = '\0';
        g_rd_pos = 0;
    }
    if (offset != g_rd_pos) {
        if (fseeko(g_rd_f, (off_t)offset, SEEK_SET) != 0) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; return -3; }
        g_rd_pos = offset;
    }
    size_t rd = fread(out_buf, 1, out_cap, g_rd_f);
    g_rd_pos += rd;
    if (rd < out_cap) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
    return (int32_t)rd;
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
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/uinput.h>
#include <signal.h>
extern int32_t bd_linux_gui_run(int32_t auto_wan);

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

// ---- Linux Wayland (grim wlroots screencopy) + uinput virtual input device ----
static int g_uinput_fd = -1;
static int g_uinput_tried = 0;

static int is_wayland_session(void) {
    const char *wd = getenv("WAYLAND_DISPLAY");
    const char *st = getenv("XDG_SESSION_TYPE");
    return (wd && wd[0]) || (st && strcmp(st, "wayland") == 0);
}

static int ensure_uinput(void) {
    if (g_uinput_tried) return g_uinput_fd >= 0;
    g_uinput_tried = 1;
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (fd < 0) return 0;
    ioctl(fd, UI_SET_EVBIT, EV_KEY);
    ioctl(fd, UI_SET_EVBIT, EV_ABS);
    ioctl(fd, UI_SET_EVBIT, EV_REL);
    ioctl(fd, UI_SET_RELBIT, REL_WHEEL);
    ioctl(fd, UI_SET_KEYBIT, BTN_LEFT);
    ioctl(fd, UI_SET_KEYBIT, BTN_RIGHT);
    ioctl(fd, UI_SET_KEYBIT, BTN_MIDDLE);
    for (int k = 1; k < 248; k++) ioctl(fd, UI_SET_KEYBIT, k);
    ioctl(fd, UI_SET_ABSBIT, ABS_X);
    ioctl(fd, UI_SET_ABSBIT, ABS_Y);

    struct uinput_abs_setup ax, ay;
    memset(&ax, 0, sizeof(ax)); memset(&ay, 0, sizeof(ay));
    ax.code = ABS_X; ax.absinfo.minimum = 0; ax.absinfo.maximum = 65535;
    ay.code = ABS_Y; ay.absinfo.minimum = 0; ay.absinfo.maximum = 65535;
    ioctl(fd, UI_ABS_SETUP, &ax);
    ioctl(fd, UI_ABS_SETUP, &ay);

    struct uinput_setup us;
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_USB;
    us.id.vendor = 0x1d6b;
    us.id.product = 0xbd01;
    strncpy(us.name, "BloodDesk Virtual Input", UINPUT_MAX_NAME_SIZE - 1);
    if (ioctl(fd, UI_DEV_SETUP, &us) != 0 || ioctl(fd, UI_DEV_CREATE) != 0) {
        close(fd);
        return 0;
    }
    g_uinput_fd = fd;
    return 1;
}

static void uinput_emit(uint16_t type, uint16_t code, int32_t val) {
    if (g_uinput_fd < 0) return;
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type; ev.code = code; ev.value = val;
    ssize_t w1 = write(g_uinput_fd, &ev, sizeof(ev)); (void)w1;
    ev.type = EV_SYN; ev.code = SYN_REPORT; ev.value = 0;
    ssize_t w2 = write(g_uinput_fd, &ev, sizeof(ev)); (void)w2;
}

static uint16_t vk_to_linux_key(uint16_t vk) {
    static const uint16_t letters[26] = {
        KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I, KEY_J, KEY_K, KEY_L, KEY_M,
        KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R, KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z
    };
    if (vk >= 'A' && vk <= 'Z') return letters[vk - 'A'];
    if (vk >= '1' && vk <= '9') return (uint16_t)(KEY_1 + (vk - '1'));
    if (vk == '0') return KEY_0;
    if (vk >= 0x70 && vk <= 0x79) return (uint16_t)(KEY_F1 + (vk - 0x70));
    switch (vk) {
        case 0x08: return KEY_BACKSPACE; case 0x09: return KEY_TAB; case 0x0D: return KEY_ENTER;
        case 0x10: case 0xA0: return KEY_LEFTSHIFT; case 0xA1: return KEY_RIGHTSHIFT;
        case 0x11: case 0xA2: return KEY_LEFTCTRL; case 0xA3: return KEY_RIGHTCTRL;
        case 0x12: case 0xA4: return KEY_LEFTALT; case 0xA5: return KEY_RIGHTALT;
        case 0x14: return KEY_CAPSLOCK;
        case 0x1B: return KEY_ESC; case 0x20: return KEY_SPACE;
        case 0x21: return KEY_PAGEUP; case 0x22: return KEY_PAGEDOWN;
        case 0x23: return KEY_END; case 0x24: return KEY_HOME;
        case 0x25: return KEY_LEFT; case 0x26: return KEY_UP; case 0x27: return KEY_RIGHT; case 0x28: return KEY_DOWN;
        case 0x2D: return KEY_INSERT; case 0x2E: return KEY_DELETE;
        case 0x5B: return KEY_LEFTMETA; case 0x5C: return KEY_RIGHTMETA;
        case 0x7A: return KEY_F11; case 0x7B: return KEY_F12;
        case 0xBA: return KEY_SEMICOLON; case 0xBB: return KEY_EQUAL;
        case 0xBC: return KEY_COMMA; case 0xBD: return KEY_MINUS;
        case 0xBE: return KEY_DOT; case 0xBF: return KEY_SLASH;
        case 0xC0: return KEY_GRAVE; case 0xDB: return KEY_LEFTBRACE;
        case 0xDC: return KEY_BACKSLASH; case 0xDD: return KEY_RIGHTBRACE;
        case 0xDE: return KEY_APOSTROPHE;
        default: return 0;
    }
}

static int capture_wayland_grim_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    FILE *p = popen("grim -t ppm - 2>/dev/null", "r");
    if (!p) return -1;
    char hdr[64] = {0};
    int w = 0, h = 0, maxv = 0;
    if (fscanf(p, "%63s %d %d %d", hdr, &w, &h, &maxv) != 4 || strcmp(hdr, "P6") != 0 || w <= 0 || h <= 0) {
        pclose(p);
        return -1;
    }
    fgetc(p);
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need) { pclose(p); return -2; }
    size_t rgb_len = (size_t)w * (size_t)h * 3u;
    uint8_t *rgb = (uint8_t *)malloc(rgb_len);
    if (!rgb) { pclose(p); return -3; }
    size_t got = fread(rgb, 1, rgb_len, p);
    pclose(p);
    if (got != rgb_len) { free(rgb); return -4; }
    for (size_t i = 0, o = 0; i < rgb_len; i += 3, o += 4) {
        dst[o] = rgb[i]; dst[o + 1] = rgb[i + 1]; dst[o + 2] = rgb[i + 2]; dst[o + 3] = 255u;
    }
    free(rgb);
    return (int)need;
}

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    if (ensure_x11()) {
        int w = g_dw(g_dpy, g_scr);
        int h = g_dh(g_dpy, g_scr);
        if (w > 0 && h > 0) {
            if (out_w) *out_w = (uint32_t)w;
            if (out_h) *out_h = (uint32_t)h;
            return 0;
        }
    }
    if (is_wayland_session()) {
        FILE *p = popen("grim -t ppm - 2>/dev/null", "r");
        if (p) {
            char hdr[32] = {0}; int w = 0, h = 0, mv = 0;
            int ok = (fscanf(p, "%31s %d %d %d", hdr, &w, &h, &mv) == 4 && w > 0 && h > 0);
            pclose(p);
            if (ok) { if (out_w) *out_w = (uint32_t)w; if (out_h) *out_h = (uint32_t)h; return 0; }
        }
    }
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    return -1;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    if (is_wayland_session() && !ensure_x11()) {
        return capture_wayland_grim_rgba(dst, dst_cap, out_w, out_h);
    }
    if (!ensure_x11()) return -1;
    int w = g_dw(g_dpy, g_scr);
    int h = g_dh(g_dpy, g_scr);
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need || w <= 0 || h <= 0) return -2;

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
    if (is_wayland_session() && ensure_uinput() && w > 0 && h > 0) {
        int32_t ax = (int32_t)(((uint64_t)x * 65535u) / (uint64_t)(w > 1 ? w - 1 : 1));
        int32_t ay = (int32_t)(((uint64_t)y * 65535u) / (uint64_t)(h > 1 ? h - 1 : 1));
        uinput_emit(EV_ABS, ABS_X, ax);
        uinput_emit(EV_ABS, ABS_Y, ay);
        return 0;
    }
    if (!ensure_x11() || !g_warp || !g_flush) return -1;
    int tx = (int)x, ty = (int)y;
    int sw = g_dw(g_dpy, g_scr), sh = g_dh(g_dpy, g_scr);
    if (w > 0 && h > 0 && sw > 0 && sh > 0) {
        tx = (int)(((uint64_t)x * (uint64_t)sw) / (uint64_t)w);
        ty = (int)(((uint64_t)y * (uint64_t)sh) / (uint64_t)h);
        if (tx >= sw) tx = sw - 1;
        if (ty >= sh) ty = sh - 1;
    }
    g_warp(g_dpy, 0, g_root, 0, 0, 0, 0, tx, ty);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_mouse_button(uint8_t button, uint8_t down) {
    if (is_wayland_session() && ensure_uinput()) {
        uint16_t code = (button == 0) ? BTN_LEFT : (button == 1 ? BTN_RIGHT : BTN_MIDDLE);
        uinput_emit(EV_KEY, code, down ? 1 : 0);
        return 0;
    }
    if (!ensure_x11() || !g_btn || !g_flush) return -1;
    unsigned int xbtn = (button == 0) ? 1u : (button == 1 ? 3u : 2u);
    g_btn(g_dpy, xbtn, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    if (is_wayland_session() && ensure_uinput()) {
        uinput_emit(EV_REL, REL_WHEEL, delta_y > 0 ? 1 : -1);
        return 0;
    }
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
    if (is_wayland_session() && ensure_uinput()) {
        uint16_t lk = vk_to_linux_key(vk);
        if (lk != 0) { uinput_emit(EV_KEY, lk, down ? 1 : 0); return 0; }
    }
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
    const char *wl = getenv("WAYLAND_DISPLAY");
    if (wl && wl[0]) {
        // Never leak KeePassXC/Bitwarden entries marked with x-kde-passwordManagerHint (adapted from MIT vein).
        if (system("wl-paste --list-types 2>/dev/null | grep -qi passwordManagerHint") == 0) return 0;
    }
    const char *cmd = (wl && wl[0])
        ? "wl-paste --no-newline 2>/dev/null || xclip -o -selection clipboard 2>/dev/null"
        : "xclip -o -selection clipboard 2>/dev/null || wl-paste --no-newline 2>/dev/null";
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    size_t n = fread(dst, 1, dst_cap, p);
    pclose(p);
    return (int32_t)n;
}

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src) return -1;
    const char *wl = getenv("WAYLAND_DISPLAY");
    const char *cmd = (wl && wl[0])
        ? "wl-copy 2>/dev/null || xclip -i -selection clipboard 2>/dev/null"
        : "xclip -i -selection clipboard 2>/dev/null || wl-copy 2>/dev/null";
    FILE *p = popen(cmd, "w");
    if (!p) return -1;
    size_t n = fwrite(src, 1, len, p);
    pclose(p);
    return n == len ? 0 : -2;
}

// ---- Linux Hardware VA-API / NVENC / x264 zero-header pipe encoder ----
static pid_t    g_ff_pid   = 0;
static int      g_ff_in    = -1;
static int      g_ff_out   = -1;
static uint32_t g_ff_w     = 0;
static uint32_t g_ff_h     = 0;
static int      g_ff_hevc  = 0;

void bd_h264_close(void) {
    if (g_ff_in >= 0) { close(g_ff_in); g_ff_in = -1; }
    if (g_ff_out >= 0) { close(g_ff_out); g_ff_out = -1; }
    if (g_ff_pid > 0) {
        kill(g_ff_pid, SIGTERM);
        int st = 0;
        waitpid(g_ff_pid, &st, 0);
        g_ff_pid = 0;
    }
    g_ff_w = 0; g_ff_h = 0; g_ff_hevc = 0;
}

static int start_linux_video_pipe(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    w &= ~1u; h &= ~1u;
    if (w < 64u || h < 64u) return -1;
    if (system("command -v ffmpeg >/dev/null 2>&1") != 0) return -1;
    bd_h264_close();

    int has_vaapi = (access("/dev/dri/renderD128", R_OK | W_OK) == 0);
    int in_p[2], out_p[2];
    if (pipe(in_p) != 0) return -2;
    if (pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); return -2; }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        return -3;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);

        char sz[32], fr[16], br[24], cmd[512];
        snprintf(sz, sizeof(sz), "%ux%u", w, h);
        snprintf(fr, sizeof(fr), "%u", fps ? fps : 60u);
        snprintf(br, sizeof(br), "%uk", (bitrate_bps / 1000u) ? (bitrate_bps / 1000u) : 4000u);

        if (is_hevc && has_vaapi) {
            const char *vf = is_hdr10 ? "format=p010,hwupload" : "format=nv12,hwupload";
            snprintf(cmd, sizeof(cmd),
                "exec ffmpeg -loglevel quiet -f rawvideo -pix_fmt rgba -s %s -r %s -i pipe:0 "
                "-vaapi_device /dev/dri/renderD128 -vf '%s' -c:v hevc_vaapi -b:v %s -bf 0 -g %u -f hevc pipe:1",
                sz, fr, vf, br, (fps ? fps : 60u) * 2u);
        } else if (has_vaapi && !is_hevc) {
            snprintf(cmd, sizeof(cmd),
                "exec ffmpeg -loglevel quiet -f rawvideo -pix_fmt rgba -s %s -r %s -i pipe:0 "
                "-vaapi_device /dev/dri/renderD128 -vf 'format=nv12,hwupload' -c:v h264_vaapi -b:v %s -bf 0 -g %u -f h264 pipe:1",
                sz, fr, br, (fps ? fps : 60u) * 2u);
        } else if (is_hevc) {
            snprintf(cmd, sizeof(cmd),
                "exec ffmpeg -loglevel quiet -f rawvideo -pix_fmt rgba -s %s -r %s -i pipe:0 "
                "-c:v libx265 -preset ultrafast -tune zerolatency -pix_fmt %s -b:v %s -f hevc pipe:1",
                sz, fr, is_hdr10 ? "yuv420p10le" : "yuv420p", br);
        } else {
            snprintf(cmd, sizeof(cmd),
                "exec ffmpeg -loglevel quiet -f rawvideo -pix_fmt rgba -s %s -r %s -i pipe:0 "
                "-c:v libx264 -preset ultrafast -tune zerolatency -pix_fmt yuv420p -b:v %s -bf 0 -g %u -f h264 pipe:1",
                sz, fr, br, (fps ? fps : 60u) * 2u);
        }
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    int fl = fcntl(out_p[0], F_GETFL, 0);
    if (fl >= 0) fcntl(out_p[0], F_SETFL, fl | O_NONBLOCK);
    g_ff_pid = pid;
    g_ff_in = in_p[1];
    g_ff_out = out_p[0];
    g_ff_w = w;
    g_ff_h = h;
    g_ff_hevc = is_hevc;
    return 0;
}

int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return start_linux_video_pipe(0, 0, w, h, fps, bitrate_bps);
}

int32_t bd_hevc_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return start_linux_video_pipe(1, 0, w, h, fps, bitrate_bps);
}

int32_t bd_hevc_init_hdr(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return start_linux_video_pipe(1, 1, w, h, fps, bitrate_bps);
}

int32_t bd_h264_encode_rgba(
    const uint8_t *rgba, uint32_t src_w, uint32_t src_h,
    int32_t force_key, uint32_t bitrate_bps,
    uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)force_key; (void)bitrate_bps;
    if (out_flags) *out_flags = 0;
    if (g_ff_in < 0 || g_ff_out < 0 || !rgba || !out_buf || src_w != g_ff_w || src_h != g_ff_h) return -1;
    size_t frame_bytes = (size_t)src_w * (size_t)src_h * 4u;
    size_t written = 0;
    while (written < frame_bytes) {
        ssize_t w = write(g_ff_in, rgba + written, frame_bytes - written);
        if (w <= 0) { if (errno == EINTR) continue; bd_h264_close(); return -2; }
        written += (size_t)w;
    }
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(g_ff_out, &rfds);
    struct timeval tv = { 0, 16000 };
    if (select(g_ff_out + 1, &rfds, NULL, NULL, &tv) <= 0) return 0;
    size_t got = 0;
    while (got < out_cap) {
        ssize_t r = read(g_ff_out, out_buf + got, out_cap - got);
        if (r > 0) { got += (size_t)r; continue; }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (got >= 5 && out_flags) {
        for (size_t i = 0; i + 4 < got; i++) {
            if (out_buf[i] == 0 && out_buf[i+1] == 0 && out_buf[i+2] == 1) {
                uint8_t nt = g_ff_hevc ? ((out_buf[i+3] >> 1) & 0x3Fu) : (out_buf[i+3] & 0x1Fu);
                if ((!g_ff_hevc && nt == 5) || (g_ff_hevc && (nt == 19 || nt == 20 || nt == 21))) {
                    *out_flags = 1u;
                    break;
                }
            }
        }
    }
    return (int32_t)got;
}

int32_t bd_h264_capture_and_encode(
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    (void)force_key; (void)bitrate_bps; (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -99;
}

int32_t bd_gui_run(int32_t auto_wan) {
    return bd_linux_gui_run(auto_wan);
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
int32_t bd_hevc_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { (void)w;(void)h;(void)fps;(void)bitrate_bps; return -1; }
int32_t bd_hevc_init_hdr(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { (void)w;(void)h;(void)fps;(void)bitrate_bps; return -1; }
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

int32_t bd_udp_wol(const uint8_t *mac6, uint32_t bcast_ip_be, uint16_t port) {
    if (!mac6) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -2;
    int bcast = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
    uint8_t magic[102];
    memset(magic, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(magic + 6 + i * 6, mac6, 6);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = bcast_ip_be ? bcast_ip_be : htonl(INADDR_BROADCAST);
    dst.sin_port = htons(port ? port : 9u);
    ssize_t n = sendto(fd, magic, sizeof(magic), 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n == (ssize_t)sizeof(magic) ? 0 : -3;
}

// ---- Ephemeral NIST P-256 ECDSA keypair + DER signing for BloodRTC DTLS 1.2 (runtime dlopen libcrypto) ----
typedef void *(*fn_EC_KEY_new_by_curve_name)(int nid);
typedef int (*fn_EC_KEY_generate_key)(void *key);
typedef const void *(*fn_EC_KEY_get0_group)(const void *key);
typedef const void *(*fn_EC_KEY_get0_public_key)(const void *key);
typedef size_t (*fn_EC_POINT_point2oct)(const void *grp, const void *pt, int form, unsigned char *buf, size_t len, void *ctx);
typedef int (*fn_ECDSA_sign)(int type, const unsigned char *dgst, int dlen, unsigned char *sig, unsigned int *siglen, void *eckey);

static void *g_p256_ec = NULL;
static fn_ECDSA_sign g_ecdsa_sign = NULL;
static uint8_t g_p256_pub[65];
static int g_p256_ready = 0;

int32_t bd_p256_init(uint8_t *out_pub65, size_t cap) {
    if (!out_pub65 || cap < 65u) return -1;
    if (g_p256_ready) {
        memcpy(out_pub65, g_p256_pub, 65u);
        return 65;
    }
    void *lib = dlopen("libcrypto.so.3", RTLD_LAZY);
    if (!lib) lib = dlopen("libcrypto.so.1.1", RTLD_LAZY);
    if (!lib) lib = dlopen("libcrypto.dylib", RTLD_LAZY);
    if (!lib) return -2;

    fn_EC_KEY_new_by_curve_name f_new = (fn_EC_KEY_new_by_curve_name)dlsym(lib, "EC_KEY_new_by_curve_name");
    fn_EC_KEY_generate_key f_gen = (fn_EC_KEY_generate_key)dlsym(lib, "EC_KEY_generate_key");
    fn_EC_KEY_get0_group f_grp = (fn_EC_KEY_get0_group)dlsym(lib, "EC_KEY_get0_group");
    fn_EC_KEY_get0_public_key f_pub = (fn_EC_KEY_get0_public_key)dlsym(lib, "EC_KEY_get0_public_key");
    fn_EC_POINT_point2oct f_oct = (fn_EC_POINT_point2oct)dlsym(lib, "EC_POINT_point2oct");
    g_ecdsa_sign = (fn_ECDSA_sign)dlsym(lib, "ECDSA_sign");
    if (!f_new || !f_gen || !f_grp || !f_pub || !f_oct || !g_ecdsa_sign) return -3;

    void *ec = f_new(415); // NID_X9_62_prime256v1 (NIST P-256)
    if (!ec || !f_gen(ec)) return -4;
    size_t n = f_oct(f_grp(ec), f_pub(ec), 4 /* POINT_CONVERSION_UNCOMPRESSED */, g_p256_pub, 65u, NULL);
    if (n != 65u) return -5;
    g_p256_ec = ec;
    g_p256_ready = 1;
    memcpy(out_pub65, g_p256_pub, 65u);
    return 65;
}

int32_t bd_p256_sign(const uint8_t *hash32, size_t hash_len, uint8_t *der_out, size_t cap) {
    if (!g_p256_ready || !g_p256_ec || !g_ecdsa_sign || !hash32 || hash_len != 32u || !der_out || cap < 80u) return -1;
    unsigned int slen = (unsigned int)cap;
    if (!g_ecdsa_sign(0, hash32, 32, der_out, &slen, g_p256_ec)) return -2;
    return (int32_t)slen;
}

int32_t bd_display_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 32u) return -1;
    uint32_t w = 0, h = 0;
    if (bd_win_screen_size(&w, &h) != 0) return 0;
    const char *be = getenv("WAYLAND_DISPLAY") ? "Wayland" : "X11";
    int n = snprintf((char *)dst, cap, "0|DISPLAY0|%u|%u|60|1|0|%s\n", w, h, be);
    return n > 0 ? n : 0;
}

int32_t bd_display_set_mode(int32_t mon_idx, uint32_t width, uint32_t height, uint32_t hz) {
    (void)mon_idx;
    if (width < 640u || height < 480u) return -1;
    char cmd[256];
    if (getenv("HYPRLAND_INSTANCE_SIGNATURE")) {
        snprintf(cmd, sizeof(cmd), "hyprctl keyword monitor ',%ux%u@%u,auto,1' >/dev/null 2>&1", width, height, hz ? hz : 60u);
        return system(cmd) == 0 ? 0 : -2;
    }
    snprintf(cmd, sizeof(cmd), "xrandr --size %ux%u >/dev/null 2>&1", width, height);
    return system(cmd) == 0 ? 0 : -2;
}

int32_t bd_display_vdd_manage(int32_t action, uint32_t width, uint32_t height, uint32_t hz) {
    (void)width; (void)height; (void)hz;
    if (getenv("HYPRLAND_INSTANCE_SIGNATURE")) {
        if (action == 0) return 1;
        if (action == 1) return system("hyprctl output create headless >/dev/null 2>&1") == 0 ? 1 : -2;
        if (action == 2) return system("hyprctl output remove HEADLESS-1 >/dev/null 2>&1") == 0 ? 1 : -2;
    }
    if (getenv("SWAYSOCK")) {
        if (action == 0) return 1;
        if (action == 1) return system("swaymsg create_output >/dev/null 2>&1") == 0 ? 1 : -2;
        if (action == 2) return system("swaymsg output HEADLESS-1 unplug >/dev/null 2>&1") == 0 ? 1 : -2;
    }
    return 0;
}

int32_t bd_display_match(int32_t action, int32_t mon_idx, uint32_t req_w, uint32_t req_h) {
    if (action == 0) return 0;
    return bd_display_set_mode(mon_idx, req_w, req_h, 60u);
}

int32_t bd_service_manage(int32_t action) {
    if (action == 0) {
        return system("systemctl --user is-active --quiet blooddesk-host.service 2>/dev/null") == 0 ? 2 : 0;
    }
    if (action == 1) {
        return system("systemctl --user enable --now blooddesk-host.service >/dev/null 2>&1") == 0 ? 0 : -1;
    }
    if (action == 2) {
        return system("systemctl --user disable --now blooddesk-host.service >/dev/null 2>&1") == 0 ? 0 : -1;
    }
    return -1;
}

int32_t bd_service_run(void) { return -1; }
int32_t bd_send_sas(void) { return -1; }

int32_t bd_term_init(void) {
    if (!isatty(STDOUT_FILENO)) return 0;
    if (getenv("NO_COLOR") != NULL) return 0;
    const char *term = getenv("TERM");
    if (term && strcmp(term, "dumb") == 0) return 0;
    return 1;
}

int32_t bd_resolve_ipv4(const uint8_t *host, size_t host_len, uint8_t *out_ip4) {
    if (!host || host_len == 0 || host_len > 253u || !out_ip4) return -1;
    char hbuf[256];
    memcpy(hbuf, host, host_len);
    hbuf[host_len] = '\0';
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, NULL, &hints, &res) != 0 || !res) return -2;
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    memcpy(out_ip4, &sin->sin_addr, 4u);
    freeaddrinfo(res);
    return 0;
}
