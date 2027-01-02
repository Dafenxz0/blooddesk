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
#include <strings.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <termios.h>
#include <signal.h>
#include <netinet/in.h>
#include <netdb.h>
#include <dlfcn.h>
#if defined(__linux__) && defined(__GLIBC__)
#include <malloc.h>
#endif

static void posix_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static FILE *bd_open_regular_nofollow(const char *path, int flags, mode_t mode, const char *stdio_mode) {
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK, mode);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = ELOOP;
        return NULL;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *fp = fdopen(fd, stdio_mode);
    if (!fp) close(fd);
    return fp;
}

static int bd_posix_config_path(const char *name, char out[512]) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[448];
    if (xdg && xdg[0]) {
        int n = snprintf(dir, sizeof(dir), "%s/blooddesk", xdg);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return 0;
    } else if (home && home[0]) {
        char base[400];
        int nb = snprintf(base, sizeof(base), "%s/.config", home);
        if (nb <= 0 || (size_t)nb >= sizeof(base)) return 0;
        mkdir(base, 0700);
        int n = snprintf(dir, sizeof(dir), "%s/blooddesk", base);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return 0;
    } else {
        return 0;
    }
    mkdir(dir, 0700);
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    int np = snprintf(out, 512, "%s/%s", dir, name);
    return (np > 0 && (size_t)np < 512);
}

int32_t bd_win_load_identity(uint8_t *out_seed, size_t cap) {
    if (!out_seed || cap < 32u) return 0;
    char path[512];
    if (!bd_posix_config_path("identity.bin", path)) return 0;
    FILE *f = bd_open_regular_nofollow(path, O_RDONLY, 0, "rb");
    if (!f) return 0;
    size_t n = fread(out_seed, 1, 32u, f);
    fclose(f);
    return n == 32u ? 32 : 0;
}

int32_t bd_win_save_identity(const uint8_t *seed, size_t len) {
    if (!seed || len < 32u) return -1;
    char path[512];
    if (!bd_posix_config_path("identity.bin", path)) return -2;
    char tmp[544];
    int nt = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (nt <= 0 || (size_t)nt >= sizeof(tmp)) return -2;
    int fd = mkstemp(tmp);
    if (fd < 0) return -2;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(tmp);
        return -2;
    }
    const uint8_t *p = seed;
    size_t rem = 32u;
    int ok = 1;
    while (rem > 0) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
    if (close(fd) != 0) ok = 0;
    if (!ok) {
        unlink(tmp);
        return -3;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -4;
    }
    return 0;
}

int32_t bd_win_load_password_hash(uint8_t *dst, size_t cap) {
    if (!dst || cap < 16u) return 0;
    char path[512];
    if (!bd_posix_config_path("config.ini", path)) return 0;
    FILE *f = bd_open_regular_nofollow(path, O_RDONLY, 0, "r");
    if (!f) return 0;
    char line[256];
    int32_t res = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "pass_hash=", 10) == 0) {
            char *val = line + 10;
            char *nl = strpbrk(val, "\r\n");
            if (nl) *nl = '\0';
            size_t len = strlen(val);
            if (len > 0 && len <= cap && len <= (size_t)INT32_MAX) {
                memcpy(dst, val, len);
                res = (int32_t)len;
            }
            posix_wipe(line, sizeof(line));
            break;
        }
    }
    posix_wipe(line, sizeof(line));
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

// "<name>.part" is the temporary file of an upload, so it cannot be a final name.
static int is_part_name(const char *s, size_t n) {
    return n >= 5 && strncasecmp(s + n - 5, ".part", 5) == 0;
}

static int is_valid_download_name(const char *nm, size_t nlen) {
    if (!nm || nlen == 0 || nm[0] == '.') return 0;
    for (size_t i = 0; i < nlen; i++) {
        uint8_t c = (uint8_t)nm[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == '|') return 0;
    }
    return !is_part_name(nm, nlen);
}

static int posix_is_real_dir(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int posix_ensure_real_dir(const char *path) {
    mkdir(path, 0755);
    return posix_is_real_dir(path);
}

static int sanitize_posix_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char clean[256];
    posix_clean_utf8_filename(name, name_len, clean, sizeof(clean), 180);
    if (is_part_name(clean, strlen(clean))) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl)) return 0;
    if (!posix_ensure_real_dir(dl)) return 0;
    int n2 = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (n2 <= 0 || (size_t)n2 >= sizeof(dir)) return 0;
    if (!posix_ensure_real_dir(dir)) return 0;
    int nw = snprintf(full, full_cap, "%s/%s", dir, clean);
    return (nw > 0 && (size_t)nw < full_cap);
}

static int resolve_existing_posix_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || !full || full_cap < 64u) return 0;
    if (!is_valid_download_name((const char *)name, name_len)) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl) || !posix_is_real_dir(dl)) return 0;
    int nd = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (nd <= 0 || (size_t)nd >= sizeof(dir) || !posix_is_real_dir(dir)) return 0;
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

// Updates pass_hash= in config.ini atomically (0600 temp file + rename), preserving other keys. len == 0 removes it.
int32_t bd_win_save_password_hash(const uint8_t *hash, size_t len) {
    if (len > 240u) return -1;
    if (len > 0) {
        if (!hash) return -1;
        for (size_t i = 0; i < len; i++) {
            uint8_t c = hash[i];
            if (c < 0x20 || c == 0x7F) return -1;
        }
    }
    char path[512];
    if (!bd_posix_config_path("config.ini", path)) return -2;
    errno = 0;
    FILE *in = bd_open_regular_nofollow(path, O_RDONLY, 0, "r");
    if (!in) {
        if (errno != ENOENT) return -2;
        if (len == 0) return 0;
    }
    char tmp[544];
    int nw = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (nw <= 0 || (size_t)nw >= sizeof(tmp)) {
        if (in) fclose(in);
        return -2;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        if (in) fclose(in);
        return -2;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(tmp);
        if (in) fclose(in);
        return -2;
    }
    FILE *out = fdopen(fd, "w");
    if (!out) {
        close(fd);
        unlink(tmp);
        if (in) fclose(in);
        return -2;
    }
    int ok = 1;
    int need_nl = 0;
    if (in) {
        char line[1024];
        int at_bol = 1;
        int skip = 0;
        while (fgets(line, sizeof(line), in)) {
            size_t ll = strlen(line);
            int has_nl = (ll > 0 && line[ll - 1] == '\n');
            if (at_bol) skip = (strncmp(line, "pass_hash=", 10) == 0);
            if (!skip) {
                if (fwrite(line, 1, ll, out) != ll) { ok = 0; break; }
                need_nl = !has_nl;
            }
            at_bol = has_nl;
        }
        if (ferror(in)) ok = 0;
        posix_wipe(line, sizeof(line));
        fclose(in);
    }
    if (ok && len > 0) {
        if (need_nl && fputc('\n', out) == EOF) ok = 0;
        if (ok && fprintf(out, "pass_hash=%.*s\n", (int)len, (const char *)hash) < 0) ok = 0;
    }
    if (ok && fflush(out) != 0) ok = 0;
    if (fclose(out) != 0) ok = 0;
    if (!ok) {
        unlink(tmp);
        return -3;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -4;
    }
    return 0;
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
        if (name && name_len > 0 && g_wr_f) {
            char check[600];
            if (!sanitize_posix_download(name, name_len, check, sizeof(check)) || strcmp(check, g_wr_path) != 0) {
                return -6; // Guard active HTTP/WS .part from being aborted by another transfer.
            }
        }
        posix_wr_abort();
        return 0;
    }
    if (offset == (UINT64_MAX - 1ull)) {
        if (!g_wr_f || g_wr_tmp[0] == '\0' || g_wr_path[0] == '\0') return -5;
        if (name && name_len > 0) {
            char check[600];
            if (!sanitize_posix_download(name, name_len, check, sizeof(check)) || strcmp(check, g_wr_path) != 0) {
                return -6;
            }
        }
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
        int ln = -1;
        int ln_err = EEXIST;
        for (int tries = 0; tries < 8; tries++) {
            char final_path[640];
            posix_pick_unique_path(g_wr_path, final_path, sizeof(final_path));
            errno = 0;
            ln = link(g_wr_tmp, final_path);
            ln_err = errno;
            if (ln == 0 || ln_err != EEXIST) break;
        }
        unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
        g_wr_path[0] = '\0';
        g_wr_pos = 0;
        if (ln != 0) return posix_is_disk_full(ln_err) ? -57 : -5;
        return 0;
    }
    const uint64_t max_file = 4ull * 1024ull * 1024ull * 1024ull;
    if (!name || name_len == 0 || offset > max_file || (uint64_t)data_len > max_file - offset || data_len > (size_t)INT32_MAX) return -1;
    char full[600];
    if (!sanitize_posix_download(name, name_len, full, sizeof(full))) return -1;

    if (!g_wr_f || offset == 0 || strcmp(full, g_wr_path) != 0) {
        if (g_wr_f && strcmp(full, g_wr_path) != 0) {
            return -6; // Another WS/HTTP upload owns the active .part handle; never clobber it.
        }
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
    char full[600];
    if (!resolve_existing_posix_download(name, name_len, full, sizeof(full))) return -1;
    struct stat st;
    if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

// Lists regular non-.part files in ~/Downloads/BloodDesk as "name|size\n" lines.
// Returns the byte count of the full list; when it is larger than `cap`, call again with a buffer of that size.
int32_t bd_win_file_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 2u) return 0;
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char dl[384], dir[448];
    int n1 = snprintf(dl, sizeof(dl), "%s/Downloads", home);
    if (n1 <= 0 || (size_t)n1 >= sizeof(dl) || !posix_is_real_dir(dl)) return 0;
    int nd = snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    if (nd <= 0 || (size_t)nd >= sizeof(dir) || !posix_is_real_dir(dir)) return 0;
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    size_t pos = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || !is_valid_download_name(nm, strlen(nm))) continue;
        char full[720];
        snprintf(full, sizeof(full), "%s/%s", dir, nm);
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        char line[1100];
        int wrote = snprintf(line, sizeof(line), "%s|%llu\n", nm, (unsigned long long)st.st_size);
        if (wrote <= 0 || (size_t)wrote >= sizeof(line)) continue;
        if (pos + (size_t)wrote > (size_t)INT32_MAX) break;
        // Keep counting past `cap` so the caller learns the size it needs.
        if (pos + (size_t)wrote <= cap) memcpy(dst + pos, line, (size_t)wrote);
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
int32_t bd_win_list_windows(uint8_t *dst, size_t cap) { (void)dst; (void)cap; return -1; }
int32_t bd_win_set_window(const uint8_t *q, size_t q_len) { (void)q; (void)q_len; return -1; }
#if !defined(__linux__)
int32_t bd_audio_start(void) { return -1; }
int32_t bd_audio_read_adpcm(uint8_t *out, size_t out_cap) { (void)out; (void)out_cap; return 0; }
void bd_audio_stop(void) {}
#endif

#if defined(__linux__)
#include <dlfcn.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/uinput.h>
#include <signal.h>
#include <poll.h>
#include <time.h>

// Linux loopback system audio capture via PipeWire (pw-record) or PulseAudio/pipewire-pulse (parec).
// Streams 24 kHz mono signed 16-bit PCM and packs the exact IMA-ADPCM frame format as audio_win32.c.
static int   g_aud_fd = -1;
static pid_t g_aud_pid = -1;
static int   g_aud_pred = 0;
static int   g_aud_idx = 0;
static int16_t g_aud_left = 0;
static int   g_aud_left_n = 0;
static uint8_t g_aud_odd_byte = 0;
static int   g_aud_odd_n = 0;

static const int BD_IMA_STEP[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,
    130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,
    1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,
    5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,
    27086,29794,32767
};
static const int BD_IMA_IDX_TBL[16] = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };

static uint8_t bd_ima_encode_sample(int16_t sample) {
    int diff = (int)sample - g_aud_pred;
    int sign = 0;
    if (diff < 0) { sign = 8; diff = -diff; }
    int step = BD_IMA_STEP[g_aud_idx];
    int code = 0;
    int vpdiff = step >> 3;
    if (diff >= step) { code |= 4; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 2; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 1; vpdiff += step; }
    g_aud_pred += sign ? -vpdiff : vpdiff;
    if (g_aud_pred > 32767) g_aud_pred = 32767;
    if (g_aud_pred < -32768) g_aud_pred = -32768;
    code |= sign;
    g_aud_idx += BD_IMA_IDX_TBL[code];
    if (g_aud_idx < 0) g_aud_idx = 0;
    if (g_aud_idx > 88) g_aud_idx = 88;
    return (uint8_t)(code & 0x0F);
}

static int bd_in_path(const char *cmd) {
    const char *path = getenv("PATH");
    if (!path || !cmd) return 0;
    const char *p = path;
    while (*p) {
        const char *col = strchr(p, ':');
        size_t len = col ? (size_t)(col - p) : strlen(p);
        if (len > 0 && len + 1 + strlen(cmd) < 512) {
            char full[512];
            memcpy(full, p, len);
            full[len] = '/';
            strcpy(full + len + 1, cmd);
            if (access(full, X_OK) == 0) return 1;
        }
        if (!col) break;
        p = col + 1;
    }
    return 0;
}

void bd_audio_stop(void) {
    if (g_aud_fd >= 0) { close(g_aud_fd); g_aud_fd = -1; }
    if (g_aud_pid > 0) {
        kill(g_aud_pid, SIGTERM);
        int status = 0;
        int reaped = 0;
        for (int i = 0; i < 10; i++) {
            pid_t r = waitpid(g_aud_pid, &status, WNOHANG);
            if (r == g_aud_pid || (r < 0 && errno != EINTR)) { reaped = 1; break; }
            struct timespec ts = { 0, 5000000 };
            nanosleep(&ts, NULL);
        }
        if (!reaped) {
            kill(g_aud_pid, SIGKILL);
            while (waitpid(g_aud_pid, &status, 0) < 0 && errno == EINTR) {}
        }
        g_aud_pid = -1;
    }
    g_aud_pred = 0;
    g_aud_idx = 0;
    g_aud_left_n = 0;
    g_aud_odd_n = 0;
}

static int bd_audio_spawn(char *const argv[]) {
    int pfd[2];
#if defined(__linux__)
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
#else
    if (pipe(pfd) != 0) return -1;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
#endif
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    g_aud_fd = pfd[0];
    g_aud_pid = pid;
    // Detect immediate daemon failure (e.g. pw-record installed without running PipeWire).
    struct pollfd pf = { g_aud_fd, POLLIN | POLLHUP | POLLERR, 0 };
    if (poll(&pf, 1, 60) > 0 && (pf.revents & (POLLHUP | POLLERR)) && !(pf.revents & POLLIN)) {
        bd_audio_stop();
        return -1;
    }
    int st = 0;
    pid_t r;
    do { r = waitpid(g_aud_pid, &st, WNOHANG); } while (r < 0 && errno == EINTR);
    if (r == g_aud_pid || r < 0) {
        close(g_aud_fd);
        g_aud_fd = -1;
        g_aud_pid = -1;
        return -1;
    }
    return 0;
}

int32_t bd_audio_start(void) {
    if (g_aud_fd >= 0) return 0;
    g_aud_pred = 0;
    g_aud_idx = 0;
    g_aud_left_n = 0;
    g_aud_odd_n = 0;
    if (bd_in_path("pw-record")) {
        char *argv[] = {
            "pw-record", "-P", "stream.capture.sink=true",
            "--raw", "--format", "s16", "--rate", "24000", "--channels", "1", "-", NULL
        };
        if (bd_audio_spawn(argv) == 0) return 0;
    }
    if (bd_in_path("parec")) {
        char *argv[] = {
            "parec", "-d", "@DEFAULT_MONITOR@",
            "--raw", "--format=s16le", "--rate=24000", "--channels=1", NULL
        };
        if (bd_audio_spawn(argv) == 0) return 0;
    }
    return -1;
}

int32_t bd_audio_read_adpcm(uint8_t *out, size_t out_cap) {
    if (g_aud_fd < 0 || !out || out_cap < 32u) return -1;
    int16_t pcm24[1024];
    size_t pcm_n = 0;
    if (g_aud_left_n) { pcm24[pcm_n++] = g_aud_left; g_aud_left_n = 0; }
    uint8_t raw[1921];
    size_t off = 0;
    if (g_aud_odd_n) { raw[0] = g_aud_odd_byte; off = 1; g_aud_odd_n = 0; }
    size_t want = (960u - pcm_n) * 2u;
    if (want > sizeof(raw) - off) want = sizeof(raw) - off;
    ssize_t n = read(g_aud_fd, raw + off, want);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (off) { g_aud_odd_byte = raw[0]; g_aud_odd_n = 1; }
            return 0;
        }
        bd_audio_stop();
        return -1;
    }
    if (n == 0) {
        bd_audio_stop();
        return -1;
    }
    size_t total_b = off + (size_t)n;
    if (total_b & 1u) { g_aud_odd_byte = raw[--total_b]; g_aud_odd_n = 1; }
    size_t ns = total_b / 2u;
    int non_silent = 0;
    for (size_t i = 0; i < ns && pcm_n < 1024u; i++) {
        int16_t s = (int16_t)((uint16_t)raw[i * 2u] | ((uint16_t)raw[i * 2u + 1u] << 8));
        if (s > 40 || s < -40) non_silent = 1;
        pcm24[pcm_n++] = s;
    }
    if (pcm_n & 1u) { g_aud_left = pcm24[--pcm_n]; g_aud_left_n = 1; }
    if (pcm_n < 4u || !non_silent) return 0;
    size_t nib_bytes = (pcm_n + 1u) / 2u;
    if (4u + nib_bytes > out_cap) {
        pcm_n = (out_cap - 4u) * 2u;
        nib_bytes = (pcm_n + 1u) / 2u;
    }
    out[0] = 24u;
    out[1] = (uint8_t)(g_aud_pred & 0xFF);
    out[2] = (uint8_t)((g_aud_pred >> 8) & 0xFF);
    out[3] = (uint8_t)(g_aud_idx & 0xFF);
    for (size_t i = 0; i < nib_bytes; i++) {
        uint8_t lo = bd_ima_encode_sample(pcm24[i * 2u]);
        uint8_t hi = (i * 2u + 1u < pcm_n) ? bd_ima_encode_sample(pcm24[i * 2u + 1u]) : 0u;
        out[4u + i] = (uint8_t)(lo | (hi << 4));
    }
    return (int32_t)(4u + nib_bytes);
}
extern int32_t bd_linux_gui_run(int32_t auto_wan);
extern int32_t bd_portal_start(void);
extern int32_t bd_portal_is_active(void);
extern int32_t bd_portal_screen_size(uint32_t *out_w, uint32_t *out_h);
extern int32_t bd_portal_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h);
extern int32_t bd_portal_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h);
extern int32_t bd_portal_mouse_button(uint8_t button, uint8_t down);
extern int32_t bd_portal_mouse_wheel_xy(int16_t delta_x, int16_t delta_y);
extern int32_t bd_portal_key_event(uint16_t evdev_code, uint8_t down);

typedef void Display;
typedef void Visual;
typedef unsigned long Window;
typedef unsigned long Drawable;
typedef unsigned long Atom;
typedef unsigned long ShmSeg;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    Display *display;
    Window window;
    int subtype;
    Window owner;
    Atom selection;
    unsigned long timestamp;
    unsigned long selection_timestamp;
} BdXFixesSelectionNotifyEvent;

typedef union {
    int type;
    BdXFixesSelectionNotifyEvent xfixes;
    long pad[24];
} BdXEvent;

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
typedef int (*fn_XGetGeometry)(Display *, Drawable, Window *, int *, int *, unsigned int *, unsigned int *, unsigned int *, unsigned int *);
typedef int (*BdXErrorHandler)(Display *, void *);
typedef BdXErrorHandler (*fn_XSetErrorHandler)(BdXErrorHandler);
typedef BdXImage *(*fn_XGetImage)(Display *, Drawable, int, int, unsigned int, unsigned int, unsigned long, int);
typedef int (*fn_XWarpPointer)(Display *, Window, Window, int, int, unsigned int, unsigned int, int, int);
typedef int (*fn_XFlush)(Display *);
typedef int (*fn_XSync)(Display *, int);
typedef int (*fn_XFree)(void *);
typedef int (*fn_XDisplayKeycodes)(Display *, int *, int *);
typedef unsigned long *(*fn_XGetKeyboardMapping)(Display *, unsigned char, int, int *);
typedef int (*fn_XChangeKeyboardMapping)(Display *, int, int, unsigned long *, int);
typedef Atom (*fn_XInternAtom)(Display *, const char *, int);
typedef int (*fn_XCheckTypedEvent)(Display *, int, void *);
typedef unsigned long (*fn_XkbKeycodeToKeysym)(Display *, unsigned char, int, int);
typedef int (*fn_XQueryPointer)(Display *, Window, Window *, Window *, int *, int *, int *, int *, unsigned int *);
typedef int (*fn_XTestFakeButtonEvent)(Display *, unsigned int, int, unsigned long);
typedef int (*fn_XTestFakeKeyEvent)(Display *, unsigned int, int, unsigned long);
typedef unsigned int (*fn_XKeysymToKeycode)(Display *, unsigned long);

typedef int (*fn_XFixesQueryExtension)(Display *, int *, int *);
typedef void (*fn_XFixesSelectSelectionInput)(Display *, Window, Atom, unsigned long);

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
static fn_XGetGeometry g_get_geom = NULL;
static fn_XSetErrorHandler g_set_err = NULL;
static fn_XGetImage g_get_img = NULL;
static fn_XWarpPointer g_warp = NULL;
static fn_XFlush g_flush = NULL;
static fn_XSync g_xsync = NULL;
static fn_XFree g_xfree = NULL;
static fn_XDisplayKeycodes g_disp_kcs = NULL;
static fn_XGetKeyboardMapping g_get_kmap = NULL;
static fn_XChangeKeyboardMapping g_chg_kmap = NULL;
static fn_XInternAtom g_intern_atom = NULL;
static fn_XCheckTypedEvent g_check_typed = NULL;
static fn_XQueryPointer g_query_ptr = NULL;
static fn_XkbKeycodeToKeysym g_kc2ks = NULL;
static fn_XKeysymToKeycode g_ks2kc = NULL;
static fn_XTestFakeButtonEvent g_btn = NULL;
static fn_XTestFakeKeyEvent g_key = NULL;
static volatile sig_atomic_t g_x11_err_flag = 0;

// XFixes clipboard change tracking state
static int g_xfixes_avail = 0;
static int g_xfixes_ev_base = 0;
static Atom g_xfixes_clip_atom = 0;
static uint32_t g_clip_seq = 1u;
static int g_clip_self_ignore = 0;

// X11 Unicode scratch-keycode + UTF-16 surrogate pair state
static uint16_t g_x11_high_surr[2] = { 0u, 0u };
// Applications read the key map after the key event arrives, so a key code that was just used must keep its
// symbol for a while. With one key code, fast text with accents arrives as repeated letters.
#define BD_UNI_KEYS 16
static int g_uni_n = -1; // -1 = unused key codes not searched yet
static int g_uni_kc[BD_UNI_KEYS];
static unsigned long g_uni_ks[BD_UNI_KEYS];
static uint32_t g_uni_used[BD_UNI_KEYS];
static uint32_t g_uni_tick = 0u;

// Wheel 120-unit accumulators (shared X11 + uinput)
static int32_t g_wheel_acc_x = 0;
static int32_t g_wheel_acc_y = 0;

// Match-resolution original mode (restored on disconnect / 0x0)
static uint32_t g_match_orig_w = 0u;
static uint32_t g_match_orig_h = 0u;

static int bd_x11_err_handler(Display *dpy, void *ev) {
    (void)dpy; (void)ev;
    g_x11_err_flag = 1;
    return 0;
}

static int x11_root_size(int *out_w, int *out_h) {
    if (g_get_geom && g_dpy && g_root) {
        Window rret = 0;
        int xr = 0, yr = 0;
        unsigned int wr = 0u, hr = 0u, bw = 0u, dep = 0u;
        g_x11_err_flag = 0;
        int ok = g_get_geom(g_dpy, g_root, &rret, &xr, &yr, &wr, &hr, &bw, &dep);
        if (ok && !g_x11_err_flag && wr > 0u && hr > 0u) {
            if (out_w) *out_w = (int)wr;
            if (out_h) *out_h = (int)hr;
            return 1;
        }
    }
    int w = g_dw(g_dpy, g_scr);
    int h = g_dh(g_dpy, g_scr);
    if (w > 0 && h > 0) {
        if (out_w) *out_w = w;
        if (out_h) *out_h = h;
        return 1;
    }
    return 0;
}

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
    if (!g_shm_img || g_shm_img->bits_per_pixel != 32 ||
        g_shm_img->bytes_per_line <= 0 ||
        (size_t)g_shm_img->bytes_per_line < (size_t)w * 4u ||
        (size_t)h > SIZE_MAX / (size_t)g_shm_img->bytes_per_line) {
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
    g_x11_err_flag = 0;
    if (!g_shm_attach(g_dpy, &g_shm_info) || g_x11_err_flag) {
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
    g_get_geom = (fn_XGetGeometry)dlsym(libx11, "XGetGeometry");
    g_set_err = (fn_XSetErrorHandler)dlsym(libx11, "XSetErrorHandler");
    g_get_img = (fn_XGetImage)dlsym(libx11, "XGetImage");
    g_warp = (fn_XWarpPointer)dlsym(libx11, "XWarpPointer");
    g_flush = (fn_XFlush)dlsym(libx11, "XFlush");
    g_xsync = (fn_XSync)dlsym(libx11, "XSync");
    g_xfree = (fn_XFree)dlsym(libx11, "XFree");
    g_disp_kcs = (fn_XDisplayKeycodes)dlsym(libx11, "XDisplayKeycodes");
    g_get_kmap = (fn_XGetKeyboardMapping)dlsym(libx11, "XGetKeyboardMapping");
    g_chg_kmap = (fn_XChangeKeyboardMapping)dlsym(libx11, "XChangeKeyboardMapping");
    g_intern_atom = (fn_XInternAtom)dlsym(libx11, "XInternAtom");
    g_check_typed = (fn_XCheckTypedEvent)dlsym(libx11, "XCheckTypedEvent");
    g_query_ptr = (fn_XQueryPointer)dlsym(libx11, "XQueryPointer");
    g_kc2ks = (fn_XkbKeycodeToKeysym)dlsym(libx11, "XkbKeycodeToKeysym");
    g_ks2kc = (fn_XKeysymToKeycode)dlsym(libx11, "XKeysymToKeycode");
    if (!open_dpy || !def_scr || !root_win || !g_dw || !g_dh || !g_get_img) return 0;
    g_dpy = open_dpy(NULL);
    if (!g_dpy) return 0;
    if (g_set_err) g_set_err(bd_x11_err_handler);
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

    void *libxfixes = dlopen("libXfixes.so.3", RTLD_LAZY);
    if (libxfixes && g_intern_atom && g_check_typed && g_flush) {
        fn_XFixesQueryExtension qfix = (fn_XFixesQueryExtension)dlsym(libxfixes, "XFixesQueryExtension");
        fn_XFixesSelectSelectionInput sel_in = (fn_XFixesSelectSelectionInput)dlsym(libxfixes, "XFixesSelectSelectionInput");
        int ev_base = 0, err_base = 0;
        if (qfix && sel_in && qfix(g_dpy, &ev_base, &err_base)) {
            Atom clip_atom = g_intern_atom(g_dpy, "CLIPBOARD", 0);
            if (clip_atom != 0) {
                g_x11_err_flag = 0;
                sel_in(g_dpy, g_root, clip_atom, 1UL /* XFixesSetSelectionOwnerNotifyMask */);
                g_flush(g_dpy);
                if (!g_x11_err_flag) {
                    g_xfixes_ev_base = ev_base;
                    g_xfixes_clip_atom = clip_atom;
                    g_xfixes_avail = 1;
                }
            }
        }
    }
    return 1;
}

// ---- Linux Wayland (grim wlroots screencopy, XDG Portal + PipeWire fallback) + uinput virtual input device ----
static int g_uinput_fd = -1;
static int g_uinput_tried = 0;
static int g_grim_failed = 0;
static int g_portal_tried = 0;

static int is_wayland_session(void) {
    const char *wd = getenv("WAYLAND_DISPLAY");
    const char *st = getenv("XDG_SESSION_TYPE");
    return (wd && wd[0]) || (st && strcmp(st, "wayland") == 0);
}

static int try_start_wayland_portal(void) {
    if (bd_portal_is_active()) return 1;
    if (g_portal_tried) return 0;
    g_portal_tried = 1;
    fprintf(stderr, "[blooddesk] grim unsupported on this Wayland compositor; starting XDG ScreenCast/RemoteDesktop Portal + PipeWire...\n");
    return bd_portal_start() == 0;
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
    ioctl(fd, UI_SET_RELBIT, REL_HWHEEL);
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
        case 0x13: return KEY_PAUSE;
        case 0x14: return KEY_CAPSLOCK;
        case 0x1B: return KEY_ESC; case 0x20: return KEY_SPACE;
        case 0x21: return KEY_PAGEUP; case 0x22: return KEY_PAGEDOWN;
        case 0x23: return KEY_END; case 0x24: return KEY_HOME;
        case 0x25: return KEY_LEFT; case 0x26: return KEY_UP; case 0x27: return KEY_RIGHT; case 0x28: return KEY_DOWN;
        case 0x2C: return KEY_SYSRQ;
        case 0x2D: return KEY_INSERT; case 0x2E: return KEY_DELETE;
        case 0x5B: return KEY_LEFTMETA; case 0x5C: return KEY_RIGHTMETA; case 0x5D: return KEY_COMPOSE;
        case 0x60: return KEY_KP0; case 0x61: return KEY_KP1; case 0x62: return KEY_KP2;
        case 0x63: return KEY_KP3; case 0x64: return KEY_KP4; case 0x65: return KEY_KP5;
        case 0x66: return KEY_KP6; case 0x67: return KEY_KP7; case 0x68: return KEY_KP8;
        case 0x69: return KEY_KP9; case 0x6A: return KEY_KPASTERISK; case 0x6B: return KEY_KPPLUS;
        case 0x6C: return KEY_KPENTER; case 0x6D: return KEY_KPMINUS; case 0x6E: return KEY_KPDOT;
        case 0x6F: return KEY_KPSLASH;
        case 0x7A: return KEY_F11; case 0x7B: return KEY_F12;
        case 0x7C: return KEY_F13; case 0x7D: return KEY_F14; case 0x7E: return KEY_F15;
        case 0x7F: return KEY_F16; case 0x80: return KEY_F17; case 0x81: return KEY_F18;
        case 0x82: return KEY_F19; case 0x83: return KEY_F20; case 0x84: return KEY_F21;
        case 0x85: return KEY_F22; case 0x86: return KEY_F23; case 0x87: return KEY_F24;
        case 0x90: return KEY_NUMLOCK; case 0x91: return KEY_SCROLLLOCK;
        case 0x0C: return KEY_KP5;
        case 0xA6: return KEY_BACK; case 0xA7: return KEY_FORWARD; case 0xA8: return KEY_REFRESH; case 0xAC: return KEY_HOMEPAGE;
        case 0xAD: return KEY_MUTE; case 0xAE: return KEY_VOLUMEDOWN; case 0xAF: return KEY_VOLUMEUP;
        case 0xB0: return KEY_NEXTSONG; case 0xB1: return KEY_PREVIOUSSONG;
        case 0xB2: return KEY_STOPCD; case 0xB3: return KEY_PLAYPAUSE;
        case 0xBA: return KEY_SEMICOLON; case 0xBB: return KEY_EQUAL;
        case 0xBC: return KEY_COMMA; case 0xBD: return KEY_MINUS;
        case 0xBE: return KEY_DOT; case 0xBF: return KEY_SLASH;
        case 0xC0: return KEY_GRAVE; case 0xDB: return KEY_LEFTBRACE;
        case 0xDC: return KEY_BACKSLASH; case 0xDD: return KEY_RIGHTBRACE;
        case 0xDE: return KEY_APOSTROPHE; case 0xE2: return KEY_102ND;
        default: return 0;
    }
}

static uint32_t g_grim_w = 0u;
static uint32_t g_grim_h = 0u;
static uint64_t g_grim_ts_ms = 0u;

static uint64_t grim_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static FILE *spawn_grim_ppm(pid_t *out_pid) {
    int p[2];
#if defined(__linux__)
    if (pipe2(p, O_CLOEXEC) != 0) return NULL;
#else
    if (pipe(p) != 0) return NULL;
    (void)fcntl(p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);
#endif
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return NULL;
    }
    if (pid == 0) {
        dup2(p[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(p[0]);
        close(p[1]);
        char *const argv[] = { (char *)"grim", (char *)"-t", (char *)"ppm", (char *)"-", NULL };
        execvp("grim", argv);
        _exit(127);
    }
    close(p[1]);
    FILE *fp = fdopen(p[0], "r");
    if (!fp) {
        close(p[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return NULL;
    }
    *out_pid = pid;
    return fp;
}

static int close_grim_ppm(FILE *fp, pid_t pid, int allow_sigpipe) {
    fclose(fp);
    int st = 0;
    pid_t wr;
    while ((wr = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    if (wr != pid) return -1;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    if (allow_sigpipe && WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE) return 0;
    return -1;
}

static int capture_wayland_grim_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    pid_t pid = -1;
    FILE *p = spawn_grim_ppm(&pid);
    if (!p) return -1;
    char hdr[64] = {0};
    int w = 0, h = 0, maxv = 0;
    if (fscanf(p, "%63s %d %d %d", hdr, &w, &h, &maxv) != 4 || strcmp(hdr, "P6") != 0 ||
        maxv != 255 || w <= 0 || h <= 0 || w > 16384 || h > 16384) {
        (void)close_grim_ppm(p, pid, 1);
        return -1;
    }
    fgetc(p);
    size_t pixels = (size_t)w * (size_t)h;
    if ((size_t)w > SIZE_MAX / (size_t)h || pixels > SIZE_MAX / 4u || pixels * 4u > (size_t)INT32_MAX) {
        (void)close_grim_ppm(p, pid, 1);
        return -1;
    }
    g_grim_w = (uint32_t)w;
    g_grim_h = (uint32_t)h;
    g_grim_ts_ms = grim_now_ms();
    size_t need = pixels * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need) { (void)close_grim_ppm(p, pid, 1); return -2; }
    size_t rgb_len = pixels * 3u;
    uint8_t *rgb = (uint8_t *)malloc(rgb_len);
    if (!rgb) { (void)close_grim_ppm(p, pid, 1); return -3; }
    size_t got = fread(rgb, 1, rgb_len, p);
    (void)close_grim_ppm(p, pid, 0);
    if (got != rgb_len) { free(rgb); return -4; }
    for (size_t i = 0, o = 0; i < rgb_len; i += 3, o += 4) {
        dst[o] = rgb[i]; dst[o + 1] = rgb[i + 1]; dst[o + 2] = rgb[i + 2]; dst[o + 3] = 255u;
    }
    free(rgb);
    return (int)need;
}

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    if (is_wayland_session()) {
        if (bd_portal_is_active() && bd_portal_screen_size(out_w, out_h) == 0) return 0;
        if (!g_grim_failed) {
            uint64_t now = grim_now_ms();
            if (g_grim_w > 0u && g_grim_h > 0u && now >= g_grim_ts_ms && (now - g_grim_ts_ms) < 2000u) {
                if (out_w) *out_w = g_grim_w;
                if (out_h) *out_h = g_grim_h;
                return 0;
            }
            pid_t pid = -1;
            FILE *p = spawn_grim_ppm(&pid);
            if (p) {
                char hdr[32] = {0}; int w = 0, h = 0, mv = 0;
                int ok = (fscanf(p, "%31s %d %d %d", hdr, &w, &h, &mv) == 4 && strcmp(hdr, "P6") == 0 &&
                          mv == 255 && w > 0 && h > 0 && w <= 16384 && h <= 16384);
                int rc = close_grim_ppm(p, pid, ok);
                if (ok && rc == 0) {
                    g_grim_w = (uint32_t)w;
                    g_grim_h = (uint32_t)h;
                    g_grim_ts_ms = grim_now_ms();
                    if (out_w) *out_w = (uint32_t)w;
                    if (out_h) *out_h = (uint32_t)h;
                    return 0;
                }
            }
            g_grim_failed = 1;
        }
        if (try_start_wayland_portal() && bd_portal_screen_size(out_w, out_h) == 0) return 0;
    }
    if (ensure_x11()) {
        int w = 0, h = 0;
        if (x11_root_size(&w, &h)) {
            if (out_w) *out_w = (uint32_t)w;
            if (out_h) *out_h = (uint32_t)h;
            return 0;
        }
    }
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    return -1;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    if (is_wayland_session()) {
        if (bd_portal_is_active()) {
            return bd_portal_capture_rgba(dst, dst_cap, out_w, out_h);
        }
        if (!g_grim_failed) {
            int rc = capture_wayland_grim_rgba(dst, dst_cap, out_w, out_h);
            if (rc >= 0 || rc == -2) return rc;
            g_grim_failed = 1;
        }
        if (try_start_wayland_portal()) {
            return bd_portal_capture_rgba(dst, dst_cap, out_w, out_h);
        }
        if (!ensure_x11()) return -1;
    }
    if (!ensure_x11()) return -1;
    int w = 0, h = 0;
    if (!x11_root_size(&w, &h) || w <= 0 || h <= 0) return -2;
    if ((size_t)w > (size_t)INT32_MAX / 4u || (size_t)h > (size_t)INT32_MAX / ((size_t)w * 4u)) return -2;
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need) return -2;

    if (ensure_shm_image(w, h)) {
        g_x11_err_flag = 0;
        int ok = g_shm_get(g_dpy, g_root, g_shm_img, 0, 0, ~0UL);
        if (ok && !g_x11_err_flag) {
            for (int y = 0; y < h; y++) {
                const uint8_t *srow = (const uint8_t *)g_shm_img->data + (size_t)y * (size_t)g_shm_img->bytes_per_line;
                swizzle_bgrx_to_rgba_row(srow, dst + (size_t)y * (size_t)w * 4u, w);
            }
            return (int32_t)need;
        }
        if (g_x11_err_flag) {
            shm_teardown();
            return -3;
        }
    }

    g_x11_err_flag = 0;
    BdXImage *img = g_get_img(g_dpy, g_root, 0, 0, (unsigned int)w, (unsigned int)h, ~0UL, 2 /* ZPixmap */);
    if (!img || !img->data || g_x11_err_flag ||
        img->bits_per_pixel != 32 ||
        img->bytes_per_line <= 0 ||
        (size_t)img->bytes_per_line < (size_t)w * 4u ||
        (size_t)h > SIZE_MAX / (size_t)img->bytes_per_line) {
        if (img && img->f.destroy_image) img->f.destroy_image(img);
        return -3;
    }
    for (int y = 0; y < h; y++) {
        const uint8_t *srow = (const uint8_t *)img->data + (size_t)y * (size_t)img->bytes_per_line;
        swizzle_bgrx_to_rgba_row(srow, dst + (size_t)y * (size_t)w * 4u, w);
    }
    if (img->f.destroy_image) img->f.destroy_image(img);
    return (int32_t)need;
}

int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    if (is_wayland_session() && bd_portal_is_active() && bd_portal_mouse_move(x, y, w, h) == 0) {
        return 0;
    }
    if (is_wayland_session() && ensure_uinput() && w > 0 && h > 0) {
        int32_t ax = (int32_t)(((uint64_t)x * 65535u) / (uint64_t)(w > 1 ? w - 1 : 1));
        int32_t ay = (int32_t)(((uint64_t)y * 65535u) / (uint64_t)(h > 1 ? h - 1 : 1));
        uinput_emit(EV_ABS, ABS_X, ax);
        uinput_emit(EV_ABS, ABS_Y, ay);
        return 0;
    }
    if (!ensure_x11() || !g_warp || !g_flush) return -1;
    int tx = (int)x, ty = (int)y;
    int sw = 0, sh = 0;
    if (!x11_root_size(&sw, &sh)) { sw = 0; sh = 0; }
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
    if (is_wayland_session() && bd_portal_is_active() && bd_portal_mouse_button(button, down) == 0) {
        return 0;
    }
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

static int32_t wheel_take_steps(int32_t *acc, int16_t delta) {
    if (delta == 0) return 0;
    if ((delta > 0 && *acc < 0) || (delta < 0 && *acc > 0)) *acc = 0;
    *acc += (int32_t)delta;
    int32_t steps = 0;
    while (*acc >= 120 && steps < 20) { steps++; *acc -= 120; }
    while (*acc <= -120 && steps > -20) { steps--; *acc += 120; }
    if (*acc >= 120 || *acc <= -120) *acc = 0;
    return steps;
}

int32_t bd_win_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) {
    if (is_wayland_session() && bd_portal_is_active() && bd_portal_mouse_wheel_xy(delta_x, delta_y) == 0) {
        return 0;
    }
    int32_t sy = wheel_take_steps(&g_wheel_acc_y, delta_y);
    int32_t sx = wheel_take_steps(&g_wheel_acc_x, delta_x);
    if (sy == 0 && sx == 0) return 0;
    if (is_wayland_session() && ensure_uinput()) {
        int32_t ny = sy > 0 ? sy : -sy;
        for (int32_t i = 0; i < ny; i++) uinput_emit(EV_REL, REL_WHEEL, sy > 0 ? 1 : -1);
        int32_t nx = sx > 0 ? sx : -sx;
        for (int32_t i = 0; i < nx; i++) uinput_emit(EV_REL, REL_HWHEEL, sx > 0 ? 1 : -1);
        return 0;
    }
    if (!ensure_x11() || !g_btn || !g_flush) return -1;
    if (sy != 0) {
        unsigned int xbtn = sy > 0 ? 4u : 5u;
        int32_t ny = sy > 0 ? sy : -sy;
        for (int32_t i = 0; i < ny; i++) {
            g_btn(g_dpy, xbtn, 1, 0);
            g_btn(g_dpy, xbtn, 0, 0);
        }
    }
    if (sx != 0) {
        unsigned int xbtn = sx > 0 ? 7u : 6u;
        int32_t nx = sx > 0 ? sx : -sx;
        for (int32_t i = 0; i < nx; i++) {
            g_btn(g_dpy, xbtn, 1, 0);
            g_btn(g_dpy, xbtn, 0, 0);
        }
    }
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    return bd_win_mouse_wheel_xy(0, delta_y);
}

static unsigned long vk_to_keysym(uint16_t vk) {
    if (vk >= 'A' && vk <= 'Z') return (unsigned long)(vk + 32);
    if (vk >= '0' && vk <= '9') return (unsigned long)vk;
    if (vk >= 0x60 && vk <= 0x69) return (unsigned long)(0xFFB0 + (vk - 0x60)); // KP_0..KP_9
    if (vk >= 0x70 && vk <= 0x87) return (unsigned long)(0xFFBE + (vk - 0x70)); // F1..F24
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
        case 0x13: return 0xFF13; // Pause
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
        case 0x2C: return 0xFF61; // Print
        case 0x2D: return 0xFF63; // Insert
        case 0x2E: return 0xFFFF; // Delete
        case 0x5B: return 0xFFEB; // Super_L
        case 0x5C: return 0xFFEC; // Super_R
        case 0x5D: return 0xFF67; // Menu
        case 0x6A: return 0xFFAA; // KP_Multiply
        case 0x6B: return 0xFFAB; // KP_Add
        case 0x6C: return 0xFF8D; // KP_Enter
        case 0x6D: return 0xFFAD; // KP_Subtract
        case 0x6E: return 0xFFAE; // KP_Decimal
        case 0x6F: return 0xFFAF; // KP_Divide
        case 0x90: return 0xFF7F; // Num_Lock
        case 0x91: return 0xFF14; // Scroll_Lock
        case 0x0C: return 0xFF9D; // KP_Begin
        case 0xA6: return 0x1008FF26; // XF86Back
        case 0xA7: return 0x1008FF27; // XF86Forward
        case 0xA8: return 0x1008FF29; // XF86Refresh
        case 0xAC: return 0x1008FF18; // XF86HomePage
        case 0xAD: return 0x1008FF12; // XF86AudioMute
        case 0xAE: return 0x1008FF11; // XF86AudioLowerVolume
        case 0xAF: return 0x1008FF13; // XF86AudioRaiseVolume
        case 0xB0: return 0x1008FF17; // XF86AudioNext
        case 0xB1: return 0x1008FF16; // XF86AudioPrev
        case 0xB2: return 0x1008FF15; // XF86AudioStop
        case 0xB3: return 0x1008FF14; // XF86AudioPlay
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
        case 0xE2: return 0x003C; // ISO <
        default: return 0;
    }
}

static void spare_keys_release(void) {
    if (!g_dpy || !g_chg_kmap || !g_xsync) return;
    unsigned long none[2] = { 0UL, 0UL };
    for (int i = 0; i < g_uni_n; i++) {
        if (g_uni_ks[i] != 0UL) g_chg_kmap(g_dpy, g_uni_kc[i], 2, none, 1);
    }
    g_xsync(g_dpy, 0);
}

// Key code that gives ks with and without Shift. Takes the least recently used of the key codes the layout leaves empty.
static unsigned int spare_keycode(unsigned long ks) {
    if (g_uni_n < 0) {
        g_uni_n = 0;
        if (!g_disp_kcs || !g_get_kmap || !g_chg_kmap || !g_xfree || !g_xsync) return 0u;
        int min_kc = 0, max_kc = 0, per = 0;
        if (!g_disp_kcs(g_dpy, &min_kc, &max_kc) || min_kc < 8 || max_kc < min_kc || max_kc > 255) return 0u;
        unsigned long *map = g_get_kmap(g_dpy, (unsigned char)min_kc, max_kc - min_kc + 1, &per);
        if (!map) return 0u;
        for (int kc = max_kc; per > 0 && kc >= min_kc && g_uni_n < BD_UNI_KEYS; kc--) {
            const unsigned long *m = map + (kc - min_kc) * per;
            // Also take back the codes of a host that was killed: one accented or Unicode letter with and without Shift.
            int free_kc = per >= 2 && m[0] == m[1] &&
                          (m[0] == 0UL || (m[0] >= 0xA1UL && m[0] <= 0xFFUL) || (m[0] >> 24) == 1UL);
            for (int j = 2; free_kc && j < per; j++) free_kc = m[j] == 0UL || m[j] == m[0];
            if (free_kc) { g_uni_ks[g_uni_n] = m[0]; g_uni_kc[g_uni_n++] = kc; }
        }
        g_xfree(map);
        atexit(spare_keys_release);
    }
    if (g_uni_n == 0) return 0u;
    int slot = 0;
    for (int i = 0; i < g_uni_n; i++) {
        if (g_uni_ks[i] == ks) { g_uni_used[i] = ++g_uni_tick; return (unsigned int)g_uni_kc[i]; }
        if (g_uni_used[i] < g_uni_used[slot]) slot = i;
    }
    unsigned long syms[2] = { ks, ks };
    g_x11_err_flag = 0;
    g_chg_kmap(g_dpy, g_uni_kc[slot], 2, syms, 1);
    g_xsync(g_dpy, 0);
    if (g_x11_err_flag) return 0u;
    g_uni_ks[slot] = ks;
    g_uni_used[slot] = ++g_uni_tick;
    return (unsigned int)g_uni_kc[slot];
}

// Modifier state of the PC (1 Shift, 2 Caps Lock, 16 Num Lock, 0x6000 layout group), all bits set if unknown.
static unsigned int x11_mods(void) {
    Window a = 0, b = 0; int x = 0; unsigned int mask = 0u;
    if (!g_query_ptr || !g_query_ptr(g_dpy, g_root, &a, &b, &x, &x, &x, &x, &mask)) return ~0u;
    return mask;
}

int32_t bd_win_key_event(uint16_t vk, uint8_t down) {
    if (is_wayland_session() && bd_portal_is_active()) {
        uint16_t lk = vk_to_linux_key(vk);
        if (lk != 0 && bd_portal_key_event(lk, down) == 0) return 0;
    }
    if (is_wayland_session() && ensure_uinput()) {
        uint16_t lk = vk_to_linux_key(vk);
        if (lk != 0) { uinput_emit(EV_KEY, lk, down ? 1 : 0); return 0; }
    }
    if (!ensure_x11() || !g_key || !g_ks2kc || !g_flush) return -1;
    unsigned long ks = vk_to_keysym(vk);
    if (ks == 0) return -1;
    // The viewer already decided that these are digits, so they must not depend on Num Lock here.
    static uint8_t kp_spare[11];
    int kp = (vk >= 0x60 && vk <= 0x69) ? vk - 0x60 : (vk == 0x6E ? 10 : -1);
    if (kp >= 0 && down) kp_spare[kp] = (uint8_t)((x11_mods() & 16u) == 0u);
    unsigned int kc = (kp >= 0 && kp_spare[kp]) ? 0u : g_ks2kc(g_dpy, ks);
    if (kc == 0u) kc = spare_keycode(ks);
    if (kc == 0) return -1;
    g_key(g_dpy, kc, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

static int32_t x11_send_uni_cp(uint32_t cp, uint8_t down) {
    if (cp < 0x20u || (cp >= 0x7Fu && cp < 0xA0u)) return -1;
    if (!ensure_x11() || !g_key || !g_flush) return -1;
    unsigned long ks = (cp <= 0xFFu) ? (unsigned long)cp : (0x01000000UL | (unsigned long)cp);
    // The layout's own key is used only when it gives this symbol as it is: no Shift, Caps Lock, AltGr or second layout.
    static uint32_t down_cp = 0u;
    static unsigned int down_kc = 0u;
    unsigned int kc = 0u;
    if (!down && down_kc != 0u && down_cp == cp) {
        kc = down_kc;
        down_kc = 0u;
    } else {
        unsigned int own = g_ks2kc ? g_ks2kc(g_dpy, ks) : 0u;
        if (own != 0u && g_kc2ks && g_kc2ks(g_dpy, (unsigned char)own, 0, 0) == ks && (x11_mods() & 0x60EFu) == 0u) kc = own;
        if (kc == 0u) kc = spare_keycode(ks);
        if (kc == 0u) kc = own;
        if (down) { down_cp = cp; down_kc = kc; }
    }
    if (kc == 0u) return -1;
    g_key(g_dpy, kc, down ? 1 : 0, 0);
    g_flush(g_dpy);
    return 0;
}

int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) {
    int slot = down ? 1 : 0;
    if (utf16 >= 0xD800u && utf16 <= 0xDBFFu) {
        g_x11_high_surr[slot] = utf16;
        return 0;
    }
    if (utf16 >= 0xDC00u && utf16 <= 0xDFFFu) {
        if (g_x11_high_surr[slot] == 0u) return -1;
        uint32_t cp = 0x10000u + (((uint32_t)(g_x11_high_surr[slot] - 0xD800u) << 10) | (uint32_t)(utf16 - 0xDC00u));
        g_x11_high_surr[slot] = 0u;
        return x11_send_uni_cp(cp, down);
    }
    g_x11_high_surr[slot] = 0u;
    return x11_send_uni_cp((uint32_t)utf16, down);
}

uint32_t bd_win_clipboard_seq(void) {
    if (!ensure_x11() || !g_xfixes_avail || !g_check_typed) return 0u;
    BdXEvent ev;
    while (g_check_typed(g_dpy, g_xfixes_ev_base + 0 /* XFixesSelectionNotify */, &ev)) {
        if (ev.xfixes.selection == g_xfixes_clip_atom) {
            if (g_clip_self_ignore > 0) {
                g_clip_self_ignore--;
            } else {
                g_clip_seq++;
                if (g_clip_seq == 0u) g_clip_seq = 1u;
            }
        }
    }
    return g_clip_seq;
}

static pthread_once_t g_sigpipe_once = PTHREAD_ONCE_INIT;
static void posix_sigpipe_init(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGPIPE, &sa, NULL);
}
static void posix_ignore_sigpipe(void) {
    pthread_once(&g_sigpipe_once, posix_sigpipe_init);
}

// Runs argv with stdout redirected to a pipe; returns bytes read, 0 if empty/oversized, -1 on exec/error/timeout.
static int32_t posix_clip_exec_read(char *const argv[], uint8_t *dst, size_t dst_cap, size_t max_bytes, int check_oversize) {
    int pfd[2];
#if defined(__linux__)
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
#else
    if (pipe(pfd) != 0) return -1;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
#endif
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[0]); close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    struct timespec now, dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += 1;
    size_t got = 0;
    int overflow = 0, timed_out = 0, read_err = 0, filled = 0;
    uint8_t sink[4096];
    for (;;) {
        ssize_t r;
        if (got < max_bytes && got < dst_cap) {
            size_t want = dst_cap - got;
            if (want > max_bytes - got) want = max_bytes - got;
            r = read(pfd[0], dst + got, want);
            if (r > 0) { got += (size_t)r; continue; }
        } else if (check_oversize) {
            r = read(pfd[0], sink, sizeof(sink));
            if (r > 0) { overflow = 1; break; }
        } else {
            filled = 1;
            break;
        }
        if (r == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long rem_ms = (long)(dl.tv_sec - now.tv_sec) * 1000L + (dl.tv_nsec - now.tv_nsec) / 1000000L;
            if (rem_ms <= 0) { timed_out = 1; break; }
            struct pollfd pf = { pfd[0], POLLIN, 0 };
            int pr = poll(&pf, 1, (int)rem_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) { timed_out = 1; break; }
            continue;
        }
        read_err = 1;
        break;
    }
    close(pfd[0]);
    int st = 0;
    if (overflow || timed_out || read_err || filled) {
        kill(pid, SIGTERM);
        int reaped = 0;
        for (int i = 0; i < 10; i++) {
            pid_t wr = waitpid(pid, &st, WNOHANG);
            if (wr == pid || (wr < 0 && errno != EINTR)) { reaped = 1; break; }
            usleep(10000u);
        }
        if (!reaped) {
            kill(pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        }
        if (overflow) return 0;
        if (timed_out || read_err) return -1;
        return got <= (size_t)INT32_MAX ? (int32_t)got : 0;
    }
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return -1;
    return got <= (size_t)INT32_MAX ? (int32_t)got : 0;
}

static int clip_targets_private_or_err(int is_wl) {
    uint8_t buf[8192];
    char *const list_wl[] = { (char *)"wl-paste", (char *)"--list-types", NULL };
    char *const list_x11[] = { (char *)"xclip", (char *)"-o", (char *)"-selection", (char *)"clipboard", (char *)"-t", (char *)"TARGETS", NULL };
    int32_t tn = posix_clip_exec_read(is_wl ? list_wl : list_x11, buf, sizeof(buf) - 1u, sizeof(buf) - 1u, 0);
    if (tn < 0) return 1; // fail closed when target listing fails or times out
    buf[tn] = '\0';
    return strcasestr((const char *)buf, "passwordManagerHint") != NULL;
}

int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    const char *wl = getenv("WAYLAND_DISPLAY");
    int is_wl = (wl && wl[0]);
    // Never leak KeePassXC/Bitwarden entries marked with x-kde-passwordManagerHint; fail closed if target check fails.
    if (clip_targets_private_or_err(is_wl)) return 0;
    char *const get_wl[] = { (char *)"wl-paste", (char *)"--no-newline", NULL };
    char *const get_x11[] = { (char *)"xclip", (char *)"-o", (char *)"-selection", (char *)"clipboard", NULL };
    return posix_clip_exec_read(is_wl ? get_wl : get_x11, dst, dst_cap, dst_cap, 0);
}

static int32_t posix_clip_exec_write(char *const argv[], const uint8_t *src, size_t len);

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src) return -1;
    const char *wl = getenv("WAYLAND_DISPLAY");
    char *const set_wl[] = { (char *)"wl-copy", NULL };
    char *const set_x11[] = { (char *)"xclip", (char *)"-i", (char *)"-selection", (char *)"clipboard", NULL };
    int32_t rc = (wl && wl[0])
        ? posix_clip_exec_write(set_wl, src, len)
        : posix_clip_exec_write(set_x11, src, len);
    if (rc != 0) {
        rc = (wl && wl[0])
            ? posix_clip_exec_write(set_x11, src, len)
            : posix_clip_exec_write(set_wl, src, len);
    }
    if (rc == 0 && g_xfixes_avail) g_clip_self_ignore++;
    return rc;
}

#define BD_CLIP_PNG_MAX (4u * 1024u * 1024u)

static int posix_is_png_magic(const uint8_t *p, size_t n) {
    static const uint8_t magic[8] = { 0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au };
    return p && n >= 8u && memcmp(p, magic, 8u) == 0;
}

static int32_t posix_clip_exec_write(char *const argv[], const uint8_t *src, size_t len) {
    posix_ignore_sigpipe();
    int pfd[2];
#if defined(__linux__)
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
#else
    if (pipe(pfd) != 0) return -1;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
#endif
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        dup2(pfd[0], STDIN_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[0]); close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[0]);
    int fl = fcntl(pfd[1], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[1], F_SETFL, fl | O_NONBLOCK);
    struct timespec now, dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += 2;
    size_t sent = 0;
    int err = 0;
    while (sent < len) {
        ssize_t w = write(pfd[1], src + sent, len - sent);
        if (w > 0) { sent += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long rem_ms = (long)(dl.tv_sec - now.tv_sec) * 1000L + (dl.tv_nsec - now.tv_nsec) / 1000000L;
            if (rem_ms <= 0) { err = 1; break; }
            struct pollfd pf = { pfd[1], POLLOUT, 0 };
            int pr = poll(&pf, 1, (int)rem_ms);
            if (pr <= 0 || (pf.revents & (POLLERR | POLLHUP | POLLNVAL))) { err = 1; break; }
            continue;
        }
        err = 1;
        break;
    }
    close(pfd[1]);
    int st = 0;
    int reaped = 0;
    for (int i = 0; i < 40; i++) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) { reaped = 1; break; }
        if (wr < 0 && errno != EINTR) break;
        usleep(25000u);
    }
    if (!reaped) {
        kill(pid, SIGTERM);
        (void)waitpid(pid, &st, 0);
        return -2;
    }
    if (err || sent != len || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -2;
    return 0;
}

int32_t bd_win_clipboard_get_png(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap < 8u) return -1;
    const char *wl = getenv("WAYLAND_DISPLAY");
    int is_wl = (wl && wl[0]);
    uint8_t types[8192];
    char *const list_wl[] = { (char *)"wl-paste", (char *)"--list-types", NULL };
    char *const list_x11[] = { (char *)"xclip", (char *)"-o", (char *)"-selection", (char *)"clipboard", (char *)"-t", (char *)"TARGETS", NULL };
    int32_t tn = posix_clip_exec_read(is_wl ? list_wl : list_x11, types, sizeof(types) - 1u, sizeof(types) - 1u, 0);
    if (tn <= 0) return 0; // fail closed when target listing fails
    types[tn] = '\0';
    if (strcasestr((const char *)types, "passwordManagerHint") != NULL) return 0;
    if (strstr((const char *)types, "image/png") == NULL) return 0;

    char *const get_wl[] = { (char *)"wl-paste", (char *)"--type", (char *)"image/png", NULL };
    char *const get_x11[] = { (char *)"xclip", (char *)"-selection", (char *)"clipboard", (char *)"-t", (char *)"image/png", (char *)"-o", NULL };
    size_t cap = dst_cap > BD_CLIP_PNG_MAX ? BD_CLIP_PNG_MAX : dst_cap;
    int32_t n = posix_clip_exec_read(is_wl ? get_wl : get_x11, dst, cap, BD_CLIP_PNG_MAX, 1);
    if (n < 0) return n;
    if (n < 8 || !posix_is_png_magic(dst, (size_t)n)) return 0;
    return n;
}

int32_t bd_win_clipboard_set_png(const uint8_t *src, size_t len) {
    if (!src || len < 8u || len > BD_CLIP_PNG_MAX || !posix_is_png_magic(src, len)) return -1;
    const char *wl = getenv("WAYLAND_DISPLAY");
    int is_wl = (wl && wl[0]);
    char *const set_wl[] = { (char *)"wl-copy", (char *)"--type", (char *)"image/png", NULL };
    char *const set_x11[] = { (char *)"xclip", (char *)"-selection", (char *)"clipboard", (char *)"-t", (char *)"image/png", (char *)"-i", NULL };
    int32_t rc = posix_clip_exec_write(is_wl ? set_wl : set_x11, src, len);
    if (rc == 0 && g_xfixes_avail) g_clip_self_ignore++;
    return rc;
}

// ---- Linux Hardware VA-API / NVENC / x264 zero-header pipe encoder ----
static pid_t    g_ff_pid           = 0;
static int      g_ff_in            = -1;
static int      g_ff_out           = -1;
static uint32_t g_ff_w             = 0;
static uint32_t g_ff_h             = 0;
static uint32_t g_ff_fps           = 60;
static uint32_t g_ff_bitrate_bps   = 0;
static int      g_ff_hevc          = 0;
static int      g_ff_is_hdr10      = 0;
static uint64_t g_ff_last_start_ms = 0;
static uint64_t g_ff_frames_sent   = 0;
static uint64_t g_ff_frames_emitted = 0;
static int      g_ff_used_vaapi     = 0;
static int      g_ff_vaapi_h264_failed = 0;
static int      g_ff_vaapi_hevc_failed = 0;
static int      g_ff_vaapi_hdr_failed  = 0;

static int *ff_vaapi_failed_flag(int is_hevc, int is_hdr10) {
    if (is_hevc) return is_hdr10 ? &g_ff_vaapi_hdr_failed : &g_ff_vaapi_hevc_failed;
    return &g_ff_vaapi_h264_failed;
}
static uint8_t *g_ff_prev_buf      = NULL;
static size_t   g_ff_prev_cap      = 0;
static int      g_ff_prev_valid    = 0;
static int      g_ff_idle_repeats  = 0;
static uint8_t *g_ff_out_buf       = NULL;
static size_t   g_ff_out_len       = 0;
static size_t   g_ff_out_cap       = 0;
static uint8_t *g_ff_scale_buf     = NULL;
static size_t   g_ff_scale_cap     = 0;
static int      g_ff_sigpipe_ign   = 0;

static uint64_t ff_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void ff_close_pipe(void) {
    if (g_ff_in >= 0) { close(g_ff_in); g_ff_in = -1; }
    if (g_ff_out >= 0) { close(g_ff_out); g_ff_out = -1; }
    if (g_ff_pid > 0) {
        int st = 0;
        pid_t r;
        do { r = waitpid(g_ff_pid, &st, WNOHANG); } while (r < 0 && errno == EINTR);
        if (r == g_ff_pid || r < 0) {
            g_ff_pid = 0;
        } else {
            kill(g_ff_pid, SIGTERM);
            for (int i = 0; i < 10; i++) {
                r = waitpid(g_ff_pid, &st, WNOHANG);
                if (r == g_ff_pid || (r < 0 && errno != EINTR)) { g_ff_pid = 0; break; }
                struct timespec ts = { 0, 10000000L };
                nanosleep(&ts, NULL);
            }
            if (g_ff_pid > 0) {
                kill(g_ff_pid, SIGKILL);
                for (int i = 0; i < 5; i++) {
                    r = waitpid(g_ff_pid, &st, WNOHANG);
                    if (r == g_ff_pid || (r < 0 && errno != EINTR)) break;
                    struct timespec ts = { 0, 5000000L };
                    nanosleep(&ts, NULL);
                }
                g_ff_pid = 0;
            }
        }
    }
    g_ff_w = 0; g_ff_h = 0; g_ff_hevc = 0; g_ff_is_hdr10 = 0;
    g_ff_bitrate_bps = 0; g_ff_frames_sent = 0;
    g_ff_frames_emitted = 0; g_ff_used_vaapi = 0;
    g_ff_prev_valid = 0; g_ff_idle_repeats = 0;
    g_ff_out_len = 0;
}

void bd_h264_close(void) {
    ff_close_pipe();
    free(g_ff_out_buf);
    g_ff_out_buf = NULL;
    g_ff_out_cap = 0;
    free(g_ff_scale_buf);
    g_ff_scale_buf = NULL;
    g_ff_scale_cap = 0;
    free(g_ff_prev_buf);
    g_ff_prev_buf = NULL;
    g_ff_prev_cap = 0;
    g_ff_prev_valid = 0;
    g_ff_idle_repeats = 0;
}

static void scale_rgba_nearest(
    const uint8_t *src, uint32_t sw, uint32_t sh,
    uint8_t *dst, uint32_t dw, uint32_t dh
) {
    if (sw == dw && sh == dh) {
        memcpy(dst, src, (size_t)dw * (size_t)dh * 4u);
        return;
    }
    // Fast exact 2x2 box downsample when Smooth mode halves resolution.
    if (sw == dw * 2u && sh == dh * 2u) {
        for (uint32_t y = 0u; y < dh; y++) {
            const uint32_t *r0 = (const uint32_t *)(src + (size_t)(y * 2u) * (size_t)sw * 4u);
            const uint32_t *r1 = r0 + sw;
            uint32_t *out = (uint32_t *)(dst + (size_t)y * (size_t)dw * 4u);
            for (uint32_t x = 0u; x < dw; x++) {
                uint32_t a = r0[x * 2u], b = r0[x * 2u + 1u];
                uint32_t c = r1[x * 2u], d = r1[x * 2u + 1u];
                uint32_t rb = (((a & 0x00FF00FFu) + (b & 0x00FF00FFu) + (c & 0x00FF00FFu) + (d & 0x00FF00FFu)) >> 2) & 0x00FF00FFu;
                uint32_t g  = (((a & 0x0000FF00u) + (b & 0x0000FF00u) + (c & 0x0000FF00u) + (d & 0x0000FF00u)) >> 2) & 0x0000FF00u;
                out[x] = rb | g | 0xFF000000u;
            }
        }
        return;
    }
    uint64_t x_step = ((uint64_t)sw << 16) / (uint64_t)dw;
    uint64_t y_step = ((uint64_t)sh << 16) / (uint64_t)dh;
    uint64_t sy_fp = 0u;
    for (uint32_t y = 0u; y < dh; y++, sy_fp += y_step) {
        uint32_t sy = (uint32_t)(sy_fp >> 16);
        if (sy >= sh) sy = sh - 1u;
        const uint32_t *srow = (const uint32_t *)(src + (size_t)sy * (size_t)sw * 4u);
        uint32_t *drow = (uint32_t *)(dst + (size_t)y * (size_t)dw * 4u);
        uint64_t sx_fp = 0u;
        for (uint32_t x = 0u; x < dw; x++, sx_fp += x_step) {
            uint32_t sx = (uint32_t)(sx_fp >> 16);
            if (sx >= sw) sx = sw - 1u;
            drow[x] = srow[sx];
        }
    }
}

static int ff_out_append(const uint8_t *data, size_t n) {
    const size_t max_out = 16u * 1024u * 1024u;
    if (n == 0u) return 0;
    if (n > max_out) return -1;
    if (g_ff_out_len + n > max_out) {
        g_ff_out_len = 0u;
    }
    if (g_ff_out_len + n > g_ff_out_cap) {
        size_t ncap = g_ff_out_cap ? g_ff_out_cap * 2u : (256u * 1024u);
        while (ncap < g_ff_out_len + n) ncap *= 2u;
        if (ncap > max_out) ncap = max_out;
        uint8_t *nb = (uint8_t *)realloc(g_ff_out_buf, ncap);
        if (!nb) return -1;
        g_ff_out_buf = nb;
        g_ff_out_cap = ncap;
    }
    memcpy(g_ff_out_buf + g_ff_out_len, data, n);
    g_ff_out_len += n;
    return 0;
}

static int ff_drain_stdout(int *out_eof) {
    uint8_t tmp[65536];
    while (g_ff_out >= 0) {
        ssize_t r = read(g_ff_out, tmp, sizeof(tmp));
        if (r > 0) {
            if (ff_out_append(tmp, (size_t)r) != 0) return -1;
            continue;
        }
        if (r == 0) {
            if (out_eof) *out_eof = 1;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        if (out_eof) *out_eof = 1;
        return -1;
    }
    return 0;
}

static size_t ff_find_start_code(const uint8_t *buf, size_t len, size_t from, size_t *out_sc_len) {
    for (size_t i = from; i + 3u < len; i++) {
        if (buf[i] == 0u && buf[i + 1u] == 0u) {
            if (buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
                if (i + 4u >= len) return len;
                *out_sc_len = 4u;
                return i;
            }
            if (buf[i + 2u] == 1u) {
                *out_sc_len = 3u;
                return i;
            }
        }
    }
    return len;
}

static int ff_is_aud(uint8_t nal_hdr, int is_hevc) {
    return is_hevc ? (((nal_hdr >> 1) & 0x3Fu) == 35u) : ((nal_hdr & 0x1Fu) == 9u);
}

static int ff_is_idr(uint8_t nal_hdr, int is_hevc) {
    if (is_hevc) {
        uint8_t nt = (nal_hdr >> 1) & 0x3Fu;
        return nt == 19u || nt == 20u || nt == 21u;
    }
    return (nal_hdr & 0x1Fu) == 5u;
}

static int ff_has_complete_au(const uint8_t *buf, size_t len, int is_hevc) {
    size_t pos = 0u, sc = 0u;
    int aud_count = 0;
    while ((pos = ff_find_start_code(buf, len, pos, &sc)) < len) {
        if (ff_is_aud(buf[pos + sc], is_hevc)) {
            aud_count++;
            if (aud_count >= 2) return 1;
        }
        pos += sc + 1u;
    }
    return 0;
}

static size_t ff_extract_au(uint8_t *out_buf, size_t out_cap, int flush_eof, uint32_t *out_flags) {
    if (out_flags) *out_flags = 0u;
    if (g_ff_out_len < 5u) return 0u;

    size_t pos = 0u, sc = 0u;
    size_t first_aud = g_ff_out_len;
    size_t second_aud = g_ff_out_len;
    while ((pos = ff_find_start_code(g_ff_out_buf, g_ff_out_len, pos, &sc)) < g_ff_out_len) {
        if (ff_is_aud(g_ff_out_buf[pos + sc], g_ff_hevc)) {
            if (first_aud == g_ff_out_len) first_aud = pos;
            else { second_aud = pos; break; }
        }
        pos += sc + 1u;
    }

    size_t au_start = 0u, au_end = 0u, consume = 0u;
    if (first_aud < g_ff_out_len && second_aud < g_ff_out_len) {
        au_start = first_aud;
        au_end = second_aud;
        consume = second_aud;
    } else if (flush_eof) {
        au_start = (first_aud < g_ff_out_len) ? first_aud : 0u;
        au_end = g_ff_out_len;
        consume = g_ff_out_len;
    } else {
        if (first_aud > 0u && first_aud < g_ff_out_len) {
            memmove(g_ff_out_buf, g_ff_out_buf + first_aud, g_ff_out_len - first_aud);
            g_ff_out_len -= first_aud;
        }
        return 0u;
    }

    size_t au_len = au_end - au_start;
    size_t emitted = 0u;
    if (au_len > 0u && au_len <= out_cap) {
        memcpy(out_buf, g_ff_out_buf + au_start, au_len);
        emitted = au_len;
        if (out_flags) {
            size_t p = 0u, s = 0u;
            while ((p = ff_find_start_code(out_buf, emitted, p, &s)) < emitted) {
                if (ff_is_idr(out_buf[p + s], g_ff_hevc)) {
                    *out_flags = 1u;
                    break;
                }
                p += s + 1u;
            }
        }
    }
    if (consume < g_ff_out_len) {
        memmove(g_ff_out_buf, g_ff_out_buf + consume, g_ff_out_len - consume);
        g_ff_out_len -= consume;
    } else {
        g_ff_out_len = 0u;
    }
    return emitted;
}

static int bitrate_changed_50pct(uint32_t old_br, uint32_t new_br) {
    if (old_br == 0u || new_br == 0u) return 0;
    uint32_t diff = (new_br > old_br) ? (new_br - old_br) : (old_br - new_br);
    return (uint64_t)diff * 2u >= (uint64_t)old_br;
}

static int start_linux_video_pipe(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    if (w == 0u || h == 0u) return -1;
    // Clamp >4K proportionally to <=3840x2160 with even dims so ultrawide/5K stay on H.264.
    if (w > 3840u || h > 2160u) {
        if ((uint64_t)w * 2160u >= (uint64_t)h * 3840u) {
            h = (uint32_t)(((uint64_t)h * 3840u) / (uint64_t)w);
            w = 3840u;
        } else {
            w = (uint32_t)(((uint64_t)w * 2160u) / (uint64_t)h);
            h = 2160u;
        }
    }
    w &= ~1u; h &= ~1u;
    if (w < 64u || h < 64u) return -1;
    if (!bd_in_path("ffmpeg")) return -1;
    if (!g_ff_sigpipe_ign) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        sigaction(SIGPIPE, &sa, NULL);
        g_ff_sigpipe_ign = 1;
    }
    ff_close_pipe();

    uint32_t eff_fps = fps ? fps : 60u;
    uint32_t eff_br = (bitrate_bps >= 1000u) ? bitrate_bps : 4000000u;
    int has_vaapi = (!*ff_vaapi_failed_flag(is_hevc, is_hdr10)) && (access("/dev/dri/renderD128", R_OK | W_OK) == 0);
    int in_p[2], out_p[2];
#if defined(__linux__)
    if (pipe2(in_p, O_CLOEXEC) != 0) return -2;
    if (pipe2(out_p, O_CLOEXEC) != 0) { close(in_p[0]); close(in_p[1]); return -2; }
#else
    if (pipe(in_p) != 0) return -2;
    if (pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); return -2; }
    (void)fcntl(in_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(in_p[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[1], F_SETFD, FD_CLOEXEC);
#endif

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

        char sz[32], fr[16], br[24], mr[24], bs[24], gop_s[16], params[128];
        uint32_t br_k = eff_br / 1000u;
        uint32_t max_k = br_k * 2u;
        uint32_t gop = eff_fps * 2u;
        snprintf(sz, sizeof(sz), "%ux%u", w, h);
        snprintf(fr, sizeof(fr), "%u", eff_fps);
        snprintf(br, sizeof(br), "%uk", br_k);
        snprintf(mr, sizeof(mr), "%uk", max_k);
        snprintf(bs, sizeof(bs), "%uk", br_k);
        snprintf(gop_s, sizeof(gop_s), "%u", gop);

        char *argv[40];
        int ac = 0;
        argv[ac++] = (char *)"ffmpeg";
        argv[ac++] = (char *)"-loglevel";
        argv[ac++] = (char *)"quiet";
        argv[ac++] = (char *)"-f";
        argv[ac++] = (char *)"rawvideo";
        argv[ac++] = (char *)"-pix_fmt";
        argv[ac++] = (char *)"rgba";
        argv[ac++] = (char *)"-s";
        argv[ac++] = sz;
        argv[ac++] = (char *)"-r";
        argv[ac++] = fr;
        argv[ac++] = (char *)"-i";
        argv[ac++] = (char *)"pipe:0";

        if (is_hevc && has_vaapi) {
            argv[ac++] = (char *)"-vaapi_device";
            argv[ac++] = (char *)"/dev/dri/renderD128";
            argv[ac++] = (char *)"-vf";
            argv[ac++] = (char *)(is_hdr10 ? "format=p010,hwupload" : "format=nv12,hwupload");
            argv[ac++] = (char *)"-c:v";
            argv[ac++] = (char *)"hevc_vaapi";
            argv[ac++] = (char *)"-rc_mode";
            argv[ac++] = (char *)"VBR";
            argv[ac++] = (char *)"-b:v";
            argv[ac++] = br;
            argv[ac++] = (char *)"-maxrate";
            argv[ac++] = mr;
            argv[ac++] = (char *)"-bufsize";
            argv[ac++] = bs;
            argv[ac++] = (char *)"-bf";
            argv[ac++] = (char *)"0";
            argv[ac++] = (char *)"-g";
            argv[ac++] = gop_s;
            argv[ac++] = (char *)"-bsf:v";
            argv[ac++] = (char *)"hevc_metadata=aud=insert";
            argv[ac++] = (char *)"-f";
            argv[ac++] = (char *)"hevc";
            argv[ac++] = (char *)"pipe:1";
        } else if (has_vaapi && !is_hevc) {
            argv[ac++] = (char *)"-vaapi_device";
            argv[ac++] = (char *)"/dev/dri/renderD128";
            argv[ac++] = (char *)"-vf";
            argv[ac++] = (char *)"format=nv12,hwupload";
            argv[ac++] = (char *)"-c:v";
            argv[ac++] = (char *)"h264_vaapi";
            argv[ac++] = (char *)"-rc_mode";
            argv[ac++] = (char *)"VBR";
            argv[ac++] = (char *)"-b:v";
            argv[ac++] = br;
            argv[ac++] = (char *)"-maxrate";
            argv[ac++] = mr;
            argv[ac++] = (char *)"-bufsize";
            argv[ac++] = bs;
            argv[ac++] = (char *)"-bf";
            argv[ac++] = (char *)"0";
            argv[ac++] = (char *)"-g";
            argv[ac++] = gop_s;
            argv[ac++] = (char *)"-bsf:v";
            argv[ac++] = (char *)"h264_metadata=aud=insert";
            argv[ac++] = (char *)"-f";
            argv[ac++] = (char *)"h264";
            argv[ac++] = (char *)"pipe:1";
        } else if (is_hevc) {
            snprintf(params, sizeof(params), "aud=1:keyint=%u:min-keyint=15:scenecut=0:qpmax=32", gop);
            argv[ac++] = (char *)"-c:v";
            argv[ac++] = (char *)"libx265";
            argv[ac++] = (char *)"-preset";
            argv[ac++] = (char *)"ultrafast";
            argv[ac++] = (char *)"-tune";
            argv[ac++] = (char *)"zerolatency";
            argv[ac++] = (char *)"-pix_fmt";
            argv[ac++] = (char *)(is_hdr10 ? "yuv420p10le" : "yuv420p");
            argv[ac++] = (char *)"-b:v";
            argv[ac++] = br;
            argv[ac++] = (char *)"-maxrate";
            argv[ac++] = mr;
            argv[ac++] = (char *)"-bufsize";
            argv[ac++] = bs;
            argv[ac++] = (char *)"-x265-params";
            argv[ac++] = params;
            argv[ac++] = (char *)"-f";
            argv[ac++] = (char *)"hevc";
            argv[ac++] = (char *)"pipe:1";
        } else {
            snprintf(params, sizeof(params), "aud=1:keyint=%u:min-keyint=15:scenecut=0:qpmax=32", gop);
            argv[ac++] = (char *)"-c:v";
            argv[ac++] = (char *)"libx264";
            argv[ac++] = (char *)"-preset";
            argv[ac++] = (char *)"ultrafast";
            argv[ac++] = (char *)"-tune";
            argv[ac++] = (char *)"zerolatency";
            argv[ac++] = (char *)"-pix_fmt";
            argv[ac++] = (char *)"yuv420p";
            argv[ac++] = (char *)"-b:v";
            argv[ac++] = br;
            argv[ac++] = (char *)"-maxrate";
            argv[ac++] = mr;
            argv[ac++] = (char *)"-bufsize";
            argv[ac++] = bs;
            argv[ac++] = (char *)"-bf";
            argv[ac++] = (char *)"0";
            argv[ac++] = (char *)"-x264-params";
            argv[ac++] = params;
            argv[ac++] = (char *)"-f";
            argv[ac++] = (char *)"h264";
            argv[ac++] = (char *)"pipe:1";
        }
        argv[ac] = NULL;
        execvp("ffmpeg", argv);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    int fl_in = fcntl(in_p[1], F_GETFL, 0);
    if (fl_in >= 0) fcntl(in_p[1], F_SETFL, fl_in | O_NONBLOCK);
    int fl_out = fcntl(out_p[0], F_GETFL, 0);
    if (fl_out >= 0) fcntl(out_p[0], F_SETFL, fl_out | O_NONBLOCK);
    g_ff_pid = pid;
    g_ff_in = in_p[1];
    g_ff_out = out_p[0];
    g_ff_w = w;
    g_ff_h = h;
    g_ff_fps = eff_fps;
    g_ff_bitrate_bps = eff_br;
    g_ff_hevc = is_hevc;
    g_ff_is_hdr10 = is_hdr10;
    g_ff_last_start_ms = ff_now_ms();
    g_ff_frames_sent = 0u;
    g_ff_frames_emitted = 0u;
    g_ff_used_vaapi = has_vaapi;
    g_ff_out_len = 0u;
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
    if (out_flags) *out_flags = 0u;
    if (g_ff_in < 0 || g_ff_out < 0 || !rgba || !out_buf || out_cap == 0u || src_w == 0u || src_h == 0u) return -1;

    uint64_t now_ms = ff_now_ms();
    int need_restart = 0;
    uint32_t new_br = g_ff_bitrate_bps;
    // CLI ffmpeg cannot force an IDR mid-stream; restart with rate limits for PLI or big bitrate shifts.
    // A process without output yet starts with an IDR anyway; restarting it would never end on a slow start.
    if (force_key != 0 && g_ff_frames_emitted > 0u &&
        now_ms >= g_ff_last_start_ms && (now_ms - g_ff_last_start_ms) >= 500u) {
        need_restart = 1;
        if (bitrate_bps >= 1000u) new_br = bitrate_bps;
    } else if (bitrate_bps >= 1000u && bitrate_changed_50pct(g_ff_bitrate_bps, bitrate_bps) &&
               now_ms >= g_ff_last_start_ms && (now_ms - g_ff_last_start_ms) >= 3000u) {
        need_restart = 1;
        new_br = bitrate_bps;
    }
    if (need_restart) {
        uint32_t rw = g_ff_w, rh = g_ff_h, rfps = g_ff_fps;
        int rhevc = g_ff_hevc, rhdr = g_ff_is_hdr10;
        if (start_linux_video_pipe(rhevc, rhdr, rw, rh, rfps, new_br) != 0) return -2;
    }

    const uint8_t *src_ptr = rgba;
    if (src_w != g_ff_w || src_h != g_ff_h) {
        size_t need = (size_t)g_ff_w * (size_t)g_ff_h * 4u;
        if (g_ff_scale_cap < need) {
            uint8_t *nb = (uint8_t *)realloc(g_ff_scale_buf, need);
            if (!nb) return -1;
            g_ff_scale_buf = nb;
            g_ff_scale_cap = need;
        }
        scale_rgba_nearest(rgba, src_w, src_h, g_ff_scale_buf, g_ff_w, g_ff_h);
        src_ptr = g_ff_scale_buf;
    }

    size_t frame_bytes = (size_t)g_ff_w * (size_t)g_ff_h * 4u;
    int force_encode = (force_key != 0 || need_restart || !g_ff_prev_valid || g_ff_prev_cap < frame_bytes);
    if (g_ff_prev_cap < frame_bytes) {
        uint8_t *np = (uint8_t *)realloc(g_ff_prev_buf, frame_bytes);
        if (np) {
            g_ff_prev_buf = np;
            g_ff_prev_cap = frame_bytes;
        }
        g_ff_prev_valid = 0;
        force_encode = 1;
    }
    if (!force_encode && g_ff_prev_buf && memcmp(src_ptr, g_ff_prev_buf, frame_bytes) == 0) {
        // Flush up to 2 duplicate frames so the 1-frame AUD pipeline emits the last change.
        if (g_ff_idle_repeats >= 2) {
            // Nothing more to send, but ffmpeg may still owe output for frames it already has.
            int idle_eof = 0;
            if (ff_drain_stdout(&idle_eof) < 0) return -2;
            size_t late = ff_extract_au(out_buf, out_cap, idle_eof, out_flags);
            if (late > 0u) g_ff_frames_emitted++;
            return (late <= (size_t)INT32_MAX) ? (int32_t)late : 0;
        }
        g_ff_idle_repeats++;
    } else {
        if (g_ff_prev_buf && g_ff_prev_cap >= frame_bytes) {
            memcpy(g_ff_prev_buf, src_ptr, frame_bytes);
            g_ff_prev_valid = 1;
        }
        g_ff_idle_repeats = 0;
    }

    size_t emitted = 0u;
    int last_err = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        size_t written = 0u;
        int out_eof = 0;
        int pipe_err = 0;
        // ffmpeg can need more than 200 ms before it reads the first frame.
        uint64_t deadline_ms = ff_now_ms() + (g_ff_frames_sent == 0u ? 2000u : 200u);

        while (written < frame_bytes) {
            struct pollfd pfds[2];
            pfds[0].fd = g_ff_in;
            pfds[0].events = POLLOUT;
            pfds[0].revents = 0;
            pfds[1].fd = g_ff_out;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;

            uint64_t tnow = ff_now_ms();
            if (tnow >= deadline_ms) { pipe_err = 1; break; }
            int pr = poll(pfds, 2, (int)(deadline_ms - tnow));
            if (pr < 0) {
                if (errno == EINTR) continue;
                pipe_err = 1;
                break;
            }
            if (pr == 0) { pipe_err = 1; break; }
            if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
                if (ff_drain_stdout(&out_eof) < 0) { pipe_err = 1; break; }
            }
            if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                out_eof = 1;
                break;
            }
            if (pfds[0].revents & POLLOUT) {
                ssize_t w = write(g_ff_in, src_ptr + written, frame_bytes - written);
                if (w > 0) {
                    written += (size_t)w;
                } else if (w == 0) {
                    out_eof = 1;
                    break;
                } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                    out_eof = 1;
                    break;
                }
            }
            if (out_eof) break;
        }

        if (!pipe_err) {
            if (written == frame_bytes) g_ff_frames_sent++;
            if (!out_eof && !ff_has_complete_au(g_ff_out_buf, g_ff_out_len, g_ff_hevc) && g_ff_out >= 0) {
                struct pollfd pfd;
                pfd.fd = g_ff_out;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, 16);
                if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
                    (void)ff_drain_stdout(&out_eof);
                }
            }
            emitted = ff_extract_au(out_buf, out_cap, out_eof, out_flags);
            if (emitted > 0u) g_ff_frames_emitted++;
        }

        if (pipe_err || out_eof || written < frame_bytes) {
            int was_vaapi = g_ff_used_vaapi;
            uint64_t was_emitted = g_ff_frames_emitted;
            uint32_t rw = g_ff_w, rh = g_ff_h, rfps = g_ff_fps;
            uint32_t rbr = (bitrate_bps >= 1000u) ? bitrate_bps : g_ff_bitrate_bps;
            int rhevc = g_ff_hevc, rhdr = g_ff_is_hdr10;
            ff_close_pipe();
            if (attempt == 0 && was_vaapi && was_emitted == 0u) {
                *ff_vaapi_failed_flag(rhevc, rhdr) = 1;
                if (start_linux_video_pipe(rhevc, rhdr, rw, rh, rfps, rbr) == 0) {
                    emitted = 0u;
                    continue;
                }
            }
            last_err = (emitted > 0u && emitted <= (size_t)INT32_MAX) ? 0 : -2;
            break;
        }
        break;
    }
    if (last_err != 0) return last_err;
    return (emitted <= (size_t)INT32_MAX) ? (int32_t)emitted : 0;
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
int32_t bd_win_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) { (void)delta_x;(void)delta_y; return -1; }
int32_t bd_win_key_event(uint16_t vk, uint8_t down) { (void)vk;(void)down; return -1; }
int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) { (void)utf16;(void)down; return -1; }
int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) { (void)dst;(void)dst_cap; return -1; }
int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) { (void)src;(void)len; return -1; }
int32_t bd_win_clipboard_get_png(uint8_t *dst, size_t dst_cap) { (void)dst;(void)dst_cap; return -1; }
int32_t bd_win_clipboard_set_png(const uint8_t *src, size_t len) { (void)src;(void)len; return -1; }
uint32_t bd_win_clipboard_seq(void) { return 0u; }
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
typedef void (*fn_EC_KEY_free)(void *key);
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
    fn_EC_KEY_free f_free = (fn_EC_KEY_free)dlsym(lib, "EC_KEY_free");
    fn_EC_KEY_generate_key f_gen = (fn_EC_KEY_generate_key)dlsym(lib, "EC_KEY_generate_key");
    fn_EC_KEY_get0_group f_grp = (fn_EC_KEY_get0_group)dlsym(lib, "EC_KEY_get0_group");
    fn_EC_KEY_get0_public_key f_pub = (fn_EC_KEY_get0_public_key)dlsym(lib, "EC_KEY_get0_public_key");
    fn_EC_POINT_point2oct f_oct = (fn_EC_POINT_point2oct)dlsym(lib, "EC_POINT_point2oct");
    g_ecdsa_sign = (fn_ECDSA_sign)dlsym(lib, "ECDSA_sign");
    if (!f_new || !f_gen || !f_grp || !f_pub || !f_oct || !g_ecdsa_sign) return -3;

    void *ec = f_new(415); // NID_X9_62_prime256v1 (NIST P-256)
    if (!ec) return -4;
    if (!f_gen(ec)) {
        if (f_free) f_free(ec);
        return -4;
    }
    size_t n = f_oct(f_grp(ec), f_pub(ec), 4 /* POINT_CONVERSION_UNCOMPRESSED */, g_p256_pub, 65u, NULL);
    if (n != 65u) {
        if (f_free) f_free(ec);
        return -5;
    }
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

static int posix_exec_quiet(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
        execvp(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    pid_t wr;
    while ((wr = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    return (wr == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -2;
}

int32_t bd_display_set_mode(int32_t mon_idx, uint32_t width, uint32_t height, uint32_t hz) {
    (void)mon_idx;
    if (width < 640u || height < 480u || width > 7680u || height > 4320u) return -1;
    uint32_t rate = hz ? (hz > 240u ? 240u : hz) : 60u;
    if (getenv("HYPRLAND_INSTANCE_SIGNATURE")) {
        char spec[64];
        snprintf(spec, sizeof(spec), ",%ux%u@%u,auto,1", width, height, rate);
        char *const argv[] = { (char *)"hyprctl", (char *)"keyword", (char *)"monitor", spec, NULL };
        return posix_exec_quiet(argv);
    }
    char sz[32];
    snprintf(sz, sizeof(sz), "%ux%u", width, height);
    char *const argv[] = { (char *)"xrandr", (char *)"--size", sz, NULL };
    return posix_exec_quiet(argv);
}

int32_t bd_display_vdd_manage(int32_t action, uint32_t width, uint32_t height, uint32_t hz) {
    (void)width; (void)height; (void)hz;
    if (getenv("HYPRLAND_INSTANCE_SIGNATURE")) {
        if (action == 0) return 1;
        char *const add_a[] = { (char *)"hyprctl", (char *)"output", (char *)"create", (char *)"headless", NULL };
        char *const del_a[] = { (char *)"hyprctl", (char *)"output", (char *)"remove", (char *)"HEADLESS-1", NULL };
        if (action == 1) return posix_exec_quiet(add_a) == 0 ? 1 : -2;
        if (action == 2) return posix_exec_quiet(del_a) == 0 ? 1 : -2;
    }
    if (getenv("SWAYSOCK")) {
        if (action == 0) return 1;
        char *const add_a[] = { (char *)"swaymsg", (char *)"create_output", NULL };
        char *const del_a[] = { (char *)"swaymsg", (char *)"output", (char *)"HEADLESS-1", (char *)"unplug", NULL };
        if (action == 1) return posix_exec_quiet(add_a) == 0 ? 1 : -2;
        if (action == 2) return posix_exec_quiet(del_a) == 0 ? 1 : -2;
    }
    return 0;
}

int32_t bd_display_match(int32_t action, int32_t mon_idx, uint32_t req_w, uint32_t req_h) {
#if defined(__linux__)
    if (action == 0 || req_w == 0u || req_h == 0u) {
        if (g_match_orig_w == 0u || g_match_orig_h == 0u) return 0;
        uint32_t ow = g_match_orig_w, oh = g_match_orig_h;
        g_match_orig_w = 0u;
        g_match_orig_h = 0u;
        return bd_display_set_mode(mon_idx, ow, oh, 60u);
    }
    uint32_t prev_w = g_match_orig_w, prev_h = g_match_orig_h;
    if (prev_w == 0u || prev_h == 0u) {
        uint32_t cw = 0u, ch = 0u;
        if (bd_win_screen_size(&cw, &ch) == 0 && cw >= 640u && ch >= 480u) {
            prev_w = cw;
            prev_h = ch;
        }
    }
    int32_t rc = bd_display_set_mode(mon_idx, req_w, req_h, 60u);
    if (rc == 0 && g_match_orig_w == 0u && prev_w > 0u && prev_h > 0u) {
        g_match_orig_w = prev_w;
        g_match_orig_h = prev_h;
    }
    return rc;
#else
    if (action == 0 || req_w == 0u || req_h == 0u) return 0;
    return bd_display_set_mode(mon_idx, req_w, req_h, 60u);
#endif
}

int32_t bd_service_manage(int32_t action) {
    if (action == 0) {
        char *const argv[] = { (char *)"systemctl", (char *)"--user", (char *)"is-active", (char *)"--quiet", (char *)"blooddesk-host.service", NULL };
        return posix_exec_quiet(argv) == 0 ? 2 : 0;
    }
    if (action == 1) {
        char *const argv[] = { (char *)"systemctl", (char *)"--user", (char *)"enable", (char *)"--now", (char *)"blooddesk-host.service", NULL };
        return posix_exec_quiet(argv) == 0 ? 0 : -1;
    }
    if (action == 2) {
        char *const argv[] = { (char *)"systemctl", (char *)"--user", (char *)"disable", (char *)"--now", (char *)"blooddesk-host.service", NULL };
        return posix_exec_quiet(argv) == 0 ? 0 : -1;
    }
    return -1;
}

int32_t bd_service_run(void) { return -1; }
int32_t bd_send_sas(void) { return -1; }

// 1 when this host is a Mac: its shortcuts use Command where Windows and Linux use Ctrl.
int32_t bd_host_is_mac(void) { return 0; }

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

// Async native --ask approval dialog using zenity or kdialog via fork+execvp (zero shell).
static pthread_mutex_t g_ask_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_ask_cond = PTHREAD_COND_INITIALIZER;
static pthread_t       g_ask_thread;
static int             g_ask_active = 0;
static int             g_ask_joining = 0;
static int             g_ask_done = 0;
static int             g_ask_result = 0;
static int             g_ask_cancel = 0;
static pid_t           g_ask_pid = -1;
static char            g_ask_msg[384];

static void ask_escape_html(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < cap; i++) {
        const char *rep = NULL;
        size_t rlen = 0;
        if (in[i] == '&') { rep = "&amp;"; rlen = 5; }
        else if (in[i] == '<') { rep = "&lt;"; rlen = 4; }
        else if (in[i] == '>') { rep = "&gt;"; rlen = 4; }
        if (rep) {
            if (o + rlen >= cap) break;
            memcpy(out + o, rep, rlen);
            o += rlen;
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = '\0';
}

static void ask_sanitize_label(const uint8_t *label, size_t label_len, char out[256]) {
    size_t n = 0;
    if (label && label_len > 0) {
        size_t i = 0;
        // Skip leading '-' so the peer label can never be interpreted as a CLI option.
        while (i < label_len && label[i] == '-') i++;
        for (; i < label_len && n < 255u; i++) {
            unsigned char c = label[i];
            out[n++] = (c < 0x20u || c == 0x7fu) ? ' ' : (char)c;
        }
    }
    if (n == 0) {
        memcpy(out, "Remote viewer", 14u);
    } else {
        out[n] = '\0';
    }
}

static int ask_spawn_wait(char *const argv[], int timeout_sec) {
    pthread_mutex_lock(&g_ask_mu);
    if (g_ask_cancel) {
        pthread_mutex_unlock(&g_ask_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_ask_mu);

    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }

    pthread_mutex_lock(&g_ask_mu);
    g_ask_pid = pid;
    int already_cancelled = g_ask_cancel;
    pthread_mutex_unlock(&g_ask_mu);
    if (already_cancelled) kill(pid, SIGTERM);

    struct timespec now, dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += timeout_sec;
    int st = 0;
    int got_status = 0;
    for (;;) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) { got_status = 1; break; }
        if (wr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_mutex_lock(&g_ask_mu);
        int cancelled = g_ask_cancel;
        pthread_mutex_unlock(&g_ask_mu);
        clock_gettime(CLOCK_MONOTONIC, &now);
        int timed_out = (now.tv_sec > dl.tv_sec) || (now.tv_sec == dl.tv_sec && now.tv_nsec >= dl.tv_nsec);
        if (cancelled || timed_out) {
            kill(pid, SIGTERM);
            for (int k = 0; k < 10; k++) {
                if (waitpid(pid, &st, WNOHANG) == pid) goto reaped;
                usleep(20000u);
            }
            kill(pid, SIGKILL);
            (void)waitpid(pid, &st, 0);
            goto reaped;
        }
        usleep(50000u);
    }
reaped:
    pthread_mutex_lock(&g_ask_mu);
    g_ask_pid = -1;
    int cancelled = g_ask_cancel;
    pthread_mutex_unlock(&g_ask_mu);
    if (cancelled || !got_status) return 0;
    if (WIFEXITED(st)) {
        int code = WEXITSTATUS(st);
        if (code == 0) return 1;
        if (code == 127) return -2;
    }
    return 0;
}

static void *ask_approval_thread(void *arg) {
    (void)arg;
    char local_msg[384];
    pthread_mutex_lock(&g_ask_mu);
    memcpy(local_msg, g_ask_msg, sizeof(local_msg));
    pthread_mutex_unlock(&g_ask_mu);
    char text_arg[400];
    snprintf(text_arg, sizeof(text_arg), "--text=%s", local_msg);
    char *z_argv[] = { (char *)"zenity", (char *)"--question", (char *)"--no-markup", (char *)"--title=BloodDesk", text_arg, (char *)"--timeout=40", NULL };
    int rc = ask_spawn_wait(z_argv, 40);
    if (rc == -2) {
        char kmsg[1024];
        ask_escape_html(local_msg, kmsg, sizeof(kmsg));
        char *k_argv[] = { (char *)"kdialog", (char *)"--title", (char *)"BloodDesk", (char *)"--yesno", kmsg, NULL };
        rc = ask_spawn_wait(k_argv, 40);
        if (rc == -2) {
            fprintf(stderr, "[blooddesk] --ask approval denied: no GUI dialog available (set DISPLAY/WAYLAND_DISPLAY or install zenity/kdialog)\n");
            rc = 0;
        }
    }
    pthread_mutex_lock(&g_ask_mu);
    g_ask_result = (rc == 1) ? 1 : 0;
    g_ask_done = 1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
    return NULL;
}

// Opens the dialog on the first call, then waits up to 1 s: 1 = allowed, 0 = refused, -1 = pending.
int32_t bd_ask_approval(const uint8_t *label, size_t label_len) {
    pthread_mutex_lock(&g_ask_mu);
    while (g_ask_joining) {
        pthread_cond_wait(&g_ask_cond, &g_ask_mu);
    }
    if (!g_ask_active) {
        const char *disp = getenv("DISPLAY");
        const char *wdisp = getenv("WAYLAND_DISPLAY");
        if ((!disp || !disp[0]) && (!wdisp || !wdisp[0])) {
            pthread_mutex_unlock(&g_ask_mu);
            fprintf(stderr, "[blooddesk] --ask approval denied: no GUI dialog available (set DISPLAY/WAYLAND_DISPLAY or install zenity/kdialog)\n");
            return 0;
        }
        char safe_label[256];
        ask_sanitize_label(label, label_len, safe_label);
        snprintf(g_ask_msg, sizeof(g_ask_msg), "%s has verified the PIN/password.\nAllow this remote session?", safe_label);
        g_ask_done = 0;
        g_ask_result = 0;
        g_ask_cancel = 0;
        g_ask_pid = -1;
        g_ask_active = 1;
        if (pthread_create(&g_ask_thread, NULL, ask_approval_thread, NULL) != 0) {
            g_ask_active = 0;
            pthread_mutex_unlock(&g_ask_mu);
            return 0;
        }
    }
    if (!g_ask_done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        (void)pthread_cond_timedwait(&g_ask_cond, &g_ask_mu, &ts);
    }
    if (!g_ask_done) {
        pthread_mutex_unlock(&g_ask_mu);
        return -1;
    }
    int res = g_ask_result;
    if (g_ask_joining) {
        pthread_mutex_unlock(&g_ask_mu);
        return -1;
    }
    g_ask_joining = 1;
    pthread_t th = g_ask_thread;
    pthread_mutex_unlock(&g_ask_mu);
    (void)pthread_join(th, NULL);
    pthread_mutex_lock(&g_ask_mu);
    g_ask_active = 0;
    g_ask_joining = 0;
    g_ask_pid = -1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
    return res;
}

void bd_ask_approval_cancel(void) {
    pthread_mutex_lock(&g_ask_mu);
    while (g_ask_joining) {
        pthread_cond_wait(&g_ask_cond, &g_ask_mu);
    }
    if (!g_ask_active) {
        pthread_mutex_unlock(&g_ask_mu);
        return;
    }
    g_ask_cancel = 1;
    g_ask_joining = 1;
    pid_t pid = g_ask_pid;
    pthread_t th = g_ask_thread;
    pthread_mutex_unlock(&g_ask_mu);
    if (pid > 0) kill(pid, SIGTERM);
    (void)pthread_join(th, NULL);
    pthread_mutex_lock(&g_ask_mu);
    g_ask_active = 0;
    g_ask_joining = 0;
    g_ask_pid = -1;
    pthread_cond_broadcast(&g_ask_cond);
    pthread_mutex_unlock(&g_ask_mu);
}

static pthread_mutex_t g_sh_mu = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_sh_pid = -1;
static int   g_sh_in_fd = -1;
static int   g_sh_out_fd = -1;
static int   g_sh_is_pty = 0;
static int   g_sh_sigpipe_ign = 0;

static uint16_t sh_clamp_cols(uint16_t c) { return c < 20u ? 20u : (c > 500u ? 500u : c); }
static uint16_t sh_clamp_rows(uint16_t r) { return r < 5u ? 5u : (r > 200u ? 200u : r); }

static void sh_close_locked(void) {
    if (g_sh_in_fd >= 0) {
        int fd = g_sh_in_fd;
        g_sh_in_fd = -1;
        if (g_sh_out_fd == fd) g_sh_out_fd = -1;
        close(fd);
    }
    if (g_sh_out_fd >= 0) { close(g_sh_out_fd); g_sh_out_fd = -1; }
    g_sh_is_pty = 0;
    if (g_sh_pid > 0) {
        int st = 0;
        kill(-g_sh_pid, SIGTERM);
        if (waitpid(g_sh_pid, &st, WNOHANG) == 0) {
            usleep(50000u);
            if (waitpid(g_sh_pid, &st, WNOHANG) == 0) {
                kill(-g_sh_pid, SIGKILL);
                (void)waitpid(g_sh_pid, &st, 0);
            }
        }
        g_sh_pid = -1;
    }
}

void bd_shell_close(void) {
    pthread_mutex_lock(&g_sh_mu);
    sh_close_locked();
    pthread_mutex_unlock(&g_sh_mu);
}

int32_t bd_shell_resize(uint16_t cols, uint16_t rows) {
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_in_fd < 0 || !g_sh_is_pty) {
        pthread_mutex_unlock(&g_sh_mu);
        return -1;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = sh_clamp_cols(cols);
    ws.ws_row = sh_clamp_rows(rows);
    int rc = (ioctl(g_sh_in_fd, TIOCSWINSZ, &ws) == 0) ? 0 : -1;
    pthread_mutex_unlock(&g_sh_mu);
    return rc;
}

static int sh_open_pty_locked(uint16_t cols, uint16_t rows) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) return 0;
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return 0;
    }
    const char *sname = ptsname(master);
    if (!sname || !sname[0]) {
        close(master);
        return 0;
    }
    char slave_path[128];
    snprintf(slave_path, sizeof(slave_path), "%s", sname);
    (void)fcntl(master, F_SETFD, FD_CLOEXEC);

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = sh_clamp_cols(cols);
    ws.ws_row = sh_clamp_rows(rows);
    (void)ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        close(master);
        return 0;
    }
    if (pid == 0) {
        (void)setsid();
        int slave = open(slave_path, O_RDWR);
        if (slave < 0) _exit(126);
        (void)ioctl(slave, TIOCSCTTY, 0);
        (void)ioctl(slave, TIOCSWINSZ, &ws);
        dup2(slave, STDIN_FILENO);
        dup2(slave, STDOUT_FILENO);
        dup2(slave, STDERR_FILENO);
        if (slave > 2) close(slave);
        close(master);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 65536) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        (void)setenv("TERM", "xterm-256color", 0);
        const char *env_sh = getenv("SHELL");
        const char *sh_path = (env_sh && env_sh[0] == '/' && access(env_sh, X_OK) == 0) ? env_sh : "/bin/sh";
        char *argv[] = { (char *)sh_path, (char *)"-i", NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    int fl = fcntl(master, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(master, F_SETFL, fl | O_NONBLOCK);
    g_sh_pid = pid;
    g_sh_in_fd = master;
    g_sh_out_fd = master;
    g_sh_is_pty = 1;
    return 1;
}

int32_t bd_shell_open(uint16_t cols, uint16_t rows) {
    pthread_mutex_lock(&g_sh_mu);
    if (!g_sh_sigpipe_ign) {
        signal(SIGPIPE, SIG_IGN);
        g_sh_sigpipe_ign = 1;
    }
    sh_close_locked();
    if (sh_open_pty_locked(cols, rows)) {
        pthread_mutex_unlock(&g_sh_mu);
        return 0;
    }
    int in_p[2] = {-1, -1}, out_p[2] = {-1, -1};
    if (pipe(in_p) != 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    if (pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); pthread_mutex_unlock(&g_sh_mu); return -2; }
    (void)fcntl(in_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(in_p[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(out_p[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        pthread_mutex_unlock(&g_sh_mu);
        return -3;
    }
    if (pid == 0) {
        (void)setsid();
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        dup2(out_p[1], STDERR_FILENO);
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 65536) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        char *argv[] = { (char *)"/bin/sh", (char *)"-i", NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    int fl_out = fcntl(out_p[0], F_GETFL, 0);
    if (fl_out >= 0) (void)fcntl(out_p[0], F_SETFL, fl_out | O_NONBLOCK);
    int fl_in = fcntl(in_p[1], F_GETFL, 0);
    if (fl_in >= 0) (void)fcntl(in_p[1], F_SETFL, fl_in | O_NONBLOCK);
    g_sh_pid = pid;
    g_sh_in_fd = in_p[1];
    g_sh_out_fd = out_p[0];
    pthread_mutex_unlock(&g_sh_mu);
    return 0;
}

int32_t bd_shell_read(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_out_fd < 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    size_t want = dst_cap > 8192u ? 8192u : dst_cap;
    ssize_t n = read(g_sh_out_fd, dst, want);
    if (n > 0) { pthread_mutex_unlock(&g_sh_mu); return (int32_t)n; }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        if (g_sh_pid > 0) {
            int st = 0;
            if (waitpid(g_sh_pid, &st, WNOHANG) == g_sh_pid) {
                g_sh_pid = -1;
                pthread_mutex_unlock(&g_sh_mu);
                return -1;
            }
        }
        pthread_mutex_unlock(&g_sh_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_sh_mu);
    return -1;
}

int32_t bd_shell_write(const uint8_t *src, size_t len) {
    if (!src || len == 0) return -1;
    pthread_mutex_lock(&g_sh_mu);
    if (g_sh_in_fd < 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
    size_t max_len = len > 65536u ? 65536u : len;
    size_t total = 0;
    struct timespec now, dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_nsec += 200000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec += 1; dl.tv_nsec -= 1000000000L; }
    while (total < max_len) {
        ssize_t n = write(g_sh_in_fd, src + total, max_len - total);
        if (n > 0) { total += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long rem_ms = (long)(dl.tv_sec - now.tv_sec) * 1000L + (dl.tv_nsec - now.tv_nsec) / 1000000L;
            if (rem_ms <= 0) break;
            struct pollfd pf = { g_sh_in_fd, POLLOUT, 0 };
            int pr = poll(&pf, 1, (int)rem_ms);
            if (pr <= 0 || (pf.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                if (pr > 0 && total == 0) { pthread_mutex_unlock(&g_sh_mu); return -1; }
                break;
            }
            continue;
        }
        pthread_mutex_unlock(&g_sh_mu);
        return total > 0 ? (int32_t)total : -1;
    }
    pthread_mutex_unlock(&g_sh_mu);
    return (int32_t)total;
}

// Polls stdin up to timeout_ms: >0 bytes read, 0 timeout/no data, -1 EOF/error.
int32_t bd_stdin_poll_read(uint8_t *dst, size_t cap, int32_t timeout_ms) {
    if (!dst || cap == 0) return -1;
    if (timeout_ms < 0) timeout_ms = 0;
    struct pollfd pf;
    pf.fd = STDIN_FILENO;
    pf.events = POLLIN;
    pf.revents = 0;
    int pr = poll(&pf, 1, timeout_ms);
    if (pr == 0) return 0;
    if (pr < 0) return (errno == EINTR) ? 0 : -1;
    if (!(pf.revents & (POLLIN | POLLHUP | POLLERR))) return 0;
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    int restore = 0;
    if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
        if (fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK) == 0) restore = 1;
    }
    ssize_t n = read(STDIN_FILENO, dst, cap > (size_t)INT32_MAX ? (size_t)INT32_MAX : cap);
    int rerr = errno;
    if (restore) (void)fcntl(STDIN_FILENO, F_SETFL, fl);
    if (n > 0) return (int32_t)n;
    if (n == 0) return -1;
    return (rerr == EAGAIN || rerr == EWOULDBLOCK || rerr == EINTR) ? 0 : -1;
}
