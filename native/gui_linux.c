// BloodDesk Native Linux Desktop GUI — Zero-dependency C11 X11/XWayland darkroom UI.
// Loads libX11.so.6 dynamically at runtime (zero compile-time GTK/Qt/Vulkan/wgpu dependencies!).
// Runs natively on X11 and on every Wayland desktop via XWayland, renders a live scannable QR code,
// supervises the host child cleanly with SIGTERM graceful shutdown, and supports 8 languages.

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define BD_LINUX_CUR_VER "4.1.0"
#define BD_LINUX_REPO    "Dafenxz0/blooddesk"
// The release binary that replaces this one in an update.
#if defined(__aarch64__)
#define BD_LINUX_ASSET "blooddesk-linux-aarch64"
#else
#define BD_LINUX_ASSET "blooddesk-linux-x86_64"
#endif

typedef unsigned long XID;
typedef XID Window;
typedef XID Drawable;
typedef XID Atom;
typedef XID Font;
typedef void *GC;
typedef void Display;

typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; int x, y, width, height, count; } BdExposeEv;
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; Window root, subwindow; unsigned long time; int x, y, x_root, y_root; unsigned int state, button; int same_screen; } BdButtonEv;
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; Atom message_type; int format; union { char b[20]; short s[10]; long l[5]; } data; } BdClientMsgEv;
typedef union { int type; BdExposeEv xexpose; BdButtonEv xbutton; BdClientMsgEv xclient; long pad[24]; } BdXEvent;

typedef Display *(*pXOpenDisplay)(const char *);
typedef int (*pXCloseDisplay)(Display *);
typedef int (*pXDefaultScreen)(Display *);
typedef Window (*pXRootWindow)(Display *, int);
typedef int (*pXConnectionNumber)(Display *);
typedef Window (*pXCreateSimpleWindow)(Display *, Window, int, int, unsigned int, unsigned int, unsigned int, unsigned long, unsigned long);
typedef int (*pXStoreName)(Display *, Window, const char *);
typedef int (*pXChangeProperty)(Display *, Window, Atom, Atom, int, int, const unsigned char *, int);
typedef int (*pXSelectInput)(Display *, Window, long);
typedef int (*pXMapWindow)(Display *, Window);
typedef int (*pXFlush)(Display *);
typedef int (*pXPending)(Display *);
typedef int (*pXNextEvent)(Display *, BdXEvent *);
typedef GC (*pXCreateGC)(Display *, Drawable, unsigned long, void *);
typedef int (*pXFreeGC)(Display *, GC);
typedef int (*pXSetForeground)(Display *, GC, unsigned long);
typedef int (*pXFillRectangle)(Display *, Drawable, GC, int, int, unsigned int, unsigned int);
typedef int (*pXDrawRectangle)(Display *, Drawable, GC, int, int, unsigned int, unsigned int);
typedef int (*pXDrawString)(Display *, Drawable, GC, int, int, const char *, int);
typedef int (*pXClearWindow)(Display *, Window);
typedef Atom (*pXInternAtom)(Display *, const char *, int);
typedef int (*pXSetWMProtocols)(Display *, Window, Atom *, int);
typedef void *(*pXLoadQueryFont)(Display *, const char *);
typedef int (*pXSetFont)(Display *, GC, Font);
typedef struct { void *ext_data; Font fid; } BdXFontStruct;

#define BD_EXPOSE_MASK      (1L << 15)
#define BD_BUTTON_MASK      (1L << 2)
#define BD_STRUCT_MASK      (1L << 17)
#define BD_EV_BUTTONPRESS   4
#define BD_EV_EXPOSE        12
#define BD_EV_CLIENTMSG     33

typedef struct {
    const char *code;
    const char *start_lbl;
    const char *stop_lbl;
    const char *open_lbl;
    const char *copy_lbl;
    const char *reveal_lbl;
    const char *hide_lbl;
    const char *id_lbl;
    const char *pin_lbl;
    const char *code_lbl;
    const char *ready_lbl;
    const char *live_lbl;
    const char *copied_lbl;
    const char *qr_hint;
} LangPack;

static void gl_set_title(Display *dpy, Window win, pXStoreName fStoreName,
                         pXChangeProperty fChangeProp, Atom atom_net_wm_name, Atom atom_utf8,
                         const char *utf8) {
    if (!utf8) return;
    char ascii[256];
    size_t o = 0;
    for (size_t i = 0; utf8[i] && o + 4 < sizeof(ascii); ) {
        unsigned char c = (unsigned char)utf8[i];
        if (c == 0xE2 && (unsigned char)utf8[i + 1] == 0x80 && (unsigned char)utf8[i + 2] == 0x94) {
            ascii[o++] = '-';
            i += 3;
        } else if (c == 0xC2 && (unsigned char)utf8[i + 1] == 0xB7) {
            ascii[o++] = '-';
            i += 2;
        } else if (c < 0x80) {
            ascii[o++] = (char)c;
            i++;
        } else {
            i++;
            while (((unsigned char)utf8[i] & 0xC0u) == 0x80u) i++;
            ascii[o++] = '?';
        }
    }
    ascii[o] = '\0';
    if (fStoreName) fStoreName(dpy, win, ascii);
    if (fChangeProp && atom_net_wm_name && atom_utf8) {
        fChangeProp(dpy, win, atom_net_wm_name, atom_utf8, 8, 0 /* PropModeReplace */,
                    (const unsigned char *)utf8, (int)strlen(utf8));
    }
}

static const LangPack LANGS[8] = {
    { "EN", "Start Hosting", "Stop Hosting", "Open Browser", "Copy Link", "Reveal", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "Scan in BloodDesk app" },
    { "ES", "Iniciar Host", "Detener Host", "Abrir Visor", "Copiar Link", "Mostrar", "Ocultar", "ID de Equipo", "PIN de Sesion", "Codigo Pair", "DETENIDO", "ACTIVO", "Copiado!", "Escanea en BloodDesk" },
    { "FR", "Demarrer", "Arreter", "Ouvrir Visu", "Copier Lien", "Voir", "Cacher", "ID Appareil", "PIN Session", "Code Pair", "ARRETE", "EN LIGNE", "Copie!", "Scan app BloodDesk" },
    { "DE", "Host Starten", "Stoppen", "Browser", "Link Kopieren", "Zeigen", "Verstecken", "Geraete-ID", "Sitzungs-PIN", "Pair-Code", "GESTOPPT", "AKTIV", "Kopiert!", "In BloodDesk scannen" },
    { "PT", "Iniciar Host", "Parar Host", "Abrir Visor", "Copiar Link", "Mostrar", "Ocultar", "ID Dispositivo", "PIN Sessao", "Codigo Pair", "PARADO", "ONLINE", "Copiado!", "Escaneie no BloodDesk" },
    { "IT", "Avvia Host", "Ferma Host", "Apri Viewer", "Copia Link", "Mostra", "Nascondi", "ID Dispositivo", "PIN Sessione", "Codice Pair", "FERMO", "ATTIVO", "Copiato!", "Scansiona: BloodDesk" },
    { "JA", "Host Start", "Host Stop", "Open Web", "Copy URL", "Show", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "BloodDesk App QR" },
    { "ZH", "Start Host", "Stop Host", "Open Web", "Copy Link", "Show", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "BloodDesk App QR" },
};

typedef struct {
    int x, y, w, h;
} Rect;

static int pt_in(Rect r, int px, int py) {
    return px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h;
}

typedef struct {
    pid_t host_pid;
    int   pipe_fd;
    char  ipc_buf[4096];
    size_t ipc_len;
    int   running;
    int   revealed;
    int   lang;
    int   copied_ticks;
    char  dev_id[48];
    char  pin[32];
    char  pair_code[96];
    char  url[160];
    char  last_err[256];
    int   qr_size;
    char  qr_bits[2600];
    volatile int update_avail;
    volatile int update_busy;
    int   update_nightly;
    char  update_tag[32];
} GuiState;

static int linux_channel_path(char *out, size_t cap) {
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
    int n = snprintf(out, cap, "%s/channel", dir);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static int load_linux_channel_nightly(void) {
    char path[560];
    if (linux_channel_path(path, sizeof(path)) != 0) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return 0; }
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return (strstr(buf, "nightly") != NULL) ? 1 : 0;
}

static void save_linux_channel_nightly(int nightly) {
    char path[560];
    if (linux_channel_path(path, sizeof(path)) != 0) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return; }
    const char *s = nightly ? "nightly\n" : "stable\n";
    ssize_t w = write(fd, s, strlen(s));
    (void)w;
    close(fd);
}

static int linux_parse_sha256sums(const char *sums_text, const char *asset_name, char out_hex[65]) {
    if (!sums_text || !asset_name) return 0;
    size_t alen = strlen(asset_name);
    const char *p = sums_text;
    while (*p) {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\r' && *eol != '\n') eol++;
        if ((size_t)(eol - p) >= 66 && (p[64] == ' ' || p[64] == '\t')) {
            int hex_ok = 1;
            for (int i = 0; i < 64; i++) {
                char c = p[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) { hex_ok = 0; break; }
            }
            if (hex_ok) {
                const char *name = p + 64;
                while (name < eol && (*name == ' ' || *name == '\t')) name++;
                if (name < eol && *name == '*') name++;
                size_t nlen = (size_t)(eol - name);
                while (nlen > 0 && (name[nlen - 1] == ' ' || name[nlen - 1] == '\t')) nlen--;
                if (nlen == alen && memcmp(name, asset_name, alen) == 0) {
                    for (int i = 0; i < 64; i++) {
                        char c = p[i];
                        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
                        out_hex[i] = c;
                    }
                    out_hex[64] = '\0';
                    return 1;
                }
            }
        }
        p = eol;
    }
    return 0;
}

static int linux_semver_gt(const char *latest, const char *cur) {
    if (!latest || !cur) return 0;
    if (*latest == 'v' || *latest == 'V') latest++;
    if (*cur == 'v' || *cur == 'V') cur++;
    int lmaj = 0, lmin = 0, lpat = 0, cmaj = 0, cmin = 0, cpat = 0;
    if (sscanf(latest, "%d.%d.%d", &lmaj, &lmin, &lpat) < 2) return 0;
    if (sscanf(cur, "%d.%d.%d", &cmaj, &cmin, &cpat) < 2) return 0;
    if (lmaj != cmaj) return lmaj > cmaj;
    if (lmin != cmin) return lmin > cmin;
    return lpat > cpat;
}

typedef struct {
    _Atomic int ref;
    _Atomic int avail;
    int nightly;
    char tag[32];
} UpdateCheckCtx;

static void *check_update_linux_thread(void *arg) {
    UpdateCheckCtx *uctx = (UpdateCheckCtx *)arg;
    char buf[8192];
    size_t n = 0;
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            if (pfd[1] != STDOUT_FILENO) {
                dup2(pfd[1], STDOUT_FILENO);
                close(pfd[1]);
            }
            if (pfd[0] != STDOUT_FILENO) close(pfd[0]);
            int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (dn >= 0) {
                if (dn != STDERR_FILENO) {
                    dup2(dn, STDERR_FILENO);
                    close(dn);
                }
            }
            char a_curl[] = "curl";
            char a_proto[] = "--proto";
            char a_https[] = "=https";
            char a_predir[] = "--proto-redir";
            char a_flags[] = "-fsSL";
            char a_maxt[] = "--max-time";
            char a_tval[] = "6";
            char a_hdr[] = "-H";
            char a_ua[] = "User-Agent: BloodDesk/" BD_LINUX_CUR_VER;
            char a_url_nightly[] = "https://api.github.com/repos/" BD_LINUX_REPO "/releases?per_page=1";
            char a_url_latest[] = "https://api.github.com/repos/" BD_LINUX_REPO "/releases/latest";
            char *argv[] = {
                a_curl, a_proto, a_https, a_predir, a_https,
                a_flags, a_maxt, a_tval, a_hdr, a_ua,
                uctx->nightly ? a_url_nightly : a_url_latest, NULL
            };
            execvp("curl", argv);
            _exit(127);
        }
        close(pfd[1]);
        if (pid > 0) {
            while (n < sizeof(buf) - 1) {
                ssize_t r = read(pfd[0], buf + n, sizeof(buf) - 1 - n);
                if (r > 0) n += (size_t)r;
                else if (r < 0 && errno == EINTR) continue;
                else break;
            }
            close(pfd[0]);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        } else {
            close(pfd[0]);
        }
    }
    if (n > 0) {
        buf[n] = '\0';
        const char *k = strstr(buf, "\"tag_name\"");
        if (k) {
            const char *q1 = strchr(k + 10, '"');
            if (q1) {
                q1++;
                const char *q2 = strchr(q1, '"');
                if (q2 && q2 > q1 && (size_t)(q2 - q1) < sizeof(uctx->tag)) {
                    char tag[32];
                    size_t tl = (size_t)(q2 - q1);
                    memcpy(tag, q1, tl);
                    tag[tl] = '\0';
                    int safe = 1;
                    for (size_t i = 0; i < tl; i++) {
                        char c = tag[i];
                        int okc = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                            || c == '.' || c == '-';
                        if (!okc) { safe = 0; break; }
                    }
                    if (safe && linux_semver_gt(tag, BD_LINUX_CUR_VER)) {
                        snprintf(uctx->tag, sizeof(uctx->tag), "%s", tag);
                        atomic_store_explicit(&uctx->avail, 1, memory_order_release);
                    }
                }
            }
        }
    }
    if (atomic_fetch_sub_explicit(&uctx->ref, 1, memory_order_acq_rel) == 1) free(uctx);
    return NULL;
}

static void open_browser_url(const char *url);

typedef struct {
    _Atomic int ref;
    _Atomic int state; // 0 = running, 1 = ready to execv, -1 = failed
    char tag[32];
    char self_path[512];
    char err_msg[256];
} UpdateApplyCtx;

static void set_update_mkstemp_err(UpdateApplyCtx *ctx, int err, const char *self_path) {
    if (err == EACCES || err == EROFS) {
        snprintf(ctx->err_msg, sizeof(ctx->err_msg),
            "Update directory is read-only (%s); check permissions", strerror(err));
        fprintf(stderr, "[blooddesk] Update aborted: %s (%s)\n", ctx->err_msg, self_path);
    } else {
        snprintf(ctx->err_msg, sizeof(ctx->err_msg), "Update temp file failed (%s)", strerror(err));
        fprintf(stderr, "[blooddesk] Update aborted: %s\n", ctx->err_msg);
    }
}

static void *apply_update_linux_thread(void *arg) {
    UpdateApplyCtx *ctx = (UpdateApplyCtx *)arg;
    char *self_path = ctx->self_path;
    self_path[0] = '\0';
    ssize_t n = readlink("/proc/self/exe", self_path, sizeof(ctx->self_path) - 1);
    if (n <= 0 || (size_t)n + 5 >= sizeof(ctx->self_path)) {
        self_path[0] = '\0';
        snprintf(ctx->err_msg, sizeof(ctx->err_msg), "Cannot resolve executable path for self-update");
        atomic_store_explicit(&ctx->state, -1, memory_order_release);
        if (atomic_fetch_sub_explicit(&ctx->ref, 1, memory_order_acq_rel) == 1) free(ctx);
        return NULL;
    }
    self_path[n] = '\0';
    char tmp[520], sums_tmp[540];
    int tn = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", self_path);
    int sn = snprintf(sums_tmp, sizeof(sums_tmp), "%s.sums.XXXXXX", self_path);
    char url[256], sums_url[256];
    int un = snprintf(url, sizeof(url),
        "https://github.com/%s/releases/download/%s/" BD_LINUX_ASSET,
        BD_LINUX_REPO, ctx->tag);
    int sun = snprintf(sums_url, sizeof(sums_url),
        "https://github.com/%s/releases/download/%s/SHA256SUMS",
        BD_LINUX_REPO, ctx->tag);
    int rc = -1;
    int have_tmp = 0;
    char expected_sha[65] = {0};
    if (sn > 0 && (size_t)sn < sizeof(sums_tmp) && sun > 0 && (size_t)sun < sizeof(sums_url)) {
        int sfd = mkstemp(sums_tmp);
        if (sfd >= 0) {
            close(sfd);
            pid_t spid = fork();
            if (spid == 0) {
                int dn = open("/dev/null", O_RDWR);
                if (dn >= 0) { dup2(dn, STDIN_FILENO); dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
                char *sargv[] = { "curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--max-time", "15", "-o", sums_tmp, sums_url, NULL };
                execvp("curl", sargv);
                _exit(127);
            } else if (spid > 0) {
                int status = 0;
                pid_t wr;
                do { wr = waitpid(spid, &status, 0); } while (wr < 0 && errno == EINTR);
                if (wr == spid && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                    FILE *sf = fopen(sums_tmp, "rb");
                    if (sf) {
                        char sbuf[65536];
                        size_t sr = fread(sbuf, 1, sizeof(sbuf) - 1, sf);
                        fclose(sf);
                        sbuf[sr] = '\0';
                        linux_parse_sha256sums(sbuf, BD_LINUX_ASSET, expected_sha);
                    }
                }
            }
            unlink(sums_tmp);
        } else {
            set_update_mkstemp_err(ctx, errno, self_path);
            atomic_store_explicit(&ctx->state, -1, memory_order_release);
            if (atomic_fetch_sub_explicit(&ctx->ref, 1, memory_order_acq_rel) == 1) free(ctx);
            return NULL;
        }
    }
    if (!expected_sha[0]) {
        snprintf(ctx->err_msg, sizeof(ctx->err_msg), "Update aborted: SHA256SUMS missing or lacks %s", BD_LINUX_ASSET);
        fprintf(stderr, "[blooddesk] %s\n", ctx->err_msg);
        atomic_store_explicit(&ctx->state, -1, memory_order_release);
        if (atomic_fetch_sub_explicit(&ctx->ref, 1, memory_order_acq_rel) == 1) free(ctx);
        return NULL;
    }
    if (tn > 0 && (size_t)tn < sizeof(tmp) && un > 0 && (size_t)un < sizeof(url)) {
        int tfd = mkstemp(tmp);
        if (tfd >= 0) {
            have_tmp = 1;
            close(tfd);
            pid_t pid = fork();
            if (pid == 0) {
                int dn = open("/dev/null", O_RDWR);
                if (dn >= 0) {
                    dup2(dn, STDIN_FILENO);
                    dup2(dn, STDOUT_FILENO);
                    dup2(dn, STDERR_FILENO);
                    close(dn);
                }
                char *argv[] = { "curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--max-time", "60", "-o", tmp, url, NULL };
                execvp("curl", argv);
                _exit(127);
            } else if (pid > 0) {
                int status = 0;
                pid_t wr;
                do { wr = waitpid(pid, &status, 0); } while (wr < 0 && errno == EINTR);
                if (wr == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0) rc = 0;
            }
        } else {
            set_update_mkstemp_err(ctx, errno, self_path);
        }
    }
    int ok = 0;
    if (rc == 0 && have_tmp) {
        int rfd = open(tmp, O_RDONLY | O_NOFOLLOW);
        if (rfd >= 0) {
            struct stat sbuf;
            uint8_t elf[4] = {0};
            ssize_t rd = read(rfd, elf, 4);
            if (fstat(rfd, &sbuf) == 0 && S_ISREG(sbuf.st_mode) && rd == 4 &&
                elf[0] == 0x7F && elf[1] == 'E' && elf[2] == 'L' && elf[3] == 'F' &&
                sbuf.st_size >= 400000) {
                int hp[2];
                char sline[256] = {0};
                if (pipe(hp) == 0) {
                    pid_t hpid = fork();
                    if (hpid == 0) {
                        close(hp[0]);
                        dup2(hp[1], STDOUT_FILENO);
                        close(hp[1]);
                        int dn = open("/dev/null", O_WRONLY);
                        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
                        char *hargv[] = { "sha256sum", tmp, NULL };
                        execvp("sha256sum", hargv);
                        _exit(127);
                    } else if (hpid > 0) {
                        close(hp[1]);
                        ssize_t hn = read(hp[0], sline, sizeof(sline) - 1);
                        close(hp[0]);
                        int hst = 0;
                        pid_t wr;
                        do { wr = waitpid(hpid, &hst, 0); } while (wr < 0 && errno == EINTR);
                        if (wr == hpid && WIFEXITED(hst) && WEXITSTATUS(hst) == 0 && hn >= 64 &&
                            strncasecmp(sline, expected_sha, 64) == 0) {
                            if (fchmod(rfd, 0755) == 0) ok = 1;
                        } else {
                            snprintf(ctx->err_msg, sizeof(ctx->err_msg), "Update aborted: SHA-256 mismatch for %s", BD_LINUX_ASSET);
                            fprintf(stderr, "[blooddesk] %s\n", ctx->err_msg);
                        }
                    } else {
                        close(hp[0]); close(hp[1]);
                    }
                }
            }
            close(rfd);
        }
    }
    if (ok && rename(tmp, self_path) == 0) {
        atomic_store_explicit(&ctx->state, 1, memory_order_release);
    } else {
        if (have_tmp) unlink(tmp);
        if (!ctx->err_msg[0]) {
            snprintf(ctx->err_msg, sizeof(ctx->err_msg), "Update failed; opening release page");
        }
        atomic_store_explicit(&ctx->state, -1, memory_order_release);
    }
    if (atomic_fetch_sub_explicit(&ctx->ref, 1, memory_order_acq_rel) == 1) free(ctx);
    return NULL;
}

// The PIN, code, address and QR belong to one host run: once it ends they no longer open anything.
static void clear_pairing(GuiState *st) {
    st->pin[0] = '\0';
    st->pair_code[0] = '\0';
    st->url[0] = '\0';
    st->qr_size = 0;
    st->qr_bits[0] = '\0';
}

static void stop_host_graceful(GuiState *st) {
    if (st->pipe_fd >= 0) { close(st->pipe_fd); st->pipe_fd = -1; }
    if (st->host_pid > 0) {
        // Send SIGTERM first so host releases held keys/mouse and trims cleanly (never immediate SIGKILL!).
        kill(st->host_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 30; i++) {
            pid_t r = waitpid(st->host_pid, &status, WNOHANG);
            if (r == st->host_pid || r < 0) { st->host_pid = 0; break; }
            usleep(50000);
        }
        if (st->host_pid > 0) {
            kill(st->host_pid, SIGKILL);
            waitpid(st->host_pid, &status, 0);
            st->host_pid = 0;
        }
    }
    st->running = 0;
    clear_pairing(st);
}

static int start_host_child(GuiState *st) {
    if (st->host_pid > 0) return 0;
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t orig_ppid = getpid();
    pid_t pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != orig_ppid) _exit(0);
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) { dup2(devnull, STDIN_FILENO); close(devnull); }
        close(fds[1]);
        char exe[512] = {0};
        ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (n <= 0 || (size_t)n >= sizeof(exe) - 1) {
            char *argv[] = { "blooddesk", "host", "--gui-ipc", "--fps", "60", NULL };
            execvp("blooddesk", argv);
            _exit(127);
        }
        exe[n] = '\0';
        char *argv[] = { exe, "host", "--gui-ipc", "--fps", "60", NULL };
        execv(exe, argv);
        _exit(127);
    }
    close(fds[1]);
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    int fl = fcntl(fds[0], F_GETFL, 0);
    if (fl >= 0) fcntl(fds[0], F_SETFL, fl | O_NONBLOCK);
    st->host_pid = pid;
    st->pipe_fd = fds[0];
    st->ipc_len = 0;
    st->ipc_buf[0] = '\0';
    st->last_err[0] = '\0';
    st->running = 1;
    return 0;
}

static void extract_kv(const char *line, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof(pat), "|%s=", key);
    const char *p = strstr(line, pat);
    if (!p) return;
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != '|' && p[i] != '\r' && p[i] != '\n' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
}

static void update_last_err(const char *line, char *out, size_t cap) {
    if (!line || !out || cap == 0) return;
    while (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\n') line++;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r' || line[len - 1] == '\n')) len--;
    if (len == 0 || (len >= 8 && strncmp(line, "BDK_GUI|", 8) == 0)) return;
    if (len >= cap) len = cap - 1;
    memcpy(out, line, len);
    out[len] = '\0';
}

static void drain_host_pipe(GuiState *st) {
    if (st->pipe_fd < 0) return;
    for (;;) {
        if (st->ipc_len >= sizeof(st->ipc_buf) - 1) {
            st->ipc_buf[st->ipc_len] = '\0';
            update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
            st->ipc_len = 0;
        }
        size_t space = sizeof(st->ipc_buf) - 1 - st->ipc_len;
        ssize_t n = read(st->pipe_fd, st->ipc_buf + st->ipc_len, space);
        if (n > 0) {
            st->ipc_len += (size_t)n;
            st->ipc_buf[st->ipc_len] = '\0';
            while (st->ipc_len > 0) {
                char *nl = (char *)memchr(st->ipc_buf, '\n', st->ipc_len);
                if (!nl) break;
                size_t lsz = (size_t)(nl - st->ipc_buf);
                *nl = '\0';
                char *hit = strstr(st->ipc_buf, "BDK_GUI|");
                if (hit) {
                    extract_kv(hit, "id", st->dev_id, sizeof(st->dev_id));
                    extract_kv(hit, "pin", st->pin, sizeof(st->pin));
                    extract_kv(hit, "code", st->pair_code, sizeof(st->pair_code));
                    extract_kv(hit, "url", st->url, sizeof(st->url));
                    char qr_raw[2620] = {0};
                    extract_kv(hit, "qr", qr_raw, sizeof(qr_raw));
                    char *colon = strchr(qr_raw, ':');
                    if (colon) {
                        *colon = '\0';
                        int sz = atoi(qr_raw);
                        if (sz >= 21 && sz <= 49) {
                            st->qr_size = sz;
                            strncpy(st->qr_bits, colon + 1, sizeof(st->qr_bits) - 1);
                            st->qr_bits[sizeof(st->qr_bits) - 1] = '\0';
                        }
                    }
                } else {
                    update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                }
                size_t consumed = lsz + 1;
                memmove(st->ipc_buf, st->ipc_buf + consumed, st->ipc_len - consumed);
                st->ipc_len -= consumed;
                st->ipc_buf[st->ipc_len] = '\0';
            }
            continue;
        }
        if (n == 0) {
            if (st->ipc_len > 0) {
                st->ipc_buf[st->ipc_len] = '\0';
                update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                st->ipc_len = 0;
            }
            close(st->pipe_fd);
            st->pipe_fd = -1;
            break;
        }
        if (errno == EINTR) continue;
        break;
    }
}

static void poll_host_ipc(GuiState *st) {
    drain_host_pipe(st);
    if (st->host_pid > 0) {
        int status = 0;
        pid_t r = waitpid(st->host_pid, &status, WNOHANG);
        if (r == st->host_pid) {
            drain_host_pipe(st);
            if (st->ipc_len > 0) {
                st->ipc_buf[st->ipc_len] = '\0';
                update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                st->ipc_len = 0;
            }
            if (st->pipe_fd >= 0) { close(st->pipe_fd); st->pipe_fd = -1; }
            if (!st->last_err[0]) {
                if (WIFEXITED(status)) snprintf(st->last_err, sizeof(st->last_err), "Host exited (code %d)", WEXITSTATUS(status));
                else if (WIFSIGNALED(status)) snprintf(st->last_err, sizeof(st->last_err), "Host killed (signal %d)", WTERMSIG(status));
            }
            st->host_pid = 0;
            st->running = 0;
            clear_pairing(st);
        }
    }
}

static void open_browser_url(const char *url) {
    if (!url || !url[0]) return;
    if (strncasecmp(url, "http://", 7) != 0 && strncasecmp(url, "https://", 8) != 0) return;
    pid_t pid = fork();
    if (pid == 0) {
        // Double-fork so xdg-open is reaped immediately without altering global SIGCHLD.
        pid_t gp = fork();
        if (gp == 0) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            char *argv[] = { "xdg-open", "--", (char *)url, NULL };
            execvp("xdg-open", argv);
            _exit(127);
        }
        _exit(0);
    } else if (pid > 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
}

static int copy_text_linux(const char *txt) {
    if (!txt || !txt[0]) return -1;
    size_t len = strlen(txt);
    char *const c_wl[]   = { (char *)"wl-copy", NULL };
    char *const c_xclip[] = { (char *)"xclip", (char *)"-i", (char *)"-selection", (char *)"clipboard", NULL };
    char *const c_xsel[]  = { (char *)"xsel", (char *)"-bi", NULL };
    char *const *cmds[3] = { c_wl, c_xclip, c_xsel };
    for (int i = 0; i < 3; i++) {
        int pfd[2];
        if (pipe2(pfd, O_CLOEXEC) != 0) continue;
        pid_t pid = fork();
        if (pid < 0) { close(pfd[0]); close(pfd[1]); continue; }
        if (pid == 0) {
            dup2(pfd[0], STDIN_FILENO);
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
            close(pfd[0]); close(pfd[1]);
            execvp(cmds[i][0], cmds[i]);
            _exit(127);
        }
        close(pfd[0]);
        size_t sent = 0;
        while (sent < len) {
            ssize_t w = write(pfd[1], txt + sent, len - sent);
            if (w > 0) { sent += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            break;
        }
        close(pfd[1]);
        int st = 0;
        pid_t wr;
        while ((wr = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
        if (sent == len && wr == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    }
    return -1;
}

int32_t bd_linux_gui_run(int32_t auto_wan) {
    (void)auto_wan;
    void *lib = dlopen("libX11.so.6", RTLD_LAZY);
    if (!lib) return -1;

    pXOpenDisplay fOpen = (pXOpenDisplay)dlsym(lib, "XOpenDisplay");
    pXCloseDisplay fClose = (pXCloseDisplay)dlsym(lib, "XCloseDisplay");
    pXDefaultScreen fDefScr = (pXDefaultScreen)dlsym(lib, "XDefaultScreen");
    pXRootWindow fRoot = (pXRootWindow)dlsym(lib, "XRootWindow");
    pXConnectionNumber fConn = (pXConnectionNumber)dlsym(lib, "XConnectionNumber");
    pXCreateSimpleWindow fCreateWin = (pXCreateSimpleWindow)dlsym(lib, "XCreateSimpleWindow");
    pXStoreName fStoreName = (pXStoreName)dlsym(lib, "XStoreName");
    pXChangeProperty fChangeProp = (pXChangeProperty)dlsym(lib, "XChangeProperty");
    pXSelectInput fSelectInput = (pXSelectInput)dlsym(lib, "XSelectInput");
    pXMapWindow fMapWin = (pXMapWindow)dlsym(lib, "XMapWindow");
    pXFlush fFlush = (pXFlush)dlsym(lib, "XFlush");
    pXPending fPending = (pXPending)dlsym(lib, "XPending");
    pXNextEvent fNextEv = (pXNextEvent)dlsym(lib, "XNextEvent");
    pXCreateGC fCreateGC = (pXCreateGC)dlsym(lib, "XCreateGC");
    pXFreeGC fFreeGC = (pXFreeGC)dlsym(lib, "XFreeGC");
    pXSetForeground fSetFg = (pXSetForeground)dlsym(lib, "XSetForeground");
    pXFillRectangle fFillRect = (pXFillRectangle)dlsym(lib, "XFillRectangle");
    pXDrawRectangle fDrawRect = (pXDrawRectangle)dlsym(lib, "XDrawRectangle");
    pXDrawString fDrawStr = (pXDrawString)dlsym(lib, "XDrawString");
    pXInternAtom fIntern = (pXInternAtom)dlsym(lib, "XInternAtom");
    pXSetWMProtocols fWMProto = (pXSetWMProtocols)dlsym(lib, "XSetWMProtocols");
    pXLoadQueryFont fLoadQueryFont = (pXLoadQueryFont)dlsym(lib, "XLoadQueryFont");
    pXSetFont fSetFont = (pXSetFont)dlsym(lib, "XSetFont");

    if (!fOpen || !fClose || !fDefScr || !fRoot || !fConn || !fCreateWin ||
        !fStoreName || !fChangeProp || !fSelectInput || !fMapWin || !fFlush ||
        !fPending || !fNextEv || !fCreateGC || !fFreeGC || !fSetFg ||
        !fFillRect || !fDrawRect || !fDrawStr) {
        dlclose(lib);
        return -1;
    }

    Display *dpy = fOpen(NULL);
    if (!dpy) return -1;

    const int W = 740, H = 440;
    int scr = fDefScr(dpy);
    Window root = fRoot(dpy, scr);
    Window win = fCreateWin(dpy, root, 120, 120, (unsigned int)W, (unsigned int)H, 0, 0x09090Bul, 0x09090Bul);
    Atom wm_del = fIntern ? fIntern(dpy, "WM_DELETE_WINDOW", 0) : 0;
    Atom atom_net_wm_name = fIntern ? fIntern(dpy, "_NET_WM_NAME", 0) : 0;
    Atom atom_utf8 = fIntern ? fIntern(dpy, "UTF8_STRING", 0) : 0;
    char win_title[128];
    snprintf(win_title, sizeof(win_title), "BloodDesk v%s — Linux Desktop Host", BD_LINUX_CUR_VER);
    gl_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, win_title);
    fSelectInput(dpy, win, BD_EXPOSE_MASK | BD_BUTTON_MASK | BD_STRUCT_MASK);
    if (wm_del && fWMProto) fWMProto(dpy, win, &wm_del, 1);

    GC gc = fCreateGC(dpy, win, 0, NULL);
    if (fLoadQueryFont && fSetFont) {
        // XLoadQueryFont returns NULL safely (no async BadName XError) if a font is missing on minimal Xvfb/XWayland.
        BdXFontStruct *fs = (BdXFontStruct *)fLoadQueryFont(dpy, "9x15bold");
        if (!fs) fs = (BdXFontStruct *)fLoadQueryFont(dpy, "fixed");
        if (fs && fs->fid) fSetFont(dpy, gc, fs->fid);
    }
    fMapWin(dpy, win);
    fFlush(dpy);

    GuiState st;
    memset(&st, 0, sizeof(st));
    st.pipe_fd = -1;
    strcpy(st.dev_id, "--- --- ---");
    strcpy(st.pin, "------");
    strcpy(st.pair_code, "Click Start Hosting");
    strcpy(st.url, "http://127.0.0.1:21118");

    st.update_nightly = load_linux_channel_nightly();
    UpdateCheckCtx *uctx = NULL;
    UpdateApplyCtx *upd_apply = NULL;
    const char *autotest = getenv("BLOODDESK_GUI_AUTOTEST");
    int is_autotest = (autotest && autotest[0] == '1');
    if (!is_autotest) {
        start_host_child(&st);
        uctx = (UpdateCheckCtx *)calloc(1, sizeof(*uctx));
        if (uctx) {
            atomic_init(&uctx->ref, 2);
            atomic_init(&uctx->avail, 0);
            uctx->nightly = st.update_nightly;
            pthread_t utid;
            if (pthread_create(&utid, NULL, check_update_linux_thread, uctx) == 0) {
                pthread_detach(utid);
            } else {
                free(uctx);
                uctx = NULL;
            }
        }
    }

    const Rect btn_update  = { W - 290, 18, 130, 28 };
    const Rect btn_channel = { W - 152, 18, 68, 28 };
    const Rect btn_lang    = { W - 76, 18, 52, 28 };
    const Rect btn_toggle = { 28, 354, 176, 42 };
    const Rect btn_open   = { 216, 354, 134, 42 };
    const Rect btn_copy   = { 362, 354, 114, 42 };
    const Rect btn_reveal = { 376, 174, 86, 26 };

    int xfd = fConn(dpy);
    int alive = 1;
    int ticks = 0;

    while (alive) {
        poll_host_ipc(&st);
        if (!st.update_avail && uctx && atomic_load_explicit(&uctx->avail, memory_order_acquire)) {
            snprintf(st.update_tag, sizeof(st.update_tag), "%s", uctx->tag);
            st.update_avail = 1;
        }
        if (upd_apply) {
            int ust = atomic_load_explicit(&upd_apply->state, memory_order_acquire);
            if (ust == 1) {
                char self_path[512];
                snprintf(self_path, sizeof(self_path), "%s", upd_apply->self_path);
                if (atomic_fetch_sub_explicit(&upd_apply->ref, 1, memory_order_acq_rel) == 1) free(upd_apply);
                upd_apply = NULL;
                stop_host_graceful(&st);
                if (fFreeGC) fFreeGC(dpy, gc);
                if (fClose) fClose(dpy);
                if (self_path[0]) {
                    char *rargv[] = { self_path, "ui", NULL };
                    execv(self_path, rargv);
                }
                return 0;
            } else if (ust < 0) {
                if (upd_apply->err_msg[0]) {
                    snprintf(st.last_err, sizeof(st.last_err), "%s", upd_apply->err_msg);
                }
                char rel[160];
                snprintf(rel, sizeof(rel), "https://github.com/%s/releases/tag/%s", BD_LINUX_REPO, upd_apply->tag);
                open_browser_url(rel);
                if (atomic_fetch_sub_explicit(&upd_apply->ref, 1, memory_order_acq_rel) == 1) free(upd_apply);
                upd_apply = NULL;
                st.update_busy = 0;
            }
        }
        if (st.copied_ticks > 0) st.copied_ticks--;

        // Draw Obsidian Darkroom UI
        const LangPack *L = &LANGS[st.lang & 7];
        fSetFg(dpy, gc, 0x09090Bul); fFillRect(dpy, win, gc, 0, 0, (unsigned int)W, (unsigned int)H);

        // Header bar + crimson drop emblem
        fSetFg(dpy, gc, 0xD9143Aul); fFillRect(dpy, win, gc, 28, 20, 12, 24);
        fSetFg(dpy, gc, 0xFF3358ul); fFillRect(dpy, win, gc, 40, 24, 6, 16);
        static const char bd_hdr_title[] = "BloodDesk v" BD_LINUX_CUR_VER;
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 58, 37, bd_hdr_title, (int)(sizeof(bd_hdr_title) - 1));

        // Live status badge
        fSetFg(dpy, gc, st.running ? 0x163826ul : 0x26141Aul);
        fFillRect(dpy, win, gc, 210, 19, 86, 26);
        fSetFg(dpy, gc, st.running ? 0x22C55Eul : 0xD9143Aul);
        fDrawRect(dpy, win, gc, 210, 19, 86, 26);
        const char *st_txt = st.running ? L->live_lbl : L->ready_lbl;
        fDrawStr(dpy, win, gc, 224, 37, st_txt, (int)strlen(st_txt));

        // Update channel toggle (Stable / Nightly)
        fSetFg(dpy, gc, 0x18181Bul); fFillRect(dpy, win, gc, btn_channel.x, btn_channel.y, (unsigned int)btn_channel.w, (unsigned int)btn_channel.h);
        fSetFg(dpy, gc, 0x27272Aul); fDrawRect(dpy, win, gc, btn_channel.x, btn_channel.y, (unsigned int)btn_channel.w, (unsigned int)btn_channel.h);
        const char *chlbl = st.update_nightly ? "Nightly" : "Stable";
        fSetFg(dpy, gc, 0xE4E4E7ul); fDrawStr(dpy, win, gc, btn_channel.x + 12, btn_channel.y + 19, chlbl, (int)strlen(chlbl));

        // Optional 1-click crimson Update button when a newer GitHub Release exists
        if (st.update_avail && st.update_tag[0]) {
            char ulbl[40];
            if (st.update_busy) snprintf(ulbl, sizeof(ulbl), "Updating...");
            else snprintf(ulbl, sizeof(ulbl), "Update %s", st.update_tag);
            fSetFg(dpy, gc, 0xD9143Aul); fFillRect(dpy, win, gc, btn_update.x, btn_update.y, (unsigned int)btn_update.w, (unsigned int)btn_update.h);
            fSetFg(dpy, gc, 0xFF3358ul); fDrawRect(dpy, win, gc, btn_update.x, btn_update.y, (unsigned int)btn_update.w, (unsigned int)btn_update.h);
            fSetFg(dpy, gc, 0xFFFFFFul); fDrawStr(dpy, win, gc, btn_update.x + 12, btn_update.y + 19, ulbl, (int)strlen(ulbl));
        }

        // Language switch pill
        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_lang.x, btn_lang.y, (unsigned int)btn_lang.w, (unsigned int)btn_lang.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_lang.x, btn_lang.y, (unsigned int)btn_lang.w, (unsigned int)btn_lang.h);
        fSetFg(dpy, gc, 0xE2E4ECul); fDrawStr(dpy, win, gc, btn_lang.x + 15, btn_lang.y + 19, L->code, (int)strlen(L->code));

        // Top hairline
        fSetFg(dpy, gc, 0x20212Aul); fFillRect(dpy, win, gc, 28, 60, (unsigned int)(W - 56), 1);

        // Left info cards (Device ID, PIN, Pair Code / URL)
        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 78, 448, 72);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 78, 448, 72);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 102, L->id_lbl, (int)strlen(L->id_lbl));
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 132, st.dev_id, (int)strlen(st.dev_id));

        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 162, 448, 72);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 162, 448, 72);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 186, L->pin_lbl, (int)strlen(L->pin_lbl));
        const char *pin_show = (st.revealed || !st.pin[0]) ? st.pin : "******";
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 216, pin_show, (int)strlen(pin_show));
        fSetFg(dpy, gc, 0x1C1D24ul); fFillRect(dpy, win, gc, btn_reveal.x, btn_reveal.y, (unsigned int)btn_reveal.w, (unsigned int)btn_reveal.h);
        fSetFg(dpy, gc, 0x323442ul); fDrawRect(dpy, win, gc, btn_reveal.x, btn_reveal.y, (unsigned int)btn_reveal.w, (unsigned int)btn_reveal.h);
        const char *rv_lbl = st.revealed ? L->hide_lbl : L->reveal_lbl;
        fSetFg(dpy, gc, 0xD4D7E1ul); fDrawStr(dpy, win, gc, btn_reveal.x + 12, btn_reveal.y + 18, rv_lbl, (int)strlen(rv_lbl));

        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 246, 448, 88);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 246, 448, 88);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 270, L->code_lbl, (int)strlen(L->code_lbl));
        if (!st.running && st.last_err[0]) {
            fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 296, "Host stopped", 12);
            size_t elen = strlen(st.last_err);
            if (elen > 46) elen = 46;
            fSetFg(dpy, gc, 0xFF6B81ul); fDrawStr(dpy, win, gc, 44, 320, st.last_err, (int)elen);
        } else {
            size_t pclen = strlen(st.pair_code);
            if (pclen > 46) pclen = 46;
            fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 296, st.pair_code, (int)pclen);
            size_t ulen = strlen(st.url);
            if (ulen > 46) ulen = 46;
            fSetFg(dpy, gc, 0x9CA3AFul); fDrawStr(dpy, win, gc, 44, 320, st.url, (int)ulen);
        }

        // Right QR Card
        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 496, 78, 216, 256);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 496, 78, 216, 256);
        fSetFg(dpy, gc, 0xF4F4F6ul); fFillRect(dpy, win, gc, 514, 96, 180, 180);
        if (st.running && st.qr_size >= 21 && st.qr_size <= 49 &&
            strlen(st.qr_bits) >= (size_t)(st.qr_size * st.qr_size)) {
            int qn = st.qr_size;
            int cell = 160 / qn;
            if (cell < 3) cell = 3;
            int total_px = cell * qn;
            int ox = 514 + (180 - total_px) / 2;
            int oy = 96 + (180 - total_px) / 2;
            fSetFg(dpy, gc, 0x09090Bul);
            for (int y = 0; y < qn; y++) {
                for (int x = 0; x < qn; x++) {
                    if (st.qr_bits[y * qn + x] == '1') {
                        fFillRect(dpy, win, gc, ox + x * cell, oy + y * cell, (unsigned int)cell, (unsigned int)cell);
                    }
                }
            }
        }
        int qhlen = (int)strlen(L->qr_hint);
        int qhx = 496 + (216 - qhlen * 9) / 2;
        if (qhx < 502) qhx = 502;
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, qhx, 304, L->qr_hint, qhlen);

        // Action Buttons
        fSetFg(dpy, gc, st.running ? 0x22232Cul : 0xD9143Aul);
        fFillRect(dpy, win, gc, btn_toggle.x, btn_toggle.y, (unsigned int)btn_toggle.w, (unsigned int)btn_toggle.h);
        fSetFg(dpy, gc, st.running ? 0xD9143Aul : 0xFF3358ul);
        fDrawRect(dpy, win, gc, btn_toggle.x, btn_toggle.y, (unsigned int)btn_toggle.w, (unsigned int)btn_toggle.h);
        const char *tog_lbl = st.running ? L->stop_lbl : L->start_lbl;
        fSetFg(dpy, gc, 0xFFFFFFul); fDrawStr(dpy, win, gc, btn_toggle.x + 24, btn_toggle.y + 26, tog_lbl, (int)strlen(tog_lbl));

        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_open.x, btn_open.y, (unsigned int)btn_open.w, (unsigned int)btn_open.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_open.x, btn_open.y, (unsigned int)btn_open.w, (unsigned int)btn_open.h);
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, btn_open.x + 14, btn_open.y + 26, L->open_lbl, (int)strlen(L->open_lbl));

        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_copy.x, btn_copy.y, (unsigned int)btn_copy.w, (unsigned int)btn_copy.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_copy.x, btn_copy.y, (unsigned int)btn_copy.w, (unsigned int)btn_copy.h);
        const char *cp_lbl = st.copied_ticks > 0 ? L->copied_lbl : L->copy_lbl;
        fSetFg(dpy, gc, st.copied_ticks > 0 ? 0x22C55Eul : 0xF5F6FAul);
        fDrawStr(dpy, win, gc, btn_copy.x + 14, btn_copy.y + 26, cp_lbl, (int)strlen(cp_lbl));

        fFlush(dpy);

        if (is_autotest && ++ticks >= 3) break;

        // Wait up to 80 ms for X11 event or IPC pipe readiness
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(xfd, &rfds);
        int maxfd = xfd;
        if (st.pipe_fd >= 0) {
            FD_SET(st.pipe_fd, &rfds);
            if (st.pipe_fd > maxfd) maxfd = st.pipe_fd;
        }
        struct timeval tv = { 0, 80000 };
        select(maxfd + 1, &rfds, NULL, NULL, &tv);

        while (fPending(dpy) > 0) {
            BdXEvent ev;
            fNextEv(dpy, &ev);
            if (ev.type == BD_EV_CLIENTMSG && wm_del && (Atom)ev.xclient.data.l[0] == wm_del) {
                alive = 0;
            } else if (ev.type == BD_EV_BUTTONPRESS && ev.xbutton.button == 1) {
                int px = ev.xbutton.x, py = ev.xbutton.y;
                if (pt_in(btn_lang, px, py)) {
                    st.lang = (st.lang + 1) & 7;
                } else if (!st.update_busy && pt_in(btn_channel, px, py)) {
                    st.update_nightly = !st.update_nightly;
                    save_linux_channel_nightly(st.update_nightly);
                    st.update_avail = 0;
                    st.update_tag[0] = '\0';
                    if (uctx) {
                        if (atomic_fetch_sub_explicit(&uctx->ref, 1, memory_order_acq_rel) == 1) free(uctx);
                        uctx = NULL;
                    }
                    uctx = (UpdateCheckCtx *)calloc(1, sizeof(*uctx));
                    if (uctx) {
                        atomic_init(&uctx->ref, 2);
                        atomic_init(&uctx->avail, 0);
                        uctx->nightly = st.update_nightly;
                        pthread_t utid2;
                        if (pthread_create(&utid2, NULL, check_update_linux_thread, uctx) == 0) pthread_detach(utid2);
                        else { free(uctx); uctx = NULL; }
                    }
                } else if (st.update_avail && !st.update_busy && !upd_apply && pt_in(btn_update, px, py)) {
                    upd_apply = (UpdateApplyCtx *)calloc(1, sizeof(*upd_apply));
                    if (upd_apply) {
                        atomic_init(&upd_apply->ref, 2);
                        atomic_init(&upd_apply->state, 0);
                        snprintf(upd_apply->tag, sizeof(upd_apply->tag), "%s", st.update_tag);
                        st.update_busy = 1;
                        pthread_t atid;
                        if (pthread_create(&atid, NULL, apply_update_linux_thread, upd_apply) == 0) {
                            pthread_detach(atid);
                        } else {
                            free(upd_apply);
                            upd_apply = NULL;
                            st.update_busy = 0;
                        }
                    }
                } else if (pt_in(btn_reveal, px, py)) {
                    st.revealed = !st.revealed;
                } else if (pt_in(btn_toggle, px, py)) {
                    if (st.running) { stop_host_graceful(&st); st.last_err[0] = '\0'; }
                    else start_host_child(&st);
                } else if (pt_in(btn_open, px, py) && st.running) {
                    open_browser_url(st.url);
                } else if (pt_in(btn_copy, px, py) && st.running && st.url[0]) {
                    if (copy_text_linux(st.url) == 0) st.copied_ticks = 18;
                }
            }
        }
    }

    stop_host_graceful(&st);
    if (uctx && atomic_fetch_sub_explicit(&uctx->ref, 1, memory_order_acq_rel) == 1) free(uctx);
    if (upd_apply && atomic_fetch_sub_explicit(&upd_apply->ref, 1, memory_order_acq_rel) == 1) free(upd_apply);
    if (fFreeGC) fFreeGC(dpy, gc);
    if (fClose) fClose(dpy);
    return 0;
}
#endif
