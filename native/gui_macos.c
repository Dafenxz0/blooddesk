// BloodDesk Native macOS App GUI (Experimental) — Zero external dependencies.
// Pure C11 loading AppKit, QuartzCore, and libobjc via dlopen at runtime.
// Lets you both share your Mac (spawns self `host --fps 60|120 --gui-ipc`) and connect
// to Windows/Linux PCs (spawns self `view <target> --pin <pin>` using VideoToolbox).

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef void *MgId;
typedef void *MgSel;
typedef struct { double x, y; } MgPoint;
typedef struct { double w, h; } MgSize;
typedef struct { MgPoint origin; MgSize size; } MgRect;

typedef MgId (*pMgCls)(const char *);
typedef MgSel (*pMgSel)(const char *);
typedef void *(*pMgPoolPush)(void);
typedef void (*pMgPoolPop)(void *);

typedef MgId (*mg_m0)(MgId, MgSel);
typedef MgId (*mg_m1)(MgId, MgSel, MgId);
typedef MgId (*mg_cstr)(MgId, MgSel, const char *);
typedef const char *(*mg_ret_cstr)(MgId, MgSel);
typedef void (*mg_v0)(MgId, MgSel);
typedef void (*mg_v1)(MgId, MgSel, MgId);
typedef void (*mg_vf64)(MgId, MgSel, double);
typedef void (*mg_vi64)(MgId, MgSel, int64_t);
typedef void (*mg_vbool)(MgId, MgSel, uint8_t);
typedef uint8_t (*mg_bool)(MgId, MgSel);
typedef uint16_t (*mg_u16)(MgId, MgSel);
typedef uint64_t (*mg_u64)(MgId, MgSel);
typedef MgPoint (*mg_pt)(MgId, MgSel);
typedef MgId (*mg_rect_init)(MgId, MgSel, MgRect);
typedef MgId (*mg_win_init)(MgId, MgSel, MgRect, uint64_t, uint64_t, uint8_t);
typedef MgId (*mg_font)(MgId, MgSel, double, double);
typedef MgId (*mg_color)(MgId, MgSel, double, double, double, double);
typedef MgId (*mg_next_ev)(MgId, MgSel, uint64_t, MgId, MgId, uint8_t);
typedef MgId (*mg_date)(MgId, MgSel, double);
typedef uint8_t (*mg_send_act)(MgId, MgSel, MgSel, MgId, MgId);

static int mg_pt_in_rect(MgPoint p, MgRect r) {
    return p.x >= r.origin.x && p.x <= (r.origin.x + r.size.w) &&
           p.y >= r.origin.y && p.y <= (r.origin.y + r.size.h);
}

static void mg_parse_ipc_field(const char *line, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof(pat), "|%s=", key);
    const char *p = strstr(line, pat);
    if (!p) return;
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != '|' && p[i] != '\n' && p[i] != '\r' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
}

typedef struct {
    void *fSend;
    pMgCls fCls;
    pMgSel fSel;
    MgId cgColorCls;
} MgCtx;

static MgId mg_ns(MgCtx *c, const char *s) {
    return ((mg_cstr)c->fSend)(c->fCls("NSString"), c->fSel("stringWithUTF8String:"), s ? s : "");
}

// Publish text and its concealment marker together so BloodDesk never syncs pairing details.
static int mg_copy_pairing(MgCtx *c, const char *value) {
    if (!value || !value[0]) return 0;
    typedef uint8_t (*set_string)(MgId, MgSel, MgId, MgId);
    MgId text = mg_ns(c, value);
    MgId item = ((mg_m0)c->fSend)(c->fCls("NSPasteboardItem"), c->fSel("new"));
    MgSel set = c->fSel("setString:forType:");
    int copied = 0;
    if (text && item &&
        ((set_string)c->fSend)(item, set, mg_ns(c, ""), mg_ns(c, "org.nspasteboard.ConcealedType")) &&
        ((set_string)c->fSend)(item, set, text, mg_ns(c, "public.utf8-plain-text"))) {
        MgId items = ((mg_m1)c->fSend)(c->fCls("NSArray"), c->fSel("arrayWithObject:"), item);
        MgId pb = ((mg_m0)c->fSend)(c->fCls("NSPasteboard"), c->fSel("generalPasteboard"));
        if (items && pb) {
            ((mg_u64)c->fSend)(pb, c->fSel("clearContents"));
            copied = ((uint8_t (*)(MgId, MgSel, MgId))c->fSend)(pb, c->fSel("writeObjects:"), items);
        }
    }
    ((mg_v0)c->fSend)(item, c->fSel("release"));
    return copied;
}

static MgId mg_rgb(MgCtx *c, uint32_t hex, double a) {
    double r = (double)((hex >> 16) & 0xFFu) / 255.0;
    double g = (double)((hex >> 8) & 0xFFu) / 255.0;
    double b = (double)(hex & 0xFFu) / 255.0;
    return ((mg_color)c->fSend)(c->fCls("NSColor"), c->fSel("colorWithSRGBRed:green:blue:alpha:"), r, g, b, a);
}

static MgId mg_cgcolor(MgCtx *c, uint32_t hex, double a) {
    MgId nc = mg_rgb(c, hex, a);
    return ((mg_m0)c->fSend)(nc, c->fSel("CGColor"));
}

static MgId mg_card(MgCtx *c, MgId parent, MgRect rc, uint32_t bg_hex, uint32_t br_hex, double radius) {
    MgId v = ((mg_rect_init)c->fSend)(((mg_m0)c->fSend)(c->fCls("NSView"), c->fSel("alloc")), c->fSel("initWithFrame:"), rc);
    ((mg_vbool)c->fSend)(v, c->fSel("setWantsLayer:"), 1u);
    MgId ly = ((mg_m0)c->fSend)(v, c->fSel("layer"));
    if (ly) {
        ((mg_v1)c->fSend)(ly, c->fSel("setBackgroundColor:"), mg_cgcolor(c, bg_hex, 1.0));
        ((mg_v1)c->fSend)(ly, c->fSel("setBorderColor:"), mg_cgcolor(c, br_hex, 1.0));
        ((mg_vf64)c->fSend)(ly, c->fSel("setBorderWidth:"), 1.0);
        ((mg_vf64)c->fSend)(ly, c->fSel("setCornerRadius:"), radius);
    }
    ((mg_v1)c->fSend)(parent, c->fSel("addSubview:"), v);
    return v;
}

static MgId mg_label(MgCtx *c, MgId parent, MgRect rc, const char *txt, uint32_t hex, double sz, double wt) {
    MgId lb = ((mg_rect_init)c->fSend)(((mg_m0)c->fSend)(c->fCls("NSTextField"), c->fSel("alloc")), c->fSel("initWithFrame:"), rc);
    ((mg_vbool)c->fSend)(lb, c->fSel("setEditable:"), 0u);
    ((mg_vbool)c->fSend)(lb, c->fSel("setSelectable:"), 0u);
    ((mg_vbool)c->fSend)(lb, c->fSel("setBezeled:"), 0u);
    ((mg_vbool)c->fSend)(lb, c->fSel("setDrawsBackground:"), 0u);
    ((mg_v1)c->fSend)(lb, c->fSel("setStringValue:"), mg_ns(c, txt));
    ((mg_v1)c->fSend)(lb, c->fSel("setTextColor:"), mg_rgb(c, hex, 1.0));
    MgId fnt = ((mg_font)c->fSend)(c->fCls("NSFont"), c->fSel("systemFontOfSize:weight:"), sz, wt);
    if (fnt) ((mg_v1)c->fSend)(lb, c->fSel("setFont:"), fnt);
    ((mg_v1)c->fSend)(parent, c->fSel("addSubview:"), lb);
    return lb;
}

static MgId mg_input(MgCtx *c, MgId parent, MgRect rc, const char *placeholder, int secure) {
    const char *cls = secure ? "NSSecureTextField" : "NSTextField";
    MgId tf = ((mg_rect_init)c->fSend)(((mg_m0)c->fSend)(c->fCls(cls), c->fSel("alloc")), c->fSel("initWithFrame:"), rc);
    ((mg_vbool)c->fSend)(tf, c->fSel("setEditable:"), 1u);
    ((mg_vbool)c->fSend)(tf, c->fSel("setSelectable:"), 1u);
    ((mg_vbool)c->fSend)(tf, c->fSel("setBezeled:"), 1u);
    ((mg_v1)c->fSend)(tf, c->fSel("setBackgroundColor:"), mg_rgb(c, 0x0B0C0Eu, 1.0));
    ((mg_v1)c->fSend)(tf, c->fSel("setTextColor:"), mg_rgb(c, 0xF2F3F6u, 1.0));
    ((mg_v1)c->fSend)(tf, c->fSel("setPlaceholderString:"), mg_ns(c, placeholder));
    MgId fnt = ((mg_font)c->fSend)(c->fCls("NSFont"), c->fSel("monospacedSystemFontOfSize:weight:"), 12.5, 0.0);
    if (fnt) ((mg_v1)c->fSend)(tf, c->fSel("setFont:"), fnt);
    ((mg_v1)c->fSend)(parent, c->fSel("addSubview:"), tf);
    return tf;
}

static MgId mg_choice(MgCtx *c, MgId parent, MgRect rc, const char *name, const char *first, const char *second) {
    typedef void (*set_label)(MgId, MgSel, MgId, int64_t);
    MgId control = ((mg_rect_init)c->fSend)(((mg_m0)c->fSend)(c->fCls("NSSegmentedControl"), c->fSel("alloc")), c->fSel("initWithFrame:"), rc);
    ((mg_vi64)c->fSend)(control, c->fSel("setSegmentCount:"), 2);
    ((set_label)c->fSend)(control, c->fSel("setLabel:forSegment:"), mg_ns(c, first), 0);
    ((set_label)c->fSend)(control, c->fSel("setLabel:forSegment:"), mg_ns(c, second), 1);
    ((mg_vi64)c->fSend)(control, c->fSel("setSelectedSegment:"), 0);
    ((mg_v1)c->fSend)(control, c->fSel("setAccessibilityLabel:"), mg_ns(c, name));
    ((mg_v1)c->fSend)(parent, c->fSel("addSubview:"), control);
    ((mg_v0)c->fSend)(control, c->fSel("release"));
    return control;
}

typedef struct { MgId bg; MgId lbl; MgRect rc; } MgBtn;

static MgBtn mg_btn(MgCtx *c, MgId parent, MgRect rc, const char *txt, uint32_t bg_hex, uint32_t br_hex, uint32_t fg_hex) {
    MgBtn b;
    b.rc = rc;
    b.bg = mg_card(c, parent, rc, bg_hex, br_hex, 8.0);
    MgRect lrc = { { 0.0, 7.0 }, { rc.size.w, rc.size.h - 12.0 } };
    b.lbl = mg_label(c, b.bg, lrc, txt, fg_hex, 12.5, 0.3);
    ((mg_vi64)c->fSend)(b.lbl, c->fSel("setAlignment:"), 1 /* NSTextAlignmentCenter */);
    return b;
}

static void mg_btn_set(MgCtx *c, MgBtn *b, const char *txt, uint32_t bg_hex, uint32_t br_hex) {
    MgId ly = ((mg_m0)c->fSend)(b->bg, c->fSel("layer"));
    if (ly) {
        ((mg_v1)c->fSend)(ly, c->fSel("setBackgroundColor:"), mg_cgcolor(c, bg_hex, 1.0));
        ((mg_v1)c->fSend)(ly, c->fSel("setBorderColor:"), mg_cgcolor(c, br_hex, 1.0));
    }
    ((mg_v1)c->fSend)(b->lbl, c->fSel("setStringValue:"), mg_ns(c, txt));
}

static void mg_copy_enabled(MgCtx *c, MgBtn *button, int enabled) {
    ((mg_v1)c->fSend)(button->lbl, c->fSel("setTextColor:"), mg_rgb(c, enabled ? 0xF2F3F6u : 0x777F90u, 1.0));
}

static void mg_reset_share(MgCtx *c, MgId fps, MgBtn *host, MgBtn copies[3], const char *labels[3],
                           MgId id, MgId pin, MgId code) {
    ((mg_vbool)c->fSend)(fps, c->fSel("setEnabled:"), 1u);
    mg_btn_set(c, host, "Start Host", 0xD9143Au, 0xEF234Au);
    for (int i = 0; i < 3; ++i) {
        mg_btn_set(c, &copies[i], labels[i], 0x1E2029u, 0x323644u);
        mg_copy_enabled(c, &copies[i], 0);
    }
    ((mg_v1)c->fSend)(id, c->fSel("setStringValue:"), mg_ns(c, "ID: —"));
    ((mg_v1)c->fSend)(pin, c->fSel("setStringValue:"), mg_ns(c, "PIN: —"));
    ((mg_v1)c->fSend)(code, c->fSel("setStringValue:"), mg_ns(c, "Pair code: press Start Host"));
}

static void mg_update_last_msg(const char *line, char *out, size_t cap) {
    if (!line || !out || cap == 0) return;
    while (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\n') line++;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r' || line[len - 1] == '\n')) len--;
    if (len == 0 || (len >= 8 && strncmp(line, "BDK_GUI|", 8) == 0)) return;
    if (len >= cap) len = cap - 1;
    memcpy(out, line, len);
    out[len] = '\0';
}

static int mg_stop_child(pid_t *pid, int *pipe_fd) {
    int rc = 0;
    if (*pipe_fd >= 0) { close(*pipe_fd); *pipe_fd = -1; }
    if (*pid > 0) {
        int st = 0;
        if (waitpid(*pid, &st, WNOHANG) == *pid) {
            *pid = -1;
            return WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? -(WTERMSIG(st)) : -1);
        }
        kill(*pid, SIGTERM);
        for (int i = 0; i < 15; i++) {
            if (waitpid(*pid, &st, WNOHANG) == *pid) {
                *pid = -1;
                return WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? -(WTERMSIG(st)) : -1);
            }
            usleep(20000);
        }
        kill(*pid, SIGKILL);
        waitpid(*pid, &st, 0);
        rc = WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? -(WTERMSIG(st)) : -1);
        *pid = -1;
    }
    return rc;
}

static int mg_start_host(const char *self_exe, int high_fps, pid_t *out_pid, int *out_fd) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    char ppid_buf[32];
    snprintf(ppid_buf, sizeof(ppid_buf), "%ld", (long)getpid());
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -2; }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        setenv("BDK_PARENT_PID", ppid_buf, 1);
        char *const argv[] = { (char *)self_exe, "host", "--fps", high_fps ? "120" : "60", "--gui-ipc", NULL };
        execv(self_exe, argv);
        _exit(127);
    }
    close(pfd[1]);
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    *out_pid = pid;
    *out_fd = pfd[0];
    return 0;
}

static pid_t g_mg_viewer_pids[32];

static void mg_launch_viewer(const char *self_exe, const char *target, const char *pin, int smooth) {
    int wst = 0;
    for (int i = 0; i < 32; ++i) {
        if (g_mg_viewer_pids[i] > 0 && waitpid(g_mg_viewer_pids[i], &wst, WNOHANG) != 0) {
            g_mg_viewer_pids[i] = 0;
        }
    }
    pid_t pid = fork();
    if (pid == 0) {
        if (pin && pin[0]) setenv("BDK_PIN", pin, 1);
        else unsetenv("BDK_PIN");
        setenv("BDK_MAC_VIEW_QUALITY", smooth ? "smooth" : "sharp", 1);
        char *const argv[] = { (char *)self_exe, "view", "--", (char *)target, NULL };
        execv(self_exe, argv);
        _exit(127);
    }
    if (pid > 0) {
        for (int i = 0; i < 32; ++i) {
            if (g_mg_viewer_pids[i] <= 0) { g_mg_viewer_pids[i] = pid; break; }
        }
    }
}

static int mg_connect(MgCtx *c, const char *self_exe, MgId target_in, MgId pin_in, MgId quality) {
    MgId ts = ((mg_m0)c->fSend)(target_in, c->fSel("stringValue"));
    MgId ps = ((mg_m0)c->fSend)(pin_in, c->fSel("stringValue"));
    const char *target = ((mg_ret_cstr)c->fSend)(ts, c->fSel("UTF8String"));
    const char *pin = ((mg_ret_cstr)c->fSend)(ps, c->fSel("UTF8String"));
    if (!target || !target[0]) return 0;
    int smooth = ((mg_u64)c->fSend)(quality, c->fSel("selectedSegment")) == 1;
    mg_launch_viewer(self_exe, target, pin, smooth);
    return 1;
}

static pid_t g_mg_host_pid = -1;
static int   g_mg_host_fd  = -1;

static void mg_cleanup_atexit(void) {
    mg_stop_child(&g_mg_host_pid, &g_mg_host_fd);
}

static void mg_sig_handler(int sig) {
    (void)sig;
    if (g_mg_host_pid > 0) kill(g_mg_host_pid, SIGTERM);
    _exit(0);
}

int32_t bd_gui_run(int32_t auto_wan) {
    (void)auto_wan;
    void *libobjc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *appkit = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_LAZY);
    if (!libobjc || !appkit) return -1;

    MgCtx c;
    memset(&c, 0, sizeof(c));
    c.fCls = (pMgCls)dlsym(libobjc, "objc_getClass");
    c.fSel = (pMgSel)dlsym(libobjc, "sel_registerName");
    c.fSend = dlsym(libobjc, "objc_msgSend");
    pMgPoolPush fPoolPush = (pMgPoolPush)dlsym(libobjc, "objc_autoreleasePoolPush");
    pMgPoolPop fPoolPop = (pMgPoolPop)dlsym(libobjc, "objc_autoreleasePoolPop");
    const void **kRunLoopDef = (const void **)dlsym(appkit, "NSDefaultRunLoopMode");
    if (!c.fCls || !c.fSel || !c.fSend) return -2;

    if (getenv("BLOODDESK_GUI_AUTOTEST")) {
        if (!c.fCls("NSApplication") || !c.fCls("NSWindow") || !c.fCls("NSTextField") || !c.fCls("NSSegmentedControl")) return -3;
        printf("PASS: macOS Cocoa GUI classes ready\n");
        return 0;
    }

    char self_exe[1024] = {0};
    uint32_t ex_sz = (uint32_t)sizeof(self_exe);
    if (_NSGetExecutablePath(self_exe, &ex_sz) != 0) return -4;

    void *init_pool = fPoolPush ? fPoolPush() : NULL;
    MgId nsApp = ((mg_m0)c.fSend)(c.fCls("NSApplication"), c.fSel("sharedApplication"));
    ((mg_vi64)c.fSend)(nsApp, c.fSel("setActivationPolicy:"), 0 /* Regular */);

    MgRect wrc = { { 180.0, 180.0 }, { 460.0, 466.0 } };
    MgId win = ((mg_m0)c.fSend)(c.fCls("NSWindow"), c.fSel("alloc"));
    win = ((mg_win_init)c.fSend)(win, c.fSel("initWithContentRect:styleMask:backing:defer:"),
                                 wrc, 7ULL /* titled | closable | miniaturizable */, 2ULL, 0u);
    ((mg_vbool)c.fSend)(win, c.fSel("setReleasedWhenClosed:"), 0u);
    ((mg_v1)c.fSend)(win, c.fSel("setTitle:"), mg_ns(&c, "BloodDesk · macOS (Experimental)"));
    ((mg_v1)c.fSend)(win, c.fSel("setBackgroundColor:"), mg_rgb(&c, 0x0B0C0Eu, 1.0));
    MgId root = ((mg_m0)c.fSend)(win, c.fSel("contentView"));
    ((mg_vbool)c.fSend)(root, c.fSel("setWantsLayer:"), 1u);

    // Header
    // The cards are always dark, including when macOS uses the light appearance.
    MgId dark_appearance = ((mg_m1)c.fSend)(c.fCls("NSAppearance"), c.fSel("appearanceNamed:"), mg_ns(&c, "NSAppearanceNameDarkAqua"));
    if (dark_appearance) ((mg_v1)c.fSend)(root, c.fSel("setAppearance:"), dark_appearance);

    mg_label(&c, root, (MgRect){ { 24, 416 }, { 260, 28 } }, "BloodDesk", 0xF2F3F6u, 22.0, 0.56);
    mg_label(&c, root, (MgRect){ { 24, 394 }, { 412, 18 } }, "Native macOS · Experimental (arm64 + x86_64)", 0x9CA3B2u, 11.5, 0.0);

    // Card 1: Share this Mac (Host — Experimental)
    mg_card(&c, root, (MgRect){ { 20, 214 }, { 420, 166 } }, 0x13151Cu, 0x262934u, 12.0);
    mg_label(&c, root, (MgRect){ { 36, 350 }, { 228, 20 } }, "Share this Mac (Experimental)", 0xF2F3F6u, 13.5, 0.35);
    MgId fps = mg_choice(&c, root, (MgRect){ { 268, 347 }, { 156, 26 } }, "Host frame rate", "60 FPS", "120 FPS");
    ((mg_v1)c.fSend)(fps, c.fSel("setToolTip:"), mg_ns(&c, "Choose a target frame rate before starting the host."));
    MgId st_lbl = mg_label(&c, root, (MgRect){ { 36, 328 }, { 388, 18 } }, "Stopped · Needs Screen Recording + Accessibility", 0x9CA3B2u, 11.0, 0.0);
    MgId id_lbl = mg_label(&c, root, (MgRect){ { 36, 296 }, { 132, 22 } }, "ID: —", 0xF2F3F6u, 14.0, 0.4);
    MgId pin_lbl = mg_label(&c, root, (MgRect){ { 250, 296 }, { 98, 22 } }, "PIN: —", 0xEF234Au, 14.0, 0.4);
    MgId code_lbl = mg_label(&c, root, (MgRect){ { 36, 270 }, { 388, 18 } }, "Pair code: press Start Host", 0x9CA3B2u, 11.0, 0.0);
    MgBtn host_btn = mg_btn(&c, root, (MgRect){ { 36, 228 }, { 188, 34 } }, "Start Host", 0xD9143Au, 0xEF234Au, 0xFFFFFFu);
    const char *copy_labels[] = { "Copy Code", "Copy ID", "Copy PIN" };
    MgBtn copy_buttons[] = {
        mg_btn(&c, root, (MgRect){ { 236, 228 }, { 188, 34 } }, copy_labels[0], 0x1E2029u, 0x323644u, 0xF2F3F6u),
        mg_btn(&c, root, (MgRect){ { 172, 292 }, { 68, 30 } }, copy_labels[1], 0x1E2029u, 0x323644u, 0xF2F3F6u),
        mg_btn(&c, root, (MgRect){ { 352, 292 }, { 72, 30 } }, copy_labels[2], 0x1E2029u, 0x323644u, 0xF2F3F6u),
    };
    for (int i = 0; i < 3; ++i) mg_copy_enabled(&c, &copy_buttons[i], 0);
    int pressed_copy = -1;

    // Card 2: Connect to Windows / Linux / Mac PC
    mg_card(&c, root, (MgRect){ { 20, 44 }, { 420, 156 } }, 0x13151Cu, 0x262934u, 12.0);
    mg_label(&c, root, (MgRect){ { 36, 170 }, { 228, 20 } }, "Connect to PC (VideoToolbox)", 0xF2F3F6u, 13.5, 0.35);
    MgId quality = mg_choice(&c, root, (MgRect){ { 268, 167 }, { 156, 26 } }, "Viewer quality", "Sharp", "Smooth");
    ((mg_v1)c.fSend)(quality, c.fSel("setToolTip:"), mg_ns(&c, "Sharp favors detail. Smooth uses less bandwidth."));
    MgId target_in = mg_input(&c, root, (MgRect){ { 36, 132 }, { 388, 28 } }, "Pair code, https://url, or 192.168.1.x:21118", 0);
    MgId pin_in = mg_input(&c, root, (MgRect){ { 36, 94 }, { 220, 28 } }, "PIN or password", 1);
    MgBtn conn_btn = mg_btn(&c, root, (MgRect){ { 268, 92 }, { 156, 32 } }, "Connect", 0xD9143Au, 0xEF234Au, 0xFFFFFFu);
    MgId foot_lbl = mg_label(&c, root, (MgRect){ { 36, 56 }, { 388, 22 } }, "Feedback wanted: github.com/Dafenxz0/blooddesk/issues", 0x6C7385u, 10.5, 0.0);
    (void)foot_lbl;

    ((mg_v1)c.fSend)(win, c.fSel("makeKeyAndOrderFront:"), NULL);
    ((mg_vbool)c.fSend)(nsApp, c.fSel("activateIgnoringOtherApps:"), 1u);
    ((mg_v0)c.fSend)(nsApp, c.fSel("finishLaunching"));
    if (init_pool && fPoolPop) fPoolPop(init_pool);

    MgId rlMode = (kRunLoopDef && *kRunLoopDef) ? (MgId)*kRunLoopDef : mg_ns(&c, "kCFRunLoopDefaultMode");
    g_mg_host_pid = -1;
    g_mg_host_fd = -1;
    atexit(mg_cleanup_atexit);
    signal(SIGTERM, mg_sig_handler);
    signal(SIGINT, mg_sig_handler);
    char ipc_buf[8192] = {0};
    size_t ipc_len = 0;
    char last_msg[256] = {0};
    char cur_code[256] = {0};
    char cur_id[64] = {0};
    char cur_pin[64] = {0};
    const char *copy_values[] = { cur_code, cur_id, cur_pin };
    int running = 1;

    while (running) {
        void *pool = fPoolPush ? fPoolPush() : NULL;
        // Minimising or hiding (Cmd+H) must keep the host running; only closing exits.
        if (!((mg_bool)c.fSend)(win, c.fSel("isVisible")) &&
            !((mg_bool)c.fSend)(win, c.fSel("isMiniaturized")) &&
            !((mg_bool)c.fSend)(nsApp, c.fSel("isHidden"))) {
            running = 0;
            if (pool && fPoolPop) fPoolPop(pool);
            break;
        }

        // Poll host child stdout/stderr for BDK_GUI|... and last error/status line
        if (g_mg_host_fd >= 0) {
            char tmp[512];
            ssize_t r = read(g_mg_host_fd, tmp, sizeof(tmp));
            if (r > 0) {
                size_t cp = (size_t)r;
                if (ipc_len + cp >= sizeof(ipc_buf)) {
                    ipc_buf[ipc_len] = '\0';
                    mg_update_last_msg(ipc_buf, last_msg, sizeof(last_msg));
                    ipc_len = 0;
                }
                memcpy(ipc_buf + ipc_len, tmp, cp);
                ipc_len += cp;
                ipc_buf[ipc_len] = '\0';
                while (ipc_len > 0) {
                    char *nl = (char *)memchr(ipc_buf, '\n', ipc_len);
                    if (!nl) break;
                    size_t lsz = (size_t)(nl - ipc_buf);
                    *nl = '\0';
                    char *hit = strstr(ipc_buf, "BDK_GUI|");
                    if (hit) {
                        mg_parse_ipc_field(hit, "id", cur_id, sizeof(cur_id));
                        mg_parse_ipc_field(hit, "pin", cur_pin, sizeof(cur_pin));
                        mg_parse_ipc_field(hit, "code", cur_code, sizeof(cur_code));
                        for (int i = 0; i < 3; ++i) mg_copy_enabled(&c, &copy_buttons[i], copy_values[i][0] != 0);
                        char s1[96], s2[96], s3[300];
                        snprintf(s1, sizeof(s1), "ID: %s", cur_id[0] ? cur_id : "—");
                        snprintf(s2, sizeof(s2), "PIN: %s", cur_pin[0] ? cur_pin : "—");
                        snprintf(s3, sizeof(s3), "Pair code: %s", cur_code[0] ? cur_code : "—");
                        ((mg_v1)c.fSend)(id_lbl, c.fSel("setStringValue:"), mg_ns(&c, s1));
                        ((mg_v1)c.fSend)(pin_lbl, c.fSel("setStringValue:"), mg_ns(&c, s2));
                        ((mg_v1)c.fSend)(code_lbl, c.fSel("setStringValue:"), mg_ns(&c, s3));
                        ((mg_v1)c.fSend)(st_lbl, c.fSel("setStringValue:"), mg_ns(&c, "Live · Listening on :21118 (HTTP + TLS 1.3)"));
                        ((mg_v1)c.fSend)(st_lbl, c.fSel("setTextColor:"), mg_rgb(&c, 0x10B981u, 1.0));
                    } else {
                        mg_update_last_msg(ipc_buf, last_msg, sizeof(last_msg));
                    }
                    size_t consumed = lsz + 1;
                    memmove(ipc_buf, ipc_buf + consumed, ipc_len - consumed);
                    ipc_len -= consumed;
                    ipc_buf[ipc_len] = '\0';
                }
            } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                if (ipc_len > 0) {
                    ipc_buf[ipc_len] = '\0';
                    mg_update_last_msg(ipc_buf, last_msg, sizeof(last_msg));
                }
                int rc = mg_stop_child(&g_mg_host_pid, &g_mg_host_fd);
                ipc_len = 0;
                ipc_buf[0] = '\0';
                char emsg[300];
                if (last_msg[0]) {
                    snprintf(emsg, sizeof(emsg), "Stopped · %.260s", last_msg);
                } else if (rc < 0) {
                    snprintf(emsg, sizeof(emsg), "Stopped · Host killed (signal %d)", -rc);
                } else {
                    snprintf(emsg, sizeof(emsg), "Stopped · Host exited (code %d)", rc);
                }
                cur_code[0] = cur_id[0] = cur_pin[0] = '\0';
                pressed_copy = -1;
                mg_reset_share(&c, fps, &host_btn, copy_buttons, copy_labels, id_lbl, pin_lbl, code_lbl);
                ((mg_v1)c.fSend)(st_lbl, c.fSel("setStringValue:"), mg_ns(&c, emsg));
                ((mg_v1)c.fSend)(st_lbl, c.fSel("setTextColor:"), mg_rgb(&c, 0xEF234Au, 1.0));
            }
        }
        // Reap only tracked viewer child processes so we never steal g_mg_host_pid's exit status.
        int wst = 0;
        for (int i = 0; i < 32; ++i) {
            if (g_mg_viewer_pids[i] > 0 && waitpid(g_mg_viewer_pids[i], &wst, WNOHANG) != 0) {
                g_mg_viewer_pids[i] = 0;
            }
        }

        MgId untilDate = ((mg_date)c.fSend)(c.fCls("NSDate"), c.fSel("dateWithTimeIntervalSinceNow:"), 0.03);
        for (;;) {
            MgId ev = ((mg_next_ev)c.fSend)(nsApp, c.fSel("nextEventMatchingMask:untilDate:inMode:dequeue:"),
                                            ~0ULL, untilDate, rlMode, 1u);
            if (!ev) break;
            untilDate = NULL;

            uint64_t etype = ((mg_u64)c.fSend)(ev, c.fSel("type"));
            if (etype == 1 /* LeftMouseDown */) {
                MgPoint pt = ((mg_pt)c.fSend)(ev, c.fSel("locationInWindow"));
                pressed_copy = -1;
                for (int i = 0; i < 3; ++i) {
                    if (copy_values[i][0] && mg_pt_in_rect(pt, copy_buttons[i].rc)) pressed_copy = i;
                }
                if (pressed_copy >= 0) continue;
            } else if (etype == 2 /* LeftMouseUp */) {
                MgPoint pt = ((mg_pt)c.fSend)(ev, c.fSel("locationInWindow"));
                if (pressed_copy >= 0) {
                    int idx = pressed_copy;
                    pressed_copy = -1;
                    if (mg_pt_in_rect(pt, copy_buttons[idx].rc) && mg_copy_pairing(&c, copy_values[idx])) {
                        for (int i = 0; i < 3; ++i) {
                            mg_btn_set(&c, &copy_buttons[i], i == idx ? "Copied!" : copy_labels[i],
                                       0x1E2029u, i == idx ? 0x10B981u : 0x323644u);
                        }
                    }
                    continue;
                }
                if (mg_pt_in_rect(pt, host_btn.rc)) {
                    if (g_mg_host_pid > 0) {
                        mg_stop_child(&g_mg_host_pid, &g_mg_host_fd);
                        cur_code[0] = cur_id[0] = cur_pin[0] = '\0';
                        pressed_copy = -1;
                        mg_reset_share(&c, fps, &host_btn, copy_buttons, copy_labels, id_lbl, pin_lbl, code_lbl);
                        ((mg_v1)c.fSend)(st_lbl, c.fSel("setStringValue:"), mg_ns(&c, "Stopped · Needs Screen Recording + Accessibility"));
                        ((mg_v1)c.fSend)(st_lbl, c.fSel("setTextColor:"), mg_rgb(&c, 0x9CA3B2u, 1.0));
                    } else if (mg_start_host(self_exe, ((mg_u64)c.fSend)(fps, c.fSel("selectedSegment")) == 1,
                                             &g_mg_host_pid, &g_mg_host_fd) == 0) {
                        ipc_len = 0; ipc_buf[0] = '\0'; last_msg[0] = '\0';
                        ((mg_vbool)c.fSend)(fps, c.fSel("setEnabled:"), 0u);
                        mg_btn_set(&c, &host_btn, "Stop Host", 0x2A151Bu, 0x9E1934u);
                        ((mg_v1)c.fSend)(st_lbl, c.fSel("setStringValue:"), mg_ns(&c, "Starting host..."));
                    }
                    continue;
                }
                if (mg_pt_in_rect(pt, conn_btn.rc)) {
                    mg_connect(&c, self_exe, target_in, pin_in, quality);
                    continue;
                }
            } else if (etype == 10 /* KeyDown */) {
                uint64_t mf = ((mg_u64)c.fSend)(ev, c.fSel("modifierFlags"));
                uint16_t kc = ((mg_u16)c.fSend)(ev, c.fSel("keyCode"));
                if ((mf & (1ULL << 20)) != 0 /* Command */) {
                    const char *sel_name = NULL;
                    if (kc == 9) sel_name = "paste:";
                    else if (kc == 8) sel_name = "copy:";
                    else if (kc == 7) sel_name = "cut:";
                    else if (kc == 0) sel_name = "selectAll:";
                    if (sel_name) {
                        ((mg_send_act)c.fSend)(nsApp, c.fSel("sendAction:to:from:"), c.fSel(sel_name), NULL, NULL);
                        continue;
                    }
                } else if (kc == 36 /* Return */) {
                    MgId fr = ((mg_m0)c.fSend)(win, c.fSel("firstResponder"));
                    MgId del = (fr && ((uint8_t (*)(MgId, MgSel, MgSel))c.fSend)(fr, c.fSel("respondsToSelector:"), c.fSel("delegate")))
                        ? ((mg_m0)c.fSend)(fr, c.fSel("delegate"))
                        : NULL;
                    if (fr == target_in || fr == pin_in || del == target_in || del == pin_in) {
                        if (mg_connect(&c, self_exe, target_in, pin_in, quality)) continue;
                    }
                }
            }
            ((mg_v1)c.fSend)(nsApp, c.fSel("sendEvent:"), ev);
        }
        if (pool && fPoolPop) fPoolPop(pool);
    }

    mg_stop_child(&g_mg_host_pid, &g_mg_host_fd);
    return 0;
}
#endif
