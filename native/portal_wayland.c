// BloodDesk native Linux Wayland backend using XDG Desktop Portal (ScreenCast + RemoteDesktop)
// and PipeWire video capture, loaded purely via dlopen() so zero new runtime DT_NEEDED deps are added.
//
// Portal session/PipeWire/RemoteDesktop D-Bus flow adapted from blooddownunder/vein
// (MIT License, Copyright (c) 2026 Upcastr, https://github.com/blooddownunder/vein).
// Note: optional libei acceleration (ConnectToEIS) can be layered on later for lower-latency input.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>

#if defined(__linux__) && __has_include(<pipewire/pipewire.h>) && __has_include(<spa/param/video/format-utils.h>) && __has_include(<systemd/sd-bus.h>)

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>
#include <systemd/sd-bus.h>

#define BD_PORTAL_APP_ID   "com.blooddesk.app"
#define BD_PORTAL_BUS      "org.freedesktop.portal.Desktop"
#define BD_PORTAL_PATH     "/org/freedesktop/portal/desktop"
#define BD_PORTAL_REMOTE   "org.freedesktop.portal.RemoteDesktop"
#define BD_PORTAL_CAST     "org.freedesktop.portal.ScreenCast"
#define BD_PORTAL_SESSION  "org.freedesktop.portal.Session"
#define BD_PORTAL_REQUEST  "org.freedesktop.portal.Request"
#define BD_PORTAL_MAX_DIM  8192u
#define BD_PORTAL_QUEUE    4096u
#define BD_PORTAL_WAIT_US  60000000ull

typedef enum { PS_SHUT = 0, PS_OPEN, PS_LOCKED, PS_STOPPED } BdPortalState;

typedef enum {
    PEV_MOVE = 1,
    PEV_BUTTON,
    PEV_WHEEL,
    PEV_KEY
} BdPortalEvKind;

typedef struct {
    BdPortalEvKind kind;
    int32_t a;
    int32_t b;
    double x;
    double y;
} BdPortalEv;

typedef struct {
    int fd;
    uint32_t node;
} BdRemoteTarget;

/* Runtime-loaded libsystemd.so.0 symbols (keeps DT_NEEDED clean). */
static void *g_lib_sd = NULL;
static int (*p_sd_bus_open_user)(sd_bus **);
static sd_bus *(*p_sd_bus_flush_close_unref)(sd_bus *);
static int (*p_sd_bus_call_method)(sd_bus *, const char *, const char *, const char *, const char *, sd_bus_error *, sd_bus_message **, const char *, ...);
static int (*p_sd_bus_get_property_trivial)(sd_bus *, const char *, const char *, const char *, const char *, sd_bus_error *, char, void *);
static int (*p_sd_bus_match_signal)(sd_bus *, sd_bus_slot **, const char *, const char *, const char *, const char *, sd_bus_message_handler_t, void *);
static int (*p_sd_bus_message_new_method_call)(sd_bus *, sd_bus_message **, const char *, const char *, const char *, const char *);
static int (*p_sd_bus_message_append)(sd_bus_message *, const char *, ...);
static int (*p_sd_bus_message_open_container)(sd_bus_message *, char, const char *);
static int (*p_sd_bus_message_close_container)(sd_bus_message *);
static int (*p_sd_bus_message_enter_container)(sd_bus_message *, char, const char *);
static int (*p_sd_bus_message_exit_container)(sd_bus_message *);
static int (*p_sd_bus_message_read)(sd_bus_message *, const char *, ...);
static int (*p_sd_bus_message_skip)(sd_bus_message *, const char *);
static const char *(*p_sd_bus_message_get_path)(sd_bus_message *);
static sd_bus_message *(*p_sd_bus_message_unref)(sd_bus_message *);
static int (*p_sd_bus_call)(sd_bus *, sd_bus_message *, uint64_t, sd_bus_error *, sd_bus_message **);
static int (*p_sd_bus_process)(sd_bus *, sd_bus_message **);
static int (*p_sd_bus_wait)(sd_bus *, uint64_t);
static int (*p_sd_bus_get_timeout)(sd_bus *, uint64_t *);
static int (*p_sd_bus_get_fd)(sd_bus *);
static int (*p_sd_bus_get_events)(sd_bus *);
static void (*p_sd_bus_error_free)(sd_bus_error *);

/* Runtime-loaded libpipewire-0.3.so.0 symbols (pw_loop_invoke is inline in headers). */
static void *g_lib_pw = NULL;
static void (*p_pw_init)(int *, char ***);
static struct pw_thread_loop *(*p_pw_thread_loop_new)(const char *, const struct spa_dict *);
static struct pw_loop *(*p_pw_thread_loop_get_loop)(struct pw_thread_loop *);
static int (*p_pw_thread_loop_start)(struct pw_thread_loop *);
static void (*p_pw_thread_loop_stop)(struct pw_thread_loop *);
static void (*p_pw_thread_loop_destroy)(struct pw_thread_loop *);
static struct pw_context *(*p_pw_context_new)(struct pw_loop *, struct pw_properties *, size_t);
static void (*p_pw_context_destroy)(struct pw_context *);
static struct pw_core *(*p_pw_context_connect_fd)(struct pw_context *, int, struct pw_properties *, size_t);
static int (*p_pw_core_disconnect)(struct pw_core *);
static struct pw_properties *(*p_pw_properties_new)(const char *, ...);
static struct pw_stream *(*p_pw_stream_new)(struct pw_core *, const char *, struct pw_properties *);
static void (*p_pw_stream_destroy)(struct pw_stream *);
static void (*p_pw_stream_add_listener)(struct pw_stream *, struct spa_hook *, const struct pw_stream_events *, void *);
static int (*p_pw_stream_connect)(struct pw_stream *, enum pw_direction, uint32_t, enum pw_stream_flags, const struct spa_pod **, uint32_t);
static int (*p_pw_stream_update_params)(struct pw_stream *, const struct spa_pod **, uint32_t);
static struct pw_buffer *(*p_pw_stream_dequeue_buffer)(struct pw_stream *);
static int (*p_pw_stream_queue_buffer)(struct pw_stream *, struct pw_buffer *);

static pthread_mutex_t g_start_mu = PTHREAD_MUTEX_INITIALIZER;

static struct {
    /* Bus thread owned state. */
    sd_bus *bus;
    BdPortalState state;
    uint64_t retry_at;
    char session[256];
    char waiting[256];
    char token[256];
    char token_path[512];
    int answered;
    int closed;
    int casting;
    int complained;
    int gnome;
    int has_remote;
    int input_retry;
    uint32_t avail_dev_types;
    uint32_t avail_cursor_modes;
    uint32_t avail_src_types;
    uint32_t answer;
    uint32_t node;
    uint32_t devices;
    int32_t logical_w;
    int32_t logical_h;
    int held[256];
    int button[8];
    int moved;
    double move_nx;
    double move_ny;

    /* Shared atomics and wake eventfd. */
    int wake_fd;
    _Atomic int active;
    _Atomic int failed;
    _Atomic int has_mouse;
    _Atomic int has_kbd;
    _Atomic int lost;
    _Atomic int stop_req;
    _Atomic uint32_t now_w;
    _Atomic uint32_t now_h;
    _Atomic uint32_t first_w;

    /* Startup synchronization. */
    pthread_mutex_t init_mu;
    pthread_cond_t init_cond;
    int init_done;
    int init_ok;

    /* Input event queue guarded by ev_mu. */
    pthread_mutex_t ev_mu;
    BdPortalEv queue[BD_PORTAL_QUEUE];
    uint32_t head;
    uint32_t tail;

    /* PipeWire thread owned handles + mutex-guarded frame buffer. */
    struct pw_thread_loop *loop;
    struct pw_context *ctx;
    struct pw_core *core;
    struct pw_stream *stream;
    struct spa_hook hook;
    pthread_mutex_t px_mu;
    pthread_cond_t px_cond;
    uint8_t *px;
    uint8_t *px_back;
    int px_reading;
    int px_pending;
    uint32_t w;
    uint32_t h;
    uint32_t fmt;
    int has_frame;
    _Atomic uint64_t frame_seq;
    _Atomic uint64_t last_cap_seq;
} P = {
    .wake_fd = -1,
    .init_mu = PTHREAD_MUTEX_INITIALIZER,
    .init_cond = PTHREAD_COND_INITIALIZER,
    .ev_mu = PTHREAD_MUTEX_INITIALIZER,
    .px_mu = PTHREAD_MUTEX_INITIALIZER,
    .px_cond = PTHREAD_COND_INITIALIZER
};

static uint64_t portal_now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ull;
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000L);
}

static void portal_wake(void) {
    if (P.wake_fd < 0) return;
    uint64_t one = 1;
    if (write(P.wake_fd, &one, sizeof(one)) < 0) {}
}

static int load_portal_libs(void) {
    if (g_lib_sd && g_lib_pw) return 0;

    g_lib_sd = dlopen("libsystemd.so.0", RTLD_LAZY);
    if (!g_lib_sd) return -1;

    p_sd_bus_open_user = (int (*)(sd_bus **))dlsym(g_lib_sd, "sd_bus_open_user");
    p_sd_bus_flush_close_unref = (sd_bus *(*)(sd_bus *))dlsym(g_lib_sd, "sd_bus_flush_close_unref");
    p_sd_bus_call_method = (int (*)(sd_bus *, const char *, const char *, const char *, const char *, sd_bus_error *, sd_bus_message **, const char *, ...))dlsym(g_lib_sd, "sd_bus_call_method");
    p_sd_bus_get_property_trivial = (int (*)(sd_bus *, const char *, const char *, const char *, const char *, sd_bus_error *, char, void *))dlsym(g_lib_sd, "sd_bus_get_property_trivial");
    p_sd_bus_match_signal = (int (*)(sd_bus *, sd_bus_slot **, const char *, const char *, const char *, const char *, sd_bus_message_handler_t, void *))dlsym(g_lib_sd, "sd_bus_match_signal");
    p_sd_bus_message_new_method_call = (int (*)(sd_bus *, sd_bus_message **, const char *, const char *, const char *, const char *))dlsym(g_lib_sd, "sd_bus_message_new_method_call");
    p_sd_bus_message_append = (int (*)(sd_bus_message *, const char *, ...))dlsym(g_lib_sd, "sd_bus_message_append");
    p_sd_bus_message_open_container = (int (*)(sd_bus_message *, char, const char *))dlsym(g_lib_sd, "sd_bus_message_open_container");
    p_sd_bus_message_close_container = (int (*)(sd_bus_message *))dlsym(g_lib_sd, "sd_bus_message_close_container");
    p_sd_bus_message_enter_container = (int (*)(sd_bus_message *, char, const char *))dlsym(g_lib_sd, "sd_bus_message_enter_container");
    p_sd_bus_message_exit_container = (int (*)(sd_bus_message *))dlsym(g_lib_sd, "sd_bus_message_exit_container");
    p_sd_bus_message_read = (int (*)(sd_bus_message *, const char *, ...))dlsym(g_lib_sd, "sd_bus_message_read");
    p_sd_bus_message_skip = (int (*)(sd_bus_message *, const char *))dlsym(g_lib_sd, "sd_bus_message_skip");
    p_sd_bus_message_get_path = (const char *(*)(sd_bus_message *))dlsym(g_lib_sd, "sd_bus_message_get_path");
    p_sd_bus_message_unref = (sd_bus_message *(*)(sd_bus_message *))dlsym(g_lib_sd, "sd_bus_message_unref");
    p_sd_bus_call = (int (*)(sd_bus *, sd_bus_message *, uint64_t, sd_bus_error *, sd_bus_message **))dlsym(g_lib_sd, "sd_bus_call");
    p_sd_bus_process = (int (*)(sd_bus *, sd_bus_message **))dlsym(g_lib_sd, "sd_bus_process");
    p_sd_bus_wait = (int (*)(sd_bus *, uint64_t))dlsym(g_lib_sd, "sd_bus_wait");
    p_sd_bus_get_timeout = (int (*)(sd_bus *, uint64_t *))dlsym(g_lib_sd, "sd_bus_get_timeout");
    p_sd_bus_get_fd = (int (*)(sd_bus *))dlsym(g_lib_sd, "sd_bus_get_fd");
    p_sd_bus_get_events = (int (*)(sd_bus *))dlsym(g_lib_sd, "sd_bus_get_events");
    p_sd_bus_error_free = (void (*)(sd_bus_error *))dlsym(g_lib_sd, "sd_bus_error_free");

    if (!p_sd_bus_open_user || !p_sd_bus_flush_close_unref || !p_sd_bus_call_method ||
        !p_sd_bus_get_property_trivial || !p_sd_bus_match_signal || !p_sd_bus_message_new_method_call ||
        !p_sd_bus_message_append || !p_sd_bus_message_open_container || !p_sd_bus_message_close_container ||
        !p_sd_bus_message_enter_container || !p_sd_bus_message_exit_container || !p_sd_bus_message_read ||
        !p_sd_bus_message_skip || !p_sd_bus_message_get_path || !p_sd_bus_message_unref ||
        !p_sd_bus_call || !p_sd_bus_process || !p_sd_bus_wait || !p_sd_bus_get_timeout ||
        !p_sd_bus_get_fd || !p_sd_bus_get_events || !p_sd_bus_error_free) {
        return -2;
    }

    g_lib_pw = dlopen("libpipewire-0.3.so.0", RTLD_LAZY);
    if (!g_lib_pw) return -3;

    p_pw_init = (void (*)(int *, char ***))dlsym(g_lib_pw, "pw_init");
    p_pw_thread_loop_new = (struct pw_thread_loop *(*)(const char *, const struct spa_dict *))dlsym(g_lib_pw, "pw_thread_loop_new");
    p_pw_thread_loop_get_loop = (struct pw_loop *(*)(struct pw_thread_loop *))dlsym(g_lib_pw, "pw_thread_loop_get_loop");
    p_pw_thread_loop_start = (int (*)(struct pw_thread_loop *))dlsym(g_lib_pw, "pw_thread_loop_start");
    p_pw_thread_loop_stop = (void (*)(struct pw_thread_loop *))dlsym(g_lib_pw, "pw_thread_loop_stop");
    p_pw_thread_loop_destroy = (void (*)(struct pw_thread_loop *))dlsym(g_lib_pw, "pw_thread_loop_destroy");
    p_pw_context_new = (struct pw_context *(*)(struct pw_loop *, struct pw_properties *, size_t))dlsym(g_lib_pw, "pw_context_new");
    p_pw_context_destroy = (void (*)(struct pw_context *))dlsym(g_lib_pw, "pw_context_destroy");
    p_pw_context_connect_fd = (struct pw_core *(*)(struct pw_context *, int, struct pw_properties *, size_t))dlsym(g_lib_pw, "pw_context_connect_fd");
    p_pw_core_disconnect = (int (*)(struct pw_core *))dlsym(g_lib_pw, "pw_core_disconnect");
    p_pw_properties_new = (struct pw_properties *(*)(const char *, ...))dlsym(g_lib_pw, "pw_properties_new");
    p_pw_stream_new = (struct pw_stream *(*)(struct pw_core *, const char *, struct pw_properties *))dlsym(g_lib_pw, "pw_stream_new");
    p_pw_stream_destroy = (void (*)(struct pw_stream *))dlsym(g_lib_pw, "pw_stream_destroy");
    p_pw_stream_add_listener = (void (*)(struct pw_stream *, struct spa_hook *, const struct pw_stream_events *, void *))dlsym(g_lib_pw, "pw_stream_add_listener");
    p_pw_stream_connect = (int (*)(struct pw_stream *, enum pw_direction, uint32_t, enum pw_stream_flags, const struct spa_pod **, uint32_t))dlsym(g_lib_pw, "pw_stream_connect");
    p_pw_stream_update_params = (int (*)(struct pw_stream *, const struct spa_pod **, uint32_t))dlsym(g_lib_pw, "pw_stream_update_params");
    p_pw_stream_dequeue_buffer = (struct pw_buffer *(*)(struct pw_stream *))dlsym(g_lib_pw, "pw_stream_dequeue_buffer");
    p_pw_stream_queue_buffer = (int (*)(struct pw_stream *, struct pw_buffer *))dlsym(g_lib_pw, "pw_stream_queue_buffer");

    if (!p_pw_init || !p_pw_thread_loop_new || !p_pw_thread_loop_get_loop || !p_pw_thread_loop_start ||
        !p_pw_thread_loop_stop || !p_pw_thread_loop_destroy || !p_pw_context_new || !p_pw_context_destroy ||
        !p_pw_context_connect_fd || !p_pw_core_disconnect || !p_pw_properties_new || !p_pw_stream_new ||
        !p_pw_stream_destroy || !p_pw_stream_add_listener || !p_pw_stream_connect ||
        !p_pw_stream_update_params || !p_pw_stream_dequeue_buffer || !p_pw_stream_queue_buffer) {
        return -4;
    }

    return 0;
}

static void init_token_path(void) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[448];
    P.token_path[0] = '\0';
    if (xdg && xdg[0]) {
        mkdir(xdg, 0700);
        int n = snprintf(dir, sizeof(dir), "%s/blooddesk", xdg);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return;
    } else if (home && home[0]) {
        char base[400];
        int nb = snprintf(base, sizeof(base), "%s/.config", home);
        if (nb <= 0 || (size_t)nb >= sizeof(base)) return;
        mkdir(base, 0700);
        int n = snprintf(dir, sizeof(dir), "%s/blooddesk", base);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return;
    } else {
        return;
    }
    mkdir(dir, 0700);
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    int nt = snprintf(P.token_path, sizeof(P.token_path), "%s/portal-token", dir);
    if (nt <= 0 || (size_t)nt >= sizeof(P.token_path)) P.token_path[0] = '\0';
}

static void portal_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static void keep_token(void) {
    if (!P.token_path[0] || !P.token[0]) return;
    char tmp[544];
    int nt = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", P.token_path);
    if (nt <= 0 || (size_t)nt >= sizeof(tmp)) return;
    int fd = mkstemp(tmp);
    if (fd < 0) return;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(tmp);
        return;
    }
    const char *p = P.token;
    size_t rem = strlen(P.token);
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
    if (!ok || rename(tmp, P.token_path) != 0) unlink(tmp);
}

static void find_token(void) {
    portal_wipe(P.token, sizeof(P.token));
    if (!P.token_path[0]) return;
    int fd = open(P.token_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    ssize_t n = read(fd, P.token, sizeof(P.token) - 1u);
    close(fd);
    if (n > 0) P.token[n] = '\0';
    else portal_wipe(P.token, sizeof(P.token));
}

/* ------------------------------------------------------------------------- */
/* PipeWire video thread                                                     */

static void clear_pixels(void) {
    pthread_mutex_lock(&P.px_mu);
    while (P.px_reading) pthread_cond_wait(&P.px_cond, &P.px_mu);
    free(P.px);
    free(P.px_back);
    P.px = NULL;
    P.px_back = NULL;
    P.px_pending = 0;
    P.w = 0u;
    P.h = 0u;
    P.fmt = 0u;
    P.has_frame = 0;
    atomic_store(&P.frame_seq, 0u);
    atomic_store(&P.last_cap_seq, 0u);
    pthread_mutex_unlock(&P.px_mu);
    atomic_store(&P.now_w, 0u);
    atomic_store(&P.now_h, 0u);
}

static void on_format(void *arg, uint32_t id, const struct spa_pod *pod) {
    (void)arg;
    struct spa_video_info_raw info;
    memset(&info, 0, sizeof(info));
    if (id != SPA_PARAM_Format || !pod || spa_format_video_raw_parse(pod, &info) < 0) return;
    uint32_t w = info.size.width;
    uint32_t h = info.size.height;
    if (!w || !h || w > BD_PORTAL_MAX_DIM || h > BD_PORTAL_MAX_DIM) {
        clear_pixels();
        fprintf(stderr, "[blooddesk] portal stream reported unsupported size %ux%u\n", w, h);
        return;
    }

    pthread_mutex_lock(&P.px_mu);
    if (w != P.w || h != P.h || info.format != P.fmt) {
        uint8_t *nb0 = (uint8_t *)calloc((size_t)w * (size_t)h, 4u);
        uint8_t *nb1 = nb0 ? (uint8_t *)calloc((size_t)w * (size_t)h, 4u) : NULL;
        if (!nb0 || !nb1) {
            free(nb0);
            free(nb1);
            pthread_mutex_unlock(&P.px_mu);
            return;
        }
        while (P.px_reading) pthread_cond_wait(&P.px_cond, &P.px_mu);
        free(P.px);
        free(P.px_back);
        P.px = nb0;
        P.px_back = nb1;
        P.px_pending = 0;
        P.w = w;
        P.h = h;
        P.fmt = info.format;
        P.has_frame = 0;
        atomic_store(&P.frame_seq, 0u);
        atomic_store(&P.last_cap_seq, 0u);
    }
    pthread_mutex_unlock(&P.px_mu);

    atomic_store(&P.first_w, w);
    atomic_store(&P.now_w, w);
    atomic_store(&P.now_h, h);

    uint8_t buf[512];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(buf, sizeof(buf));
    const struct spa_pod *params[2];
    params[0] = (const struct spa_pod *)spa_pod_builder_add_object(
        &b, SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
        SPA_PARAM_BUFFERS_buffers, SPA_POD_CHOICE_RANGE_Int(4, 2, 8),
        SPA_PARAM_BUFFERS_dataType, SPA_POD_CHOICE_FLAGS_Int((1 << SPA_DATA_MemPtr) | (1 << SPA_DATA_MemFd)));
    params[1] = (const struct spa_pod *)spa_pod_builder_add_object(
        &b, SPA_TYPE_OBJECT_ParamMeta, SPA_PARAM_Meta,
        SPA_PARAM_META_type, SPA_POD_Id(SPA_META_Header),
        SPA_PARAM_META_size, SPA_POD_Int(sizeof(struct spa_meta_header)));
    p_pw_stream_update_params(P.stream, params, 2u);
}

static int has_picture(const struct spa_buffer *b, uint32_t w, uint32_t h) {
    if (!b || !b->n_datas || !w || !h) return 0;
    const struct spa_meta_header *hdr = (const struct spa_meta_header *)spa_buffer_find_meta_data(b, SPA_META_Header, sizeof(*hdr));
    const struct spa_data *d = &b->datas[0];
    if (!d->data || !d->chunk) return 0;
    if ((hdr && (hdr->flags & SPA_META_HEADER_FLAG_CORRUPTED)) || (d->chunk->flags & SPA_CHUNK_FLAG_CORRUPTED)) return 0;
    if (!d->chunk->size || d->chunk->stride < (int32_t)(w * 4u)) return 0;
    return d->chunk->offset <= d->maxsize &&
           (uint64_t)(uint32_t)d->chunk->stride * (uint64_t)(h - 1u) + (uint64_t)w * 4u <= (uint64_t)(d->maxsize - d->chunk->offset);
}

static void on_process(void *arg) {
    (void)arg;
    struct pw_buffer *b = NULL;
    struct pw_buffer *best = NULL;
    uint32_t cw = atomic_load(&P.now_w);
    uint32_t ch = atomic_load(&P.now_h);
    while ((b = p_pw_stream_dequeue_buffer(P.stream)) != NULL) {
        if (!has_picture(b->buffer, cw, ch)) {
            p_pw_stream_queue_buffer(P.stream, b);
            continue;
        }
        if (best) p_pw_stream_queue_buffer(P.stream, best);
        best = b;
    }
    if (!best) return;

    const struct spa_data *d = &best->buffer->datas[0];
    const uint8_t *from = SPA_PTROFF(d->data, d->chunk->offset, uint8_t);
    size_t src_stride = (size_t)(uint32_t)d->chunk->stride;

    pthread_mutex_lock(&P.px_mu);
    uint8_t *back = P.px_back;
    uint32_t pw = P.w;
    uint32_t ph = P.h;
    pthread_mutex_unlock(&P.px_mu);

    if (back && pw == cw && ph == ch) {
        size_t dst_stride = (size_t)pw * 4u;
        for (uint32_t y = 0; y < ph; y++) {
            memcpy(back + (size_t)y * dst_stride, from + (size_t)y * src_stride, dst_stride);
        }
        pthread_mutex_lock(&P.px_mu);
        if (P.px_back == back && P.px && P.w == pw && P.h == ph) {
            if (!P.px_reading) {
                uint8_t *tmp = P.px;
                P.px = P.px_back;
                P.px_back = tmp;
                P.px_pending = 0;
                P.has_frame = 1;
                atomic_fetch_add(&P.frame_seq, 1u);
                pthread_cond_broadcast(&P.px_cond);
            } else {
                P.px_pending = 1;
            }
        }
        pthread_mutex_unlock(&P.px_mu);
    }

    p_pw_stream_queue_buffer(P.stream, best);
}

static void on_state(void *arg, enum pw_stream_state old_st, enum pw_stream_state new_st, const char *err) {
    (void)arg;
    if (old_st == PW_STREAM_STATE_STREAMING && new_st != old_st) {
        atomic_store(&P.lost, 1);
        portal_wake();
    }
    if (new_st == PW_STREAM_STATE_STREAMING) {
        atomic_store(&P.lost, 0);
    }
    if (new_st == PW_STREAM_STATE_ERROR) {
        fprintf(stderr, "[blooddesk] portal PipeWire error: %s\n", err ? err : "unknown");
    }
}

static const struct pw_stream_events g_stream_events = {
    .version = PW_VERSION_STREAM_EVENTS,
    .state_changed = on_state,
    .param_changed = on_format,
    .process = on_process
};

static int cast_stream(struct spa_loop *l, bool async, uint32_t seq, const void *data, size_t size, void *arg) {
    (void)l; (void)async; (void)seq; (void)size; (void)arg;
    const BdRemoteTarget *r = (const BdRemoteTarget *)data;
    if (P.stream) {
        p_pw_stream_destroy(P.stream);
        P.stream = NULL;
    }
    if (P.core) {
        p_pw_core_disconnect(P.core);
        P.core = NULL;
    }
    clear_pixels();
    if (r->fd < 0) return 0;

    P.core = p_pw_context_connect_fd(P.ctx, r->fd, NULL, 0);
    if (!P.core) {
        close(r->fd);
    } else {
        P.stream = p_pw_stream_new(
            P.core, "blooddesk-screen",
            p_pw_properties_new(
                PW_KEY_MEDIA_TYPE, "Video",
                PW_KEY_MEDIA_CATEGORY, "Capture",
                PW_KEY_MEDIA_ROLE, "Screen",
                NULL));
    }
    if (!P.stream) {
        fprintf(stderr, "[blooddesk] portal PipeWire stream creation failed\n");
        return 0;
    }

    uint8_t buf[1024];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(buf, sizeof(buf));
    const struct spa_pod *fmt = (const struct spa_pod *)spa_pod_builder_add_object(
        &b, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
        SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
        SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
        SPA_FORMAT_VIDEO_format, SPA_POD_CHOICE_ENUM_Id(3, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRA),
        SPA_FORMAT_VIDEO_size, SPA_POD_CHOICE_RANGE_Rectangle(&SPA_RECTANGLE(1920, 1080), &SPA_RECTANGLE(1, 1), &SPA_RECTANGLE(BD_PORTAL_MAX_DIM, BD_PORTAL_MAX_DIM)),
        SPA_FORMAT_VIDEO_framerate, SPA_POD_CHOICE_RANGE_Fraction(&SPA_FRACTION(60, 1), &SPA_FRACTION(0, 1), &SPA_FRACTION(240, 1)));

    spa_zero(P.hook);
    p_pw_stream_add_listener(P.stream, &P.hook, &g_stream_events, NULL);
    enum pw_stream_flags flags = (enum pw_stream_flags)(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS);
    if (p_pw_stream_connect(P.stream, PW_DIRECTION_INPUT, r->node, flags, &fmt, 1u) < 0) {
        fprintf(stderr, "[blooddesk] portal PipeWire stream connect failed\n");
    }
    return 0;
}

static int set_pictures_fd(int fd) {
    if (!P.loop) {
        if (fd >= 0) close(fd);
        return -1;
    }
    BdRemoteTarget r = { .fd = fd, .node = P.node };
    int rc = pw_loop_invoke(p_pw_thread_loop_get_loop(P.loop), cast_stream, 0u, &r, sizeof(r), false, NULL);
    if (rc < 0 && fd >= 0) close(fd);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* D-Bus portal session & RemoteDesktop input thread                         */

static int read_streams(sd_bus_message *m) {
    int r = p_sd_bus_message_enter_container(m, 'v', "a(ua{sv})");
    if (r < 0) return r;
    r = p_sd_bus_message_enter_container(m, 'a', "(ua{sv})");
    if (r < 0) return r;
    for (int first = 1; (r = p_sd_bus_message_enter_container(m, 'r', "ua{sv}")) > 0; first = 0) {
        uint32_t node = 0u;
        if ((r = p_sd_bus_message_read(m, "u", &node)) < 0) return r;
        if ((r = p_sd_bus_message_enter_container(m, 'a', "{sv}")) < 0) return r;
        if (first) {
            P.node = node;
            P.logical_w = 0;
            P.logical_h = 0;
        }
        while ((r = p_sd_bus_message_enter_container(m, 'e', "sv")) > 0) {
            const char *k = NULL;
            if ((r = p_sd_bus_message_read(m, "s", &k)) < 0) return r;
            if (first && k && strcmp(k, "size") == 0) {
                r = p_sd_bus_message_read(m, "v", "(ii)", &P.logical_w, &P.logical_h);
            } else {
                r = p_sd_bus_message_skip(m, "v");
            }
            if (r < 0 || (r = p_sd_bus_message_exit_container(m)) < 0) return r;
        }
        if (r < 0 || (r = p_sd_bus_message_exit_container(m)) < 0 || (r = p_sd_bus_message_exit_container(m)) < 0) return r;
    }
    if (r < 0) return r;
    r = p_sd_bus_message_exit_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_exit_container(m);
}

static int on_response(sd_bus_message *m, void *arg, sd_bus_error *e) {
    (void)arg; (void)e;
    const char *path = p_sd_bus_message_get_path(m);
    if (!path || !P.waiting[0] || strcmp(path, P.waiting) != 0) return 0;
    P.answered = 1;
    P.answer = 2u;
    uint32_t code = 2u;
    char new_tok[sizeof(P.token)];
    new_tok[0] = '\0';
    int got_tok = 0;
    if (p_sd_bus_message_read(m, "u", &code) < 0 || p_sd_bus_message_enter_container(m, 'a', "{sv}") < 0) return 0;
    while (p_sd_bus_message_enter_container(m, 'e', "sv") > 0) {
        const char *k = NULL;
        const char *s = NULL;
        int r = 0;
        if (p_sd_bus_message_read(m, "s", &k) < 0) return 0;
        if (k && strcmp(k, "session_handle") == 0) {
            r = p_sd_bus_message_read(m, "v", "s", &s);
            if (r >= 0 && s) snprintf(P.session, sizeof(P.session), "%s", s);
        } else if (k && strcmp(k, "restore_token") == 0) {
            r = p_sd_bus_message_read(m, "v", "s", &s);
            if (r >= 0 && s) {
                snprintf(new_tok, sizeof(new_tok), "%s", s);
                got_tok = 1;
            }
        } else if (k && strcmp(k, "devices") == 0) {
            r = p_sd_bus_message_read(m, "v", "u", &P.devices);
        } else if (k && strcmp(k, "streams") == 0) {
            r = read_streams(m);
        } else {
            r = p_sd_bus_message_skip(m, "v");
        }
        if (r < 0 || p_sd_bus_message_exit_container(m) < 0) return 0;
    }
    if (code == 0u && got_tok) {
        snprintf(P.token, sizeof(P.token), "%s", new_tok);
        keep_token();
    }
    P.answer = code;
    return 0;
}

static int on_closed(sd_bus_message *m, void *arg, sd_bus_error *e) {
    (void)arg; (void)e;
    const char *path = p_sd_bus_message_get_path(m);
    if (path && P.session[0] && strcmp(path, P.session) == 0) P.closed = 1;
    return 0;
}

static sd_bus_message *call_new(const char *iface, const char *method, const char *parent, int with_session, int asks) {
    static uint32_t seq = 0u;
    sd_bus_message *m = NULL;
    char tok[32];
    snprintf(tok, sizeof(tok), "bdk%u", ++seq);
    if (p_sd_bus_message_new_method_call(P.bus, &m, BD_PORTAL_BUS, BD_PORTAL_PATH, iface, method) < 0) return NULL;
    if (with_session) p_sd_bus_message_append(m, "o", (const char *)P.session);
    if (parent) p_sd_bus_message_append(m, "s", parent);
    p_sd_bus_message_open_container(m, 'a', "{sv}");
    if (asks) p_sd_bus_message_append(m, "{sv}", "handle_token", "s", (const char *)tok);
    return m;
}

static uint32_t ask_portal(sd_bus_message *m, char *why, size_t why_len) {
    sd_bus_error e = SD_BUS_ERROR_NULL;
    sd_bus_message *back = NULL;
    const char *path = NULL;
    uint32_t answer = 2u;
    snprintf(why, why_len, "no answer");
    if (!m || p_sd_bus_message_close_container(m) < 0) goto out;
    int r = p_sd_bus_call(P.bus, m, BD_PORTAL_WAIT_US, &e, &back);
    if (r < 0 || p_sd_bus_message_read(back, "o", &path) < 0 || !path) {
        snprintf(why, why_len, "%s", e.message ? e.message : strerror(-r));
        goto out;
    }
    snprintf(P.waiting, sizeof(P.waiting), "%s", path);
    P.answered = 0;
    uint64_t deadline = portal_now_us() + BD_PORTAL_WAIT_US;
    while (!P.answered && !atomic_load(&P.stop_req)) {
        r = p_sd_bus_process(P.bus, NULL);
        if (r < 0) {
            snprintf(why, why_len, "D-Bus connection closed");
            answer = 2u;
            goto out;
        }
        if (r > 0) continue;
        uint64_t now = portal_now_us();
        if (now >= deadline) {
            snprintf(why, why_len, "permission prompt timed out");
            answer = 2u;
            goto out;
        }
        uint64_t wait_us = deadline - now;
        if (wait_us > 250000ull) wait_us = 250000ull;
        p_sd_bus_wait(P.bus, wait_us);
    }
    answer = P.answer;
    snprintf(why, why_len, "%s", answer == 1u ? "permission denied by user" : "portal rejected request");
out:
    P.waiting[0] = '\0';
    p_sd_bus_error_free(&e);
    if (back) p_sd_bus_message_unref(back);
    if (m) p_sd_bus_message_unref(m);
    return answer;
}

static void tell_in_order(sd_bus_message *m) {
    if (!m) return;
    sd_bus_error e = SD_BUS_ERROR_NULL;
    if (p_sd_bus_call(P.bus, m, 1000000ull, &e, NULL) < 0 && !P.complained) {
        P.complained = 1;
        fprintf(stderr, "[blooddesk] portal refused input: %s\n", e.message ? e.message : "no answer");
    }
    p_sd_bus_error_free(&e);
    p_sd_bus_message_unref(m);
}

static int screen_locked(void) {
    static const char *const targets[2][3] = {
        { "org.gnome.ScreenSaver", "/org/gnome/ScreenSaver", "org.gnome.ScreenSaver" },
        { "org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver" }
    };
    int locked = 0;
    for (int i = 0; i < 2 && !locked; i++) {
        sd_bus_message *m = NULL;
        if (p_sd_bus_call_method(P.bus, targets[i][0], targets[i][1], targets[i][2], "GetActive", NULL, &m, NULL) >= 0) {
            p_sd_bus_message_read(m, "b", &locked);
        }
        if (m) p_sd_bus_message_unref(m);
    }
    return locked;
}

static void shut_session(void) {
    if (P.casting) {
        set_pictures_fd(-1);
        P.casting = 0;
    }
    atomic_store(&P.first_w, 0u);
    atomic_store(&P.has_mouse, 0);
    atomic_store(&P.has_kbd, 0);
    if (P.session[0] && !P.closed && P.bus) {
        p_sd_bus_call_method(P.bus, BD_PORTAL_BUS, P.session, BD_PORTAL_SESSION, "Close", NULL, NULL, NULL);
    }
    P.session[0] = '\0';
    P.closed = 0;
    memset(P.held, 0, sizeof(P.held));
    memset(P.button, 0, sizeof(P.button));
    P.moved = 0;
}

static int open_pictures(void) {
    sd_bus_error e = SD_BUS_ERROR_NULL;
    sd_bus_message *back = NULL;
    sd_bus_message *m = call_new(BD_PORTAL_CAST, "OpenPipeWireRemote", NULL, 1, 0);
    int fd = -1;
    if (m && p_sd_bus_message_close_container(m) >= 0 &&
        p_sd_bus_call(P.bus, m, BD_PORTAL_WAIT_US, &e, &back) >= 0 &&
        p_sd_bus_message_read(back, "h", &fd) >= 0) {
        fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    }
    int ok = 0;
    if (fd >= 0) {
        if (set_pictures_fd(fd) >= 0) {
            P.casting = 1;
            ok = 1;
        } else {
            fprintf(stderr, "[blooddesk] portal PipeWire dispatch failed\n");
        }
    } else {
        fprintf(stderr, "[blooddesk] portal OpenPipeWireRemote failed: %s\n", e.message ? e.message : "no fd");
    }
    p_sd_bus_error_free(&e);
    if (back) p_sd_bus_message_unref(back);
    if (m) p_sd_bus_message_unref(m);
    return ok;
}

static int open_session(void) {
    char why[256];
    uint32_t no = 2u;
    int tried_cast_only = 0;
    /* Only true when this attempt actually sent restore_token to the portal.
       P.token may still hold an old token after a fallback retries without it. */
    int used_token;
    /* Scoped to this open_session() call so a ScreenCast-only fallback does not
       disable RemoteDesktop for later reopens (screen unlock / stream restart).
       Must sit above retry_open so the ScreenCast-only retry keeps has_remote=0. */
    int has_remote = P.has_remote;
    static uint32_t sess_seq = 0u;
    char session_tok[32];
retry_open:
    {
    const char *sess_iface = has_remote ? BD_PORTAL_REMOTE : BD_PORTAL_CAST;
    used_token = 0;
    P.closed = 0;
    P.complained = 0;

    snprintf(session_tok, sizeof(session_tok), "bds%u", ++sess_seq);
    sd_bus_message *m = call_new(sess_iface, "CreateSession", NULL, 0, 1);
    if (m) p_sd_bus_message_append(m, "{sv}", "session_handle_token", "s", session_tok);
    if ((no = ask_portal(m, why, sizeof(why))) != 0u) goto fail;

    if (has_remote) {
        uint32_t req_dev = P.avail_dev_types & 3u;
        m = call_new(BD_PORTAL_REMOTE, "SelectDevices", NULL, 1, 1);
        if (m) p_sd_bus_message_append(m, "{sv}{sv}", "types", "u", (uint32_t)req_dev, "persist_mode", "u", (uint32_t)2u);
        if (m && P.token[0] && p_sd_bus_message_append(m, "{sv}", "restore_token", "s", (const char *)P.token) >= 0) {
            used_token = 1;
        }
        if ((no = ask_portal(m, why, sizeof(why))) != 0u) {
            if (no == 1u) goto fail;
            /* Some portals (e.g. niri / older xdg-desktop-portal-gnome) reject persist_mode or restore_token.
               The retry deliberately omits restore_token, so no token was used for this attempt. */
            used_token = 0;
            m = call_new(BD_PORTAL_REMOTE, "SelectDevices", NULL, 1, 1);
            if (m) p_sd_bus_message_append(m, "{sv}", "types", "u", (uint32_t)req_dev);
            if ((no = ask_portal(m, why, sizeof(why))) != 0u) goto fail;
        }
    }

    /* Prefer cursor_mode=2 (embedded cursor inside PipeWire frame), else 1 (hidden), else 4 (metadata). */
    uint32_t cursor_mode = (P.avail_cursor_modes & 2u) ? 2u : ((P.avail_cursor_modes & 1u) ? 1u : ((P.avail_cursor_modes & 4u) ? 4u : 0u));
    m = call_new(BD_PORTAL_CAST, "SelectSources", NULL, 1, 1);
    if (m) {
        p_sd_bus_message_append(m, "{sv}{sv}", "types", "u", (uint32_t)1u, "multiple", "b", (int)0);
        if (cursor_mode != 0u) p_sd_bus_message_append(m, "{sv}", "cursor_mode", "u", (uint32_t)cursor_mode);
        if (!has_remote) {
            p_sd_bus_message_append(m, "{sv}", "persist_mode", "u", (uint32_t)2u);
            if (P.token[0] && p_sd_bus_message_append(m, "{sv}", "restore_token", "s", (const char *)P.token) >= 0) {
                used_token = 1;
            }
        }
    }
    if ((no = ask_portal(m, why, sizeof(why))) != 0u) {
        if (!has_remote && no != 1u) {
            /* Retry without persist_mode/restore_token for portals that reject them on SelectSources. */
            used_token = 0;
            m = call_new(BD_PORTAL_CAST, "SelectSources", NULL, 1, 1);
            if (m) {
                p_sd_bus_message_append(m, "{sv}{sv}", "types", "u", (uint32_t)1u, "multiple", "b", (int)0);
                if (cursor_mode != 0u) p_sd_bus_message_append(m, "{sv}", "cursor_mode", "u", (uint32_t)cursor_mode);
            }
            if ((no = ask_portal(m, why, sizeof(why))) != 0u) goto fail;
        } else {
            goto fail;
        }
    }

    P.node = 0u;
    P.devices = 0u;
    if ((no = ask_portal(call_new(sess_iface, "Start", "", 1, 1), why, sizeof(why))) != 0u) goto fail;
    if (!P.node) {
        snprintf(why, sizeof(why), "portal returned no PipeWire stream");
        goto fail;
    }

    /* GNOME's "Allow Remote Interaction" switch defaults to off while "Remember" defaults to on.
       A restored token can therefore carry devices=0 forever; drop it and ask once with a fresh
       session so the user can enable keyboard/pointer control. */
    if (used_token && has_remote && (P.devices & 3u) != 3u && !P.input_retry) {
        P.input_retry = 1;
        fprintf(stderr, "[blooddesk] portal restored screen-only permission (devices=0x%x); re-requesting remote interaction...\n", P.devices);
        portal_wipe(P.token, sizeof(P.token));
        if (P.token_path[0]) unlink(P.token_path);
        shut_session();
        goto retry_open;
    }

    atomic_store(&P.has_kbd, has_remote && ((P.devices & 1u) != 0u));
    atomic_store(&P.has_mouse, has_remote && ((P.devices & 2u) != 0u));
    if (has_remote && (P.devices & 3u) != 3u) {
        fprintf(stderr, "[blooddesk] portal granted screen capture without full input (devices=0x%x); on GNOME enable \"Allow Remote Interaction\" in the screen-sharing prompt\n", P.devices);
    }
    P.input_retry = 0;
    P.state = PS_OPEN;
    return 0;

fail:
    shut_session();
    if (no != 1u && has_remote && !tried_cast_only && P.avail_src_types != 0u) {
        fprintf(stderr, "[blooddesk] RemoteDesktop portal failed (%s); retrying ScreenCast-only...\n", why);
        has_remote = 0;
        tried_cast_only = 1;
        goto retry_open;
    }
    if (screen_locked()) {
        P.state = PS_LOCKED;
        P.retry_at = portal_now_us() + 2000000ull;
    } else {
        fprintf(stderr, "[blooddesk] portal session failed: %s\n", why);
        if (getenv("NIRI_SOCKET")) {
            fprintf(stderr, "[blooddesk] niri hint: ensure xdg-desktop-portal-gnome and pipewire are installed and running.\n");
        }
        P.state = (no == 1u) ? PS_STOPPED : PS_SHUT;
        P.retry_at = UINT64_MAX;
    }
    return -1;
    }
}

static void do_point(void) {
    P.moved = 0;
    if (!atomic_load(&P.has_mouse)) return;
    uint32_t w = atomic_load(&P.now_w);
    uint32_t h = atomic_load(&P.now_h);
    uint32_t first = atomic_load(&P.first_w);
    if (!w || !h) return;
    double px = P.move_nx * (double)(w - 1u) + 0.25;
    double py = P.move_ny * (double)(h - 1u) + 0.25;
    /* GNOME uses pixel coordinates; KDE Plasma and others use logical stream size units. */
    double k = (P.logical_w > 0 && first && !P.gnome) ? ((double)P.logical_w / (double)first) : 1.0;
    sd_bus_message *m = call_new(BD_PORTAL_REMOTE, "NotifyPointerMotionAbsolute", NULL, 1, 0);
    if (m) {
        p_sd_bus_message_close_container(m);
        p_sd_bus_message_append(m, "udd", (uint32_t)P.node, (double)(px * k), (double)(py * k));
    }
    tell_in_order(m);
}

static void do_button(int32_t evdev_code, int32_t down) {
    if (!atomic_load(&P.has_mouse)) return;
    int idx = evdev_code - 0x110;
    if (idx < 0 || idx >= 8) return;
    if (P.button[idx] == (down != 0)) return;
    P.button[idx] = (down != 0);
    if (P.moved) do_point();
    sd_bus_message *m = call_new(BD_PORTAL_REMOTE, "NotifyPointerButton", NULL, 1, 0);
    if (m) {
        p_sd_bus_message_close_container(m);
        p_sd_bus_message_append(m, "iu", (int32_t)evdev_code, (uint32_t)(down ? 1u : 0u));
    }
    tell_in_order(m);
}

static void do_wheel(uint32_t axis, int32_t v) {
    if (!atomic_load(&P.has_mouse) || v == 0) return;
    if (P.moved) do_point();
    int notch = (v % 120) == 0;
    sd_bus_message *m = call_new(BD_PORTAL_REMOTE, notch ? "NotifyPointerAxisDiscrete" : "NotifyPointerAxis", NULL, 1, 0);
    if (m) {
        p_sd_bus_message_close_container(m);
        if (notch) {
            p_sd_bus_message_append(m, "ui", (uint32_t)axis, (int32_t)(v / 120));
        } else {
            double dx = axis ? (double)v / 8.0 : 0.0;
            double dy = axis ? 0.0 : (double)v / 8.0;
            p_sd_bus_message_append(m, "dd", dx, dy);
        }
    }
    tell_in_order(m);
}

static void do_key(uint16_t code, int32_t down) {
    if (!atomic_load(&P.has_kbd) || code == 0u || code >= 256u) return;
    if (P.held[code] == (down != 0)) return;
    P.held[code] = (down != 0);
    sd_bus_message *m = call_new(BD_PORTAL_REMOTE, "NotifyKeyboardKeycode", NULL, 1, 0);
    if (m) {
        p_sd_bus_message_close_container(m);
        p_sd_bus_message_append(m, "iu", (int32_t)code, (uint32_t)(down ? 1u : 0u));
    }
    tell_in_order(m);
}

static void drain_events(void) {
    for (;;) {
        BdPortalEv ev;
        pthread_mutex_lock(&P.ev_mu);
        int has = (P.head != P.tail);
        if (has) ev = P.queue[P.head++ % BD_PORTAL_QUEUE];
        pthread_mutex_unlock(&P.ev_mu);
        if (!has) break;
        if (P.state != PS_OPEN) continue;
        switch (ev.kind) {
            case PEV_MOVE:
                P.move_nx = ev.x;
                P.move_ny = ev.y;
                P.moved = 1;
                break;
            case PEV_BUTTON:
                do_button(ev.a, ev.b);
                break;
            case PEV_WHEEL:
                do_wheel((uint32_t)ev.a, ev.b);
                break;
            case PEV_KEY:
                do_key((uint16_t)ev.a, ev.b);
                break;
        }
    }
    if (P.state == PS_OPEN && P.moved) do_point();
}

static void signal_init(int ok) {
    pthread_mutex_lock(&P.init_mu);
    if (!P.init_done) {
        P.init_ok = ok;
        P.init_done = 1;
        pthread_cond_broadcast(&P.init_cond);
    }
    pthread_mutex_unlock(&P.init_mu);
}

static void *portal_thread(void *arg) {
    (void)arg;
    if (open_session() != 0 || !open_pictures()) {
        shut_session();
        atomic_store(&P.active, 0);
        atomic_store(&P.failed, 1);
        signal_init(0);
        return NULL;
    }

    atomic_store(&P.active, 1);
    signal_init(1);

    uint64_t lost_at = 0ull;
    while (!atomic_load(&P.stop_req)) {
        uint64_t now = portal_now_us();
        uint64_t next = UINT64_MAX;

        if (P.closed) {
            shut_session();
            usleep(500000u);
            if (screen_locked()) {
                P.state = PS_LOCKED;
                P.retry_at = portal_now_us() + 2000000ull;
            } else {
                fprintf(stderr, "[blooddesk] portal sharing session was stopped by desktop\n");
                P.state = PS_STOPPED;
                atomic_store(&P.active, 0);
                atomic_store(&P.failed, 1);
                break;
            }
        }

        if (P.state == PS_LOCKED && now >= P.retry_at) {
            if (screen_locked()) {
                P.retry_at = now + 2000000ull;
            } else if (open_session() == 0 && open_pictures()) {
                atomic_store(&P.active, 1);
            }
        }

        if (P.state == PS_OPEN && P.casting && atomic_load(&P.lost)) {
            if (!lost_at) lost_at = now;
            if (now - lost_at >= 700000ull) {
                lost_at = 0ull;
                atomic_store(&P.lost, 0);
                shut_session();
                if (P.token[0] && open_session() == 0 && open_pictures()) {
                    atomic_store(&P.active, 1);
                    continue;
                }
                if (P.state == PS_LOCKED) continue;
                fprintf(stderr, "[blooddesk] portal PipeWire stream ended\n");
                atomic_store(&P.active, 0);
                atomic_store(&P.failed, 1);
                break;
            }
        } else {
            lost_at = 0ull;
        }

        drain_events();

        int r = p_sd_bus_process(P.bus, NULL);
        if (r < 0) {
            fprintf(stderr, "[blooddesk] portal D-Bus connection closed\n");
            atomic_store(&P.active, 0);
            atomic_store(&P.failed, 1);
            break;
        }
        if (r > 0) continue;

        if (P.state == PS_LOCKED) next = P.retry_at;
        if (lost_at && lost_at + 700000ull < next) next = lost_at + 700000ull;
        uint64_t bus_to = UINT64_MAX;
        if (p_sd_bus_get_timeout(P.bus, &bus_to) >= 0 && bus_to < next) next = bus_to;

        now = portal_now_us();
        uint64_t left = (next == UINT64_MAX) ? 60000000ull : ((next > now) ? (next - now) : 0ull);
        struct timespec ts = { (time_t)(left / 1000000ull), (long)(left % 1000000ull) * 1000L };
        struct pollfd pfds[2] = {
            { p_sd_bus_get_fd(P.bus), (short)p_sd_bus_get_events(P.bus), 0 },
            { P.wake_fd, POLLIN, 0 }
        };
        ppoll(pfds, 2, &ts, NULL);
        if (pfds[1].revents & POLLIN) {
            uint64_t dummy = 0;
            if (read(P.wake_fd, &dummy, sizeof(dummy)) < 0) {}
        }
    }

    shut_session();
    portal_wipe(P.token, sizeof(P.token));
    atomic_store(&P.active, 0);
    return NULL;
}

static void enqueue_ev(const BdPortalEv *ev) {
    pthread_mutex_lock(&P.ev_mu);
    if (P.tail - P.head < BD_PORTAL_QUEUE) {
        P.queue[P.tail++ % BD_PORTAL_QUEUE] = *ev;
    }
    pthread_mutex_unlock(&P.ev_mu);
    portal_wake();
}

static void copy_to_rgba(const uint8_t *src, uint8_t *dst, size_t pixels, int swap_rb) {
    if (swap_rb) {
        for (size_t i = 0; i < pixels; i++) {
            size_t o = i * 4u;
            dst[o + 0u] = src[o + 2u];
            dst[o + 1u] = src[o + 1u];
            dst[o + 2u] = src[o + 0u];
            dst[o + 3u] = 255u;
        }
    } else {
        for (size_t i = 0; i < pixels; i++) {
            size_t o = i * 4u;
            dst[o + 0u] = src[o + 0u];
            dst[o + 1u] = src[o + 1u];
            dst[o + 2u] = src[o + 2u];
            dst[o + 3u] = 255u;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Public BloodDesk hooks                                                    */

int32_t bd_portal_is_active(void) {
    return atomic_load(&P.active) ? 1 : 0;
}

int32_t bd_portal_start(void) {
    pthread_mutex_lock(&g_start_mu);
    if (atomic_load(&P.active)) {
        pthread_mutex_unlock(&g_start_mu);
        return 0;
    }
    if (atomic_load(&P.failed)) {
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    if (load_portal_libs() != 0) {
        fprintf(stderr, "[blooddesk] portal unavailable: libsystemd.so.0 or libpipewire-0.3.so.0 not found\n");
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    if (p_sd_bus_open_user(&P.bus) < 0 || !P.bus) {
        fprintf(stderr, "[blooddesk] portal unavailable: cannot open D-Bus user session\n");
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    /* Register app ID as first request so the desktop dialog shows BloodDesk. */
    p_sd_bus_call_method(P.bus, BD_PORTAL_BUS, BD_PORTAL_PATH, "org.freedesktop.host.portal.Registry", "Register", NULL, NULL, "sa{sv}", BD_PORTAL_APP_ID, 0);

    uint32_t dev_types = 0u, cur_modes = 0u, src_types = 0u;
    (void)p_sd_bus_get_property_trivial(P.bus, BD_PORTAL_BUS, BD_PORTAL_PATH, BD_PORTAL_REMOTE, "AvailableDeviceTypes", NULL, 'u', &dev_types);
    (void)p_sd_bus_get_property_trivial(P.bus, BD_PORTAL_BUS, BD_PORTAL_PATH, BD_PORTAL_CAST, "AvailableCursorModes", NULL, 'u', &cur_modes);
    (void)p_sd_bus_get_property_trivial(P.bus, BD_PORTAL_BUS, BD_PORTAL_PATH, BD_PORTAL_CAST, "AvailableSourceTypes", NULL, 'u', &src_types);

    if ((dev_types & 3u) == 0u && src_types == 0u) {
        fprintf(stderr, "[blooddesk] portal unavailable: no ScreenCast or RemoteDesktop portal interface\n");
        P.bus = p_sd_bus_flush_close_unref(P.bus);
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    P.avail_dev_types = dev_types;
    P.avail_cursor_modes = cur_modes;
    P.avail_src_types = src_types;
    P.has_remote = ((dev_types & 3u) != 0u);

    sd_bus_message *reply = NULL;
    int is_gnome = 0;
    if (p_sd_bus_call_method(P.bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", NULL, &reply, "s", "org.gnome.Mutter.RemoteDesktop") >= 0) {
        p_sd_bus_message_read(reply, "b", &is_gnome);
    }
    if (reply) p_sd_bus_message_unref(reply);
    P.gnome = is_gnome;

    init_token_path();
    find_token();

    p_sd_bus_match_signal(P.bus, NULL, BD_PORTAL_BUS, NULL, BD_PORTAL_REQUEST, "Response", on_response, NULL);
    p_sd_bus_match_signal(P.bus, NULL, BD_PORTAL_BUS, NULL, BD_PORTAL_SESSION, "Closed", on_closed, NULL);

    P.wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (P.wake_fd < 0) {
        P.bus = p_sd_bus_flush_close_unref(P.bus);
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    p_pw_init(NULL, NULL);
    P.loop = p_pw_thread_loop_new("blooddesk-portal", NULL);
    if (P.loop) P.ctx = p_pw_context_new(p_pw_thread_loop_get_loop(P.loop), NULL, 0);
    if (!P.ctx || p_pw_thread_loop_start(P.loop) < 0) {
        fprintf(stderr, "[blooddesk] portal unavailable: PipeWire thread loop failed\n");
        if (P.ctx) { p_pw_context_destroy(P.ctx); P.ctx = NULL; }
        if (P.loop) { p_pw_thread_loop_destroy(P.loop); P.loop = NULL; }
        close(P.wake_fd); P.wake_fd = -1;
        P.bus = p_sd_bus_flush_close_unref(P.bus);
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    pthread_mutex_lock(&P.init_mu);
    P.init_done = 0;
    P.init_ok = 0;
    pthread_mutex_unlock(&P.init_mu);

    pthread_t th;
    if (pthread_create(&th, NULL, portal_thread, NULL) != 0) {
        p_pw_thread_loop_stop(P.loop);
        p_pw_context_destroy(P.ctx); P.ctx = NULL;
        p_pw_thread_loop_destroy(P.loop); P.loop = NULL;
        close(P.wake_fd); P.wake_fd = -1;
        P.bus = p_sd_bus_flush_close_unref(P.bus);
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }
    pthread_detach(th);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 62;
    pthread_mutex_lock(&P.init_mu);
    while (!P.init_done) {
        if (pthread_cond_timedwait(&P.init_cond, &P.init_mu, &ts) == ETIMEDOUT) break;
    }
    int ok = P.init_done && P.init_ok;
    pthread_mutex_unlock(&P.init_mu);

    if (!ok) {
        atomic_store(&P.stop_req, 1);
        portal_wake();
        atomic_store(&P.failed, 1);
        pthread_mutex_unlock(&g_start_mu);
        return -1;
    }

    /* Briefly wait for initial PipeWire format/frame so first bd_win_screen_size has real dims. */
    uint64_t wait_end = portal_now_us() + 2000000ull;
    while (atomic_load(&P.active) && atomic_load(&P.now_w) == 0u && portal_now_us() < wait_end) {
        usleep(25000u);
    }

    pthread_mutex_unlock(&g_start_mu);
    return 0;
}

int32_t bd_portal_screen_size(uint32_t *out_w, uint32_t *out_h) {
    if (!atomic_load(&P.active)) return -1;
    uint32_t w = atomic_load(&P.now_w);
    uint32_t h = atomic_load(&P.now_h);
    if (!w || !h) return -1;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    return 0;
}

int32_t bd_portal_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    if (!atomic_load(&P.active)) return -1;

    uint64_t fseq = atomic_load(&P.frame_seq);
    if (fseq != 0u && fseq == atomic_load(&P.last_cap_seq)) return 0;

    pthread_mutex_lock(&P.px_mu);
    while (P.px_reading) pthread_cond_wait(&P.px_cond, &P.px_mu);
    if (!P.has_frame || !P.px || !P.w || !P.h) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&P.px_cond, &P.px_mu, &ts);
        while (P.px_reading) pthread_cond_wait(&P.px_cond, &P.px_mu);
    }

    if (!P.has_frame || !P.px || !P.w || !P.h) {
        pthread_mutex_unlock(&P.px_mu);
        return -1;
    }

    fseq = atomic_load(&P.frame_seq);
    if (fseq != 0u && fseq == atomic_load(&P.last_cap_seq)) {
        pthread_mutex_unlock(&P.px_mu);
        return 0;
    }

    uint32_t w = P.w;
    uint32_t h = P.h;
    size_t pixels = (size_t)w * (size_t)h;
    size_t need = pixels * 4u;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (!dst || dst_cap < need || need > (size_t)INT32_MAX) {
        pthread_mutex_unlock(&P.px_mu);
        return -2;
    }

    const uint8_t *src = P.px;
    int swap_rb = (P.fmt == SPA_VIDEO_FORMAT_BGRx || P.fmt == SPA_VIDEO_FORMAT_BGRA);
    P.px_reading = 1;
    pthread_mutex_unlock(&P.px_mu);

    copy_to_rgba(src, dst, pixels, swap_rb);

    pthread_mutex_lock(&P.px_mu);
    atomic_store(&P.last_cap_seq, fseq);
    P.px_reading = 0;
    if (P.px_pending && P.px && P.px_back) {
        uint8_t *tmp = P.px;
        P.px = P.px_back;
        P.px_back = tmp;
        P.px_pending = 0;
        atomic_fetch_add(&P.frame_seq, 1u);
    }
    pthread_cond_broadcast(&P.px_cond);
    pthread_mutex_unlock(&P.px_mu);
    return (int32_t)need;
}

int32_t bd_portal_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    if (!atomic_load(&P.active) || !atomic_load(&P.has_mouse) || w == 0u || h == 0u) return -1;
    double nx = (w > 1u) ? ((double)x / (double)(w - 1u)) : 0.0;
    double ny = (h > 1u) ? ((double)y / (double)(h - 1u)) : 0.0;
    if (nx < 0.0) nx = 0.0;
    if (nx > 1.0) nx = 1.0;
    if (ny < 0.0) ny = 0.0;
    if (ny > 1.0) ny = 1.0;
    BdPortalEv ev = { .kind = PEV_MOVE, .a = 0, .b = 0, .x = nx, .y = ny };
    enqueue_ev(&ev);
    return 0;
}

int32_t bd_portal_mouse_button(uint8_t button, uint8_t down) {
    if (!atomic_load(&P.active) || !atomic_load(&P.has_mouse)) return -1;
    /* BloodDesk button IDs: 0=left (BTN_LEFT 0x110), 1=right (BTN_RIGHT 0x111), else middle (BTN_MIDDLE 0x112). */
    int32_t code = (button == 0u) ? 0x110 : ((button == 1u) ? 0x111 : 0x112);
    BdPortalEv ev = { .kind = PEV_BUTTON, .a = code, .b = down ? 1 : 0, .x = 0.0, .y = 0.0 };
    enqueue_ev(&ev);
    return 0;
}

int32_t bd_portal_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) {
    if (!atomic_load(&P.active) || !atomic_load(&P.has_mouse)) return -1;
    /* Portal axis 0 (vertical): positive=down (opposite of BloodDesk delta_y). axis 1 (horizontal): positive=right. */
    if (delta_y != 0) {
        BdPortalEv ev = { .kind = PEV_WHEEL, .a = 0, .b = -(int32_t)delta_y, .x = 0.0, .y = 0.0 };
        enqueue_ev(&ev);
    }
    if (delta_x != 0) {
        BdPortalEv ev = { .kind = PEV_WHEEL, .a = 1, .b = (int32_t)delta_x, .x = 0.0, .y = 0.0 };
        enqueue_ev(&ev);
    }
    return 0;
}

int32_t bd_portal_key_event(uint16_t evdev_code, uint8_t down) {
    if (!atomic_load(&P.active) || !atomic_load(&P.has_kbd) || evdev_code == 0u) return -1;
    BdPortalEv ev = { .kind = PEV_KEY, .a = (int32_t)evdev_code, .b = down ? 1 : 0, .x = 0.0, .y = 0.0 };
    enqueue_ev(&ev);
    return 0;
}

#else

int32_t bd_portal_is_active(void) { return 0; }
int32_t bd_portal_start(void) { return -1; }
int32_t bd_portal_screen_size(uint32_t *out_w, uint32_t *out_h) { (void)out_w; (void)out_h; return -1; }
int32_t bd_portal_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    (void)dst; (void)dst_cap; (void)out_w; (void)out_h;
    return -1;
}
int32_t bd_portal_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    (void)x; (void)y; (void)w; (void)h;
    return -1;
}
int32_t bd_portal_mouse_button(uint8_t button, uint8_t down) { (void)button; (void)down; return -1; }
int32_t bd_portal_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) { (void)delta_x; (void)delta_y; return -1; }
int32_t bd_portal_key_event(uint16_t evdev_code, uint8_t down) { (void)evdev_code; (void)down; return -1; }

#endif
