// Linux process boundary. Only the UI thread touches this state.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t host, browser;
static int channel = -1;
static uint8_t record[128];
static size_t used;
static time_t deadline;

static time_t now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

int32_t bd_init(void) {
    // Run before the toolkit starts threads. The child generates a new PIN.
    return unsetenv("BDK_PIN");
}

static void clear_channel(void) {
    if (channel >= 0) close(channel);
    channel = -1;
    explicit_bzero(record, sizeof record);
    used = 0;
}

// An unreaped direct child retains its PID. Never signal a PID after waitpid
// has released it, or wait for arbitrary children belonging to the toolkit.
static int exited(pid_t *pid, int *status) {
    if (!*pid) return 1;
    pid_t r;
    do { r = waitpid(*pid, status, WNOHANG); } while (r < 0 && errno == EINTR);
    if (!r) return 0;
    *pid = 0;
    return 1;
}

int32_t bd_start(void) {
    if (host) return -1;
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof path);
    if (n <= 0 || n >= (ssize_t)sizeof path) return -1;
    path[n] = 0;
    char *base = strrchr(path, '/');
    if (!base || (size_t)(base + 1 - path) + sizeof "blooddesk" > sizeof path) return -1;
    strcpy(base + 1, "blooddesk");
    if (access(path, X_OK)) return -1;
    int fd[2];
    if (pipe2(fd, O_CLOEXEC | O_NONBLOCK)) return -1;
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        // Check for loss of the parent in the fork-to-prctl interval too.
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(126);
        close(fd[0]);
        if (dup2(fd[1], 3) < 0 || fcntl(3, F_SETFD, 0)) _exit(126);
        int nullfd = open("/dev/null", O_RDWR);
        if (nullfd < 0 || dup2(nullfd, 0) < 0 || dup2(nullfd, 1) < 0 || dup2(nullfd, 2) < 0) _exit(126);
        if (close_range(4, ~0U, 0)) _exit(126);
        execl(path, path, "desktop-host-v1", (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); return -1; }
    host = pid;
    channel = fd[0];
    deadline = now() + 8;
    return 0;
}

void bd_stop(void) {
    clear_channel();
    if (!exited(&host, NULL)) kill(host, SIGKILL);
}

void bd_close(void) {
    bd_stop();
    if (host) {
        while (waitpid(host, NULL, 0) < 0 && errno == EINTR) {}
        host = 0;
    }
}

// Positive = complete line, zero = pending/running, -1 = exited, -2 = bad
// channel or timeout, -3 = viewer failed. Do not block the window on I/O.
int32_t bd_poll(uint8_t *out, size_t capacity) {
    int status = 0;
    int viewer_failed = browser && exited(&browser, &status) && status;
    if (!host || exited(&host, NULL)) { clear_channel(); return -1; }
    if (viewer_failed && channel < 0) return -3;
    if (channel < 0) return 0;
    if (now() >= deadline || used == sizeof record) return -2;
    ssize_t n = read(channel, record + used, sizeof record - used);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    if (n < 0) return -2;
    if (n) { used += (size_t)n; return 0; }
    // EOF frames exactly one bounded record. Blood validates its fields.
    if (!used || used > capacity || record[used-1] != '\n') return -2;
    int32_t length = (int32_t)used - 1;
    memcpy(out, record, used);
    clear_channel();
    return length ? length : -2;
}

int32_t bd_viewer(void) {
    if (channel >= 0 || exited(&host, NULL) || !exited(&browser, NULL)) return -1;
    pid_t pid = fork();
    if (!pid) {
        if (close_range(3, ~0U, 0)) _exit(126);
        execl("/usr/bin/xdg-open", "xdg-open", "http://127.0.0.1:21118/", (char *)NULL);
        _exit(127);
    }
    if (pid < 0) return -1;
    browser = pid;
    return 0;
}
