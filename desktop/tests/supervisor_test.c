// Compile as <temporary directory>/blooddesk. Its second invocation is a
// stand-in for the host, without a real listener, user config or display.
#include "../supervisor.c"
#include <assert.h>
#include <stdio.h>

static const char line[] = "BDK1|READY|111 222 333|123456|ABCD 1234 WXYZ|127.0.0.1|false\n";

static void fake_host(void) {
    assert(!getenv("BDK_PIN"));
    const char *mode = getenv("TEST_MODE");
    if (!strcmp(mode, "exit")) _exit(1);
    if (!strcmp(mode, "stall")) for (;;) pause();
    if (!strcmp(mode, "overflow")) {
        char data[129] = {0};
        assert(write(3, data, sizeof data) == sizeof data);
    } else {
        assert(write(3, line, 4) == 4);
        usleep(20000);
        assert(write(3, line + 4, sizeof line - 5) == sizeof line - 5);
    }
    close(3);
    for (;;) pause();
}

static int result(void) {
    uint8_t out[128];
    for (int i = 0; i < 500; i++) {
        int n = bd_poll(out, sizeof out);
        if (n > 0) {
            assert(n == sizeof line - 2 && !memcmp(out, line, (size_t)n));
        }
        if (n) return n;
        usleep(5000);
    }
    abort();
}

int main(int argc, char **argv) {
    if (argc != 1) {
        assert(argc == 2 && !strcmp(argv[1], "desktop-host-v1"));
        fake_host();
    }
    alarm(15);
    assert(setenv("BDK_PIN", "123456", 1) == 0 && bd_init() == 0);
    assert(bd_viewer() < 0);
    pid_t unrelated = fork();
    assert(unrelated >= 0);
    if (!unrelated) _exit(42);
    setenv("TEST_MODE", "ok", 1);
    assert(!bd_start() && bd_start() < 0 && result() > 0);
    bd_stop();
    assert(result() == -1 && !host);
    int status;
    assert(waitpid(unrelated, &status, 0) == unrelated && WEXITSTATUS(status) == 42);
    assert(!bd_start() && result() > 0);
    kill(host, SIGKILL);
    assert(result() == -1);
    setenv("TEST_MODE", "exit", 1);
    assert(!bd_start() && result() < 0);
    bd_close();
    setenv("TEST_MODE", "overflow", 1);
    assert(!bd_start() && result() == -2);
    bd_close();
    setenv("TEST_MODE", "stall", 1);
    assert(!bd_start());
    deadline = now();
    assert(result() == -2);
    bd_close();
    assert(!host && channel < 0);

    // Adopt the orphan for this test so we can verify and reap it ourselves.
    assert(!prctl(PR_SET_CHILD_SUBREAPER, 1));
    setenv("TEST_MODE", "ok", 1);
    pid_t gui = fork();
    assert(gui >= 0);
    if (!gui) {
        assert(!bd_start() && result() > 0);
        _exit(0); // Simulate a GUI crash without calling bd_close.
    }
    assert(waitpid(gui, &status, 0) == gui && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(wait(&status) > 0 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    puts("Linux supervisor tests passed");
}
