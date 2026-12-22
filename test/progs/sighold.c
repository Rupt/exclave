/* sighold.c HOSTDIR — what a handler finds and leaves whose signal lands while a call that does not wait is under way
 * (DESIGN.md 7.5.7, 13 item 58). A timer of a few microseconds rains on a stat of a deep host path:
 * - a handler that siglongjmps out leaves no descriptor open;
 * - a handler that asks which descriptor is the lowest free one finds the program's own;
 * - a handler with SA_SIGINFO finds the timer's value;
 * - a handler installed with SA_RESETHAND runs once, and the process lives;
 * - real-time signals a child queues arrive in the order it sent them.
 * Prints one line per case. The kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static sigjmp_buf env;
static volatile sig_atomic_t signals, others;
static int lowest;
static timer_t timer;

static void h_jump(int s)
{
    (void)s;
    signals++;
    siglongjmp(env, 1);
}
static void h_dup(int s)
{
    int e = errno, fd = dup(1);
    (void)s;
    signals++;
    if (fd != lowest) others++;
    close(fd);
    errno = e;
}
static void h_info(int s, siginfo_t *si, void *uc)
{
    (void)uc;
    signals++;
    if (s != si->si_signo || si->si_code != SI_TIMER || si->si_value.sival_int != 77) others++;
}
static void h_order(int s, siginfo_t *si, void *uc)
{
    (void)s, (void)uc;
    if (si->si_value.sival_int != signals) others++;
    signals++;
}
static void h_count(int s)
{
    (void)s;
    signals++;
}
static void arm(long ns)
{
    struct itimerspec t = {{0, 0}, {0, ns}};
    timer_settime(timer, 0, &t, NULL);
}
static int open_now(void)
{
    int n = 0;
    for (int fd = 0; fd < 1024; fd++) n += fcntl(fd, F_GETFD) >= 0;
    return n;
}

int main(int argc, char **argv)
{
    static char path[4096];
    struct stat st;
    if (argc != 2) return 2;
    snprintf(path, sizeof path, "%s", argv[1]);
    for (int i = 0; i < 4; i++) {
        size_t n = strlen(path);
        snprintf(path + n, sizeof path - n, "/d");
        if (mkdir(path, 0755) < 0 && errno != EEXIST) return 2;
    }
    lowest = dup(1);
    close(lowest);
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM, .sigev_value.sival_int = 77};
    if (timer_create(CLOCK_MONOTONIC, &ev, &timer) < 0) return 2;

    struct sigaction sa = {.sa_handler = h_jump};
    sigaction(SIGALRM, &sa, NULL);
    int before = open_now();
    volatile int bad = 0;
    for (volatile int i = 0; i < 4000; i++) {
        if (sigsetjmp(env, 1)) continue;
        arm(500 + (i % 100) * 100);
        for (;;)
            if (stat(path, &st)) bad++;
    }
    printf("siglongjmp out of a stat: %d descriptors left, %d wrong answers\n", open_now() - before, bad);

    sa.sa_handler = h_dup;
    sigaction(SIGALRM, &sa, NULL);
    lowest = dup(1);
    close(lowest);
    bad = 0;
    for (int i = 0; i < 4000; i++) {
        int was = signals; /* before the timer, which may fire at once */
        arm(500 + (i % 100) * 100);
        while (signals == was)
            if (stat(path, &st)) bad++;
    }
    printf("lowest descriptor in a handler: %d of the launcher's, %d wrong answers\n", (int)others, bad);

    sa.sa_flags = SA_SIGINFO;
    sa.sa_sigaction = h_info;
    sigaction(SIGALRM, &sa, NULL);
    others = 0;
    bad = 0;
    for (int i = 0; i < 4000; i++) {
        int was = signals; /* before the timer, which may fire at once */
        arm(500 + (i % 100) * 100);
        while (signals == was)
            if (stat(path, &st)) bad++;
    }
    printf("SA_SIGINFO: %d wrong, %d wrong answers\n", (int)others, bad);

    signals = 0;
    bad = 0;
    for (int i = 0; i < 2000; i++) {
        sa.sa_flags = (int)SA_RESETHAND;
        sa.sa_handler = h_count;
        sigaction(SIGALRM, &sa, NULL);
        int was = signals; /* before the timer, which may fire at once */
        arm(500 + (i % 100) * 100);
        while (signals == was)
            if (stat(path, &st)) bad++;
    }
    printf("SA_RESETHAND: %d of 2000 ran, %d wrong answers\n", (int)signals, bad);

    signals = 0;
    others = 0;
    bad = 0;
    sa.sa_flags = SA_SIGINFO;
    sa.sa_sigaction = h_order;
    sigaction(SIGRTMIN, &sa, NULL);
    pid_t up = getpid(), pid = fork();
    if (pid == 0) {
        for (int i = 0; i < 2000; i++)
            while (sigqueue(up, SIGRTMIN, (union sigval){.sival_int = i})) usleep(100);
        _exit(0);
    }
    while (signals < 2000)
        if (stat(path, &st)) bad++;
    waitpid(pid, NULL, 0);
    printf("real-time signals: %d out of order, %d wrong answers\n", (int)others, bad);
    return 0;
}
