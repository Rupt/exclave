/* sighold.c HOSTDIR — what a handler finds and leaves whose signal lands while a call that does not wait is under way
 * (DESIGN.md 7.5.7, 13 item 58). A timer of a few microseconds rains on a stat of a deep host path:
 * - a handler that siglongjmps out leaves no descriptor open;
 * - a handler that asks which descriptor is the lowest free one finds the program's own;
 * - a handler with SA_SIGINFO finds the timer's value;
 * - a handler installed with SA_RESETHAND runs once, and the process lives;
 * - real-time signals a child queues arrive in the order it sent them;
 * - a one-shot handler, while another signal rains, runs with its own sa_mask blocked and no more, and may
 *   leave by _longjmp;
 * - two signals that a thread rains on opens and on stats leave the program's mask as it was.
 * A case ends after its count of rounds, or after SECONDS with a tenth of them. Prints one line per case. The kernel is
 * the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SECONDS 1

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
/* the thread's mask, and the one the frame shows, of SIGUSR1, SIGUSR2 and SIGALRM: a bit for each blocked */
static int blocked(const sigset_t *in)
{
    sigset_t s;
    if (!in) sigprocmask(SIG_BLOCK, NULL, &s), in = &s;
    return sigismember(in, SIGUSR1) | sigismember(in, SIGUSR2) << 1 | sigismember(in, SIGALRM) << 2;
}
static jmp_buf plain;
static volatile int jump, stop;
static void h_mask(int s, siginfo_t *si, void *uc)
{
    (void)s, (void)si;
    signals++;
    if (blocked(NULL) != 6 || blocked(&((ucontext_t *)uc)->uc_sigmask)) others++;
    if (jump) _longjmp(plain, 1);
}
static void h_none(int s, siginfo_t *si, void *uc) { (void)s, (void)si, (void)uc; }
static void h_frame(int s, siginfo_t *si, void *uc)
{
    (void)s, (void)si;
    signals++;
    if (blocked(&((ucontext_t *)uc)->uc_sigmask)) others++;
}
/* rains SIGUSR1, and SIGUSR2 too where arg says so, on the main thread */
static void *rain(void *arg)
{
    unsigned r = 12345;
    while (!stop) {
        r = r * 1103515245 + 12345;
        syscall(SYS_tgkill, getpid(), getpid(), arg && r >> 16 & 1 ? SIGUSR2 : SIGUSR1);
        for (volatile unsigned i = (r >> 18) % 3000; i; i--) {}
    }
    return NULL;
}
static void rain_on(pthread_t *t, void *arg)
{
    sigset_t s;
    sigfillset(&s);
    stop = 0;
    pthread_sigmask(SIG_BLOCK, &s, NULL);
    pthread_create(t, NULL, rain, arg);
    sigemptyset(&s);
    pthread_sigmask(SIG_SETMASK, &s, NULL);
}
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
/* whether a case of n rounds has another after i, by the time it ends */
static int more(int i, int n, double end) { return i < n && (i < n / 10 || now() < end); }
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
    volatile double end = now() + SECONDS;
    for (volatile int i = 0; more(i, 4000, end); i++) {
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
    end = now() + SECONDS;
    for (int i = 0; more(i, 4000, end); i++) {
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
    end = now() + SECONDS;
    for (int i = 0; more(i, 4000, end); i++) {
        int was = signals; /* before the timer, which may fire at once */
        arm(500 + (i % 100) * 100);
        while (signals == was)
            if (stat(path, &st)) bad++;
    }
    printf("SA_SIGINFO: %d wrong, %d wrong answers\n", (int)others, bad);

    signals = 0;
    bad = 0;
    end = now() + SECONDS;
    int rounds = 0;
    for (; more(rounds, 2000, end); rounds++) {
        sa.sa_flags = (int)SA_RESETHAND;
        sa.sa_handler = h_count;
        sigaction(SIGALRM, &sa, NULL);
        int was = signals; /* before the timer, which may fire at once */
        arm(500 + (rounds % 100) * 100);
        while (signals == was)
            if (stat(path, &st)) bad++;
    }
    printf("SA_RESETHAND: %d ran beside one a round, %d wrong answers\n", (int)signals - rounds, bad);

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

    pthread_t t;
    sigset_t none;
    sigemptyset(&none);
    struct sigaction user = {.sa_sigaction = h_frame, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaddset(&user.sa_mask, SIGUSR1);
    sigaddset(&user.sa_mask, SIGUSR2);
    sigaddset(&user.sa_mask, SIGALRM);
    sigaction(SIGUSR2, &user, NULL);
    user.sa_sigaction = h_none;
    sigaction(SIGUSR1, &user, NULL);
    rain_on(&t, NULL);
    for (jump = 0; jump < 2; jump++) {
        volatile int left = 0;
        others = 0;
        end = now() + SECONDS;
        for (volatile int i = 0; more(i, 4000, end); i++) {
            sa.sa_flags = (int)(SA_RESETHAND | SA_SIGINFO);
            sa.sa_sigaction = h_mask;
            sigemptyset(&sa.sa_mask);
            sigaddset(&sa.sa_mask, SIGUSR2);
            sigaction(SIGALRM, &sa, NULL);
            /* the handler sets the default again, so a tick is waited for by the action */
            struct sigaction is;
            if (!_setjmp(plain)) {
                arm(500 + (i % 100) * 100);
                do stat(path, &st), sigaction(SIGALRM, NULL, &is);
                while (is.sa_handler != SIG_DFL);
            }
            /* by _longjmp it leaves blocked what its action blocks, and no more */
            left += blocked(NULL) != (jump ? 6 : 0);
            sigprocmask(SIG_SETMASK, &none, NULL);
        }
        printf("a one-shot handler in a rain, %s: %d wrong masks in it, %d after\n", jump ? "_longjmp" : "return",
               (int)others, left);
    }
    stop = 1;
    pthread_join(t, NULL);

    size_t n = strlen(path);
    snprintf(path + n, sizeof path - n, "/f");
    close(open(path, O_CREAT | O_RDWR, 0644));
    user.sa_sigaction = h_frame;
    sigaction(SIGUSR1, &user, NULL);
    rain_on(&t, path);
    for (int opens = 0; opens < 2; opens++) {
        int left = 0;
        others = 0;
        for (end = now() + 2; now() < end;) {
            for (int i = 0; i < 100; i++) {
                int fd = opens ? open(path, O_RDONLY) : stat(path, &st);
                if (opens) close(fd);
                if (blocked(NULL)) left++, sigprocmask(SIG_SETMASK, &none, NULL);
            }
        }
        printf("two signals on %s: %d wrong masks in a handler, %d after\n", opens ? "opens" : "stats", (int)others,
               left);
    }
    stop = 1;
    pthread_join(t, NULL);
    return 0;
}
