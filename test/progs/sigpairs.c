/* sigpairs.c HOSTDIR — two signals, or two threads, about one trapped call (DESIGN.md 7.5.2, 7.5.7):
 * - a signal sent to the process while one thread blocks it reaches the thread that opens it;
 * - a handler that runs at once, while another signal rains, runs with the mask its frame shows, and leaves no other
 *   blocked by _longjmp;
 * - so does a real-time signal's with another of its number queued, and a third signal after them;
 * - a handler that waited is not told that a call already made is still to be made;
 * - the mask a handler that waited leaves in its frame is the program's after the call, whatever the sa_mask of one
 *   that ran at once after it, and that one runs with its own sa_mask blocked all the same.
 * Each case runs for two seconds or three. Prints one line per case. The kernel is the oracle. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static atomic_int go, sent, opened, stop;
static volatile sig_atomic_t got, inside;
static volatile int wrong, tick;
static pid_t me;
static char path[4096];
static sigset_t none, usr1;
static jmp_buf out;

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static void spin(unsigned n)
{
    for (volatile unsigned i = n; i; i--) {}
}
static unsigned next(unsigned *r) { return *r = *r * 1103515245 + 12345; }

/* starts fn with every signal blocked in its thread */
static void begin(pthread_t *t, void *(*fn)(void *))
{
    sigset_t all;
    sigfillset(&all);
    atomic_store(&stop, 0);
    atomic_store(&go, 0);
    atomic_store(&sent, 0);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    pthread_create(t, NULL, fn, NULL);
    pthread_sigmask(SIG_SETMASK, &none, NULL);
}
static void end(pthread_t t)
{
    atomic_store(&stop, 1);
    pthread_join(t, NULL);
}

static void h_got(int s)
{
    (void)s;
    got++;
}
/* opens SIGUSR1 for a moment each time it is told to go */
static void *opens(void *arg)
{
    (void)arg;
    for (int k = 0;;) {
        while (atomic_load(&go) == k)
            if (atomic_load(&stop)) return NULL;
        k++;
        pthread_sigmask(SIG_UNBLOCK, &usr1, NULL);
        atomic_store(&opened, k);
        pthread_sigmask(SIG_BLOCK, &usr1, NULL);
        atomic_store(&sent, k);
    }
}
static void to_the_process(void)
{
    struct sigaction a = {.sa_handler = h_got};
    pthread_t t;
    int lost = 0;
    sigaction(SIGUSR1, &a, NULL);
    begin(&t, opens);
    pthread_sigmask(SIG_BLOCK, &usr1, NULL);
    double until = now() + 2;
    for (int k = 1; now() < until; k++) {
        got = 0;
        atomic_store(&go, k);
        while (atomic_load(&opened) != k) {}
        spin((unsigned)k % 1500);
        kill(me, SIGUSR1);
        while (atomic_load(&sent) != k) {}
        pthread_sigmask(SIG_UNBLOCK, &usr1, NULL); /* what is pending on the process is delivered here */
        lost += !got;
        pthread_sigmask(SIG_BLOCK, &usr1, NULL);
    }
    end(t);
    pthread_sigmask(SIG_UNBLOCK, &usr1, NULL);
    printf("a signal to the process that a thread blocks: %d lost\n", lost);
}

static void h_none(int s) { (void)s; }
static void h_once(int s, siginfo_t *si, void *uc)
{
    sigset_t m;
    (void)s, (void)si;
    sigprocmask(SIG_BLOCK, NULL, &m);
    int shown = sigismember(&((ucontext_t *)uc)->uc_sigmask, SIGUSR1), is = sigismember(&m, SIGUSR1);
    wrong += is != shown;
    tick++;
    _longjmp(out, 1 + shown);
}
static void *rains(void *arg)
{
    unsigned r = 1;
    (void)arg;
    while (!atomic_load(&stop)) {
        syscall(SYS_tgkill, me, me, SIGUSR1);
        spin((next(&r) >> 18) % 4000);
    }
    return NULL;
}
static void at_once(void)
{
    static struct stat st;
    static volatile int left;
    static volatile unsigned r = 7;
    static double until;
    struct sigaction a = {.sa_handler = h_none};
    struct sigaction b = {.sa_sigaction = h_once, .sa_flags = SA_SIGINFO | (int)SA_RESETHAND};
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    timer_t timer;
    pthread_t t;
    sigaction(SIGUSR1, &a, NULL);
    timer_create(CLOCK_MONOTONIC, &ev, &timer);
    begin(&t, rains);
    until = now() + 2;
    while (now() < until) {
        r = r * 1103515245 + 12345;
        sigaction(SIGALRM, &b, NULL);
        int was = tick, how;
        struct itimerspec in = {{0, 0}, {0, 1000 + (r >> 16) % 6000}};
        /* the timer after the jump's target is set, since it may fire at once */
        if (!(how = _setjmp(out))) {
            timer_settime(timer, 0, &in, NULL);
            while (tick == was) stat(path, &st);
        }
        sigset_t m;
        sigprocmask(SIG_BLOCK, NULL, &m);
        left += how == 1 && sigismember(&m, SIGUSR1);
        sigprocmask(SIG_SETMASK, &none, NULL);
    }
    end(t);
    timer_delete(timer);
    printf("a handler that runs at once in a rain: %d wrong masks, %d left blocked\n", wrong, left);
}

/* two of a real-time signal, then SIGUSR1 */
static void *sends_three(void *arg)
{
    unsigned r = 1;
    (void)arg;
    for (int k = 0;;) {
        while (atomic_load(&go) == k)
            if (atomic_load(&stop)) return NULL;
        k++;
        spin((next(&r) >> 18) % 3000);
        syscall(SYS_tgkill, me, me, SIGRTMIN);
        syscall(SYS_tgkill, me, me, SIGRTMIN);
        spin((r >> 16) % 600);
        syscall(SYS_tgkill, me, me, SIGUSR1);
        atomic_store(&sent, k);
    }
}
static void h_shown(int s, siginfo_t *si, void *uc)
{
    sigset_t m;
    (void)s, (void)si;
    sigprocmask(SIG_BLOCK, NULL, &m);
    wrong += sigismember(&m, SIGUSR1) != sigismember(&((ucontext_t *)uc)->uc_sigmask, SIGUSR1);
}
static void queued(void)
{
    struct sigaction a = {.sa_handler = h_none}, b = {.sa_sigaction = h_shown, .sa_flags = SA_SIGINFO};
    struct stat st;
    pthread_t t;
    wrong = 0;
    sigaction(SIGUSR1, &a, NULL);
    sigaction(SIGRTMIN, &b, NULL);
    begin(&t, sends_three);
    double until = now() + 3;
    for (int k = 1; now() < until; k++) {
        atomic_store(&go, k);
        while (atomic_load(&sent) != k) stat(path, &st);
        getppid();
    }
    end(t);
    printf("a real-time signal with another queued: %d wrong masks\n", wrong);
}

/* mkdir of path, the syscall instruction in this program's own text */
static long make(void)
{
#if defined(__x86_64__)
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "0"(SYS_mkdir), "D"(path), "S"(0755) : "rcx", "r11", "memory");
    return r;
#else
    register long x8 __asm__("x8") = SYS_mkdirat, x0 __asm__("x0") = AT_FDCWD, x2 __asm__("x2") = 0755;
    register const char *x1 __asm__("x1") = path;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#endif
}
/* the counter at a syscall instruction says that the call is still to be made */
static void h_made(int s, siginfo_t *si, void *uc)
{
    struct stat st;
    (void)s, (void)si;
    if (!inside) return;
    const ucontext_t *u = uc;
#if defined(__x86_64__)
    int at = !memcmp((const void *)u->uc_mcontext.gregs[REG_RIP], "\x0f\x05", 2);
#else
    int at = !memcmp((const void *)u->uc_mcontext.pc, "\x01\x00\x00\xd4", 4);
#endif
    if (at && !stat(path, &st)) wrong++;
}
static void *sends_two(void *arg)
{
    unsigned r = 1;
    (void)arg;
    for (int k = 0;;) {
        while (atomic_load(&go) == k)
            if (atomic_load(&stop)) return NULL;
        k++;
        spin((next(&r) >> 18) % 3000);
        syscall(SYS_tgkill, me, me, SIGUSR1);
        spin((r >> 16) % 3000);
        syscall(SYS_tgkill, me, me, SIGALRM);
        atomic_store(&sent, k);
    }
}
/* SIGUSR1 leaves SIGUSR2 blocked in its frame, or nothing. SIGALRM, sent after it, blocks SIGUSR2 while it runs. */
static volatile sig_atomic_t adds;
static void h_edits(int s, siginfo_t *si, void *uc)
{
    sigset_t *m = &((ucontext_t *)uc)->uc_sigmask;
    (void)s, (void)si;
    if (adds) sigaddset(m, SIGUSR2);
    else sigemptyset(m);
}
static void h_own_mask(int s)
{
    sigset_t m;
    (void)s;
    sigprocmask(SIG_BLOCK, NULL, &m);
    wrong += !sigismember(&m, SIGUSR2) || !sigismember(&m, SIGALRM);
}
static void edits(void)
{
    struct sigaction a = {.sa_sigaction = h_edits, .sa_flags = SA_SIGINFO};
    struct sigaction b = {.sa_handler = h_own_mask, .sa_flags = (int)SA_RESETHAND};
    struct stat st;
    pthread_t t;
    int lost = 0;
    wrong = 0;
    sigaddset(&b.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &a, NULL);
    begin(&t, sends_two);
    double until = now() + 2;
    for (int k = 1; now() < until; k++) {
        sigset_t m;
        adds = k & 1;
        sigaction(SIGALRM, &b, NULL);
        atomic_store(&go, k);
        while (atomic_load(&sent) != k) stat(path, &st);
        getppid();
        sigprocmask(SIG_BLOCK, NULL, &m);
        lost += sigismember(&m, SIGUSR2) != adds;
        sigprocmask(SIG_SETMASK, &none, NULL);
    }
    end(t);
    printf("a handler that edits its mask before another: %d edits lost, %d without its sa_mask\n", lost, wrong);
}
static void already_made(void)
{
    struct sigaction a = {.sa_sigaction = h_made, .sa_flags = SA_SIGINFO};
    struct sigaction b = {.sa_handler = h_none, .sa_flags = (int)SA_RESETHAND};
    pthread_t t;
    int failed = 0;
    size_t n = strlen(path);
    snprintf(path + n, sizeof path - n, "/made");
    wrong = 0;
    sigaction(SIGUSR1, &a, NULL);
    begin(&t, sends_two);
    double until = now() + 2;
    for (int k = 1; now() < until; k++) {
        sigaction(SIGALRM, &b, NULL);
        atomic_store(&go, k);
        inside = 1;
        failed += make() != 0;
        inside = 0;
        while (atomic_load(&sent) != k) {}
        /* both are delivered by the return of a call at the latest */
        getppid();
        rmdir(path);
    }
    end(t);
    printf("a mkdir already made: %d shown as still to be made, %d failed\n", wrong, failed);
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    me = getpid();
    sigemptyset(&none);
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    snprintf(path, sizeof path, "%s", argv[1]);
    for (int i = 0; i < 4; i++) {
        size_t n = strlen(path);
        snprintf(path + n, sizeof path - n, "/d");
        mkdir(path, 0755);
    }
    to_the_process();
    at_once();
    edits();
    queued();
    already_made();
    return 0;
}
