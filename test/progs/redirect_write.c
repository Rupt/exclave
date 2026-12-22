/* redirect_write.c HOSTDIR — a handler that sends the program away from a call that is not made, or is made and done
 * (DESIGN.md 7.5.7). It fills the call's buffer first, and nothing writes there afterwards. A timer fires a few
 * microseconds into the call. The calls are a stat of a deep host path, a readlink of /proc/self/exe, a getcwd, and an
 * rt_sigprocmask, whose mask then stays as it was where the handler found the call not made. Another handler only edits
 * a register the call does not use, and a call that answers has then written its buffer. Prints one line per call. The
 * kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define AWAY 0x5555
#define TRIES 1500

extern char call_at[], call_done[], call_away[];
static char buf[4096];
static volatile sig_atomic_t before; /* the handler found the call not made */
static volatile sig_atomic_t edits;  /* the handler edits a register and sends the program nowhere */

#if defined(__x86_64__)
#define PC(uc) (uc)->uc_mcontext.gregs[REG_RIP]
#define RESULT(uc) (uc)->uc_mcontext.gregs[REG_RAX]
#define OTHER(uc) (uc)->uc_mcontext.gregs[REG_R12]
static __attribute__((noinline)) long call(long nr, long a, long b, long c, long d)
{
    long r;
    register long r10 __asm__("r10") = d;
    __asm__ volatile(".globl call_at, call_done, call_away\n"
                     "call_at: syscall\n call_done: nop\n jmp 1f\n call_away: nop\n1:"
                     : "=a"(r)
                     : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "r12", "memory", "cc");
    return r;
}
#elif defined(__aarch64__)
#define PC(uc) (uc)->uc_mcontext.pc
#define RESULT(uc) (uc)->uc_mcontext.regs[0]
#define OTHER(uc) (uc)->uc_mcontext.regs[20]
static __attribute__((noinline)) long call(long nr, long a, long b, long c, long d)
{
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile(".globl call_at, call_done, call_away\n"
                     "call_at: svc #0\n call_done: nop\n b 1f\n call_away: nop\n1:"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "x20", "memory", "cc");
    return x0;
}
#endif

static void h(int s, siginfo_t *si, void *v)
{
    ucontext_t *uc = v;
    (void)s, (void)si;
    unsigned long pc = (unsigned long)PC(uc);
    if (pc != (unsigned long)call_at && pc != (unsigned long)call_done) return;
    if (edits) {
        OTHER(uc)++;
        return;
    }
    before = pc == (unsigned long)call_at;
    memset(buf, 0xaa, sizeof buf);
    PC(uc) = (__typeof__(PC(uc)))(unsigned long)call_away;
    RESULT(uc) = AWAY;
}

static const char *const names[] = {
    "stat", "readlink of the program", "readlink of a link", "readlinkat of a descriptor", "getcwd", "rt_sigprocmask"};
static char deep[4096], path[4200];
static int fd;
static unsigned long usr1 = 1UL << (SIGUSR1 - 1), none;
static long make(int k)
{
    switch (k) {
    case 0: return call(SYS_newfstatat, AT_FDCWD, (long)deep, (long)buf, 0);
    case 1: return call(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe", (long)buf, sizeof buf);
    case 2: return call(SYS_readlinkat, AT_FDCWD, (long)path, (long)buf, sizeof buf);
    case 3: return call(SYS_readlinkat, fd, (long)"", (long)buf, sizeof buf);
    case 4: return call(SYS_getcwd, (long)buf, sizeof buf, 0, 0);
    default: {
        long r = call(SYS_rt_sigprocmask, SIG_BLOCK, (long)&usr1, 0, sizeof usr1);
        if (r != AWAY) syscall(SYS_rt_sigprocmask, SIG_SETMASK, &none, NULL, sizeof none);
        return r;
    }
    }
}
static int wrong(int k)
{
    if (k == 5) {
        unsigned long m;
        syscall(SYS_rt_sigprocmask, SIG_SETMASK, &none, &m, sizeof m);
        return before && m;
    }
    for (size_t i = 0; i < sizeof buf; i++)
        if ((unsigned char)buf[i] != 0xaa) return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    snprintf(deep, sizeof deep, "%s", argv[1]);
    for (int i = 0; i < 6; i++) {
        size_t n = strlen(deep);
        snprintf(deep + n, sizeof deep - n, "/d");
        if (mkdir(deep, 0755) < 0 && errno != EEXIST) return 2;
    }
    snprintf(path, sizeof path, "%s/link", deep);
    if (chdir(deep) < 0 || (symlink("some/target", path) < 0 && errno != EEXIST)) return 2;
    if ((fd = open(path, O_PATH | O_NOFOLLOW)) < 0) return 2;
    struct sigaction sa = {.sa_sigaction = h, .sa_flags = SA_SIGINFO};
    sigaction(SIGALRM, &sa, NULL);
    timer_t t;
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    if (timer_create(CLOCK_MONOTONIC, &ev, &t) < 0) return 2;
    for (int k = 0; k < 6; k++) {
        int bad = 0, away = 0;
        for (int i = 0; i < 20000 && away < TRIES; i++) {
            struct itimerspec at = {{0, 0}, {0, 300 + (i % 120) * 100}};
            timer_settime(t, 0, &at, NULL);
            long r = 0;
            for (int j = 0; j < 12 && r != AWAY; j++) r = make(k);
            if (r != AWAY) continue;
            away++;
            bad += wrong(k);
        }
        printf("%s: %d written after the handler\n", names[k], bad);
        fflush(stdout);
    }
    edits = 1;
    for (int k = 0; k < 5; k++) {
        int bad = 0;
        long answer = make(k);
        for (int i = 0; i < 4000; i++) {
            struct itimerspec at = {{0, 0}, {0, 300 + (i % 150) * 100}};
            timer_settime(t, 0, &at, NULL);
            for (int j = 0; j < 8; j++) {
                memset(buf, 0xaa, 8);
                bad += make(k) != answer || !memcmp(buf, "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa", 8);
            }
        }
        printf("%s: %d answered and not written\n", names[k], bad);
        fflush(stdout);
    }
    return 0;
}
