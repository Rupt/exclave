/* sigleave.c HOSTDIR — a handler that siglongjmps out of a call leaves nothing of the launcher's behind (DESIGN.md
 * 7.5.7, 13 item 58). A timer fires a few microseconds into calls that need the most work of the launcher:
 * - a stat of a deep host path and of a missing name in it;
 * - an exec of a missing file and of a file that is no program;
 * - a path that climbs out of an identity directory, one whose name is a link where the host has such;
 * - a link to another process's program, and to one that runs a script of the exclave's.
 * A program does so with each kind of handler: an ordinary one, one with SA_RESETHAND, one for SIGTRAP, one for
 * SIGSEGV, and an ordinary one beside a second thread. That thread also reads the main one's mask while the calls are
 * made. The signal must never be blocked there, since the kernel would then give it to the other thread. Prints one
 * line per case. The kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define JUMPS 400
#define READS 300

static sigjmp_buf env;
/* The handler ran on the other thread, which must not jump. The kernel may choose it on a busy machine, where the main
 * one is off its CPU with the trap's own signal pending (wants_signal, 13 item 58). */
static volatile sig_atomic_t elsewhere;
static volatile int reads, blocked; /* of the main thread's mask, and those that found SIGALRM in it */
static timer_t timer;
static char deep[4096], none[4200], text[4200], climb[64], exe[64], script[64];

static void h_jump(int s)
{
    (void)s;
    if (syscall(SYS_gettid) != getpid()) {
        elsewhere = 1;
        return;
    }
    siglongjmp(env, 1);
}
/* reads the main thread's mask whenever reads is less than READS */
static void *watch(void *arg)
{
    char path[64], text_[4096];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", (int)getpid());
    for (;;) {
        while (reads >= READS) usleep(1000);
        int fd = open(path, O_RDONLY);
        ssize_t n = fd < 0 ? -1 : read(fd, text_, sizeof text_ - 1);
        if (n <= 0) _exit(3);
        close(fd);
        text_[n] = 0;
        const char *mask = strstr(text_, "SigBlk:");
        if (!mask) _exit(3);
        blocked += (int)(strtoull(mask + 7, NULL, 16) >> (SIGALRM - 1) & 1);
        reads++;
    }
    return arg;
}
static int open_now(void)
{
    int n = 0;
    for (int fd = 0; fd < 1024; fd++) n += fcntl(fd, F_GETFD) >= 0;
    return n;
}

static const char *const calls[] = {
    "stat",  "stat of a missing name", "exec of a missing file", "exec of no program",
    "climb", "another's exe",          "a script's exe",
};
static void call(int k)
{
    struct stat st;
    char *av[] = {text, NULL};
    char link[4096];
    switch (k) {
    case 0: stat(deep, &st); break;
    case 1: stat(none, &st); break;
    case 2: execv(none, av); break;
    case 3: execv(text, av); break;
    case 4: stat(climb, &st); break;
    default: /* a script that did not start has no link to read */
        if (readlink(k == 5 ? exe : script, link, sizeof link) < 0) return;
        break;
    }
}

struct kind {
    const char *name;
    int sig, flags, thread;
};
static void leave(const struct kind *kind)
{
    pthread_t t;
    if (kind->thread) {
        struct sigaction sa = {.sa_handler = h_jump};
        sigaction(SIGALRM, &sa, NULL); /* a signal without a handler is not one the launcher would block */
        for (int k = 0; k < (int)(sizeof calls / sizeof *calls); k++) {
            /* the watcher reads nothing until pthread_create, which blocks every signal meanwhile, has returned */
            if (k == 0) reads = READS, pthread_create(&t, NULL, watch, NULL);
            blocked = 0, reads = 0;
            while (reads < READS) call(k);
            printf("%s, %s watched: blocked in %d reads\n", kind->name, calls[k], blocked);
        }
    }
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = kind->sig};
    timer_create(CLOCK_MONOTONIC, &ev, &timer);
    struct sigaction sa = {.sa_handler = h_jump, .sa_flags = kind->flags};
    for (volatile int k = 0; k < (int)(sizeof calls / sizeof *calls); k++) {
        volatile int before = open_now();
        for (volatile int i = 0; i < JUMPS; i++) {
            sigaction(kind->sig, &sa, NULL);
            if (sigsetjmp(env, 1)) continue;
            struct itimerspec at = {{0, 0}, {0, 2000 + (i % 100) * 150}};
            timer_settime(timer, 0, &at, NULL);
            while (!elsewhere) call(k);
            elsewhere = 0;
        }
        printf("%s, %s: %d descriptors left\n", kind->name, calls[k], open_now() - before);
    }
    fflush(stdout);
}

/* runs bashbug, a script, in a group of its own, and waits until it has started its editor, which stays */
static pid_t start_script(const char *dir)
{
    char editor[4200], ready[4200], body[8600];
    snprintf(editor, sizeof editor, "%s/editor", dir);
    snprintf(ready, sizeof ready, "%s/ready", dir);
    int n = snprintf(body, sizeof body, "#!/bin/sh\n: >'%s'\nexec sleep 100\n", ready);
    int fd = open(editor, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (fd < 0 || write(fd, body, (size_t)n) != n) _exit(2);
    close(fd);
    pid_t pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        setenv("EDITOR", editor, 1);
        setenv("TMPDIR", dir, 1);
        int null = open("/dev/null", O_RDWR);
        dup2(null, 0), dup2(null, 1), dup2(null, 2);
        execl("/usr/bin/bashbug", "bashbug", "a@b.c", (char *)NULL);
        _exit(127);
    }
    setpgid(pid, pid);
    for (int i = 0;
         i < 1000 && access(ready, F_OK) < 0 && waitid(P_PID, (id_t)pid, NULL, WEXITED | WNOHANG | WNOWAIT) == 0; i++)
        usleep(5000);
    return pid;
}

int main(int argc, char **argv)
{
    static const struct kind kinds[] = {
        {"a handler", SIGALRM, 0, 0},       {"SA_RESETHAND", SIGALRM, (int)SA_RESETHAND, 0},
        {"SIGTRAP", SIGTRAP, 0, 0},         {"SIGSEGV", SIGSEGV, 0, 0},
        {"beside a thread", SIGALRM, 0, 1},
    };
    if (argc != 2) return 2;
    snprintf(deep, sizeof deep, "%s", argv[1]);
    for (int i = 0; i < 5; i++) {
        size_t n = strlen(deep);
        snprintf(deep + n, sizeof deep - n, "/d");
        if (mkdir(deep, 0755) < 0 && errno != EEXIST) return 2;
    }
    snprintf(none, sizeof none, "%s/none", deep);
    snprintf(text, sizeof text, "%s/text", deep);
    int fd = open(text, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (fd < 0 || write(fd, "text\n", 5) != 5) return 2;
    close(fd);
    pid_t other = fork();
    if (other == 0) {
        pause();
        _exit(0);
    }
    snprintf(exe, sizeof exe, "/proc/%d/exe", (int)other);
    pid_t shell = start_script(argv[1]);
    snprintf(script, sizeof script, "/proc/%d/exe", (int)shell);
    static const char *const dirs[] = {"/etc/ssl/certs", "/etc/pki/tls/certs", "/var/lib/sss"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        struct stat st;
        if (i == 0 || (lstat(dirs[i], &st) == 0 && S_ISLNK(st.st_mode)))
            snprintf(climb, sizeof climb, "%s/../x", dirs[i]);
    }
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            leave(&kinds[i]);
            _exit(0);
        }
        int st;
        waitpid(pid, &st, 0);
        if (st) printf("%s: ended with status %#x\n", kinds[i].name, (unsigned)st);
        fflush(stdout);
    }
    kill(-shell, SIGKILL);
    waitpid(shell, NULL, 0);
    kill(other, SIGKILL);
    waitpid(other, NULL, 0);
    return 0;
}
