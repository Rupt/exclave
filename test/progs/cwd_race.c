/* cwd_race.c — relative creates while another thread changes the working directory between the host's and the
 * exclave's (DESIGN.md 8.2, 13 item 14). One thread changes directory back and forth between HOSTDIR and /usr/share,
 * while four create "cwdrace-x" relative to the working directory.
 *
 * Each create resolves against one directory or the other, so it succeeds or answers EROFS, and the tree is never
 * written. A lookup re-issued relative to the working directory as given writes /usr/share/cwdrace-x into the tree,
 * since the kernel resolves it against whichever directory is current by then.
 *
 * The creates stop once both answers have been seen COUNT times, or after SECONDS, so that an emulated machine
 * finishes in time.
 *
 * With the word bind, each create is a bind of a socket to a name of its own, "cwdrace-N". The name is then removed
 * from HOSTDIR, where it must be. A bind given to the kernel as the program gave it puts sockets in the tree.
 *
 * usage: cwd_race HOSTDIR [bind]. Prints FAIL lines and then `C created, R refused, O other`; exit 1 on any
 * FAIL. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define WORKERS 4
#define COUNT 1000
#define SECONDS 10

static const char *host;
static int binds; /* sockets are bound, rather than files opened */
static long names, astray; /* the names bound so far, and those that were not in HOSTDIR */
static int stop, started; /* the compiler's atomic builtins: no header, which a pruned fixture may lack */
static long created, refused, other, first_errno;
static double end;

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void *changer(void *arg)
{
    (void)arg;
    for (long i = 0; !__atomic_load_n(&stop, __ATOMIC_SEQ_CST); i++) {
        if (chdir(i & 1 ? "/usr/share" : host)) {
            printf("FAIL chdir: %s\n", strerror(errno));
            exit(1);
        }
        __atomic_store_n(&started, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
}

static int create(void)
{
    if (!binds) return open("cwdrace-x", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "cwdrace-%ld", __atomic_fetch_add(&names, 1, __ATOMIC_SEQ_CST));
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    char made[4096 + sizeof a.sun_path];
    snprintf(made, sizeof made, "%s/%s", host, a.sun_path);
    if (unlink(made)) __atomic_fetch_add(&astray, 1, __ATOMIC_SEQ_CST);
    return fd;
}

static void *worker(void *arg)
{
    (void)arg;
    while (!__atomic_load_n(&started, __ATOMIC_SEQ_CST)) {}
    for (long i = 0; !__atomic_load_n(&stop, __ATOMIC_SEQ_CST); i++) {
        int fd = create();
        if (fd >= 0) {
            close(fd);
            __atomic_fetch_add(&created, 1, __ATOMIC_SEQ_CST);
        } else if (errno == EROFS) __atomic_fetch_add(&refused, 1, __ATOMIC_SEQ_CST);
        else {
            long e = errno;
            if (__atomic_fetch_add(&other, 1, __ATOMIC_SEQ_CST) == 0) first_errno = e;
        }
        if ((__atomic_load_n(&created, __ATOMIC_SEQ_CST) >= COUNT &&
             __atomic_load_n(&refused, __ATOMIC_SEQ_CST) >= COUNT) ||
            ((i & 63) == 0 && now() > end))
            __atomic_store_n(&stop, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
}

int main(int argc, char **argv)
{
    binds = argc == 3 && strcmp(argv[2], "bind") == 0;
    if (argc != 2 + binds) {
        printf("FAIL usage: cwd_race HOSTDIR [bind]\n");
        return 1;
    }
    host = argv[1];
    end = now() + SECONDS;
    pthread_t c, w[WORKERS];
    if (pthread_create(&c, 0, changer, 0)) return 1;
    for (int i = 0; i < WORKERS; i++)
        if (pthread_create(&w[i], 0, worker, 0)) return 1;
    for (int i = 0; i < WORKERS; i++) pthread_join(w[i], 0);
    pthread_join(c, 0);
    int fails = 0;
    if (other)
        fails++, printf("FAIL %ld creates answered neither success nor EROFS, the first %s\n", other,
                        strerror((int)first_errno));
    if (created < COUNT || refused < COUNT)
        fails++, printf("FAIL in %d s, fewer than %d of each answer: the race was not run\n", SECONDS, COUNT);
    if (astray) fails++, printf("FAIL %ld sockets were bound outside HOSTDIR\n", astray);
    struct stat st;
    int r = stat("/usr/share/cwdrace-x", &st), e = errno;
    if (r == 0) fails++, printf("FAIL /usr/share/cwdrace-x was created in the tree\n");
    else if (e != ENOENT) fails++, printf("FAIL stat /usr/share/cwdrace-x: %s\n", strerror(e));
    char x[4096 + 16];
    snprintf(x, sizeof x, "%s/cwdrace-x", host);
    unlink(x);
    printf("%ld created, %ld refused, %ld other\n", created, refused, other);
    return fails ? 1 : 0;
}
