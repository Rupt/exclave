/* top_reach.c — the first path into a top-level directory, with no descriptor to be had (8.1 rule 1). Whose the
 * directory is must not depend on that.
 *
 *   top_reach A B FILE    With the soft descriptor limit full, a path under A, a top-level directory no path has
 *                         reached. With the hard limit full, one under B, another such, twice; the path under A again;
 *                         FILE by its path; and fstatvfs of standard input. Then, with a descriptor freed, the same
 *                         three.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <unistd.h>

static const char *name(int e)
{
    static char b[32];
    switch (e) {
    case 0: return "ok";
    case ENOENT: return "ENOENT";
    case EMFILE: return "EMFILE";
    case ENFILE: return "ENFILE";
    case EROFS: return "EROFS";
    case EACCES: return "EACCES";
    case ENOTDIR: return "ENOTDIR";
    default: snprintf(b, sizeof b, "errno %d", e); return b;
    }
}
static int ask(const char *p) { return access(p, F_OK) == 0 ? 0 : errno; }

static const char *readonly(int fd)
{
    struct statvfs sf;
    if (fstatvfs(fd, &sf) < 0) return name(errno);
    return (sf.f_flag & ST_RDONLY) ? "yes" : "no";
}
static int limit(const char *a, const char *b, const char *file)
{
    /* descriptors 0, 1 and 2 are open and nothing else: a limit of 3 leaves no number free */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) return 2;
    rl.rlim_cur = 3;
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) return 2;
    printf("soft limit full, a path under the first: %s\n", name(ask(a)));
    getrlimit(RLIMIT_NOFILE, &rl);
    printf("soft limit after: %lu\n", (unsigned long)rl.rlim_cur);
    rl.rlim_max = 3;
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) return 2;
    printf("hard limit full, a path under the second: %s\n", name(ask(b)));
    printf("hard limit full, the same again: %s\n", name(ask(b)));
    printf("hard limit full, the path under the first: %s\n", name(ask(a)));
    printf("hard limit full, the file by its path: %s\n", name(ask(file)));
    printf("hard limit full, standard input's filesystem read-only: %s\n", readonly(0));
    fflush(stdout);
    close(2);
    printf("a descriptor freed, the file by its path: %s\n", name(ask(file)));
    printf("a descriptor freed, standard input's filesystem read-only: %s\n", readonly(0));
    printf("a descriptor freed, the path under the second: %s\n", name(ask(b)));
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc == 4) return limit(argv[1], argv[2], argv[3]);
    fprintf(stderr, "usage: top_reach A B FILE\n");
    return 2;
}
