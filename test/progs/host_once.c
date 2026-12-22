/* host_once.c HOSTDIR — a stat and an open of names in HOSTDIR/h1/h2/h3/h4, which it makes: a file of five bytes f, a
 * missing name none, a link to the file lnk, and no/f below a missing directory. Prints the answers, one a line. An
 * access of /once-NAME before a call marks it in a trace. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static char dir[3000];
static int lowest; /* the lowest free descriptor */
static const char *name(int e)
{ return e == ENOENT ? "ENOENT" : e == EMFILE ? "EMFILE" : e == ENOTDIR ? "ENOTDIR" : strerror(e); }
static const char *in_dir(const char *mark, const char *n)
{
    static char p[4096];
    snprintf(p, sizeof p, "/once-%s", mark);
    if (access(p, F_OK) == 0) printf("%s exists\n", p);
    snprintf(p, sizeof p, "%s/%s", dir, n);
    return p;
}
static void stats(const char *mark, const char *n, const char *when)
{
    struct stat st;
    if (stat(in_dir(mark, n), &st) == 0) printf("stat %s%s: ok %ld\n", n, when, (long)st.st_size);
    else printf("stat %s%s: %s\n", n, when, name(errno));
}
static void opens(const char *mark, const char *n, const char *when)
{
    int fd = open(in_dir(mark, n), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("open %s%s: %s\n", n, when, name(errno));
        return;
    }
    printf("open %s%s: %s\n", n, when, fd == lowest ? "the lowest descriptor" : "another descriptor");
    close(fd);
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    snprintf(dir, sizeof dir, "%s", argv[1]);
    for (int i = 1; i <= 4; i++) {
        size_t n = strlen(dir);
        snprintf(dir + n, sizeof dir - n, "/h%d", i);
        if (mkdir(dir, 0755) < 0 && errno != EEXIST) return 2;
    }
    char p[4096];
    snprintf(p, sizeof p, "%s/f", dir);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "deep\n", 5) != 5) return 2;
    close(fd);
    lowest = fd;
    snprintf(p, sizeof p, "%s/lnk", dir);
    if (symlink("f", p) < 0 && errno != EEXIST) return 2;
    stats("stat", "f", "");
    stats("missing", "none", "");
    stats("link", "lnk", "");
    stats("nodir", "no/f", "");
    opens("open", "f", "");
    opens("openmissing", "none", "");
    struct rlimit rl = {(rlim_t)lowest, (rlim_t)lowest};
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) return 2;
    stats("full", "f", " with no descriptor left");
    opens("fullmissing", "none", " with no descriptor left");
    return 0;
}
