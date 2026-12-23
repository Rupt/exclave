/* climb_out.c HOSTDIR [TREE] — relative paths from a directory that has been deleted (DESIGN.md 7.4.3). The kernel
 * still walks from it. A name in it is ENOENT, and .. leads to the directory that held it, deleted or not.
 *
 * HOSTDIR/a/b is made and entered, and then b and a are deleted. HOSTDIR holds a directory live with a file f, and a
 * link to it. The paths are relative to the working directory and to a descriptor on b. Some climb to the root and go
 * down again, where the exclave answers. Prints one line per path and call. The kernel is the oracle.
 *
 * Given TREE, a directory of an exclave's tree/ below HOSTDIR, relative to it, that holds a file victim, it makes calls
 * there that would change the tree instead. No kernel's world has that directory as the tree's, so the rule answers:
 * EROFS for each. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char *name(long r)
{
    static char b[32];
    if (r >= 0) return "ok";
    switch (errno) {
    case EACCES: return "EACCES";
    case EADDRINUSE: return "EADDRINUSE";
    case EEXIST: return "EEXIST";
    case EISDIR: return "EISDIR";
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EROFS: return "EROFS";
    default: snprintf(b, sizeof b, "errno %d", errno); return b;
    }
}
static const char *opened(int fd)
{
    if (fd >= 0) close(fd);
    return name(fd);
}

/* the calls on path, which shown names. What they make is removed by its own name, from the directory it is in. */
static void ask(const char *whose, int dfd, const char *shown, const char *path)
{
    struct stat st;
    long r = fstatat(dfd, path, &st, 0);
    printf("%s stat %s: %s\n", whose, shown, r ? name(r) : S_ISDIR(st.st_mode) ? "directory" : "file");
    printf("%s open %s: %s\n", whose, shown, opened(openat(dfd, path, O_RDONLY)));
    int was = fstatat(dfd, path, &st, AT_SYMLINK_NOFOLLOW) == 0;
    printf("%s creat %s: %s\n", whose, shown, opened(openat(dfd, path, O_WRONLY | O_CREAT, 0644)));
    if (!was) unlinkat(dfd, path, 0);
    r = mkdirat(dfd, path, 0755);
    printf("%s mkdir %s: %s\n", whose, shown, name(r));
    if (r == 0) unlinkat(dfd, path, AT_REMOVEDIR);
}

/* the calls that would change the tree, on names of its directory at path */
static void change(const char *whose, int dfd, const char *path)
{
    char old[4096], new[4096];
    snprintf(old, sizeof old, "%s/victim", path);
    snprintf(new, sizeof new, "%s/made", path);
    printf("%s write: %s\n", whose, opened(openat(dfd, old, O_WRONLY | O_APPEND)));
    printf("%s creat: %s\n", whose, opened(openat(dfd, new, O_WRONLY | O_CREAT, 0644)));
    printf("%s mkdir: %s\n", whose, name(mkdirat(dfd, new, 0755)));
    printf("%s symlink: %s\n", whose, name(symlinkat("x", dfd, new)));
    printf("%s mknod: %s\n", whose, name(mknodat(dfd, new, S_IFIFO | 0644, 0)));
    printf("%s chmod: %s\n", whose, name(fchmodat(dfd, old, 0600, 0)));
    printf("%s utimes: %s\n", whose, name(utimensat(dfd, old, 0, 0)));
    printf("%s rename: %s\n", whose, name(renameat(dfd, old, dfd, new)));
    printf("%s unlink: %s\n", whose, name(unlinkat(dfd, old, 0)));
    if (dfd != AT_FDCWD) return;
    printf("%s truncate: %s\n", whose, name(truncate(old, 0)));
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (strlen(new) < sizeof a.sun_path) {
        memcpy(a.sun_path, new, strlen(new) + 1);
        printf("%s bind: %s\n", whose, name(bind(s, (struct sockaddr *)&a, sizeof a)));
    }
    close(s);
}

int main(int argc, char **argv)
{
    static const char *const from[] = {".",
                                       "./",
                                       "..",
                                       "../",
                                       "../..",
                                       "../../",
                                       "x",
                                       "x/y",
                                       "../x",
                                       "./../x/..",
                                       "../../live",
                                       "../../live/",
                                       "../../none",
                                       "../../live/f",
                                       "../../live/f/",
                                       "../../link",
                                       "../../link/f",
                                       "../../a",
                                       "..//..//live/",
                                       "../../live/../live/f"};
    static const char *const down[] = {"", "usr/share", "usr/share/climb-made", "usr/share/exclave-test-marker"};
    char p[4096 + 64], up[4096] = "../..";
    if (argc < 2 || chdir(argv[1]) < 0) return 2;
    if (mkdir("live", 0755) < 0 || symlink("live", "link") < 0) return 2;
    close(open("live/f", O_WRONLY | O_CREAT, 0644));
    if (mkdir("a", 0755) < 0 || mkdir("a/b", 0755) < 0) return 2;
    int b = open("a/b", O_RDONLY | O_DIRECTORY);
    if (b < 0 || fchdir(b) < 0 || rmdir("../b") < 0 || rmdir("../../a") < 0) return 2;
    if (argc > 2) {
        snprintf(p, sizeof p, "../../%s", argv[2]);
        change("cwd", AT_FDCWD, p);
        change("descriptor", b, p);
        return 0;
    }
    for (size_t i = 0; i < sizeof from / sizeof *from; i++) {
        ask("cwd", AT_FDCWD, from[i], from[i]);
        ask("descriptor", b, from[i], from[i]);
    }
    size_t n = strlen(up);
    for (const char *s = argv[1]; *s && n + 4 < sizeof up; s++)
        if (*s == '/' && s[1] && s[1] != '/') n += (size_t)snprintf(up + n, sizeof up - n, "/..");
    for (size_t i = 0; i < sizeof down / sizeof *down; i++) {
        char shown[64];
        snprintf(p, sizeof p, "%s/%s", up, down[i]);
        snprintf(shown, sizeof shown, "ROOT/%s", down[i]);
        ask("cwd", AT_FDCWD, shown, p);
        ask("descriptor", b, shown, p);
    }
    return 0;
}
