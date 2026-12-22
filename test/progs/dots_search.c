/* dots_search.c HOSTDIR — . and .. after a directory the caller may not search (DESIGN.md 7.4.4). The kernel looks for
 * the search permission before every name in a directory, . and .. among them (link_path_walk, may_lookup), and answers
 * EACCES. HOSTDIR/shut has no search permission, HOSTDIR/open has, and both hold a directory in. The paths are
 * absolute, relative to HOSTDIR, and relative to open/in as it, open or both are shut. Prints one line per path and
 * call. The kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *name(int r)
{
    static char b[32];
    if (r >= 0) return "ok";
    if (errno == EACCES) return "EACCES";
    if (errno == ENOENT) return "ENOENT";
    if (errno == ENOTDIR) return "ENOTDIR";
    if (errno == EINVAL) return "EINVAL";
    snprintf(b, sizeof b, "errno %d", errno);
    return b;
}
static void ask(const char *shown, const char *path)
{
    struct stat st;
    char link[64];
    printf("stat %s: %s\n", shown, name(stat(path, &st)));
    printf("lstat %s: %s\n", shown, name(lstat(path, &st)));
    int fd = open(path, O_RDONLY);
    printf("open %s: %s\n", shown, name(fd));
    if (fd >= 0) close(fd);
    printf("access %s: %s\n", shown, name(access(path, F_OK)));
    printf("readlink %s: %s\n", shown, name((int)readlink(path, link, sizeof link)));
    int e = mkdir(path, 0755);
    printf("mkdir %s: %s\n", shown, e < 0 && errno == EEXIST ? "EEXIST" : name(e));
}

int main(int argc, char **argv)
{
    static const char *const tails[] = {"shut",         "shut/",         "shut/.",      "shut/./", "shut/..",
                                        "shut/../open", "shut/./in",     "shut/in/..",  "open/.",  "open/..",
                                        "open/../open", "open/in/../..", "file/.",      "file/..", "none/..",
                                        "link/.",       "link/..",       "link/../open"};
    if (argc != 2 || chdir(argv[1]) < 0) return 2;
    if (mkdir("shut", 0755) < 0 || mkdir("shut/in", 0755) < 0 || mkdir("open", 0755) < 0 || mkdir("open/in", 0755) < 0)
        return 2;
    close(open("file", O_CREAT | O_WRONLY, 0644));
    if (symlink("shut", "link") < 0 || chmod("shut", 0600) < 0) return 2;
    for (size_t i = 0; i < sizeof tails / sizeof *tails; i++) {
        char full[4200], shown[64];
        ask(tails[i], tails[i]);
        snprintf(full, sizeof full, "%s/%s", argv[1], tails[i]);
        snprintf(shown, sizeof shown, "absolute %s", tails[i]);
        ask(shown, full);
    }
    /* From inside a directory, as it, the one above or both are shut. The modes change by descriptor. */
    int above = open("open", O_RDONLY | O_DIRECTORY), in = open("open/in", O_RDONLY | O_DIRECTORY);
    int shut = open("shut", O_RDONLY | O_DIRECTORY);
    static const char *const whose[] = {"in shut", "above shut", "both shut"};
    static const char *const from[] = {".", "./.", "..", "../.", "./../.", "../..", "../../open", "./../.././open"};
    if (above < 0 || in < 0 || shut < 0 || fchdir(in) < 0) return 2;
    for (int k = 0; k < 3; k++) {
        fchmod(in, k == 1 ? 0755 : 0600);
        fchmod(above, k == 0 ? 0755 : 0600);
        for (size_t i = 0; i < sizeof from / sizeof *from; i++) {
            char shown[64];
            snprintf(shown, sizeof shown, "%s, %s", whose[k], from[i]);
            ask(shown, from[i]);
        }
    }
    fchmod(in, 0755), fchmod(above, 0755), fchmod(shut, 0755);
    return 0;
}
