/* last_dots.c HOSTDIR — a create, a delete or a rename whose last name is a dot or ends in a slash, where a directory
 * before it is missing, no directory or without search permission (DESIGN.md 7.4.3). The kernel walks to the last
 * name first (filename_parentat, link_path_walk) and judges the name after, so the walk's error wins. The paths are
 * absolute, relative to the working directory and relative to a descriptor. Then openat2 under RESOLVE_IN_ROOT below a
 * directory without search permission, whose paths start at the descriptor. Prints one line per path and call. The
 * kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* the error by name, since each libc words it its own way */
static const char *error(void)
{
    static char other[24];
    switch (errno) {
    case EACCES: return "EACCES";
    case EBUSY: return "EBUSY";
    case EEXIST: return "EEXIST";
    case EINVAL: return "EINVAL";
    case EISDIR: return "EISDIR";
    case ENOENT: return "ENOENT";
    case ENOSYS: return "ENOSYS";
    case ENOTDIR: return "ENOTDIR";
    case ENOTEMPTY: return "ENOTEMPTY";
    default: snprintf(other, sizeof other, "errno %d", errno); return other;
    }
}

static void say(const char *call, const char *how, const char *path, long r)
{
    printf("%s %s%s: %s\n", call, how, path, r >= 0 ? "ok" : error());
    if (r > 2) close((int)r);
}

static void ask(const char *how, const char *shown, int fd, const char *path)
{
    say("creat", how, shown, openat(fd, path, O_CREAT | O_WRONLY, 0600));
    say("creat excl", how, shown, openat(fd, path, O_CREAT | O_EXCL | O_WRONLY, 0600));
    say("creat nofollow", how, shown, openat(fd, path, O_CREAT | O_NOFOLLOW, 0600));
    say("unlink", how, shown, unlinkat(fd, path, 0));
    say("rmdir", how, shown, unlinkat(fd, path, AT_REMOVEDIR));
    say("rename from", how, shown, renameat(fd, path, fd, "absent/x"));
    say("rename onto", how, shown, renameat(fd, "file", fd, path));
}

int main(int argc, char **argv)
{
    static const char *const paths[] = {
        "shut/.",     "shut/..", "shut/./",  "shut/../", "shut/x/",    "shut/none/", "none/.",     "none/x/..",
        "none/x/",    "file/.",  "file/../", "file/x/",  "open/none/", "open/x/",    "open/file/", "open/x/.",
        "open/x/../", "link/",   "dangle/",  "./",       "../",        ".",          "..",
    };
    int top;
    if (argc != 2 || chdir(argv[1]) < 0 || (top = open(".", O_RDONLY | O_DIRECTORY)) < 0) return 2;
    if (mkdir("shut", 0755) < 0 || mkdir("shut/x", 0755) < 0 || mkdir("open", 0755) < 0 || mkdir("open/x", 0755) < 0)
        return 2;
    /* neither is empty, so that no removal succeeds */
    close(open("open/x/keep", O_CREAT | O_WRONLY, 0600));
    close(open("open/file", O_CREAT | O_WRONLY, 0600));
    close(open("file", O_CREAT | O_WRONLY, 0600));
    if (symlink("open", "link") < 0 || symlink("none", "dangle") < 0 || chmod("shut", 0600) < 0) return 2;
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
        char full[4200];
        snprintf(full, sizeof full, "%s/%s", argv[1], paths[i]);
        ask("", paths[i], AT_FDCWD, paths[i]);
        ask("absolute ", paths[i], AT_FDCWD, full);
        ask("by descriptor ", paths[i], top, paths[i]);
    }
    int below = open("open/x", O_RDONLY | O_DIRECTORY), above = open("open", O_RDONLY | O_DIRECTORY);
    static const char *const scoped[] = {"keep", "/keep", "/..", "/../keep", "/none", "/"};
    fchmod(above, 0600);
    for (size_t i = 0; i < sizeof scoped / sizeof *scoped; i++) {
        unsigned long long how[3] = {O_PATH, 0, 0x10 /* RESOLVE_IN_ROOT */};
        say("openat2 in root", "", scoped[i], syscall(SYS_openat2, below, scoped[i], how, sizeof how));
    }
    fchmod(above, 0755);
    chmod("shut", 0755);
    return 0;
}
