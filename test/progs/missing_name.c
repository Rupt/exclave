/* missing_name.c HOSTDIR — what a call answers for a missing name, and as whom it looks (DESIGN.md 16.6 item 13):
 * - access looks a path up as the real user, whose capabilities in a user namespace open a directory that the
 *   effective one's do not, and stat and an access with AT_EACCESS as the effective one;
 * - openat2, faccessat2 and statx on a kernel without them are ENOSYS, whatever the name. The regression runs the
 *   program under such a filter too.
 * Prints one line per case. The kernel is the oracle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* errno's name, for the errors the cases meet, since strerrorname_np is glibc's alone */
static const char *en(int e)
{ return e == ENOENT ? "ENOENT" : e == EACCES ? "EACCES" : e == ENOSYS ? "ENOSYS" : strerror(e); }
static void say(const char *what, const char *name, long r)
{ printf("%s %s: %s\n", what, name, r < 0 ? en(errno) : "ok"); }

static int put(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY), r = fd < 0 || write(fd, text, strlen(text)) < 0;
    if (fd >= 0) close(fd);
    return r;
}

static void newer(const char *what, const char *path)
{
    static char b[512];
    unsigned long long how[3] = {O_RDONLY, 0, 0};
    long fd = syscall(437, AT_FDCWD, path, how, sizeof how); /* openat2 */
    say("openat2", what, fd);
    if (fd >= 0) close((int)fd);
    say("faccessat2", what, syscall(439, AT_FDCWD, path, F_OK, AT_EACCESS));
    say("statx", what, syscall(SYS_statx, AT_FDCWD, path, 0, 0x7ff, b));
}

int main(int argc, char **argv)
{
    char dir[4096], path[4200], uid[64], gid[64];
    if (argc != 2) return 2;
    newer("exclave missing", "/bin/missing");
    newer("exclave /bin", "/bin");
    snprintf(path, sizeof path, "%s/missing", argv[1]);
    newer("host missing", path);

    snprintf(dir, sizeof dir, "%s/shut", argv[1]);
    if (mkdir(dir, 0700) && errno != EEXIST) return 2;
    snprintf(path, sizeof path, "%s/f", dir);
    close(open(path, O_CREAT | O_RDWR, 0644));
    snprintf(uid, sizeof uid, "0 %d 1", (int)geteuid());
    snprintf(gid, sizeof gid, "0 %d 1", (int)getegid());
    /* the last, since AppArmor may give a namespace with no capability in it */
    if (unshare(CLONE_NEWUSER) || put("/proc/self/setgroups", "deny") || put("/proc/self/uid_map", uid) ||
        put("/proc/self/gid_map", gid) || unshare(CLONE_NEWUTS)) {
        printf("no user namespace\n");
        return 0;
    }
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (chmod(dir, 0) || syscall(SYS_capget, &h, d)) return 2;
    d[0].effective = d[1].effective = 0;
    if (syscall(SYS_capset, &h, d)) return 2;
    struct stat st;
    static const char *const names[] = {"f", "missing"};
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, names[i]);
        say("access shut", names[i], access(path, F_OK));
        say("faccessat2 AT_EACCESS shut", names[i], syscall(439, AT_FDCWD, path, F_OK, AT_EACCESS));
        say("stat shut", names[i], stat(path, &st));
    }
    chmod(dir, 0700);
    return 0;
}
