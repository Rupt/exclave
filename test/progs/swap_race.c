/* swap_race.c HOSTDIR SHARE — opens for writing while a name on the path is by turns a host file or directory and a
 * link into an exclave's tree/ by its real path (DESIGN.md 13 item 69). SHARE is a directory of the tree by that path,
 * which holds a file victim. One thread exchanges each pair without pause. The names are the path's last and a
 * directory above it, absolute, relative to the working directory and to a descriptor.
 *
 * Each open is the host's file or EROFS, as the name is the one or the other, and the tree is never written. An open
 * that the kernel follows a link on, once the handler has decided whose the name is, writes it.
 *
 * Each case ends with COUNT of both answers, or after SECONDS. Prints a line per case and FAIL lines; exit 1 on any. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#define COUNT 1000
#define SECONDS 3

static int stop;
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static void *swap(void *arg)
{
    (void)arg;
    while (!__atomic_load_n(&stop, __ATOMIC_SEQ_CST)) {
        syscall(SYS_renameat2, AT_FDCWD, "file", AT_FDCWD, "file-other", 2); /* RENAME_EXCHANGE */
        syscall(SYS_renameat2, AT_FDCWD, "dir", AT_FDCWD, "dir-other", 2);
    }
    return NULL;
}
static int open_as(int how, int dfd, const char *path, int flags)
{
    unsigned long h[3] = {(unsigned long)flags, flags & O_CREAT ? 0644 : 0, 0};
    return how ? (int)syscall(SYS_openat2, dfd, path, h, sizeof h) : openat(dfd, path, flags, 0644);
}

int main(int argc, char **argv)
{
    char p[4096], abs_file[4096 + 16], abs_dir[4096 + 16];
    if (argc != 3 || chdir(argv[1]) < 0) return 2;
    int fd = open(".", O_RDONLY | O_DIRECTORY);
    close(open("file", O_CREAT | O_WRONLY, 0644));
    snprintf(p, sizeof p, "%s/victim", argv[2]);
    if (fd < 0 || symlink(p, "file-other") < 0 || mkdir("dir", 0755) < 0 || symlink(argv[2], "dir-other") < 0) return 2;
    snprintf(abs_file, sizeof abs_file, "%s/file", argv[1]);
    snprintf(abs_dir, sizeof abs_dir, "%s/dir/made", argv[1]);
    struct {
        const char *name, *path;
        int dfd, flags;
    } cases[] = {
        {"a file", abs_file, AT_FDCWD, O_WRONLY | O_APPEND},
        {"a file from the cwd", "file", AT_FDCWD, O_WRONLY | O_APPEND},
        {"a file by descriptor", "file", fd, O_WRONLY | O_APPEND},
        {"a create in a directory", abs_dir, AT_FDCWD, O_WRONLY | O_CREAT},
        {"a create from the cwd", "dir/made", AT_FDCWD, O_WRONLY | O_CREAT},
        {"a create by descriptor", "dir/made", fd, O_WRONLY | O_CREAT},
    };
    pthread_t t;
    if (pthread_create(&t, NULL, swap, NULL)) return 2;
    int fails = 0;
    for (int how = 0; how < 2; how++)
        for (size_t c = 0; c < sizeof cases / sizeof *cases; c++) {
            long opened = 0, refused = 0, other = 0;
            int first = 0;
            for (double end = now() + SECONDS; (opened < COUNT || refused < COUNT) && now() < end;) {
                int f = open_as(how, cases[c].dfd, cases[c].path, cases[c].flags);
                if (f >= 0) {
                    if (write(f, "x", 1) != 1) other++;
                    close(f);
                    opened++;
                } else if (errno == EROFS) refused++;
                else if (other++ == 0) first = errno;
            }
            printf("%s, %s: %s\n", how ? "openat2" : "openat", cases[c].name, other ? strerror(first) : "ok");
            fails += other != 0 || !opened || !refused;
            if (!opened || !refused) printf("FAIL %ld opened, %ld refused: the race was not run\n", opened, refused);
        }
    __atomic_store_n(&stop, 1, __ATOMIC_SEQ_CST);
    pthread_join(t, NULL);
    return fails ? 1 : 0;
}
