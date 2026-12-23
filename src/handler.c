/* handler.c — the SIGSYS handler (DESIGN.md 7.4.3, 7.5, 8.2).
 *
 * Runs in the program's thread on every trapped syscall. For each call it:
 * - canonicalises the path in virtual space;
 * - decides host or exclave;
 * - applies the read-only rule for the exclave;
 * - re-issues the syscall through the syscall page;
 * - writes the result into the frame.
 *
 * It uses at most 3 KB of the program's stack (7.5.4). Everything larger lives in scratch memory. It never blocks a
 * signal, and it edits the program's signal mask only through the frame the kernel restores. Its own syscalls go
 * through the syscall page (sys.h). A signal handler that interrupts one of them therefore cannot inherit a marker
 * that would let its syscalls bypass translation.
 */
#include "common.h"

#include <stdbool.h>

/* fs/utimes.c */
static int nsec_valid(long ns) { return ns == UTIME_OMIT || ns == UTIME_NOW || (ns >= 0 && ns <= 999999999); }

static inline long *gregs(void *uc) { return (long *)((char *)uc + UC_GREGS_OFF); }
static inline unsigned long *frame_mask(void *uc) { return (unsigned long *)((char *)uc + UC_SIGMASK_OFF); }
/* the program's call, through the re-issue slot. A program's handler's redirect stops it (7.5.7). */
#define RE5(nr, a, b, c, d, e) __sc6_reissue((nr), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), 0)
#define RE6(nr, a, b, c, d, e, f) __sc6_reissue((nr), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))
/* Every other call here is the launcher's own, on the way to the program's or after it. It goes through the page's
 * first slot (SCn and the sys_ wrappers) and leaves the program's call not made. */

/* ---------- copying from the program's memory with EFAULT fidelity (7.5.6) ---------- */
/* process_vm_readv refused, so copies go through a pipe (13 item 15) */
static int no_readv;
/* Whether the program has set its protection keys itself. That holds where this thread's PKRU, the program's once the
 * handler has loaded it (program_keys), denies a key but 0 and is not the kernel's initial one. The initial one denies
 * every key a program has not opened. process_vm_readv and process_vm_writev reach memory whatever its key, so a copy
 * then goes through the pipe. The kernel checks the pipe's write() and read() against the PKRU as it checks the
 * syscall's own copy (7.5.6). */
static int keys_restricted(void)
{
#if defined(__x86_64__)
    unsigned p = C.pkru_off ? rdpkru() & ~3U : 0;
    return p && p != (C.init_pkru & ~3U);
#else
    return 0;
#endif
}
/* The copy where process_vm_readv is refused, EPERM under a seccomp profile that gates it on a capability, as Docker's
 * does before kernel 4.8. write() from program memory and read() into it fault as the syscall's own copy would
 * (13 item 15).
 *
 * A write that faults partway gives the pipe nothing (pipe_write). A step therefore ends where a 4 KB page of the
 * source does, as a mapping ends at one. A step is copied whole or not at all, and the copy is short at the boundary.
 * A step always fits an empty pipe, which lives for the copy alone. Returns the bytes copied, or pipe2's -errno. */
static long pipe_copy(void *dst, const void *src, size_t n)
{
    int fds[2];
    unsigned long was = signals_off();
    long done = 0, e = sys_pipe2(fds, O_CLOEXEC | O_NONBLOCK);
    /* no descriptor left: the syscall answers that, never a raw copy that could fault the handler */
    if (e < 0) {
        signals_on(was);
        return e;
    }
    while (done < (long)n) {
        size_t chunk = n - (size_t)done, in_page = 4096 - (((unsigned long)src + (unsigned long)done) & 4095);
        if (chunk > in_page) chunk = in_page;
        long w = sys_write(fds[1], (const char *)src + done, chunk);
        long r = w > 0 ? sys_read(fds[0], (char *)dst + done, (size_t)w) : w;
        if (r <= 0) break;
        done += r;
        if (r < (long)chunk) break;
    }
    sys_close(fds[0]);
    sys_close(fds[1]);
    signals_on(was);
    return done;
}
/* Copies n bytes of program memory at src into dst. Returns the bytes copied, short at a fault, -EFAULT when none can
 * be, or pipe2's -errno. Every copy names the pid of the trap it serves, recorded in the trap's own chunk. A
 * process-wide value would be a vfork child's while a thread of the parent is in its handler, and would name the
 * child's new image once it has exec'd (7.5.4). */
static long copy_in(pid_t pid, void *dst, const void *src, size_t n)
{
    unsigned long p = (unsigned long)src;
    if (!p) return -EFAULT;
    if (!no_readv && !keys_restricted()) {
        struct iovec l = {dst, n}, r[2];
        unsigned long rn = 1;
        unsigned long first = 4096 - (p & 4095);
        if (first > n) first = n;
        r[0].iov_base = (void *)p;
        r[0].iov_len = first;
        if (first < n) {
            r[1].iov_base = (void *)(p + first);
            r[1].iov_len = n - first;
            rn = 2;
        }
        long got = sys_process_vm_readv(pid, &l, 1, r, rn, 0);
        if (got != -ENOSYS && got != -EPERM) return got < 0 ? -EFAULT : got;
        no_readv = 1;
        log_msg("process_vm_readv refused; copies through a pipe", 0);
    }
    long g = pipe_copy(dst, src, n);
    return g < 0 ? g : g > 0 || n == 0 ? g : -EFAULT;
}
/* a NUL-terminated string into dst[PATH_MAX]. Returns its length or -EFAULT/-ENAMETOOLONG. */
static long copy_str_in(pid_t pid, char *dst, const char *src)
{
    long got = copy_in(pid, dst, src, 256);
    if (got < 0) return got;
    for (long i = 0; i < got; i++)
        if (!dst[i]) return i;
    if (got < 256) return -EFAULT;
    long more = copy_in(pid, dst + 256, src + 256, PATH_MAX - 256);
    if (more < 0) return more;
    for (long i = 256; i < 256 + more; i++)
        if (!dst[i]) return i;
    return more == PATH_MAX - 256 ? -ENAMETOOLONG : -EFAULT;
}
static long copy_exact(pid_t pid, void *dst, const void *src, size_t n)
{
    long g = copy_in(pid, dst, src, n);
    return g == (long)n ? 0 : -EFAULT;
}
/* the mirror of copy_in, and the only writes into program memory the kernel has not just validated. last says that the
 * n bytes are the call's whole work and n its answer. The write is then the call, made through the re-issue slot, so
 * that nothing is written once a program's handler has redirected the program (7.5.7). It is then the trap's one call
 * through the slot: after another, a handler would find the call made with the write still to come. Through a pipe the
 * redirect flag is read instead, with the program's handlers kept out where signals_off can. */
static long copy_out_as(const struct trap *last, pid_t pid, void *dst, const void *src, size_t n)
{
    unsigned long p = (unsigned long)dst;
    if (!p) return -EFAULT;
    if (!no_readv && !keys_restricted()) {
        struct iovec l = {unconst(src), n}, r[2];
        unsigned long rn = 1;
        unsigned long first = 4096 - (p & 4095);
        if (first > n) first = n;
        r[0].iov_base = (void *)p;
        r[0].iov_len = first;
        if (first < n) {
            r[1].iov_base = (void *)(p + first);
            r[1].iov_len = n - first;
            rn = 2;
        }
        long got = last ? RE6(NR_process_vm_writev, pid, &l, 1, r, rn, 0) : sys_process_vm_writev(pid, &l, 1, r, rn, 0);
        if (got != -ENOSYS && got != -EPERM) return got == (long)n ? 0 : -EFAULT;
        no_readv = 1;
    }
    unsigned long was = last ? signals_off() : 0;
    long g = last && last->redirected ? -EINTR : pipe_copy(dst, src, n);
    signals_on(was);
    return g == (long)n ? 0 : g < 0 ? g : -EFAULT;
}
static long copy_out(pid_t pid, void *dst, const void *src, size_t n) { return copy_out_as(NULL, pid, dst, src, n); }

/* ---------- arguments the kernel checks before the lookup (13 item 11) ---------- */
/* may_mknod (fs/namei.c): the file type mknod asks for */
static long may_mknod(unsigned short mode)
{
    switch (mode & S_IFMT) {
    case S_IFREG:
    case S_IFCHR:
    case S_IFBLK:
    case S_IFIFO:
    case S_IFSOCK:
    case 0: return 0;
    case S_IFDIR: return -EPERM;
    default: return -EINVAL;
    }
}
/* import_xattr_name (fs/xattr.c): the name, read before the path. ERANGE when empty or longer than XATTR_NAME_MAX. */
static long xattr_name(struct scratch *S, const char *name)
{
    long got = copy_in(S->pid, S->tmp, name, XATTR_NAME_MAX + 1);
    if (got < 0) return got;
    for (long i = 0; i < got; i++)
        if (!S->tmp[i]) return i ? 0 : -ERANGE;
    return got < XATTR_NAME_MAX + 1 ? -EFAULT : -ERANGE;
}
/* setxattr_copy (fs/xattr.c): the flags, the name and the size, in that order, before the path */
static long setxattr_args(struct scratch *S, const char *name, size_t size, int flags)
{
    if (flags & ~(XATTR_CREATE | XATTR_REPLACE)) return -EINVAL;
    long r = xattr_name(S, name);
    if (r) return r;
    return size > XATTR_SIZE_MAX ? -E2BIG : 0;
}

/* ---------- what a path names, and the call re-issued on it (7.4.3) ---------- */
/* The error of a walk that answered r, where the kernel's own may go on from it: the walk's, or its last lookup's where
 * that is more than a name's absence. 0 for none. */
static long walk_lost(const struct scratch *S, long r)
{ return r == -ENAMETOOLONG ? 0 : r < 0 ? r : S->missing == -ENOENT ? 0 : S->missing; }
/* Makes S->t the target of the path in S->given, relative to dfd. follow is canon's rule for the last component:
 * WALK_FOLLOW, WALK_PARENT, or 0 for a lookup that stops at a link. Returns 0 or the walk's -errno. */
static long resolve_given(struct scratch *S, int dfd, int follow)
{
    S->t = (struct target){.v = S->v, .real = S->real, .given = S->given, .dfd = dfd};
    /* a relative path starts with the kernel's search check on the directory it starts from (link_path_walk):
     * EACCES, ENOTDIR or EBADF before any lookup. The absolute re-issue would otherwise skip it (oracle 17 item 7). */
    long r;
    if (S->given[0] != '/' && (r = sys_faccessat(dfd, ".", X_OK)) < 0) return r;
    r = canon(S, S->given, dfd, follow, S->v);
    /* A walk from a host directory that failed at a host component. The handler walked from its own reading of the
     * directory's name. A rename of an ancestor meanwhile makes that stale, where the kernel, walking from the
     * directory itself, sees nothing. The failed walk is the kernel's own to make too. The path is therefore spelt
     * through the descriptor's magic link and re-issued as given (7.4.3), the length errors excepted. One the kernel
     * would end in the tree on keeps the walk's answer. */
    long lost = walk_lost(S, r);
    if (lost && !S->touched_exclave && dfd != AT_FDCWD) {
        if (kernel_enters_tree(S, S->given, dfd, follow)) r = lost;
        else if (r < 0) r = through_magic(S, S->given, dfd, S->v);
    }
    if (r < 0) {
        scpy(S->v, S->given, PATH_MAX); /* the log names what was asked for, as given */
        return r;
    }
    target_from_walk(S, (follow & WALK_PARENT) != 0);
    return 0;
}
/* makes S->t the file the descriptor dfd is open on, named by no path */
static void target_descriptor(struct scratch *S, int dfd)
{
    S->given[0] = 0;
    S->t = (struct target){
        .v = S->v, .real = S->real, .given = S->given, .dfd = dfd, .empty = 1, .ours = -1, .as_given = 1};
}
/* Makes S->t the target of the path args[pi] relative to args[di], or to the working directory when di < 0. Returns 0,
 * 1 for an empty path with AT_EMPTY_PATH, which names the descriptor, or -errno.
 * - allow_empty 1 accepts the empty string. 2 also accepts a NULL path, as getname_maybe_null does under AT_EMPTY_PATH
 *   for newfstatat and statx (6.11+), the *xattrat calls, file_getattr and file_setattr. Every other syscall answers
 *   EFAULT for NULL, AT_EMPTY_PATH or not (oracle 17 item 7). */
static long resolve(struct scratch *S, const long *a, int pi, int di, int follow, int allow_empty)
{
    walk_forget(S);
    int dfd = di < 0 ? AT_FDCWD : (int)a[di];
    /* A call on the descriptor's own file is re-issued through it as given (7.4.3), and the kernel applies its own
     * rule for AT_EMPTY_PATH, such as linkat's CAP_DAC_READ_SEARCH check before 6.10 (oracle 17 item 7). */
    target_descriptor(S, dfd);
    if (!a[pi] && allow_empty == 2) return 1;
    long r = copy_str_in(S->pid, S->given, (const char *)a[pi]);
    if (r < 0) return r;
    if (S->given[0] == 0) return allow_empty ? 1 : -ENOENT;
    return resolve_given(S, dfd, follow);
}
/* a call's arguments, a, set anew. A re-issue then puts the path in its place (reissue). */
static long *at(long *a, long a0, long a1, long a2, long a3, long a4)
{
    a[0] = a0, a[1] = a1, a[2] = a2, a[3] = a3, a[4] = a4;
    return a;
}
/* the first path of a call with two, kept in the second buffers while the other is resolved */
static void keep_old(struct scratch *S)
{
    S->old = S->t;
    S->old.v = scpy(S->v2, S->v, PATH_MAX);
    S->old.real = scpy(S->real2, S->real, PATH_MAX);
    S->old.given = scpy(S->given2, S->given, PATH_MAX);
}
static long fd_exclave(struct scratch *S, int fd);
/* whether the target is the exclave's, asked of the kernel for a descriptor's own file */
static int ours(struct scratch *S)
{
    if (S->t.ours < 0) S->t.ours = (int)fd_exclave(S, S->t.dfd);
    return S->t.ours;
}
/* S->t as the call names it, S->given relative to dfd, the walk and all its answers left to the kernel */
static void target_as_is(struct scratch *S, int dfd)
{ S->t = (struct target){.v = S->v, .real = S->real, .given = S->given, .dfd = dfd, .as_given = 1}; }

/* Where a call keeps a path: its argument, the descriptor's and the no-follow flag's, each -1 for none, with the flag.
 * - change says it changes what the path names, or its directory. An open's flags say whether it does.
 * - checked says its handler has given every answer the kernel gives before the lookup. The lookup's own error is then
 *   the call's. The calls without it have flags or a structure that the kernel checks first, by its version. */
struct shape {
    signed char di, pi, fi;
    signed char change;
    signed char checked;
    int nofollow;
};
enum { READS = 0, CHANGES, OPENS };
static struct shape shape(int nr)
{
    switch (nr) {
    case NR_openat:
    case NR_openat2: return (struct shape){0, 1, -1, OPENS, 1, 0};
    case NR_newfstatat: return (struct shape){0, 1, 3, READS, 1, AT_SYMLINK_NOFOLLOW};
    case NR_statx: return (struct shape){0, 1, 2, READS, 1, AT_SYMLINK_NOFOLLOW};
    case NR_faccessat:
    case NR_readlinkat: return (struct shape){0, 1, -1, READS, 1, 0};
    case NR_faccessat2: return (struct shape){0, 1, 3, READS, 1, AT_SYMLINK_NOFOLLOW};
    case NR_execveat: return (struct shape){0, 1, 4, READS, 0, AT_SYMLINK_NOFOLLOW};
    case NR_chdir:
    case NR_statfs:
    case NR_getxattr:
    case NR_lgetxattr:
    case NR_listxattr:
    case NR_llistxattr: return (struct shape){-1, 0, -1, READS, 1, 0};
    case NR_getxattrat:
    case NR_listxattrat: return (struct shape){0, 1, 2, READS, 0, AT_SYMLINK_NOFOLLOW};
    case NR_file_getattr: return (struct shape){0, 1, 4, READS, 0, AT_SYMLINK_NOFOLLOW};
    case NR_inotify_add_watch: return (struct shape){-1, 1, 2, READS, 0, IN_DONT_FOLLOW};
    case NR_fanotify_mark: return (struct shape){3, 4, 1, READS, 0, FAN_MARK_DONT_FOLLOW};
    case NR_truncate:
    case NR_utime:
    case NR_setxattr:
    case NR_lsetxattr:
    case NR_removexattr:
    case NR_lremovexattr: return (struct shape){-1, 0, -1, CHANGES, 0, 0};
    case NR_mkdirat:
    case NR_mknodat:
    case NR_unlinkat:
    case NR_fchmodat:
    case NR_futimesat: return (struct shape){0, 1, -1, CHANGES, 0, 0};
    case NR_symlinkat: return (struct shape){1, 2, -1, CHANGES, 0, 0};
    case NR_fchmodat2:
    case NR_utimensat: return (struct shape){0, 1, 3, CHANGES, 0, AT_SYMLINK_NOFOLLOW};
    case NR_fchownat: return (struct shape){0, 1, 4, CHANGES, 0, AT_SYMLINK_NOFOLLOW};
    case NR_setxattrat:
    case NR_removexattrat: return (struct shape){0, 1, 2, CHANGES, 0, AT_SYMLINK_NOFOLLOW};
    case NR_file_setattr: return (struct shape){0, 1, 4, CHANGES, 0, AT_SYMLINK_NOFOLLOW};
    default: die_invariant("no path is re-issued for syscall", nr);
    }
}
/* 7.9: no call that changes a file is made on a path of the tree. The handlers answer such a call themselves (8.2), so
 * one that arrives here is a defect of theirs, and the process ends before the call is made. */
static void hosts_alone(const struct target *t, int nr)
{
    if (t->ours || (!t->as_given && starts_dir(t->real, C.root)))
        die_invariant("a call would change the tree, number", nr);
}
/* Puts the target in the call's arguments di and pi (di -1 for none):
 * - normally its real path from the root;
 * - for a walk relative to a descriptor that never touched the exclave, the path as given relative to that descriptor.
 *   The kernel then resolves it from the directory itself, immune to a rename of the directory's ancestors, with no
 *   flag the handler adds;
 * - for an empty path, the empty path or the NULL as given. The kernel does not read the program's memory again, which
 *   another thread could have changed since the handler read it.
 * A path relative to the working directory is re-issued as its real path. The working directory can change under the
 * walk (13 item 14), and a re-issue as given after such a change could write into the tree. */
static void place(const struct target *t, long *a, int di, int pi)
{
    if (t->empty) {
        a[pi] = a[pi] ? (long)"" : 0;
        return;
    }
    if (di >= 0) a[di] = t->as_given ? t->dfd : AT_FDCWD;
    a[pi] = (long)(t->as_given ? t->given : t->real);
}
/* Whether the kernel is known to have a call newer than the oldest kernel the launcher runs on. One it lacks answers
 * ENOSYS before anything else. */
static int newer_calls; /* a bit for each that has answered anything else, but for a filter's likely EPERM */
static int newer_call(int nr) { return nr == NR_statx ? 1 : nr == NR_openat2 ? 2 : nr == NR_faccessat2 ? 4 : 0; }
/* Whether the walk's error for a missing name is the call's own (16.6 item 13). It is not for:
 * - a call the kernel may lack;
 * - an open of a host's name, since the kernel takes the descriptor first, and answers EMFILE where there is none
 *   (13 item 68);
 * - an access to a host's name without AT_EACCESS, which looks it up as the real user, where the walk did as the
 *   effective one. */
static int missing_known(const struct target *t, struct shape s, int nr, const long *a)
{
    if (!s.checked || t->kind != CK_NONE || newer_call(nr) & ~newer_calls) return 0;
    if (t->ours) return 1;
    return s.change != OPENS && nr != NR_faccessat && !(nr == NR_faccessat2 && !(a[3] & AT_EACCESS));
}
/* The program's call on S->t, a its arguments: the one place a call on one path is re-issued. A real path names what
 * the walk found, so the call is told not to follow a link there. It follows where the walk ended on a link the kernel
 * is to follow (canon, 8.4). a then holds the call as it was made. */
static long reissue(struct scratch *S, int nr, long *a)
{
    const struct target *t = &S->t;
    struct shape s = shape(nr);
    if (missing_known(t, s, nr, a)) return t->err;
    place(t, a, s.di, s.pi);
    if (s.fi >= 0 && !t->as_given && !t->follow_end) a[s.fi] |= s.nofollow;
    /* a special file opened for writing changes nothing of the tree's (do_open) */
    if (s.change == CHANGES ||
        (s.change == OPENS && t->kind != CK_SPECIAL && open_changes(nr == NR_openat ? a[2] : *(long *)a[2])))
        hosts_alone(t, nr);
    long r = RE6(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (r != -ENOSYS && r != -EPERM) newer_calls |= newer_call(nr);
    return r;
}
/* the same for a call on two paths, S->old at arguments 0 and 1 and S->t at 2 and 3, which changes both directories */
static long reissue_two(struct scratch *S, int nr, long *a)
{
    hosts_alone(&S->old, nr);
    hosts_alone(&S->t, nr);
    place(&S->old, a, 0, 1);
    place(&S->t, a, 2, 3);
    return RE5(nr, a[0], a[1], a[2], a[3], a[4]);
}

/* Whether S->t exists: 0, or its lookup's error. parent says the call looks the name up in its parent, where a trailing
 * slash is no part of it. */
static long lookup(struct scratch *S, int parent)
{
    const struct target *t = &S->t;
    if (t->ours) return t->kind == CK_NONE ? t->err : 0;
    size_t l = xstrlen(t->real);
    xmemcpy(S->cur, t->real, l + 1);
    if (parent && l > 1 && S->cur[l - 1] == '/') S->cur[l - 1] = 0;
    long r = sys_lstat(S->cur, &S->st);
    return r < 0 ? r : 0;
}
/* the kernel classifies a path's last component before it looks it up (fs/namei.c). "." and ".." are never created,
 * deleted or renamed, and neither is the root. Each syscall has its own answer. */
static int last_special(const char *p)
{
    size_t n = xstrlen(p);
    while (n > 1 && p[n - 1] == '/') n--;
    if (n == 1 && p[0] == '/') return LAST_ROOT;
    size_t s = n;
    while (s > 0 && p[s - 1] != '/') s--;
    if (n - s == 1 && p[s] == '.') return LAST_DOT;
    if (n - s == 2 && p[s] == '.' && p[s + 1] == '.') return LAST_DOTDOT;
    return LAST_NAME;
}

/* ro.c's RO_PERMISSION: the permission want the call needs of S->t's file, then the read-only mount's answer */
static long permission_first(const struct scratch *S, int want)
{
    long r = sys_faccessat(AT_FDCWD, S->t.real, want);
    return r < 0 ? r : -EROFS;
}
/* a change of S->t's attributes: the read-only answer (ro.c), or the call */
static long change_attr(struct scratch *S, int nr, long *a, int bad_times)
{
    ours(S); /* an empty path's owner is asked for here */
    long r = ro_change(&S->t, bad_times);
    return r ? r : reissue(S, nr, a);
}
/* an overlong last component of a delete. do_unlinkat and do_rmdir take the write lock on the parent before they look
 * the name up, so an exclave parent answers EROFS first. An overlong earlier component fails in the walk
 * (oracle 17 item 7). */
static long delete_overlong(struct scratch *S, int dfd)
{
    char *p = S->given;
    size_t n = 0;
    while (n < PATH_MAX && p[n]) n++;
    if (n >= PATH_MAX) return -ENAMETOOLONG; /* getname's own answer for no NUL within PATH_MAX */
    while (n > 1 && p[n - 1] == '/') n--; /* a trailing slash names the same component */
    size_t s = n;
    while (s > 0 && p[s - 1] != '/') s--; /* p[s..n) is the last component */
    if (n - s <= NAME_MAX) return -ENAMETOOLONG; /* an earlier component was the overlong one */
    for (size_t i = 0, cl = 0; i < s; i++) {
        if (p[i] == '/') cl = 0;
        else if (++cl > NAME_MAX) return -ENAMETOOLONG;
    }
    /* the parent: what precedes the component, or the directory itself */
    char c = p[s];
    p[s] = 0;
    long r = canon(S, s ? p : ".", dfd, WALK_FOLLOW, S->v);
    p[s] = c;
    r = r < 0 ? -ENAMETOOLONG : is_exclave_path(S->v) ? -EROFS : -ENAMETOOLONG;
    scpy(S->v, S->given, PATH_MAX); /* the log names what was asked for */
    return r;
}
static int dfd_virtual(int fd, char *out);

/* ---------- open ---------- */
/* build_open_how and build_open_flags (fs/open.c): the flag word's own rules, before getname and any lookup.
 * - open and openat keep the flags the kernel knows, and O_PATH drops every companion but its own. openat2 has
 *   refused the rest first (do_openat2).
 * - O_DIRECTORY with O_CREAT is then EINVAL (6.3).
 * - O_TMPFILE wants O_DIRECTORY beside it and write access. */
static long open_flags_check(long *flags, int nr)
{
    long f = *flags;
    if (nr != NR_openat2) {
        f &= (long)VALID_OPEN_FLAGS;
        if (f & O_PATH) f &= O_PATH_FLAGS;
    }
    if ((f & (O_DIRECTORY | O_CREAT)) == (O_DIRECTORY | O_CREAT)) return -EINVAL;
    if ((f & (O_TMPFILE & ~O_DIRECTORY)) && (!(f & O_DIRECTORY) || (f & O_ACCMODE) == O_RDONLY)) return -EINVAL;
    *flags = f;
    return 0;
}
/* openat and openat2, and open and creat as openat, with the call's flags and mode. The read-only answers come first,
 * then the re-issue on the real path. again is for a path already read, in S->given, relative to dfd. Returns the
 * descriptor or -errno, or OPEN_AGAIN where a name on the path has become a link since the walk. */
#define OPEN_AGAIN (-4096L) /* one past the last errno the kernel can answer */
/* Whether the target's path holds no link the kernel would follow, as the walk left it: a real path that the walk saw
 * each name of, or a path as given that it followed no link on. */
static int link_free(const struct scratch *S, int as_given)
{ return !S->follow_end && !S->unseen && !(as_given && S->hops); }
static long open_once(struct scratch *S, int nr, long *a, int dfd, long flags, long mode, int again)
{
    long r;
    /* build_open_flags: O_CREAT|O_EXCL is O_NOFOLLOW too, and O_PATH keeps no O_CREAT. A create looks the last name
     * up in its parent and then follows what it found. In lookup_fast_for_open a trailing slash is EISDIR before the
     * lookup, so before any link there, RESOLVE_NO_SYMLINKS or not. */
    int creat = (flags & O_CREAT) && !(flags & O_PATH);
    int follow = (flags & O_NOFOLLOW) || (creat && (flags & O_EXCL)) ? 0 : WALK_FOLLOW;
    if (creat) follow |= WALK_PARENT;
    a[0] = dfd;
    r = again ? (walk_forget(S), resolve_given(S, dfd, follow)) : resolve(S, a, 1, 0, follow, 0);
    /* a walk that never touched the exclave is the kernel's own to make, with every resolve flag, on the host's own
     * mounts (13 item 22). RESOLVE_CACHED is dropped. A walk that failed says nothing of where the kernel's ends. One
     * from the working directory that may change a file is re-issued by its real path where another thread could move
     * the directory (13 item 14), unless its flags are of the directory it starts in. */
    const int changes = open_changes(flags);
    if (nr == NR_openat2 && r <= 0 && r != -EFAULT && r != -ENAMETOOLONG && !S->touched_exclave &&
        !(walk_lost(S, r) && S->given[0] && kernel_enters_tree(S, S->given, dfd, follow)) &&
        !(r == 0 && changes && dfd == AT_FDCWD &&
          !(S->resolve & (RESOLVE_NO_XDEV | RESOLVE_BENEATH | RESOLVE_IN_ROOT)) && !one_thread())) {
        const unsigned long asked = S->how0[2] & ~(unsigned long)RESOLVE_CACHED;
        const int guard = r == 0 && changes && link_free(S, 1) && !(asked & RESOLVE_NO_SYMLINKS);
        S->how0[2] = asked | (guard ? RESOLVE_NO_SYMLINKS : 0);
        target_as_is(S, dfd);
        r = reissue(S, nr, at(a, 0, 0, (long)S->how0, 24, 0));
        S->how0[2] = asked;
        return guard && r == -ELOOP ? OPEN_AGAIN : r;
    }
    if (r < 0) return r;
    int acc = (int)(flags & O_ACCMODE);
    int wr = acc == O_WRONLY || acc == O_RDWR || (flags & O_TRUNC) || (flags & O_TMPFILE) == O_TMPFILE;
    if (flags & O_PATH) wr = 0;
    struct target *t = &S->t;
    /* lookup_fast_for_open: O_CREAT with a trailing slash is EISDIR before any lookup. A last name that is "." or ".."
     * is the directory itself (handle_dots), where do_open answers O_EXCL's EEXIST before EISDIR, as for any
     * directory. */
    if (creat && t->ours && t->slash && !last_special(S->given)) return -EISDIR;
    /* The kernel judges a host's name, once it has walked there. The re-issue names the directory that dots reached. It
     * ends in a dot too, since a name there has another answer under O_EXCL before 5.7, and with a slash on all. */
    if (creat && !t->ours && !t->as_given && last_special(S->given)) {
        size_t l = xstrlen(t->real);
        while (l > 1 && t->real[l - 1] == '/') t->real[--l] = 0;
        if (l + sizeof "/." <= PATH_MAX) scat(t->real, l > 1 ? "/." : ".", PATH_MAX);
    }
    /* The kernel protects a running program, and the launcher protects the one it loaded (13 items 29 and 40). That
     * is a regular file. A directory wanted of it (O_DIRECTORY, O_TMPFILE) refuses with the lookup's ENOTDIR first,
     * from the rules below or from the re-issue. may_open checks the permission first, EACCES, and O_TRUNC asks for
     * write access under any access mode (build_open_flags). The ETXTBSY of do_dentry_open and handle_truncate comes
     * after it. */
    if (wr && !(flags & O_DIRECTORY) && C.loader_mode && xstrcmp(S->v, C.program) == 0) {
        int want = (acc == O_RDONLY ? R_OK : acc == O_WRONLY ? W_OK : R_OK | W_OK) | ((flags & O_TRUNC) ? W_OK : 0);
        long pe = sys_faccessat(AT_FDCWD, t->real, want);
        return pe < 0 ? pe : -ETXTBSY;
    }
    r = ro_open(t, flags);
    if (r == RO_PERMISSION) return permission_first(S, acc == O_RDWR ? R_OK | W_OK : W_OK);
    if (r) return r;
    /* an identity file that is a host symlink (8.4), the host's own: the lookup's ENOTDIR, then may_open's ELOOP */
    if ((flags & O_NOFOLLOW) && !(flags & O_PATH) && vis_readlink_identity(S->v, S->tmp) == 1)
        return flags & O_DIRECTORY ? -ENOTDIR : -ELOOP;
    if (t->ours) flags &= ~O_CREAT; /* O_CREAT on an existing file, opened read-only, succeeds */
    /* O_PATH|O_NOFOLLOW on an identity symlink opens the host's link itself */
    if (!follow && !t->as_given) flags |= O_NOFOLLOW;
    /* A host path as the walk left it holds no link. An open that may change a file says so, and a name that another
     * thread or process has made a link meanwhile, into the tree perhaps, is walked again (13 item 69). openat2 alone
     * can say it. */
    const int guard = !t->ours && changes && link_free(S, t->as_given) && has_openat2();
    if (nr == NR_openat && !guard) return reissue(S, nr, at(a, 0, 0, flags, mode, 0));
    /* openat2 is re-issued as itself, so a kernel without it answers ENOSYS as it would natively */
    unsigned long *how = S->how;
    how[0] = (unsigned long)flags;
    /* the walk ended on a host link the kernel follows on the host (8.4). What it reaches may be a magic link. */
    how[2] = guard ? RESOLVE_NO_SYMLINKS : t->follow_end == 2 ? S->how0[2] & (unsigned long)RESOLVE_NO_MAGICLINKS : 0;
    /* build_open_flags: a mode only with a create */
    how[1] = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE ? (unsigned long)mode : 0;
    if (nr == NR_openat) { /* what openat does with its own arguments (do_sys_open, build_open_how) */
        how[0] |= O_LARGEFILE;
        how[1] &= 07777;
    }
    r = reissue(S, NR_openat2, at(a, 0, 0, (long)how, 24, 0));
    return guard && r == -ELOOP ? OPEN_AGAIN : r;
}
static long do_open(struct scratch *S, int nr, long *a, long flags, long mode)
{
    const int dfd = (int)a[0];
    long r = open_flags_check(&flags, nr);
    if (r < 0) return r;
    r = open_once(S, nr, a, dfd, flags, mode, 0);
    /* a last name that is a link is ELOOP itself to an open that follows none, and one more walk tells */
    for (int n = flags & O_NOFOLLOW ? 1 : MAXSYMLINKS; r == OPEN_AGAIN && n; n--)
        r = open_once(S, nr, a, dfd, flags, mode, 1);
    return r == OPEN_AGAIN ? -ELOOP : r;
}

static long do_openat(struct scratch *S, long *a) { return do_open(S, NR_openat, a, a[2], a[3]); }

/* openat2 (7.4.3). The kernel's checks on struct open_how come first, in its order (build_open_flags). Then comes the
 * same open as openat, with the resolve flags honoured by the walk (canon.c) and dropped from the re-issue.
 * RESOLVE_CACHED refuses what no cached lookup can do, and is otherwise dropped, which openat2(2) permits, since a
 * resolved path is opened without it. */
static long do_openat2(struct scratch *S, long *a)
{
    unsigned long how[3];
    long size = a[3], r;
    if (size < 24) return -EINVAL;
    /* an extended struct's tail must be zero (copy_struct_from_user) */
    if (size > 24) {
        /* up to the kernel's page (13 item 43), read a scratch buffer at a time */
        if ((unsigned long)size > C.pagesz) return -E2BIG;
        for (long off = 0; off < size; off += (long)sizeof S->extra) {
            long n = size - off < (long)sizeof S->extra ? size - off : (long)sizeof S->extra;
            if (copy_in(S->pid, S->extra, (const char *)a[2] + off, (size_t)n) != n) return -EFAULT;
            if (off == 0) xmemcpy(how, S->extra, 24);
            for (long i = off == 0 ? 24 : 0; i < n; i++)
                if (S->extra[i]) return -E2BIG;
        }
    } else if ((r = copy_exact(S->pid, how, (const void *)a[2], 24))) return r;
    unsigned long flags = how[0], mode = how[1], rf = how[2];
    if (flags & ~VALID_OPEN_FLAGS) return -EINVAL;
    if (rf & ~(unsigned long)RESOLVE_ALL) return -EINVAL;
    if ((rf & RESOLVE_BENEATH) && (rf & RESOLVE_IN_ROOT)) return -EINVAL; /* the scoping flags are exclusive */
    int creating = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE;
    if (creating ? (mode & ~07777UL) != 0 : mode != 0) return -EINVAL;
    if ((flags & (O_DIRECTORY | O_CREAT)) == (O_DIRECTORY | O_CREAT)) return -EINVAL;
    if (flags & (O_TMPFILE & ~O_DIRECTORY)) {
        if ((flags & O_TMPFILE) != O_TMPFILE) return -EINVAL;
        if ((flags & O_ACCMODE) == O_RDONLY) return -EINVAL;
    }
    if ((flags & O_PATH) && (flags & ~(unsigned long)O_PATH_FLAGS)) return -EINVAL;
    /* a create, a truncate or a temporary file under RESOLVE_CACHED is EAGAIN before any lookup (5.12) */
    if ((rf & RESOLVE_CACHED) && (flags & (O_TRUNC | O_CREAT | (O_TMPFILE & ~O_DIRECTORY)))) return -EAGAIN;
    /* as given, for a host-only walk. canon decides. */
    S->how0[0] = flags;
    S->how0[1] = mode;
    S->how0[2] = rf;
    /* the scope is the descriptor's directory, which must be a directory */
    if (rf & (RESOLVE_IN_ROOT | RESOLVE_BENEATH)) {
        int dfd = (int)a[0];
        /* getname first, for EFAULT and ENAMETOOLONG */
        if ((r = copy_str_in(S->pid, S->given, (const char *)a[1])) < 0) return r;
        if (S->given[0] == 0) return -ENOENT; /* an empty path, before the descriptor is looked at */
        if ((rf & RESOLVE_BENEATH) && S->given[0] == '/') return -EXDEV; /* nd_jump_root: an absolute path, likewise */
        if (dfd != AT_FDCWD) {
            struct kstat *st = &S->st;
            if ((r = sys_fstat(dfd, st)) < 0) return r;
            if ((st->st_mode & S_IFMT) != S_IFDIR && (rf & RESOLVE_IN_ROOT)) return -ENOTDIR;
        }
        r = dfd_virtual(dfd, S->v2);
        /* A scope whose file has no path: a removed directory, a memfd, an O_TMPFILE file, a pipe or a socket. The
         * handler cannot name it, and the walk cannot leave it. The kernel walks from the descriptor itself
         * (path_init) and finds nothing the exclave owns there, since a removed directory is empty and the rest is
         * no directory at all. The call is therefore the kernel's own as given, like the unscoped walk through the
         * descriptor's magic link (7.4.3). RESOLVE_CACHED is dropped as for any host-only walk. */
        if (r == -ENOENT || (r == 0 && S->v2[0] != '/')) {
            S->how0[2] &= ~(unsigned long)RESOLVE_CACHED;
            target_as_is(S, dfd);
            return reissue(S, NR_openat2, at(a, 0, 0, (long)S->how0, 24, 0));
        }
        if (r < 0) return r;
    }
    S->resolve = (unsigned)rf;
    r = do_open(S, NR_openat2, a, (long)flags, (long)mode);
    S->resolve = 0;
    return r;
}

/* ---------- exec (7.4.5): scripts and host programs run inside the exclave's world ---------- */
static long exec_target(struct scratch *S, const char *v, const char *given, char **argv, char **envp, int depth,
                        int cloexec);

/* The first n bytes of a file the exec must look at, or fewer, or -errno. The kernel needs no descriptor for its own
 * exec, so a program at its descriptor limit may still exec. The handler needs one, and borrows it under the hard limit
 * (7.4.5). */
static long read_header(const char *real, void *buf, size_t n)
{
    unsigned long was = signals_off();
    long fd = open_borrowed(real, O_RDONLY), r = fd < 0 ? fd : sys_read((int)fd, buf, n);
    if (fd >= 0) sys_close((int)fd);
    signals_on(was);
    return r;
}

/* A pointer vector of n entries: a scratch region when it fits, otherwise an anonymous mapping, set in *big. NULL when
 * the mapping fails. A mapping made by a vfork child stays in the parent, unused. */
static char **vector(void *region, size_t region_size, long n, void **big)
{
    *big = 0;
    if ((size_t)n * sizeof(char *) <= region_size) return (char **)region;
    long m = sys_mmap(0, VEC_BYTES(n), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map_failed(m)) return 0;
    *big = (void *)m;
    return (char **)m;
}
static void vector_free(void *big, long n)
{
    if (big) sys_munmap(big, VEC_BYTES(n));
}

/* The program's argv or envp, read through copy_in as the paths are.
 * - A NULL vector is empty.
 * - A bad pointer is EFAULT.
 * - A vector of more than vec_max entries is E2BIG.
 * - A vector that cannot be mapped is ENOMEM.
 * Returns the count or -errno. *out has count + extra + 1 slots, the entries first, then a NULL. *big is the mapping
 * to free, if any. S->tmp is the probe buffer. */
static long vec_read(struct scratch *S, void *region, size_t region_size, char **user, long extra, char ***out,
                     void **big)
{
    const long vec_max = 1L << 20;
    long n = 0;
    if (user)
        for (;;) {
            long got = copy_in(S->pid, S->tmp, (const void *)(user + n), PATH_MAX);
            if (got < (long)sizeof(char *)) return -EFAULT;
            long k = got / (long)sizeof(char *), i;
            char **p = (char **)S->tmp;
            for (i = 0; i < k && p[i]; i++);
            n += i;
            if (i < k) break;
            if (n > vec_max) return -E2BIG;
        }
    char **v = vector(region, region_size, n + extra + 1, big);
    if (!v) return -ENOMEM;
    if (n && copy_in(S->pid, (void *)v, (const void *)user, (size_t)n * sizeof(char *)) != n * (long)sizeof(char *)) {
        vector_free(*big, n + extra + 1);
        return -EFAULT;
    }
    v[n] = 0;
    *out = v;
    return n;
}

/* The execve the handler re-issues, preceded by a vfork child's deferred PTRACE_TRACEME (7.4.5). asked says the request
 * is to be made.
 * - By now the handler has answered what the kernel would refuse without exec'ing. The request is therefore made
 *   where the kernel's exec follows it at once, and the post-exec SIGTRAP stops the new image for the tracer as it
 *   would natively.
 * - An exec the kernel still refuses leaves the child traced, as the request made at its own time would have.
 * - A parent that died meanwhile would have detached its tracee, so no request is made for it. The child's new parent,
 *   a reaper, never asked. */
static long exec_reissue(const char *path, char **argv, char **envp, int asked)
{
    if (asked) SC5(NR_ptrace, PTRACE_TRACEME, 0, 0, 0, 0);
    return RE5(NR_execve, path, argv, envp, 0, 0);
}

/* The exec of a wrapper, or of the launcher for a program on the loader path. The launcher's own variables carry the
 * identity the kernel would give the program (7.4.5, 7.6):
 * - EXCLAVE_EXEC, the loader-path target;
 * - EXCLAVE_EXECFN, the path the program is exec'd by as the kernel spells it;
 * - EXCLAVE_COMM, the name the kernel would set as comm;
 * - EXCLAVE_TRACED, a process its exec leaves newly traced;
 * - EXCLAVE_WORLD, the world of this exclave's run (8.1.7).
 * S->v2 and S->comm hold the second and third from do_execve. An inherited copy of any of the five is dropped, and
 * every launcher strips them before a program runs. The strings are the kernel's to validate. Returns execve's -errno
 * when it fails. */
static long exec_env(struct scratch *S, const char *path, char **argv, char **envp, const char *v, int loader)
{
    void *big;
    char **env;
    long envc = vec_read(S, S->extra, sizeof S->extra, envp, EXEC_ENV_EXTRA, &env, &big);
    if (envc < 0) return envc;
    /* The head of every variable, VAR_HEAD bytes, tells the launcher's own. One process_vm_readv reads as many heads
     * as tmp holds, rather than one call each (16.4). A variable the batch could not read whole, near the end of a
     * mapping, is read on its own, and the batch resumes after it. tmp holds the heads and rest the iovecs, both free
     * until the end. */
    long n = 0;
    char head[VAR_HEAD], *heads = S->tmp;
    struct iovec *riov = (struct iovec *)S->rest;
    const long batch = (long)(sizeof S->tmp / sizeof head);
    for (long i = 0; i < envc;) {
        long k = envc - i, done = 0;
        if (k > batch) k = batch;
        if (!no_readv && !keys_restricted()) {
            for (long j = 0; j < k; j++) {
                riov[j].iov_base = env[i + j];
                riov[j].iov_len = sizeof head;
            }
            struct iovec l = {heads, (size_t)k * sizeof head};
            long got = sys_process_vm_readv(S->pid, &l, 1, riov, (unsigned long)k, 0);
            if (got > 0) done = got / (long)sizeof head;
        }
        if (!done) done = -1; /* one variable the slow way */
        for (long j = 0; j < (done < 0 ? 1 : done); j++, i++) {
            const char *h = heads + j * (long)sizeof head;
            long got = sizeof head;
            if (done < 0) {
                got = copy_in(S->pid, head, env[i], sizeof head);
                h = head;
            }
            if (!internal_var(h, got)) env[n++] = env[i];
        }
    }
    /* a name the child launcher would read cut short is refused, as a path too long to re-issue is (13 item 13) */
    if (xstrlen(S->v2) + sizeof VAR_EXECFN >= PATH_MAX || (loader && xstrlen(v) + sizeof VAR_EXEC >= PATH_MAX)) {
        vector_free(big, envc + EXEC_ENV_EXTRA + 1);
        return -ENAMETOOLONG;
    }
    /* after the program's own variables. The kernel then lays the program's strings out contiguously after its
     * arguments, as a program that writes its title over them expects, with the launcher's at the end. */
    scpy(S->cur, VAR_EXECFN "=", PATH_MAX);
    scat(S->cur, S->v2, PATH_MAX);
    scpy(S->rest, VAR_COMM "=", PATH_MAX);
    scat(S->rest, S->comm, PATH_MAX);
    env[n++] = S->cur;
    env[n++] = S->rest;
    env[n++] = C.worldvar;
    if (loader) {
        scpy(S->tmp, VAR_EXEC "=", PATH_MAX); /* tmp's heads are read by now */
        scat(S->tmp, v, PATH_MAX);
        env[n++] = S->tmp;
    }
    /* A vfork child whose deferred PTRACE_TRACEME exec_reissue makes, or a debugger's shell that has passed it on. The
     * launcher execs itself once more, so a debugger counting its start's execs meets a later one and reads the
     * launcher (7.6). */
    static char traced[] = VAR_TRACED "=" TRACED_AGAIN;
    pid_t tracer = scratch_deferred(S->pid, S->tid, 1);
    int asked = tracer && sys_getppid() == tracer;
    if (asked || C.traced_pid == S->pid) env[n++] = traced;
    if (n > envc + EXEC_ENV_EXTRA) die_invariant("exec_env added more variables than EXEC_ENV_EXTRA", n - envc);
    env[n] = 0;
    log_line("exec", 0, v);
    long r = exec_reissue(path, argv, env, asked);
    vector_free(big, envc + EXEC_ENV_EXTRA + 1); /* only reached when execve failed */
    return r;
}

/* A script that is not a wrapper (a host script, 7.4.5). The interpreter is resolved in the exclave's world, and the
 * script is passed by its virtual path. Kernel convention: argv = interp [arg] script args...
 * Inlined into both callers, for one frame per script level (7.5.4). */
static inline __attribute__((always_inline)) long exec_script(struct scratch *S, const char *given, char **argv,
                                                              char **envp, int depth)
{
    const void *here = __builtin_frame_address(0);
    struct scratch *S2 = scratch_get(S->pid, S->tid, (unsigned long)here);
    if (!S2) return -ENOMEM;
    char *line = S2->extra, *vcopy = S2->given; /* the #! line and the script's path, in the vectors' chunk */
    void *big1, *big2;
    char **av, **nargv;
    long argc = vec_read(S, S->extra, sizeof S->extra, argv, 0, &av, &big1);
    if (argc < 0) {
        scratch_put(S2);
        return argc;
    }
    /* rest, cur, real, tmp and v of S2, contiguous, hold six PATH_MAXes */
    _Static_assert(offsetof(struct scratch, v) + PATH_MAX - offsetof(struct scratch, rest) == 6UL * PATH_MAX,
                   "rest through v are one region of six PATH_MAXes");
    nargv = vector(S2->rest, 6UL * PATH_MAX, argc + 4, &big2);
    if (!nargv) {
        vector_free(big1, argc + 1);
        scratch_put(S2);
        return -ENOMEM;
    }
    long n = read_header(S->real, line, BINPRM_BUF_SIZE);
    long r = -ENOEXEC;
    if (n < 0) r = n;
    else {
        /* the script's path as the caller spelt it, as the kernel passes it (7.4.5) */
        scpy(vcopy, given, PATH_MAX);
        long k = shebang_argv(line, n, vcopy, av, argc, nargv, argc + 4);
        if (k < 0) r = k;
        else if ((r = canon(S, nargv[0], AT_FDCWD, WALK_FOLLOW, S->v)) >= 0)
            r = exec_target(S, S->v, nargv[0], nargv, envp, depth + 1, 0);
    }
    vector_free(big2, argc + 4);
    vector_free(big1, argc + 1);
    scratch_put(S2); /* only reached when no exec happened */
    return r;
}

/* cloexec: the script came through a close-on-exec descriptor, which its interpreter could not open. The kernel refuses
 * such an exec with ENOENT before it runs anything (fs/exec.c, BINPRM_FLAGS_PATH_INACCESSIBLE). */
static long exec_target(struct scratch *S, const char *v, const char *given, char **argv, char **envp, int depth,
                        int cloexec)
{
    /* binfmt_script: five interpreters may nest, the sixth is ELOOP (measured) */
    if (depth > BINPRM_MAX_DEPTH) return -ELOOP;
    /* in the scratch, not the frame, since six of these frames may nest (7.5.4) */
    struct kstat *st = &S->st;
    long e;
    /* in order: a data directory's EACCES (6.2), the name's own error, ENOENT or ENOTDIR for a trailing slash, then the
     * kernel's answer for this process (exec_checks) */
    if ((e = exec_checks(v, S->real, st)) < 0) return e;
    /* remembered by the walk (7.4.4) */
    int wrapper =
        (is_exclave_path(v) ? cache_classify(v, S->real, S->tmp) == CK_WRAPPER : is_wrapper_real(S->real, S->tmp)) &&
        payload_of(S->real, S->tmp);
    unsigned char h[4];
    long n = read_header(wrapper ? S->tmp : S->real, h, 4);
    if (n < 0) return n;
    int script = n >= 2 && h[0] == '#' && h[1] == '!', elf = n == 4 && elf_magic((const unsigned char *)h);
    if (script && cloexec) return -ENOENT;
    /* a comm left for the file finally run (7.6) is this ELF's name. A wrapped script's interpreter is the child's. */
    if (!S->comm[0] && elf) scpy(S->comm, base_name(v), sizeof S->comm);
    if (wrapper) {
        if (!script && !elf) return -ENOEXEC;
        return exec_env(S, S->real, argv, envp, v, 0); /* the kernel runs the launcher under the program's name */
    }
    /* not a wrapper, so a host program or an unwrapped exclave file */
    if (script) return exec_script(S, given, argv, envp, depth);
    if (!elf) return -ENOEXEC;
    /* 7.4.5: a file carrying a launcher's note is another launcher. Exec it as it is, with the launcher's variables.
     * One of another filter version refuses this process's filter at its start, by name (7.4.2). */
    int another;
    int pr = elf_probe(S->real, S->tmp, &another, S->extra);
    /* load_elf_binary's answer before its point of no return: ENOEXEC for a type, a machine or program headers it
     * cannot load, or an interpreter path without its NUL. EIO for one the file does not hold whole. */
    if (pr < 0) return pr;
    if (another) return exec_env(S, S->real, argv, envp, v, 0);
    /* The loader the header names, resolved as loader_run resolves it (7.3). It is checked as load_elf_binary checks it
     * before its point of no return:
     * - open_exec's answer first: the name's own error, or EACCES for a directory, a special file or one without
     *   execute permission;
     * - then its header: EIO for one the file does not hold whole, ELIBBAD for one that is not this machine's ELF.
     * One that passes but is not the exclave's own file, a host path or a data directory, is left to the child
     * launcher, which refuses it by name. */
    if (pr == 1) {
        scpy(S->arg, S->tmp, PATH_MAX);
        if ((e = canon(S, S->arg, AT_FDCWD, WALK_FOLLOW, S->tmp)) < 0) return e;
        to_real(S->tmp, S->real, S->cur); /* through the wrapper redirect, since ld.so is wrapped */
        if ((e = exec_file_checks(S->real, st)) < 0) return e;
        if ((e = elf_interp_probe(S->real, S->extra)) < 0) return e;
    }
    return exec_env(S, C.launcher, argv, envp, v, 1);
}

/* A descriptor with no path (13 item 25): a memfd, or a file unlinked since it was opened. The kernel runs the file
 * behind the descriptor.
 * - The launcher runs it on the loader path, named through /proc/self/fd by a dup without close-on-exec. The child
 *   launcher closes the dup once the segments are mapped, and answers the link's text for /proc/self/exe as the kernel
 *   does.
 * - A script goes to its interpreter as /dev/fd/N, the kernel's spelling. A close-on-exec script is ENOENT, since the
 *   interpreter could not open it (execveat(2)). */
static long exec_descriptor(struct scratch *S, int fd, char **argv, char **envp)
{
    /* buffers from the scratch (7.5.4): the number, the stat, the header */
    char *n = S->cur;
    ltoa_(fd, n);
    scpy(S->real, "/proc/self/fd/", PATH_MAX);
    scat(S->real, n, PATH_MAX);
    long e;
    if ((e = exec_file_checks(S->real, &S->st)) < 0) return e;
    /* comm is the file's own name (7.6), which the link spells with " (deleted)" */
    long l = sys_readlink(S->real, S->tmp, PATH_MAX - 1);
    if (l < 0) return l;
    S->tmp[l] = 0;
    if (l > 10 && xstrcmp(S->tmp + l - 10, " (deleted)") == 0) S->tmp[l - 10] = 0;
    scpy(S->comm, base_name(S->tmp), sizeof S->comm);
    unsigned char *head = (unsigned char *)S->tmp;
    long k = read_header(S->real, head, 4);
    if (k < 0) return k;
    if (k >= 2 && head[0] == '#' && head[1] == '!') {
        long fl = sys_fcntl(fd, F_GETFD, 0);
        if (fl < 0) return fl;
        if (fl & FD_CLOEXEC) return -ENOENT;
        S->comm[0] = 0; /* a script's comm is its interpreter's, the file finally run (7.6) */
        /* S->real is read. The interpreter gets /dev/fd/N, the kernel's spelling. */
        scpy(S->v, S->v2, PATH_MAX);
        return exec_script(S, S->v, argv, envp, 0);
    }
    if (!(k == 4 && elf_magic((const unsigned char *)head))) return -ENOEXEC;
    /* inherited by the child launcher, which closes it after the mapping */
    long m = sys_fcntl(fd, F_DUPFD, 3);
    if (m < 0) return m;
    ltoa_(m, n);
    scpy(S->v, "/proc/self/fd/", PATH_MAX);
    scat(S->v, n, PATH_MAX);
    long r = exec_env(S, C.launcher, argv, envp, S->v, 1);
    sys_close((int)m); /* only reached when the exec failed */
    return r;
}

/* execveat, and execve as it */
static long do_execve(struct scratch *S, long *a)
{
    long r, flags = a[4];
    char **argv = (char **)a[2], **envp = (char **)a[3];
    /* execveat answers EINVAL for a flag the kernel does not know, before the name is read (oracle 17 item 7) */
    if (flags & ~(long)(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_EXECVE_CHECK)) return -EINVAL;
    r = resolve(S, a, 1, 0, !(flags & AT_SYMLINK_NOFOLLOW), (flags & AT_EMPTY_PATH) != 0);
    if (r < 0) return r;
    /* AT_EXECVE_CHECK (6.14) asks whether the file could be run, and runs nothing. The answer is the kernel's own for
     * the file the walk found, re-issued with the flags as given. A wrapper answers as the launcher it is. A kernel
     * before 6.14 answers EINVAL for the flag (7.4.5). */
    if (flags & AT_EXECVE_CHECK) return reissue(S, NR_execveat, a);
    int dfd = (int)a[0], byfd = r == 1, cloexec = 0;
    /* the name the program is exec'd by, spelt as the kernel spells it (fs/exec.c, alloc_bprm). It is the path as
     * given, or through a descriptor /dev/fd/N and /dev/fd/N/rel. A script's $0, AT_EXECFN and comm come from it
     * (7.6). */
    if (dfd != AT_FDCWD && (byfd || S->given[0] != '/')) {
        char *num = S->tmp;
        ltoa_(dfd, num);
        scpy(S->v2, "/dev/fd/", PATH_MAX);
        scat(S->v2, num, PATH_MAX);
        if (!byfd) {
            if (xstrlen(S->v2) + 1 + xstrlen(S->given) >= PATH_MAX) return -ENAMETOOLONG;
            scat(S->v2, "/", PATH_MAX);
            scat(S->v2, S->given, PATH_MAX);
        }
    } else scpy(S->v2, S->given, PATH_MAX);
    if (byfd) {
        struct kstat st;
        /* AT_FDCWD with an empty path is the working directory, no descriptor */
        if (dfd != AT_FDCWD) {
            if (sys_fstat(dfd, &st) == 0) {
                unsigned m = st.st_mode & S_IFMT;
                /* a descriptor on a symlink itself (O_PATH|O_NOFOLLOW) cannot be run (fs/exec.c) */
                if (m == S_IFLNK) return -ELOOP;
                /* do_open_execat: only a regular file is exec'd. A pipe or socket has no path to spell. */
                if (m != S_IFREG) return -EACCES;
            }
            r = sys_fcntl(dfd, F_GETFD, 0);
            if (r < 0) return r;
            cloexec = (r & FD_CLOEXEC) != 0;
        }
        r = dfd_virtual(dfd, S->v);
        /* fd_virtual: the link ends " (deleted)", so the file has no path */
        if (r == -ENOENT) return exec_descriptor(S, dfd, argv, envp);
        if (r < 0) return r;
        /* through a bare descriptor, comm is the name of the file finally run (comm_from_dentry, fs/exec.c since
         * 6.12): an ELF's own, a script's interpreter's. It is left empty here and set where that file is found. */
        S->comm[0] = 0;
    } else {
        if (flags & AT_SYMLINK_NOFOLLOW) { /* the kernel refuses to run a symlink itself, an identity link included */
            struct kstat st;
            to_real_exec(S->v, S->real);
            if (sys_lstat(S->real, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK) return -ELOOP;
        }
        scpy(S->comm, base_name(S->v2), sizeof S->comm); /* kbasename of the name as spelt */
    }
    return exec_target(S, S->v, S->v2, argv, envp, 0, cloexec);
}

/* ---------- readlink: /proc links and identity files answer in virtual terms (8.4). Any other link's text is
 * returned as stored, as the kernel returns it. ---------- */
/* the link's text, read as reissue would, but by a call of the launcher's own. The program's is the write of the
 * answer. */
static long read_link(const struct scratch *S, long *a)
{
    struct shape s = shape(NR_readlinkat);
    if (missing_known(&S->t, s, NR_readlinkat, a)) return S->t.err;
    place(&S->t, a, s.di, s.pi);
    return SC4(NR_readlinkat, a[0], a[1], a[2], a[3]);
}
static long do_readlink(struct scratch *S, long *a)
{
    char *buf = (char *)a[2];
    long bufsiz = (int)a[3]; /* an int: the kernel truncates it, so the copy's bound must too */
    if (bufsiz <= 0) return -EINVAL; /* do_readlinkat answers this before the path is read at all */
    long r = resolve(S, a, 1, 0, 0, 1);
    if (r < 0) return r;
    const char *ans = 0;
    /* readlinkat(fd, ""): the kernel reads the descriptor's own link, and answers ENOENT for the working directory */
    if (r == 1) {
        r = read_link(S, at(a, a[0], a[1], (long)S->tmp, PATH_MAX - 1, 0));
        if (r < 0) return r;
        S->tmp[r] = 0;
        /* a descriptor on a /proc link reports a real path */
        if (fd_real_path((int)a[0], S->real2) >= 0 && xstrncmp(S->real2, "/proc/", 6) == 0 && from_real(S->tmp) < 0)
            return -ENAMETOOLONG;
        ans = S->tmp;
    }
    if ((C.loader_mode || xstrcmp(C.exe, C.program) != 0) && is_self_exe(S->v, S->pid)) ans = C.exe;
    if (!ans) {
        r = vis_readlink_identity(S->v, S->tmp);
        if (r < 0) return r;
        if (r == 1) ans = S->tmp;
    }
    if (!ans) {
        /* 16.6 item 8: an exclave path's kind is known (7.4.4). Anything but a link answers EINVAL, and a link its
         * text, which resolve left in S->tmp, without asking the kernel again. A missing one is reissue's to answer. */
        int k = S->t.ours ? S->t.kind : 0;
        if (k && k != CK_NONE && k != CK_LINK) return -EINVAL;
        if (k != CK_LINK) {
            r = read_link(S, at(a, 0, 0, (long)S->tmp, PATH_MAX - 1, 0));
            if (r < 0) return r;
            S->tmp[r] = 0;
        }
        /* another process's exe that is the launcher names the program that process runs (7.6) */
        int o = other_exe(S, S->v, S->tmp);
        if (!o && xstrncmp(S->v, "/proc/", 6) == 0 && from_real(S->tmp) < 0) return -ENAMETOOLONG; /* real paths */
        ans = S->tmp;
        /* another process's exe link that names a wrapped script. That process runs the script's interpreter, which
         * is what the kernel would report natively. A tracer reads its tracee's link as the kernel gives it (7.6). */
        if (o >= 0 && xstrncmp(S->v, "/proc/", 6) == 0 && xstrlen(S->v) > 4 &&
            xstrcmp(S->v + xstrlen(S->v) - 4, "/exe") == 0 && is_exclave_path(ans)) {
            scpy(S->v2, ans, PATH_MAX);
            ans = S->v2; /* canon below walks in S->tmp */
            to_real_exec(S->v2, S->real);
            if (is_wrapper_real(S->real, S->real2) && payload_of(S->real, S->real2)) {
                char *line = S->extra; /* the #! line, as exec reads it */
                long n = read_header(S->real2, line, BINPRM_BUF_SIZE);
                char *nargv[4]; /* the interpreter as exec reads it */
                if (n > 0 && shebang_argv(line, n, S->real2, 0, 1, nargv, 4) > 0) {
                    scpy(S->arg, nargv[0], PATH_MAX);
                    if (canon(S, S->arg, AT_FDCWD, WALK_FOLLOW, S->v) == 0) ans = S->v;
                }
            }
        }
    }
    long l = (long)xstrlen(ans);
    if (l > bufsiz) l = bufsiz;
    /* the program's buffer is never validated by the kernel here */
    if (l) {
        r = copy_out_as(S->trap, S->pid, buf, ans, (size_t)l);
        if (r) return r;
    }
    return l;
}

/* ---------- signal masks (7.5.2): SIGSYS is never blocked and never handled by the program ---------- */
static long do_sigaction(struct scratch *S, long *a)
{
    int sig = (int)a[0];
    const void *act = (const void *)a[1];
    void *old = (void *)a[2];
    long size = a[3];
    if (size != KSIGSET_SIZE) return RE5(NR_rt_sigaction, sig, act, old, size, 0);
    struct ksigaction k, o = {0, 0, 0, 0};
    if (act) {
        long r = copy_exact(S->pid, &k, act, sizeof k);
        if (r) return r;
    }
    /* the kernel's EINVAL comes before a slot is taken */
    if (sig < 1 || sig > 64 || (act && (sig == SIGKILL || sig == SIGSTOP)))
        return RE5(NR_rt_sigaction, sig, act, old, size, 0);
    /* accepted and ignored (13 item 23), once act has been read as sys_rt_sigaction reads it. old reports the truth. */
    if (act && sig == SIGSYS) return old ? RE5(NR_rt_sigaction, sig, 0, old, size, 0) : 0;
    if (act) {
        /* a handler goes behind its slot's trampoline (7.5.7). A stub's own address stands for its slot's handler. */
        long i = tramp_slot_of(k.handler);
        if (i >= 0) k.handler = (unsigned long)exclave_slots[i].h;
        /* an address among the stubs that is no published slot's: a delivery there would find no handler */
        else if (k.handler - (unsigned long)exclave_stubs < TRAMP_SLOTS * TRAMP_STUB) return -EINVAL;
        if (k.handler > 1) {
            __atomic_fetch_or(&exclave_handled, 1UL << (sig - 1), __ATOMIC_SEQ_CST); /* before it can run */
            /* the trampoline's entry tells a delivery from a call by the restorer installed with the stub, so one is
             * always installed. It is the program's, or, on aarch64 where the program gives none, the launcher's,
             * where the kernel would use the vDSO's. */
            unsigned long forced = 0;
#if defined(__aarch64__)
            forced = !(k.flags & SA_RESTORER);
            if (forced) {
                k.flags |= SA_RESTORER;
                k.restorer = SC_RESTORER;
            }
#endif
            unsigned long s =
                tramp_stub_for(k.handler, k.mask & ~(1UL << (SIGKILL - 1) | 1UL << (SIGSTOP - 1)), k.restorer, forced);
            if (s == k.handler && forced) { /* no slot left, so installed directly, as given */
                k.flags &= ~(unsigned long)SA_RESTORER;
                k.restorer = 0;
            }
            k.handler = s;
        }
        k.mask &= ~SIGSYS_BIT;
    }
    long r = RE5(NR_rt_sigaction, sig, act ? &k : 0, old ? &o : 0, size, 0);
    if (r || !old) return r;
    /* the old action as the program wrote it. A stub's slot names the handler and the mask. */
    long i = tramp_slot_of(o.handler);
    if (i >= 0) {
        o.handler = (unsigned long)exclave_slots[i].h;
        o.mask = exclave_slots[i].mask;
        if (exclave_slots[i].forced) {
            o.flags &= ~(unsigned long)SA_RESTORER;
            o.restorer = 0;
        }
    }
    /* written last, as sys_rt_sigaction writes it. A bad pointer is EFAULT with the new action in force. */
    return copy_out(S->pid, old, &o, sizeof o);
}
/* sys_rt_sigprocmask, made on the trap's frame, which holds the program's mask and gives it to the kernel at the
 * trap's return (7.5.2). Every signal but SIGSYS is blocked first, until that return:
 * - no handler of the program's lands from here on, to find or to leave another mask than the frame's;
 * - a signal sent to the process that the new mask blocks stays with the process, for a thread that has it open. */
static long do_sigprocmask(struct scratch *S, long *a, void *uc)
{
    const void *set = (const void *)a[1];
    void *old = (void *)a[2];
    if (a[3] != KSIGSET_SIZE) return -EINVAL;
    unsigned long m, was, *mask = frame_mask(uc);
    if (set) {
        long r = copy_exact(S->pid, &m, set, KSIGSET_SIZE);
        if (r) return r;
        if ((unsigned)a[0] > SIG_SETMASK) return -EINVAL;
        m &= ~(1UL << (SIGKILL - 1) | 1UL << (SIGSTOP - 1) | SIGSYS_BIT);
        unsigned long all = ~SIGSYS_BIT;
        sys_rt_sigprocmask(SIG_SETMASK, &all, 0, KSIGSET_SIZE);
        /* a handler that ran before may have redirected the program, and the call is then not made (7.5.7) */
        if (S->trap->redirected) return -EINTR;
        was = __atomic_load_n(mask, __ATOMIC_SEQ_CST);
        *mask = (int)a[0] == SIG_BLOCK ? was | m : (int)a[0] == SIG_UNBLOCK ? was & ~m : m;
    } else {
        was = __atomic_load_n(mask, __ATOMIC_SEQ_CST);
    }
    /* written last, as sys_rt_sigprocmask writes it. A bad pointer is EFAULT with the mask changed. */
    return old ? copy_out(S->pid, old, &was, KSIGSET_SIZE) : 0;
}
static long do_sigsuspend(struct scratch *S, long *a)
{
    unsigned long m;
    long size = a[1];
    if (size != KSIGSET_SIZE) return -EINVAL;
    long r = copy_exact(S->pid, &m, (const void *)a[0], KSIGSET_SIZE);
    if (r) return r;
    m &= ~SIGSYS_BIT;
    return RE5(NR_rt_sigsuspend, &m, size, 0, 0, 0);
}
/* The timeout of a wait that carries a mask, read and checked ahead of the mask.
 * - ppoll, do_pselect and epoll_pwait2 call get_timespec64 and poll_select_set_timeout before set_user_sigmask. A bad
 *   pointer is therefore EFAULT, and a bad timespec EINVAL, before the mask's own answers.
 * - io_pgetevents reads its timeout before its mask pair and never checks it.
 * The re-issued syscall reads the program's timeout again. */
static long check_timeout(struct scratch *S, const void *tsp, int valid)
{
    if (!tsp) return 0;
    long ts[2];
    long r = copy_exact(S->pid, ts, tsp, sizeof ts);
    if (r) return r;
    return valid && (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000L) ? -EINVAL : 0;
}
static long do_ppoll(struct scratch *S, long *a)
{
    unsigned long m;
    long r = check_timeout(S, (const void *)a[2], 1);
    if (r) return r;
    if (a[4] != KSIGSET_SIZE) return -EINVAL;
    r = copy_exact(S->pid, &m, (const void *)a[3], KSIGSET_SIZE);
    if (r) return r;
    m &= ~SIGSYS_BIT;
    return RE5(NR_ppoll, a[0], a[1], a[2], &m, a[4]);
}
static long do_pselect6(struct scratch *S, long *a)
{
    struct ksigset_arg sp;
    unsigned long m;
    long r = copy_exact(S->pid, &sp, (const void *)a[5], sizeof sp);
    if (r) return r;
    if (!sp.ss) return RE6(NR_pselect6, a[0], a[1], a[2], a[3], a[4], a[5]);
    r = check_timeout(S, (const void *)a[4], 1);
    if (r) return r;
    if (sp.len != KSIGSET_SIZE) return -EINVAL;
    r = copy_exact(S->pid, &m, sp.ss, KSIGSET_SIZE);
    if (r) return r;
    m &= ~SIGSYS_BIT;
    sp.ss = &m;
    return RE6(NR_pselect6, a[0], a[1], a[2], a[3], a[4], &sp);
}
/* epoll_pwait and epoll_pwait2: mask in a[4], size in a[5] */
static long do_epoll_pwait(struct scratch *S, int nr, long *a)
{
    unsigned long m;
    long r = nr == NR_epoll_pwait2 ? check_timeout(S, (const void *)a[3], 1) : 0;
    if (r) return r;
    if (a[5] != KSIGSET_SIZE) return -EINVAL;
    r = copy_exact(S->pid, &m, (const void *)a[4], KSIGSET_SIZE);
    if (r) return r;
    m &= ~SIGSYS_BIT;
    return RE6(nr, a[0], a[1], a[2], a[3], &m, a[5]);
}
static long do_io_pgetevents(struct scratch *S, long *a)
{
    struct ksigset_arg sp;
    unsigned long m;
    long r = check_timeout(S, (const void *)a[4], 0);
    if (r) return r;
    r = copy_exact(S->pid, &sp, (const void *)a[5], sizeof sp);
    if (r) return r;
    if (!sp.ss) return RE6(NR_io_pgetevents, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (sp.len != KSIGSET_SIZE) return -EINVAL;
    r = copy_exact(S->pid, &m, sp.ss, KSIGSET_SIZE);
    if (r) return r;
    m &= ~SIGSYS_BIT;
    sp.ss = &m;
    return RE6(NR_io_pgetevents, a[0], a[1], a[2], a[3], a[4], &sp);
}

/* ---------- descriptors that name exclave files ---------- */
/* sets ST_RDONLY in the flag word of a statfs the kernel just filled (8.2). It goes through the copies of 7.5.6, like
 * every other write into program memory. The kernel validated the buffer a moment ago, but another thread may have
 * unmapped it since. */
static long ro_flag(struct scratch *S, void *flags)
{
    long f;
    if (copy_exact(S->pid, &f, flags, sizeof f)) return -EFAULT;
    f |= ST_RDONLY;
    return copy_out(S->pid, flags, &f, sizeof f);
}
/* a descriptor argument that may be AT_FDCWD */
static int dfd_virtual(int fd, char *out) { return fd == AT_FDCWD ? cwd_virtual(out) : fd_virtual(fd, out); }
static long fd_exclave(struct scratch *S, int fd)
{
    long r = dfd_virtual(fd, S->v);
    if (r < 0) return 0; /* the kernel decides for pipes, sockets and deleted files */
    return S->v[0] == '/' && is_exclave_path(S->v);
}

/* ---------- bind and connect (7.4.3, 13 item 31) ---------- */
/* A sockaddr_un's path is a path like any other, under the visibility rule. The kernel reads the family and the path
 * out of the structure. The handler does the same, and answers for an exclave path what the kernel answers on a
 * read-only bind mount (oracle 17 item 7).
 * - bind is a create (unix_bind_bsd). The name is looked up first, EEXIST read as EADDRINUSE, then EROFS.
 * - connect looks the name up (unix_find_bsd) and needs write permission on what it finds. It finds no listener behind
 *   a file in the tree, ECONNREFUSED, since nothing can bind there.
 * A host path, an abstract name, an unnamed address or another family is re-issued as given. A bad length is the
 * kernel's EINVAL. */
static long do_sockaddr(struct scratch *S, int nr, long *a)
{
    /* addrlen is an int. The kernel truncates it, and a length past the word must not turn an exclave path into one
     * re-issued as written. */
    long len = (int)a[2];
    scpy(S->v, "-", PATH_MAX);
    if (len < 2 || len > (long)(2 + SUN_PATH_MAX) || !a[1]) return RE5(nr, a[0], a[1], a[2], 0, 0);
    long r = copy_exact(S->pid, S->extra, (const void *)a[1], (size_t)len);
    if (r) return r;
    unsigned short fam;
    xmemcpy(&fam, S->extra, 2);
    /* re-issued from the handler's copy, as every address the handler reads is */
    if (fam != AF_UNIX || len == 2 || S->extra[2] == 0) return RE5(nr, a[0], S->extra, len, 0, 0);
    /* unix_mkname_bsd: the path ends at the length or at a NUL */
    size_t n = (size_t)len - 2;
    if (n > SUN_PATH_MAX) n = SUN_PATH_MAX;
    xmemcpy(S->given, S->extra + 2, n);
    S->given[n] = 0;
    /* unix_bind_bsd creates the name (start_creating_path). connect looks it up (LOOKUP_FOLLOW). */
    if ((r = resolve_given(S, AT_FDCWD, nr == NR_connect ? WALK_FOLLOW : WALK_PARENT)) < 0) return r;
    if (!S->t.ours) {
        if (nr == NR_bind) hosts_alone(&S->t, nr);
        /* A relative walk that stayed in the host's domain is the kernel's own, as given. It then works from a working
         * directory of any depth, and getsockname answers the program's own name. A bind makes the name, so it is
         * given so only where no other thread can move the working directory into the tree meanwhile (13 item 14). */
        if (!S->touched_exclave && (nr == NR_connect || one_thread())) return RE5(nr, a[0], S->extra, len, 0, 0);
        /* otherwise the kernel gets the resolved real path, as for every other syscall. An exclave symlink or a
         * rewritten magic link may have led here (oracle 17 item 7). */
        size_t rl = xstrlen(S->real), gl = xstrlen(S->given);
        /* a trailing slash is the kernel's to judge (filename_create) */
        size_t slash = gl > 1 && S->given[gl - 1] == '/' && S->real[rl - 1] != '/';
        if (rl + slash < SUN_PATH_MAX) {
            xmemcpy(S->extra + 2, S->real, rl);
            if (slash) S->extra[2 + rl] = '/';
            S->extra[2 + rl + slash] = 0;
            return RE5(nr, a[0], S->extra, 2 + rl + slash + 1, 0, 0);
        }
        /* sun_path holds SUN_PATH_MAX bytes with the terminator, and a real path can be longer than the program's
         * own. The name is then re-issued through a descriptor of its directory, /proc/self/fd/N/NAME, which the
         * kernel walks as it walks the path (13 item 31). */
        char *e = S->real + rl;
        while (e > S->real && e[-1] == '/') e--;
        char *b = e;
        while (b > S->real && b[-1] != '/') b--;
        size_t nl = (size_t)(e - b), dl = (size_t)(b - S->real);
        if (dl == 0 || nl == 0) return -ENAMETOOLONG;
        xmemcpy(S->tmp, S->real, dl);
        S->tmp[dl] = 0;
        long fd = sys_open(S->tmp, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
        if (fd < 0) return fd;
        char *p = (char *)S->extra + 2;
        scpy(p, "/proc/self/fd/", SUN_PATH_MAX);
        ltoa_(fd, S->cur);
        scat(p, S->cur, SUN_PATH_MAX);
        size_t pl = xstrlen(p);
        if (pl + 1 + nl + slash >= SUN_PATH_MAX) {
            sys_close((int)fd);
            return -ENAMETOOLONG;
        }
        p[pl] = '/';
        xmemcpy(p + pl + 1, b, nl);
        pl += 1 + nl;
        if (slash || *e) p[pl++] = '/';
        p[pl] = 0;
        r = RE5(nr, a[0], S->extra, 2 + pl + 1, 0, 0);
        sys_close((int)fd);
        return r;
    }
    if (nr == NR_bind) {
        r = ro_create(&S->t, 0);
        return r == -EEXIST ? -EADDRINUSE : r;
    }
    if (S->t.kind == CK_NONE) return S->t.err;
    r = sys_faccessat(AT_FDCWD, S->real, W_OK);
    if (r < 0) return r;
    return -ECONNREFUSED;
}

/* Whether the directory the stat named holds .real/.
 * - For a path, the exclave's virtual S->v, the cache answers under S->v/.real. That is the exclave's, so it never
 *   changes (7.4.4). On a miss the kernel is asked and the answer kept.
 * - For a descriptor, the kernel is asked, and then whether the descriptor is the exclave's.
 * A path the cache knows is no directory is no such directory. */
static int holds_real(struct scratch *S, int dfd, const char *path)
{
    if (!path)
        return sys_fstatat(dfd, REAL_NAME, &S->st, AT_SYMLINK_NOFOLLOW) == 0 && (S->st.st_mode & S_IFMT) == S_IFDIR &&
               ours(S);
    int k = cache_get(S->v, S->rest);
    if (k && k != CK_DIR) return 0;
    if (xstrlen(S->v) + sizeof REAL_DIR > PATH_MAX || xstrlen(path) + sizeof REAL_DIR > PATH_MAX) return 0;
    scpy(S->tmp, S->v, PATH_MAX);
    scat(S->tmp, REAL_DIR, PATH_MAX);
    if ((k = cache_get(S->tmp, S->rest))) return k == CK_DIR;
    scpy(S->real2, path, PATH_MAX);
    scat(S->real2, REAL_DIR, PATH_MAX);
    long r = sys_fstatat(dfd, S->real2, &S->st, AT_SYMLINK_NOFOLLOW);
    if (r == 0 || r == -ENOENT || r == -ENOTDIR) {
        k = r == 0 && (S->st.st_mode & S_IFMT) == S_IFDIR ? CK_DIR : CK_NONE;
        cache_put(S->tmp, k, 0);
    }
    return k == CK_DIR;
}

/* A directory of the tree that holds .real/, as upstream's tree would stat it (8.3).
 * - Its link count is one fewer where links count subdirectories, so not on a filesystem that gives every directory
 *   one.
 * - Its size leaves out .real's on a filesystem whose directory size counts entries, where the directory is on the
 *   tree's own filesystem. ZFS counts one an entry, btrfs twice its name and tmpfs 20 bytes.
 * A stat has just written the program's buffer at at, statx's or struct stat's. It is read back and written again only
 * for such a directory, and a field statx was not asked for is left alone. The directory is S->t, at path from dfd as
 * the stat was re-issued on it. Anything that fails leaves the kernel's answer as it is. */
static void dir_upstream(struct scratch *S, int statx, long at, int dfd, const char *path)
{
    if (!S->t.ours || !holds_real(S, dfd, S->t.empty ? 0 : path)) return;
    void *buf = (void *)at;
    char *s = S->extra;
    size_t n = statx ? STATX_SIZE_BYTES : sizeof(struct kstat);
    if (copy_exact(S->pid, s, buf, n)) return;
    unsigned mask = statx ? *(unsigned *)s : STATX_TYPE | STATX_NLINK | STATX_SIZE;
    unsigned mode = statx ? *(unsigned short *)(s + STX_MODE_OFF) : ((struct kstat *)s)->st_mode;
    if (!(mask & STATX_TYPE) || (mode & S_IFMT) != S_IFDIR) return;
    /* the tree's filesystem's size of an entry, asked once */
    if (!C.dirent_known) {
        struct kstatfs fs;
        long t = SC2(NR_statfs, C.root, &fs) == 0 ? fs.f_type : 0;
        C.dirent_size = t == ZFS_SUPER_MAGIC ? 1 : t == BTRFS_SUPER_MAGIC ? 2 * 5 : t == TMPFS_MAGIC ? 20 : 0;
        C.dirent_known = 1;
    }
    unsigned long sd = C.root_dev, ma = ((sd >> 8) & 0xfff) | ((sd >> 32) & ~0xfffUL),
                  mi = (sd & 0xff) | ((sd >> 12) & ~0xffUL);
    int same_fs = statx ? *(unsigned *)(s + STX_DEV_MAJOR_OFF) == ma && *(unsigned *)(s + STX_DEV_MINOR_OFF) == mi
                        : ((struct kstat *)s)->st_dev == sd;
    long entry = same_fs ? C.dirent_size : 0;
    if (statx) {
        unsigned *nlink = (unsigned *)(s + STX_NLINK_OFF);
        unsigned long *size = (unsigned long *)(s + STX_SIZE_OFF);
        if ((mask & STATX_NLINK) && *nlink >= 3) --*nlink;
        if ((mask & STATX_SIZE) && entry && *size >= (unsigned long)entry) *size -= (unsigned long)entry;
    } else {
        struct kstat *st = (struct kstat *)s;
        if (st->st_nlink >= 3) st->st_nlink--;
        if (entry && st->st_size >= entry) st->st_size -= entry;
    }
    copy_out(S->pid, buf, s, n);
}

/* stat, lstat, newfstatat and statx: the flags the kernel checks first, then the re-issue of the resolved path */
static long do_stat(struct scratch *S, int nr, long *a)
{
    long r;
    switch (nr) {
    case NR_newfstatat:
        /* vfs_fstatat: the flags before the name */
        if ((unsigned)a[3] & ~(unsigned)(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE))
            return -EINVAL;
        r = resolve(S, a, 1, 0, a[3] & AT_SYMLINK_NOFOLLOW ? 0 : WALK_FOLLOW, a[3] & AT_EMPTY_PATH ? 2 : 0);
        if (r < 0) return r;
        if ((r = reissue(S, nr, a)) == 0) dir_upstream(S, 0, a[2], (int)a[0], (const char *)a[1]);
        return r;
    case NR_statx: {
        /* statx checks the mask, the two sync flags at once and any other flag before the name */
        unsigned fl = (unsigned)a[2];
        if (((unsigned)a[3] & STATX__RESERVED) || (fl & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE ||
            (fl & ~(unsigned)(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE)))
            return -EINVAL;
        r = resolve(S, a, 1, 0, fl & AT_SYMLINK_NOFOLLOW ? 0 : WALK_FOLLOW, fl & AT_EMPTY_PATH ? 2 : 0);
        if (r < 0) return r;
        if ((r = reissue(S, nr, a)) == 0) dir_upstream(S, 1, a[4], (int)a[0], (const char *)a[1]);
        return r;
    }
    default: die_invariant("dispatch sent a handler another's syscall, number", nr);
    }
}

/* faccessat and faccessat2, and access as faccessat. The kernel's answers come first. Then a write the permission
 * allows on the exclave's file is EROFS. */
static long do_access(struct scratch *S, int nr, long *a)
{
    long r;
    long mode = a[2], fl = nr == NR_faccessat2 ? a[3] : 0;
    /* do_faccessat: the mode, then the flags */
    if ((unsigned)mode & ~7U) return -EINVAL;
    if ((unsigned)fl & ~(unsigned)(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) return -EINVAL;
    if ((r = resolve(S, a, 1, 0, !(fl & AT_SYMLINK_NOFOLLOW), (fl & AT_EMPTY_PATH) != 0)) < 0) return r;
    r = reissue(S, nr, a);
    /* do_faccessat: the lookup's and the permission's own answers come first. Then a write the permission allows on a
     * regular file, a directory or a symlink under a read-only mount is EROFS. A special file never is. */
    if (r < 0 || !(mode & W_OK) || !ours(S)) return r;
    if (!S->t.empty) return S->t.kind == CK_SPECIAL ? r : -EROFS;
    struct kstat st;
    if (sys_fstat(S->t.dfd, &st) < 0) return r;
    unsigned m = st.st_mode & S_IFMT;
    return m == S_IFREG || m == S_IFDIR || m == S_IFLNK ? -EROFS : r;
}

/* getcwd: the working directory in virtual terms */
static long do_getcwd(struct scratch *S, long *a)
{
    long r;
    r = sys_getcwd(S->tmp, PATH_MAX);
    if (r <= 0) return r;
    if (starts_dir(S->tmp, C.root) && from_real(S->tmp) < 0) return -ENAMETOOLONG;
    r = (long)xstrlen(S->tmp) + 1;
    /* size is unsigned, so all ones is a large buffer, not a negative one */
    if ((unsigned long)r > (unsigned long)a[1]) return -ERANGE;
    {
        long e = copy_out_as(S->trap, S->pid, (void *)a[0], S->tmp, (size_t)r);
        if (e) return e;
    }
    return r;
}

/* truncate: the length, then vfs_truncate's answers for the exclave's file */
static long do_truncate(struct scratch *S, long *a)
{
    long r;
    if (a[1] < 0) return -EINVAL; /* do_sys_truncate checks the length first */
    if ((r = resolve(S, a, 0, -1, WALK_FOLLOW, 0)) < 0) return r;
    /* the loaded program (13 item 29). vfs_truncate checks the permission, EACCES, before its ETXTBSY. */
    if (C.loader_mode && xstrcmp(S->v, C.program) == 0) {
        r = sys_faccessat(AT_FDCWD, S->t.real, W_OK);
        return r < 0 ? r : -ETXTBSY;
    }
    r = ro_truncate(&S->t);
    return r == RO_PERMISSION ? permission_first(S, W_OK) : r ? r : reissue(S, NR_truncate, a);
}

/* mkdirat, mknodat and symlinkat, and mkdir, mknod and symlink as them. The new name's parent comes first, then the
 * read-only rule. */
static long do_mkdir(struct scratch *S, long *a)
{
    long r;
    if ((r = resolve(S, a, 1, 0, WALK_PARENT, 0)) < 0) return r;
    if ((r = ro_create(&S->t, 1))) return r;
    return reissue(S, NR_mkdirat, a);
}
static long do_mknod(struct scratch *S, long *a)
{
    long r;
    if ((r = may_mknod((unsigned short)a[2]))) return r;
    if ((r = resolve(S, a, 1, 0, WALK_PARENT, 0)) < 0) return r;
    if ((r = ro_create(&S->t, 0))) return r;
    return reissue(S, NR_mknodat, a);
}
static long do_symlink(struct scratch *S, long *a)
{
    long r;
    /* do_symlinkat reads the target before the new name */
    if ((r = copy_str_in(S->pid, S->extra, (const char *)a[0])) < 0) return r;
    if (S->extra[0] == 0) return -ENOENT;
    if ((r = resolve(S, a, 2, 1, WALK_PARENT, 0)) < 0) return r;
    if ((r = ro_create(&S->t, 0))) return r;
    return reissue(S, NR_symlinkat, at(a, (long)S->extra, 0, 0, 0, 0)); /* the target the handler read */
}

/* unlinkat, and rmdir and unlink as it */
static long do_unlink(struct scratch *S, long *a)
{
    long r, fl = a[2];
    if ((unsigned)fl & ~(unsigned)AT_REMOVEDIR) return -EINVAL;
    if ((r = resolve(S, a, 1, 0, WALK_PARENT, 0)) < 0) return r == -ENAMETOOLONG ? delete_overlong(S, (int)a[0]) : r;
    /* for an identity symlink, the host's link is what is deleted */
    /* a host path as given is the kernel's to walk before the last name is judged */
    r = S->t.as_given ? RO_KERNEL : ro_delete(&S->t, last_special(S->given), (fl & AT_REMOVEDIR) != 0);
    return r ? r : reissue(S, NR_unlinkat, a);
}

/* The parent of a name whose last component is "." or ".." (sp), kept for a rename. The kernel resolves every
 * component before it (filename_parentat) and leaves the last one to do_renameat2, which compares the parent's mount
 * before it refuses the name.
 * - v gets the parent's virtual path, walked from the given without its last component. The last of what remains is
 *   followed, as an intermediate component is.
 * - real gets the parent's real path with the component after it, for the re-issue. */
static long parent_kept(struct scratch *S, const char *given, int dfd, int sp, char *v, char *real)
{
    scpy(real, given, PATH_MAX);
    size_t n = xstrlen(real);
    while (n > 1 && real[n - 1] == '/') n--;
    while (n > 0 && real[n - 1] != '/') n--; /* the "." or ".." itself */
    while (n > 1 && real[n - 1] == '/') n--;
    if (n == 0) scpy(real, ".", PATH_MAX); /* the directory the name is relative to */
    else real[n] = 0;
    /* real may be S->real, canon's own buffer. walk_start copies the path into S->rest before the walk writes it. */
    long r = canon(S, real, dfd, WALK_FOLLOW, v);
    if (r < 0) return r;
    to_real_exec(v, real);
    if (xstrlen(real) + 3 >= PATH_MAX) return -ENAMETOOLONG;
    scat(real, sp == LAST_DOT ? "/." : "/..", PATH_MAX);
    return 0;
}

/* An error r of a rename that comes after the walk to the old name (do_renameat2). A host's old name is walked to by
 * the re-issue, so that walk's own error is asked for here, by the name without its slashes. */
static long after_old(struct scratch *S, long r)
{
    const struct target *old = &S->old;
    if (old->ours) return r;
    scpy(S->tmp, old->as_given ? old->given : old->real, PATH_MAX);
    size_t l = xstrlen(S->tmp);
    while (l > 1 && S->tmp[l - 1] == '/') S->tmp[--l] = 0;
    struct kstat st;
    long e = sys_fstatat(old->as_given ? old->dfd : AT_FDCWD, S->tmp, &st, AT_SYMLINK_NOFOLLOW);
    return e == -EACCES || e == -ENOTDIR ? e : r;
}

/* renameat and renameat2, and rename as renameat, in do_renameat2's order */
static long do_rename(struct scratch *S, int nr, long *a)
{
    long r;
    unsigned fl = nr == NR_renameat2 ? (unsigned)a[4] : 0;
    /* do_renameat2 checks the flags first */
    if (fl & ~(unsigned)(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) return -EINVAL;
    if ((fl & (RENAME_NOREPLACE | RENAME_WHITEOUT)) && (fl & RENAME_EXCHANGE)) return -EINVAL;
    if ((r = resolve(S, a, 1, 0, WALK_PARENT, 0)) < 0) return r;
    int osp = last_special(S->given);
    keep_old(S);
    struct target *old = &S->old, *new = &S->t;
    /* for a last component that is "." or "..", the parent is what the kernel compares and what it is given back. The
     * root is the tree's. */
    if (osp == LAST_DOT || osp == LAST_DOTDOT) {
        if ((r = parent_kept(S, old->given, old->dfd, osp, old->v, old->real)) < 0) return r;
        old->ours = is_exclave_path(old->v);
    }
    if ((r = resolve(S, a, 3, 2, WALK_PARENT, 0)) < 0) return after_old(S, r);
    int nsp = last_special(S->given);
    if (nsp == LAST_DOT || nsp == LAST_DOTDOT) {
        if ((r = parent_kept(S, new->given, new->dfd, nsp, new->v, new->real)) < 0) return after_old(S, r);
        new->ours = is_exclave_path(new->v);
    }
    if ((r = ro_rename(old, osp, new, nsp, (fl & RENAME_NOREPLACE) != 0))) return after_old(S, r);
    /* neither name is followed, so an identity symlink is the host's link on either side */
    return reissue_two(S, nr, a);
}

/* linkat, and link as it, in do_linkat's order */
static long do_link(struct scratch *S, long *a)
{
    long r, fl = a[4];
    if ((unsigned)fl & ~(unsigned)(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) return -EINVAL; /* do_linkat: the flags first */
    if ((r = resolve(S, a, 1, 0, (fl & AT_SYMLINK_FOLLOW) != 0, (fl & AT_EMPTY_PATH) != 0)) < 0) return r;
    if (r == 1) {
        r = dfd_virtual((int)a[0], S->v);
        /* A descriptor whose file has no path names nothing the exclave owns: a pipe, a socket, an anonymous inode, an
         * unlinked file or directory. The old name is the descriptor's own. The kernel links or refuses it through
         * the descriptor as given: EPERM for a directory, EXDEV across mounts, or the link itself, since 6.10 allowed
         * AT_EMPTY_PATH under the opener's credentials (oracle 17 item 7). */
        if (r == -ENOENT || (r == 0 && S->v[0] != '/')) S->t.ours = 0;
        else if (r < 0) return r;
        else S->t.ours = is_exclave_path(S->v);
    } else if ((r = lookup(S, 0)) < 0) return r; /* do_linkat looks the old name up before the new one is read at all */
    keep_old(S);
    if ((r = resolve(S, a, 3, 2, WALK_PARENT, 0)) < 0) return r;
    /* then the new name, in either domain (EEXIST, the name's own error), then the read-only rule for a new name the
     * exclave owns, then EXDEV for an old one it owns */
    if (lookup(S, 1) == 0) return -EEXIST;
    if ((r = ro_link(&S->old, &S->t))) return r;
    /* An old name as given keeps its own flags. A resolved one names what the walk found, so an identity symlink is
     * the host's link unless the caller asked to follow. An old name the walk leaves the kernel to follow, a magic
     * link to a file with no path or an identity file's host link, is followed. A new name never is. */
    if (!S->old.as_given)
        a[4] = (fl & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) | (S->old.follow_end ? AT_SYMLINK_FOLLOW : 0);
    return reissue_two(S, NR_linkat, a);
}

/* fchmodat and fchmodat2, and chmod as fchmodat */
static long do_chmod(struct scratch *S, int nr, long *a)
{
    long r;
    long fl = nr == NR_fchmodat2 ? a[3] : 0;
    if ((unsigned)fl & ~(unsigned)(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
        return -EINVAL; /* do_fchmodat: the flags first */
    if ((r = resolve(S, a, 1, 0, !(fl & AT_SYMLINK_NOFOLLOW), (fl & AT_EMPTY_PATH) != 0)) < 0) return r;
    /* AT_EMPTY_PATH names the descriptor's own file, read-only if it is the exclave's */
    return change_attr(S, nr, a, 0);
}

/* fchownat, and chown and lchown as it */
static long do_chown(struct scratch *S, long *a)
{
    long r, fl = a[4];
    if ((unsigned)fl & ~(unsigned)(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
        return -EINVAL; /* do_fchownat: the flags first */
    if ((r = resolve(S, a, 1, 0, !(fl & AT_SYMLINK_NOFOLLOW), (fl & AT_EMPTY_PATH) != 0)) < 0) return r;
    return change_attr(S, NR_fchownat, a, 0);
}

/* utime, futimesat and utimensat, and utimes as futimesat, in fs/utimes.c's order */
static long do_times(struct scratch *S, int nr, long *a)
{
    long r;
    int pi = nr == NR_utime ? 0 : 1, di = nr == NR_utime ? -1 : 0;
    long fl = nr == NR_utimensat ? (int)a[3] : 0; /* an int, so bits above the word are not flags */
    long ts[4] = {0, 0, 0, 0};
    int badns = 0;
    /* The kernel's order (fs/utimes.c):
     * - the times are read, and two UTIME_OMITs are a no-op;
     * - the flags;
     * - the lookup or the descriptor;
     * - vfs_utimes, where a nanosecond out of range is EINVAL before the mount's EROFS. */
    if (nr == NR_utimensat) {
        if (a[2]) {
            if ((r = copy_exact(S->pid, ts, (const void *)a[2], sizeof ts))) return r;
            if (ts[1] == UTIME_OMIT && ts[3] == UTIME_OMIT) return 0;
            badns = !nsec_valid(ts[1]) || !nsec_valid(ts[3]);
        }
        if (fl & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) return -EINVAL;
        /* a NULL path names the descriptor, with no flag allowed. With AT_FDCWD it is getname's EFAULT. */
        if (a[1] == 0) {
            /* the descriptor is an int in the register, since glibc's syscall() zero-extends it */
            if ((int)a[0] == AT_FDCWD) return -EFAULT;
            if (fl) return -EINVAL;
            target_descriptor(S, (int)a[0]);
            return change_attr(S, nr, a, badns);
        }
    } else if (nr == NR_futimesat && a[2]) {
        /* do_futimesat answers EINVAL for a microsecond out of range before the lookup */
        long tv[4];
        if ((r = copy_exact(S->pid, tv, (const void *)a[2], sizeof tv))) return r;
        if (tv[1] < 0 || tv[1] >= 1000000 || tv[3] < 0 || tv[3] >= 1000000) return -EINVAL;
    }
    if ((r = resolve(S, a, pi, di, !(fl & AT_SYMLINK_NOFOLLOW), (fl & AT_EMPTY_PATH) != 0)) < 0) return r;
    /* the name's own error, then the times, then the write. AT_EMPTY_PATH names the descriptor itself (5.9+). */
    return change_attr(S, nr, a, badns);
}

/* the extended attributes by path and the chattr syscalls. The name and flags the kernel reads come first, then the
 * read-only rule for a change. */
static long do_xattr(struct scratch *S, int nr, long *a)
{
    long r;
    switch (nr) {
    case NR_setxattrat:
    case NR_removexattrat: /* (dfd, path, at_flags, name, [xattr_args, its size]) */
        if ((r = resolve(S, a, 1, 0, !(a[2] & AT_SYMLINK_NOFOLLOW), (a[2] & AT_EMPTY_PATH) ? 2 : 0)) < 0) return r;
        return change_attr(S, nr, a, 0);
    case NR_getxattrat:
    case NR_listxattrat:
        if ((r = resolve(S, a, 1, 0, !(a[2] & AT_SYMLINK_NOFOLLOW), (a[2] & AT_EMPTY_PATH) ? 2 : 0)) < 0) return r;
        return reissue(S, nr, a);
    /* (dfd, path, attr, size, at_flags): the chattr ioctls as syscalls */
    case NR_file_getattr:
    case NR_file_setattr:
        if ((r = resolve(S, a, 1, 0, !(a[4] & AT_SYMLINK_NOFOLLOW), (a[4] & AT_EMPTY_PATH) ? 2 : 0)) < 0) return r;
        return nr == NR_file_setattr ? change_attr(S, nr, a, 0) : reissue(S, nr, a);
    case NR_setxattr:
    case NR_lsetxattr:
    case NR_removexattr:
    case NR_lremovexattr:
        /* path_setxattrat, path_removexattrat: the name, and for a set its flags and size, before the path */
        r = nr == NR_setxattr || nr == NR_lsetxattr ? setxattr_args(S, (const char *)a[1], (size_t)a[3], (int)a[4])
                                                    : xattr_name(S, (const char *)a[1]);
        if (r) return r;
        if ((r = resolve(S, a, 0, -1, nr == NR_setxattr || nr == NR_removexattr, 0)) < 0) return r;
        return change_attr(S, nr, a, 0);
    case NR_getxattr:
    case NR_lgetxattr:
    case NR_listxattr:
    case NR_llistxattr:
        /* path_getxattrat reads the name before the path */
        r = nr == NR_getxattr || nr == NR_lgetxattr ? xattr_name(S, (const char *)a[1]) : 0;
        if (r) return r;
        if ((r = resolve(S, a, 0, -1, nr == NR_getxattr || nr == NR_listxattr, 0)) < 0) return r;
        return reissue(S, nr, a);
    default: die_invariant("dispatch sent a handler another's syscall, number", nr);
    }
}

/* inotify_add_watch and fanotify_mark: the watched path */
static long do_watch(struct scratch *S, int nr, long *a)
{
    long r;
    switch (nr) {
    case NR_inotify_add_watch: {
        /* in order: the mask, the descriptor, which must be an inotify instance, then the path */
        unsigned mask = (unsigned)a[2];
        if (!(mask & ALL_INOTIFY_BITS) || ((mask & IN_MASK_ADD) && (mask & IN_MASK_CREATE))) return -EINVAL;
        if (fd_real_path((int)a[0], S->tmp) < 0) return -EBADF;
        if (xstrcmp(S->tmp, "anon_inode:inotify") != 0) return -EINVAL;
        if ((r = resolve(S, a, 1, -1, !(mask & IN_DONT_FOLLOW), 0)) < 0) return r;
        return reissue(S, nr, a);
    }
    case NR_fanotify_mark: {
        /* do_fanotify_mark checks the mask's upper half, the command and its mask, then the descriptor, which must be
         * a fanotify instance, before the path. A flush names no path. The flag bits and mark types each kernel knows
         * are its own to refuse, after the handler's lookup (13 item 41). */
        unsigned cmd = (unsigned)a[1] & (FAN_MARK_ADD | FAN_MARK_REMOVE | FAN_MARK_FLUSH);
        if ((unsigned long)a[2] >> 32) return -EINVAL;
        if (cmd != FAN_MARK_ADD && cmd != FAN_MARK_REMOVE && cmd != FAN_MARK_FLUSH) return -EINVAL;
        if (cmd != FAN_MARK_FLUSH && !(unsigned)a[2]) return -EINVAL;
        if (fd_real_path((int)a[0], S->tmp) < 0) return -EBADF;
        if (xstrcmp(S->tmp, "anon_inode:[fanotify]") != 0) return -EINVAL;
        if (a[4] == 0 || cmd == FAN_MARK_FLUSH) return RE5(nr, a[0], a[1], a[2], a[3], a[4]);
        if ((r = resolve(S, a, 4, 3, !(a[1] & FAN_MARK_DONT_FOLLOW), 0)) < 0) return r;
        return reissue(S, nr, a);
    }
    default: die_invariant("dispatch sent a handler another's syscall, number", nr);
    }
}

/* the changes made through a descriptor, which are EROFS on the exclave's file */
static long do_fd_change(struct scratch *S, int nr, long *a)
{
    long r;
    /* fsetxattr and fremovexattr check the name, flags and size before the descriptor */
    r = nr == NR_fsetxattr      ? setxattr_args(S, (const char *)a[1], (size_t)a[3], (int)a[4])
        : nr == NR_fremovexattr ? xattr_name(S, (const char *)a[1])
                                : 0;
    if (r) return r;
    r = sys_fcntl((int)a[0], F_GETFL, 0);
    if (r < 0) return r;
    /* an O_PATH descriptor cannot be used for these (open(2)) */
    if (r & O_PATH) return -EBADF;
    if (!fd_exclave(S, (int)a[0])) return RE5(nr, a[0], a[1], a[2], a[3], a[4]);
    /* the exclave's file. The chattr ioctls read their argument before the mount's EROFS (ioctl_setflags,
     * ioctl_fssetxattr). */
    if (nr == NR_ioctl) {
        r = copy_exact(S->pid, S->tmp, (const void *)a[2], (unsigned long)a[1] == FS_IOC_SETFLAGS ? sizeof(int) : 28);
        if (r) return r;
    }
    return -EROFS;
}

/* Whether the directory's next record is the tree's .real, read alone into the scratch and so passed. Another record
 * read is put back, with the directory where it was. ours caches whether the directory is the tree's.
 *
 * A listing's EINVAL, a buffer too small for the next record, may be .real's alone. So may its EFAULT, a buffer the
 * kernel cannot write the next record to. Upstream's tree has no .real.
 *
 * The kernel takes one call at a time on a descriptor, and this is three. Another thread listing the same descriptor
 * between the read and the lseek back sees that record again, on these refusals alone (8.3). */
static int next_is_real(struct scratch *S, int nr, int fd, int *ours, unsigned long name_at)
{
    /* .real's record holds the name, its NUL and getdents' trailing d_type, in 8-byte units */
    unsigned long size = (name_at + 6 + (nr != NR_getdents64) + 7) & ~7UL;
    long pos = SC3(NR_lseek, fd, 0, SEEK_CUR);
    if (pos < 0) return 0;
    long n = SC3(nr, fd, S->extra, size);
    if (n <= 0) return 0;
    if (xstrcmp(S->extra + name_at, REAL_NAME) == 0) {
        if (*ours < 0) *ours = fd_real_path(fd, S->tmp) >= 0 && starts_dir(S->tmp, C.root);
        if (*ours) return 1;
    }
    SC3(NR_lseek, fd, pos, SEEK_SET);
    return 0;
}

/* getdents64 and getdents: the directory's entries as the kernel lists them, but for a .real/ in a directory of the
 * tree, which upstream's tree does not have (8.3, 6.1).
 * - The kernel writes its batch into the program's buffer. Every error and every short or faulting write is its own,
 *   but for one that .real alone causes (next_is_real).
 * - The count is an unsigned int, as the kernel reads it, and at most the scratch's size. A listing may return fewer
 *   than asked for.
 * - The batch is read back. Only when it holds the tree's .real is it written again without it, to the bytes the
 *   kernel writes. Whether the directory is the tree's is asked only of a batch that holds one.
 * - A batch of nothing but .real is followed by the next, so only the directory's end is an empty answer. The room
 *   .real took in a batch is filled.
 * - Both records hold d_reclen at 16. The name is at 19, or at 18 in getdents' older record, which ends in d_type.
 *   getdents64's ends in the padding after the name's NUL.
 * - A copy that fails on memory the kernel has just written answers the kernel's count. Only another thread's
 *   unmapping, or a pipe the fallback cannot make, can cause it.
 * - Each listing the kernel is asked for is the program's call, through the re-issue slot. One that a handler of the
 *   program's moved it away from is not made, and the directory is read from where it was (7.5.7). */
static long do_getdents(struct scratch *S, int nr, long *a)
{
    unsigned int count = (unsigned int)a[2];
    if (count > sizeof S->extra) count = sizeof S->extra;
    int fd = (int)a[0], ours = -1;
    unsigned long name_at = nr == NR_getdents64 ? 19 : 18;
    for (;;) {
        long n = RE5(nr, fd, a[1], count, 0, 0), kept = 0, end = 0, real_seen = 0;
        if ((n == -EINVAL || n == -EFAULT) && next_is_real(S, nr, fd, &ours, name_at)) continue;
        if (n <= 0) return n;
        if (copy_in(S->pid, S->extra, (const void *)a[1], (size_t)n) != n) return n;
        for (long o = 0; o + 18 <= n;) {
            unsigned short len = *(unsigned short *)(S->extra + o + 16);
            if (len < name_at + 1 || o + len > n) return n; /* no longer the kernel's records, so left as they are */
            const char *name = S->extra + o + name_at;
            /* the name, read within its record. It is the program's memory, which another thread may have changed
             * since the kernel wrote it, so a record without its NUL is left as the kernel's answer. */
            long nlen = 0;
            while (nlen < (long)(len - name_at) && name[nlen]) nlen++;
            if (nlen == (long)(len - name_at)) return n;
            int real = nlen == (long)sizeof REAL_NAME - 1 && xmemcmp(name, REAL_NAME, sizeof REAL_NAME - 1) == 0;
            if (real && ours < 0) ours = fd_real_path(fd, S->tmp) >= 0 && starts_dir(S->tmp, C.root);
            if (real && ours) {
                real_seen = 1;
            } else {
                /* the bytes the kernel wrote of the record, measured before it moves */
                long written = nr == NR_getdents64 ? (long)name_at + nlen + 1 : len;
                if (kept != o) xmemcpy(S->extra + kept, S->extra + o, len); /* forward over a gap: safe */
                end = kept + written;
                kept += len;
            }
            o += len;
        }
        if (!real_seen) return n;
        if (kept == 0) continue; /* nothing but .real, so the next batch */
        if (copy_out(S->pid, (void *)a[1], S->extra, (size_t)end)) return n;
        /* the room .real took, filled as the kernel fills a batch. A directory holds one .real, and an error after a
         * record answers the records' count. */
        long more = RE5(nr, fd, a[1] + kept, count - (unsigned long)kept, 0, 0);
        return more > 0 ? kept + more : kept;
    }
}

/* PTRACE_TRACEME, the one ptrace request the filter traps (7.4.2).
 *
 * A vfork child's is deferred to its exec (7.4.5). Made at once, it would have the child traced when its execve traps.
 * The kernel stops a traced task for its tracer at the SIGSYS, before this handler runs, while the tracer, its parent,
 * waits in vfork for that very exec. Nothing but an exec or an exit can follow the request in a vfork child, natively
 * too, so deferring it changes no program that runs natively. A second request is the kernel's EPERM for a task
 * already traced.
 *
 * In any other process the request is made at once, since a fork child may stop for its tracer before it execs
 * (13 item 54). */
static long do_ptrace(struct scratch *S, long *a)
{
    pid_t ppid = (pid_t)sys_getppid();
    if (a[0] != PTRACE_TRACEME || !vfork_child(S->pid, ppid)) return RE5(NR_ptrace, a[0], a[1], a[2], a[3], 0);
    if (scratch_deferred(S->pid, S->tid, 0)) return -EPERM;
    scratch_keep(S, ppid);
    return 0;
}

/* A program's own filter (7.4.2).
 * - What the kernel refuses gets the kernel's answers, in its order (seccomp_set_mode_filter, seccomp_prepare_filter,
 *   bpf_prog_create_from_user).
 * - What the launcher refuses gets ENOSYS.
 * - Otherwise filter_wrap builds a filter of it, installed through the page with the flags and in the form given.
 * The body and the built filter live in a transient mapping, not the scratch, which holds neither. The flag is set
 * before the install, so a thread the install reaches by TSYNC is judged from its next trap on. An install that fails
 * leaves it set, which costs a judge call that answers MARK_NONE. A vfork child's install sets it in the parent too,
 * which is stricter. */
static __attribute__((noinline)) long do_seccomp(struct scratch *S, int nr, long *a)
{
    const unsigned long honoured = SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG |
                                   SECCOMP_FILTER_FLAG_SPEC_ALLOW | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
    unsigned long flags = 0;
    const void *uargs;
    if (nr == NR_prctl) {
        if ((int)a[0] != PR_SET_SECCOMP) return -ENOSYS; /* the kernel's int. Another is a newer filter's trap. */
        if (a[1] == SECCOMP_MODE_STRICT) return -ENOSYS;
        if (a[1] != SECCOMP_MODE_FILTER) return -EINVAL;
        uargs = (const void *)a[2];
    } else {
        unsigned op = (unsigned)a[0]; /* the kernel's unsigned int */
        /* the flags are an unsigned int, as the kernel takes them */
        if (op == SECCOMP_SET_MODE_STRICT) return (unsigned)a[1] || a[2] ? -EINVAL : -ENOSYS;
        if (op == SECCOMP_GET_ACTION_AVAIL || op == SECCOMP_GET_NOTIF_SIZES)
            return RE5(NR_seccomp, op, a[1], a[2], 0, 0);
        if (op != SECCOMP_SET_MODE_FILTER) return -EINVAL;
        flags = (unsigned)a[1];
        uargs = (const void *)a[2];
        /* the kernel's answer for the flags, which it checks before it reads the program. EFAULT means the flags
         * pass, and the kernel found no program to read. */
        long r = SC5(NR_seccomp, SECCOMP_SET_MODE_FILTER, a[1], 0, 0, 0);
        if (r != -EFAULT) return r;
        if (flags & ~honoured) return -ENOSYS; /* a listener, or a flag newer than this */
    }
    struct sock_fprog fp;
    if (copy_exact(S->pid, &fp, uargs, sizeof fp)) return -EFAULT;
    if (fp.len == 0 || fp.len > BPF_MAXINSNS || !fp.filter) return -EINVAL;
    size_t room = 2UL * BPF_MAXINSNS * sizeof(struct sock_filter);
    long m = sys_mmap(0, room, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map_failed(m)) return -ENOMEM;
    struct sock_filter *body = (struct sock_filter *)m, *out = body + BPF_MAXINSNS;
    long r = copy_exact(S->pid, body, fp.filter, fp.len * sizeof *body);
    if (r == 0) r = filter_wrap(body, fp.len, out);
    /* before 4.14 the kernel kills on LOG, and the judge would not. LOG is refused where the kernel lacks it. */
    for (long i = 0; r > 0 && i < fp.len; i++)
        if (body[i].code == RET_K && (body[i].k & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_LOG) {
            unsigned action = SECCOMP_RET_LOG;
            if (SC5(NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &action, 0, 0)) r = -ENOSYS;
            break;
        }
    if (r > 0) {
        fp.len = (unsigned short)r;
        fp.filter = out;
        program_filters = 1;
        r = nr == NR_prctl ? RE5(NR_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp, a[3], a[4])
                           : RE5(NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &fp, 0, 0);
    }
    sys_munmap(m, room);
    return r;
}

/* ---------- the dispatch ----------
 * A call from before the *at calls names a path with no directory beside it. In the kernel it is its *at call
 * relative to the working directory, with the flag its name stands for (fs/open.c, fs/stat.c, fs/namei.c, fs/exec.c,
 * fs/utimes.c). The handlers know the *at shape only. At the call's own case, at() puts the arguments of such a call
 * in that shape, and the case names the *at call it is handled as. a is the handler's copy of the arguments, never
 * the frame's.
 *
 * truncate, chdir, statfs and the extended attributes by path have no such twin on every kernel. utime gives its
 * times in a structure of its own. Each of those is handled as itself. aarch64 has none of these calls but execve,
 * and its ABSENT numbers match nothing. */
static long dispatch(struct scratch *S, int nr, long *a, void *uc)
{
    long r;
    switch (nr) {
    case NR_open: return do_openat(S, at(a, AT_FDCWD, a[0], a[1], a[2], 0));
    case NR_creat: return do_openat(S, at(a, AT_FDCWD, a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1], 0));
    case NR_openat: return do_openat(S, a);
    case NR_openat2: return do_openat2(S, a);
    case NR_bind:
    case NR_connect: return do_sockaddr(S, nr, a);
    case NR_stat: return do_stat(S, NR_newfstatat, at(a, AT_FDCWD, a[0], a[1], 0, 0));
    case NR_lstat: return do_stat(S, NR_newfstatat, at(a, AT_FDCWD, a[0], a[1], AT_SYMLINK_NOFOLLOW, 0));
    case NR_newfstatat:
    case NR_statx: return do_stat(S, nr, a);
    case NR_access: return do_access(S, NR_faccessat, at(a, AT_FDCWD, a[0], a[1], 0, 0));
    case NR_faccessat:
    case NR_faccessat2: return do_access(S, nr, a);
    case NR_readlink: return do_readlink(S, at(a, AT_FDCWD, a[0], a[1], a[2], 0));
    case NR_readlinkat: return do_readlink(S, a);
    case NR_getcwd: return do_getcwd(S, a);
    case NR_chdir:
        if ((r = resolve(S, a, 0, -1, WALK_FOLLOW, 0)) < 0) return r;
        return reissue(S, nr, a);
    case NR_execve: return do_execve(S, at(a, AT_FDCWD, a[0], a[1], a[2], 0));
    case NR_execveat: return do_execve(S, a);
    case NR_truncate: return do_truncate(S, a);
    case NR_mkdir: return do_mkdir(S, at(a, AT_FDCWD, a[0], a[1], 0, 0));
    case NR_mkdirat: return do_mkdir(S, a);
    case NR_mknod: return do_mknod(S, at(a, AT_FDCWD, a[0], a[1], a[2], 0));
    case NR_mknodat: return do_mknod(S, a);
    case NR_rmdir: return do_unlink(S, at(a, AT_FDCWD, a[0], AT_REMOVEDIR, 0, 0));
    case NR_unlink: return do_unlink(S, at(a, AT_FDCWD, a[0], 0, 0, 0));
    case NR_unlinkat: return do_unlink(S, a);
    case NR_symlink: return do_symlink(S, at(a, a[0], AT_FDCWD, a[1], 0, 0));
    case NR_symlinkat: return do_symlink(S, a);
    case NR_rename: return do_rename(S, NR_renameat, at(a, AT_FDCWD, a[0], AT_FDCWD, a[1], 0));
    case NR_renameat:
    case NR_renameat2: return do_rename(S, nr, a);
    case NR_link: return do_link(S, at(a, AT_FDCWD, a[0], AT_FDCWD, a[1], 0));
    case NR_linkat: return do_link(S, a);
    case NR_chmod: return do_chmod(S, NR_fchmodat, at(a, AT_FDCWD, a[0], a[1], 0, 0));
    case NR_fchmodat:
    case NR_fchmodat2: return do_chmod(S, nr, a);
    case NR_chown: return do_chown(S, at(a, AT_FDCWD, a[0], a[1], a[2], 0));
    case NR_lchown: return do_chown(S, at(a, AT_FDCWD, a[0], a[1], a[2], AT_SYMLINK_NOFOLLOW));
    case NR_fchownat: return do_chown(S, a);
    case NR_utimes: return do_times(S, NR_futimesat, at(a, AT_FDCWD, a[0], a[1], 0, 0));
    case NR_utime:
    case NR_futimesat:
    case NR_utimensat: return do_times(S, nr, a);
    case NR_setxattrat:
    case NR_removexattrat:
    case NR_getxattrat:
    case NR_listxattrat:
    case NR_file_getattr:
    case NR_file_setattr:
    case NR_setxattr:
    case NR_lsetxattr:
    case NR_removexattr:
    case NR_lremovexattr:
    case NR_getxattr:
    case NR_lgetxattr:
    case NR_listxattr:
    case NR_llistxattr: return do_xattr(S, nr, a);
    case NR_statfs:
        if ((r = resolve(S, a, 0, -1, WALK_FOLLOW, 0)) < 0) return r;
        r = reissue(S, nr, a);
        return r == 0 && S->t.ours ? ro_flag(S, (char *)a[1] + STATFS_FLAGS_OFF) : r;
    case NR_fstatfs:
        r = RE5(NR_fstatfs, a[0], a[1], 0, 0, 0);
        return r == 0 && fd_exclave(S, (int)a[0]) ? ro_flag(S, (char *)a[1] + STATFS_FLAGS_OFF) : r;
    case NR_getdents64:
    case NR_getdents: return do_getdents(S, nr, a);
    case NR_fstat:
        /* the kernel's answer, as for a stat of the descriptor's own file */
        target_descriptor(S, (int)a[0]);
        if ((r = RE5(NR_fstat, a[0], a[1], 0, 0, 0)) == 0) dir_upstream(S, 0, a[1], (int)a[0], 0);
        return r;
    case NR_inotify_add_watch:
    case NR_fanotify_mark: return do_watch(S, nr, a);
    case NR_fchmod:
    case NR_fchown:
    case NR_fsetxattr:
    case NR_fremovexattr:
    case NR_ioctl: return do_fd_change(S, nr, a);
    case NR_rt_sigaction: return do_sigaction(S, a);
    case NR_rt_sigprocmask: return do_sigprocmask(S, a, uc);
    case NR_rt_sigsuspend: return do_sigsuspend(S, a);
    case NR_ppoll: return do_ppoll(S, a);
    case NR_pselect6: return do_pselect6(S, a);
    case NR_epoll_pwait:
    case NR_epoll_pwait2: return do_epoll_pwait(S, nr, a);
    case NR_io_pgetevents: return do_io_pgetevents(S, a);
    case NR_ptrace: return do_ptrace(S, a);
    case NR_seccomp:
    case NR_prctl: return do_seccomp(S, nr, a);
    default: return -ENOSYS; /* 7.4.3: a trapped syscall the handler does not know */
    }
}

/* names for the log: one line per trapped syscall, "<name> <result> <virtual path>" */
static const char *sysname(int nr)
{
    switch (nr) {
    case NR_open:
    case NR_openat:
    case NR_creat:
    case NR_openat2: return "open";
    case NR_bind: return "bind";
    case NR_connect: return "connect";
    case NR_stat:
    case NR_lstat:
    case NR_newfstatat:
    case NR_fstat:
    case NR_statx: return "stat";
    case NR_fchmod:
    case NR_fchown:
    case NR_file_getattr:
    case NR_file_setattr: return "attr";
    case NR_fsetxattr:
    case NR_fremovexattr:
    case NR_setxattrat:
    case NR_getxattrat:
    case NR_listxattrat:
    case NR_removexattrat: return "xattr";
    case NR_ioctl: return "ioctl";
    case NR_inotify_add_watch:
    case NR_fanotify_mark: return "watch";
    case NR_access:
    case NR_faccessat:
    case NR_faccessat2: return "access";
    case NR_readlink:
    case NR_readlinkat: return "readlink";
    case NR_execve:
    case NR_execveat: return "exec";
    case NR_chdir: return "chdir";
    case NR_getcwd: return "getcwd";
    case NR_mkdir:
    case NR_mkdirat: return "mkdir";
    case NR_mknod:
    case NR_mknodat: return "mknod";
    case NR_unlink:
    case NR_unlinkat:
    case NR_rmdir: return "unlink";
    case NR_rename:
    case NR_renameat:
    case NR_renameat2: return "rename";
    case NR_link:
    case NR_linkat: return "link";
    case NR_symlink:
    case NR_symlinkat: return "symlink";
    case NR_chmod:
    case NR_fchmodat:
    case NR_fchmodat2:
    case NR_chown:
    case NR_lchown:
    case NR_fchownat:
    case NR_utime:
    case NR_utimes:
    case NR_futimesat:
    case NR_utimensat:
    case NR_truncate: return "attr";
    case NR_setxattr:
    case NR_lsetxattr:
    case NR_getxattr:
    case NR_lgetxattr:
    case NR_listxattr:
    case NR_llistxattr:
    case NR_removexattr:
    case NR_lremovexattr: return "xattr";
    case NR_statfs:
    case NR_fstatfs: return "statfs";
    case NR_getdents64:
    case NR_getdents: return "listing";
    case NR_rt_sigaction:
    case NR_rt_sigprocmask:
    case NR_rt_sigsuspend:
    case NR_ppoll:
    case NR_pselect6:
    case NR_epoll_pwait:
    case NR_epoll_pwait2:
    case NR_io_pgetevents: return "signal";
    default: return "trap";
    }
}

/* Loads the program's PKRU from the frame the kernel saved. A handler starts with the kernel's own, which denies keys
 * a program may have allowed itself. A syscall the handler issues into the program's memory is checked against the
 * thread's PKRU, so with the program's loaded it answers as the program's own would (7.5.6). Key 0, the launcher's
 * memory, stays open to the handler. The return through the frame restores the program's PKRU as it was. */
static void program_keys(void *uc)
{
#if defined(__x86_64__)
    if (!C.pkru_off) return;
    const char *fp = *(char *const *)((char *)uc + UC_FPREGS_OFF);
    if (!fp || *(const unsigned *)(fp + 464) != FP_XSTATE_MAGIC1) return;
    if (!(*(const unsigned long *)(fp + 472) >> XFEATURE_PKRU & 1)) return;
    /* a component the header does not mark is in its initial state, which for PKRU is every key open */
    unsigned pkru = *(const unsigned long *)(fp + 512) >> XFEATURE_PKRU & 1 ? *(const unsigned *)(fp + C.pkru_off) : 0;
    wrpkru(pkru & ~3U);
#else
    (void)uc;
#endif
}

volatile int program_filters;

/* The program's own filters' answer for a trapped call (7.4.2). The call is re-issued unchanged from the judge slot.
 * The launcher's filter answers that slot MARK_NONE, and a program filter's prologue leaves it to its body. The kernel
 * therefore takes the answer of highest precedence, as it did for the original, and among ERRNO answers the newest
 * filter's, which a program's are.
 * - MARK_NONE where no filter refuses the call.
 * - Otherwise the errno, or 0, of the refusal, returned without translating.
 * A KILL would have killed the original before the handler ran, unless an install by TSYNC came between, which the
 * kernel then applies. A process where no program installed a filter makes no call and pays no cost. */
static long judge(int nr, const long *a)
{
    if (!program_filters) return -MARK_NONE;
    long r = __sc6_judge(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    /* The launcher's filter answers every call from the slot that it traps. A foreign outer filter's TRAP, which no
     * launcher filter answers, would end here, or in the nesting limit should the call trap again. Loud either way. */
    if (r > 0) die_invariant("the judge call ran for syscall", nr);
    return r;
}

/* The handler's entry (7.5.7). It makes the trap's record on the stack before anything else, puts its address in the
 * reserved register, then calls the handler. On its return the answer goes into the trap's frame, unless a program's
 * handler redirected the program. A trampoline that lands between the test and the write sees that by the labels. */
/* the record's magic as the assembler's symbol, from its one definition */
__asm__(".set exclave_trap_magic, " ASM_STR(TRAP_MAGIC));
#if defined(__x86_64__)
__asm__(".text\n"
        ".globl exclave_sigsys_entry, exclave_sigsys_set, exclave_sigsys_tail\n"
        ".globl exclave_sigsys_done, exclave_sigsys_ret\n"
        ".hidden exclave_sigsys_entry, exclave_sigsys_set, exclave_sigsys_tail\n"
        ".hidden exclave_sigsys_done, exclave_sigsys_ret\n"
        ".type exclave_sigsys_entry, @function\n"
        "exclave_sigsys_entry:\n"
        "  sub $40, %rsp\n"
        "  movabs $exclave_trap_magic, %rax\n"
        "  mov %rax, (%rsp)\n"
        "  mov %rdx, 8(%rsp)\n"
        "  movabs $0x8000000000000000, %rax\n"
        "  mov %rax, 16(%rsp)\n"
        "  movq $0, 24(%rsp)\n"
        "  mov %rsp, %r15\n"
        "exclave_sigsys_set:\n"
        "  mov %rsp, %rcx\n"
        "  call exclave_on_sigsys\n"
        "exclave_sigsys_tail:\n"
        "  cmpq $0, 24(%r15)\n"
        "  jne exclave_sigsys_done\n"
        "  mov 16(%r15), %rax\n"
        "  mov 8(%r15), %rdx\n"
        "  mov %rax, 144(%rdx)\n" /* gregs[REG_RAX], 40 + 13 * 8 */
        "exclave_sigsys_done:\n"
        "  add $40, %rsp\n"
        "exclave_sigsys_ret:\n"
        "  ret\n"
        ".size exclave_sigsys_entry, . - exclave_sigsys_entry\n");
_Static_assert(UC_GREGS_OFF + 8 * REG_RESULT == 144, "the stub's offset of the result's register in the frame");
#elif defined(__aarch64__)
__asm__(".text\n"
        ".globl exclave_sigsys_entry, exclave_sigsys_set, exclave_sigsys_tail\n"
        ".globl exclave_sigsys_done, exclave_sigsys_ret\n"
        ".hidden exclave_sigsys_entry, exclave_sigsys_set, exclave_sigsys_tail\n"
        ".hidden exclave_sigsys_done, exclave_sigsys_ret\n"
        ".type exclave_sigsys_entry, %function\n"
        "exclave_sigsys_entry:\n"
        "  sub sp, sp, #48\n"
        "  str x30, [sp, #32]\n"
        "  movz x9, #(exclave_trap_magic & 0xffff)\n"
        "  movk x9, #((exclave_trap_magic >> 16) & 0xffff), lsl #16\n"
        "  movk x9, #((exclave_trap_magic >> 32) & 0xffff), lsl #32\n"
        "  movk x9, #((exclave_trap_magic >> 48) & 0xffff), lsl #48\n"
        "  str x9, [sp]\n"
        "  str x2, [sp, #8]\n"
        "  movz x9, #0x8000, lsl #48\n"
        "  str x9, [sp, #16]\n"
        "  str xzr, [sp, #24]\n"
        "  mov x27, sp\n"
        "exclave_sigsys_set:\n"
        "  mov x3, sp\n"
        "  bl exclave_on_sigsys\n"
        "exclave_sigsys_tail:\n"
        "  ldr x9, [x27, #24]\n"
        "  cbnz x9, exclave_sigsys_done\n"
        "  ldr x9, [x27, #16]\n"
        "  ldr x10, [x27, #8]\n"
        "  str x9, [x10, #184]\n" /* regs[0] */
        "exclave_sigsys_done:\n"
        "  ldr x30, [sp, #32]\n"
        "  add sp, sp, #48\n"
        "exclave_sigsys_ret:\n"
        "  ret\n"
        ".size exclave_sigsys_entry, . - exclave_sigsys_entry\n");
_Static_assert(UC_GREGS_OFF + 8 * REG_RESULT == 184, "the stub's offset of the result's register in the frame");
#endif
/* what the stubs write of the record before the handler runs, and the room they take for it */
_Static_assert((unsigned long)ANSWER_NONE == 0x8000000000000000UL, "the stubs' ANSWER_NONE");
_Static_assert(sizeof(struct trap) == 32, "the stubs' record: four words on the stack");

void exclave_on_sigsys(int sig, void *info, void *uc, struct trap *rec)
{
    (void)sig; /* SIGSYS, since the handler is installed for nothing else */
    long *g = gregs(uc);
    if (*(int *)((char *)info + SI_CODE_OFF) != SYS_SECCOMP) {
        /* a real SIGSYS (kill -SYS). The program's default disposition applies, so re-raise it under SIG_DFL. The
         * frame's result register stays as it was. */
        rec->answer = g[REG_RESULT];
        struct ksigaction dfl = {0, 0, 0, 0};
        sys_rt_sigaction(SIGSYS, &dfl, 0, KSIGSET_SIZE);
        sys_tgkill((pid_t)sys_getpid(), (pid_t)sys_gettid(), SIGSYS);
        return;
    }
    program_keys(uc);
    int nr = *(int *)((char *)info + SI_SYSCALL_OFF);
    unsigned long ip = *(unsigned long *)((char *)info + SI_CALL_ADDR_OFF);
    pid_t pid = (pid_t)sys_getpid(), tid = (pid_t)sys_gettid();
    const void *here = __builtin_frame_address(0);
    unsigned long frame = (unsigned long)here;
    int depth = nest_enter(pid, tid, frame);
    if (depth > 1 && ip >= C.text_lo && ip < C.text_hi)
        die_invariant("the launcher trapped its own syscall, number", nr);
    if (depth > 64) die("signal handlers nested too deep (or left behind by longjmp on another stack)", 0, 0);
    long a[6] = {g[REG_ARG0], g[REG_ARG1], g[REG_ARG2], g[REG_ARG3], g[REG_ARG4], g[REG_ARG5]};
    struct scratch *S = scratch_get(pid, tid, frame);
    if (S) {
        S->resolve = 0;
        S->v[0] = 0;
        S->trap = rec;
    }
    long r = judge(nr, a);
    if (r == -MARK_NONE) r = S ? dispatch(S, nr, a, uc) : -ENOMEM;
    /* the answer goes in the record before anything else, so a program's handler landing from here on finds the call
     * made. The entry stub writes it into the frame (7.5.7). */
    rec->answer = r;
    if (C.logfd >= 0 && S && !(nr == NR_rt_sigaction && !a[1])) log_line(sysname(nr), r, S->v[0] ? S->v : 0);
    if (S) scratch_put(S);
}

void handler_install(void)
{
#if defined(__x86_64__)
    /* OSPKE, cpuid leaf 7's ecx bit 4, says the kernel gives protection keys. PKRU is component 9 of XSAVE. */
    if (cpuid(0, 0).a >= 0xd && cpuid(7, 0).c >> 4 & 1) {
        C.pkru_off = cpuid(0xd, XFEATURE_PKRU).b;
        C.init_pkru = rdpkru(); /* the launcher has set none, so this is the kernel's initial PKRU */
    }
#endif
    /* the restorer is the page's (sys.h), so a program's own filter lets the return from every trap through */
    struct ksigaction sa = {(unsigned long)exclave_sigsys_entry, SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER,
                            SC_RESTORER, 0};
    if (sys_rt_sigaction(SIGSYS, &sa, 0, KSIGSET_SIZE) < 0) die("cannot install the SIGSYS handler", 0, 0);
    unsigned long m = SIGSYS_BIT;
    sys_rt_sigprocmask(SIG_UNBLOCK, &m, 0, KSIGSET_SIZE);
}
