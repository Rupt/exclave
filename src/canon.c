/* canon.c — canonicalisation in virtual space (DESIGN.md 7.4.4).
 *
 * Resolves a path the way the kernel would inside a bind-mounted root, one
 * component at a time. A symlink's target is a virtual path, whoever created
 * it. The visibility rule decides where each candidate lives.
 * Descriptor-addressed paths never reach the walk.
 */
#include "common.h"

static int in_tree(const char *r)
{ return C.rootlen && xstrncmp(r, C.root, (size_t)C.rootlen) == 0 && (r[C.rootlen] == '/' || r[C.rootlen] == 0); }
/* Whether text, the real path a descriptor's or a procfs magic link's target is given by, leads to obj, the object
 * behind the link. The kernel marks an unlinked file's path " (deleted)", but a file can be named so too. Only a name
 * that leads to the object itself is its path. */
__attribute__((noinline)) static int names_object(const char *text, const struct kstat *obj)
{
    struct kstat st;
    return sys_lstat(text, &st) == 0 && st.st_dev == obj->st_dev && st.st_ino == obj->st_ino;
}
/* Whether a magic link below /proc/<pid>/, at real path link with target text of length n, leads to an object with no
 * path. That is a pipe, a socket or an anonymous inode, whose text is not a path at all, or an unlinked file. Both
 * functions stay out of line, so their stat buffers are not part of canon's frame (test/stackcheck.py). */
__attribute__((noinline)) static int pathless(const char *link, const char *text, long n)
{
    if (text[0] != '/') return 1;
    if (n <= 10 || xstrcmp(text + n - 10, " (deleted)") != 0) return 0;
    struct kstat obj;
    return sys_stat(link, &obj) < 0 || !names_object(text, &obj);
}
/* The real path the kernel gives descriptor fd, its /proc/self/fd link's text, into out[PATH_MAX]. Answers its length,
 * or -errno (ENOENT for no such descriptor). */
long fd_real_path(int fd, char *out)
{
    char link[32] = "/proc/self/fd/", n[24];
    ltoa_(fd, n);
    scat(link, n, sizeof link);
    long r = sys_readlink(link, out, PATH_MAX - 1);
    if (r >= 0) out[r] = 0;
    return r;
}

/* the virtual path of a descriptor or of the working directory. *tree, when asked, says whether the kernel's real path
 * lay in the tree. -ENOENT: the descriptor's file has no path, and the caller passes the syscall through. */
static int fd_virtual_in(int fd, char *out, int *tree)
{
    /* no such link: no such descriptor */
    long r = fd_real_path(fd, out);
    if (r < 0) return r == -ENOENT ? -EBADF : (int)r;
    if (r > 10 && xstrcmp(out + r - 10, " (deleted)") == 0) {
        struct kstat obj;
        if (sys_fstat(fd, &obj) < 0 || !names_object(out, &obj)) return -ENOENT;
    }
    if (tree) *tree = in_tree(out);
    return from_real(out);
}
static int cwd_virtual_in(char *out, int *tree)
{
    long r = sys_getcwd(out, PATH_MAX);
    if (r < 0) return (int)r;
    if (tree) *tree = in_tree(out);
    return from_real(out);
}
int fd_virtual(int fd, char *out) { return fd_virtual_in(fd, out, 0); }
int cwd_virtual(char *out) { return cwd_virtual_in(out, 0); }

/* the process whose exe link p is, in any spelling: self, thread-self, <pid>, <pid>/task/<tid>. Answers mypid for the
 * first two, and 0 for a path that is no exe link. The walk has already resolved the self link into a pid, so the
 * numeric forms are the ones that occur there. */
static long exe_link_pid(const char *p, pid_t mypid)
{
    if (xstrncmp(p, "/proc/", 6) != 0) return 0;
    p += 6;
    if (xstrcmp(p, "self/exe") == 0 || xstrcmp(p, "thread-self/exe") == 0) return mypid;
    long pid = 0;
    while (*p >= '0' && *p <= '9') pid = pid * 10 + (*p++ - '0');
    if (!pid) return 0;
    if (xstrcmp(p, "/exe") == 0) return pid;
    if (xstrncmp(p, "/task/", 6) != 0) return 0;
    p += 6;
    while (*p >= '0' && *p <= '9') p++;
    return xstrcmp(p, "/exe") == 0 ? pid : 0;
}
int is_self_exe(const char *p, pid_t mypid) { return exe_link_pid(p, mypid) == mypid; }

/* Whether the caller is its process's only thread. The link count of /proc/self/task is two more than the threads, and
 * stays so while the only one is here. */
int one_thread(void)
{
    struct kstat st;
    return sys_lstat("/proc/self/task", &st) == 0 && st.st_nlink == 3;
}

unsigned long exclave_handled;
/* Only a process of one thread blocks them. With another, the kernel would hand that one a signal sent to the process,
 * and a handler that jumps would land on a stack not its own. SIGKILL is in no mask, so its bit in the answer says that
 * there is a mask to set again. */
unsigned long signals_off(void)
{
    unsigned long set = __atomic_load_n(&exclave_handled, __ATOMIC_SEQ_CST), was = 0;
    if (!set || !one_thread()) return 0;
    sys_rt_sigprocmask(SIG_BLOCK, &set, &was, KSIGSET_SIZE);
    /* One that has none now is let in again. A vfork child shares the word with its parent, so it is never cleared.
     * They are asked once all are blocked, so that no handler installs another meanwhile. */
    unsigned long none = 0;
    for (int sig = 1; sig <= 64; sig++) {
        struct ksigaction k = {0, 0, 0, 0};
        unsigned long bit = 1UL << (sig - 1);
        if (set & bit && sys_rt_sigaction(sig, 0, &k, KSIGSET_SIZE) == 0 && k.handler <= 1) none |= bit;
    }
    none &= ~was;
    if (none) sys_rt_sigprocmask(SIG_UNBLOCK, &none, 0, KSIGSET_SIZE);
    return was | 1UL << (SIGKILL - 1);
}
void signals_on(unsigned long was)
{
    if (was) sys_rt_sigprocmask(SIG_SETMASK, &was, 0, KSIGSET_SIZE);
}

/* EXCLAVE_EXEC of another process, from the kernel's copy of its environment (13 item 46). /proc/<pid>/environ reads
 * it for a process of this user. Answers 1 with the program's virtual path in out (PATH_MAX), or 0 for a process
 * without it or one this process may not read. The file is read through out itself, a variable at a time. A variable
 * longer than the buffer, which EXCLAVE_EXEC never is, is skipped. */
static int exec_of_pid(long pid, char *out)
{
    unsigned long was = signals_off();
    scpy(out, "/proc/", PATH_MAX);
    ltoa_(pid, out + 6);
    scat(out, "/environ", PATH_MAX);
    long fd = sys_open(out, O_RDONLY | O_CLOEXEC, 0);
    size_t have = 0;
    int found = 0, skipping = 0;
    while (fd >= 0) {
        long n = sys_read((int)fd, out + have, PATH_MAX - 1 - have);
        if (n <= 0) break;
        have += (size_t)n;
        size_t start = 0;
        for (size_t i = 0; i < have && !found; i++) {
            if (out[i]) continue;
            if (skipping) skipping = 0;
            else if (i - start > sizeof VAR_EXEC && xmemcmp(out + start, VAR_EXEC "=", sizeof VAR_EXEC) == 0 &&
                     out[start + sizeof VAR_EXEC] == '/') {
                for (size_t k = 0; k <= i - start - sizeof VAR_EXEC; k++) out[k] = out[start + sizeof VAR_EXEC + k];
                found = 1;
            }
            start = i + 1;
        }
        if (found) break;
        if (start == 0 && have == PATH_MAX - 1) {
            skipping = 1; /* a variable longer than the buffer: dropped up to its end */
            have = 0;
            continue;
        }
        for (size_t k = start; k < have; k++) out[k - start] = out[k];
        have -= start;
    }
    if (fd >= 0) sys_close((int)fd);
    signals_on(was);
    return found;
}

/* Whether this process traces another, pid. The TracerPid line of /proc/<pid>/status names the tracing thread, so it
 * does where that is the caller, its process or one of its threads. It does not where this process may not read the
 * file. */
static int traced_by(long pid, const struct scratch *S)
{
    char buf[256];
    scpy(buf, "/proc/", sizeof buf);
    ltoa_(pid, buf + 6);
    scat(buf, "/status", sizeof buf);
    long t = tracer_of(buf);
    if (!t) return 0;
    if (t == S->tid || t == S->pid) return 1;
    scpy(buf, "/proc/self/task/", sizeof buf);
    ltoa_(t, buf + 16);
    return sys_faccessat(AT_FDCWD, buf, 0) == 0; /* F_OK */
}

/* The TracerPid of the status file at path, /proc/<pid>/status, or 0 for none or a file this process may not read. The
 * kernel writes the line eighth, after a name of at most 64 bytes escaped and six short lines, so the file's first 256
 * bytes hold it. */
long tracer_of(const char *path)
{
    char buf[256];
    unsigned long was = signals_off();
    long fd = sys_open(path, O_RDONLY | O_CLOEXEC, 0);
    long have = 0, n;
    while (fd >= 0 && have < (long)sizeof buf && (n = sys_read((int)fd, buf + have, sizeof buf - (size_t)have)) > 0)
        have += n;
    if (fd >= 0) sys_close((int)fd);
    signals_on(was);
    return status_tracer(buf, have);
}

/* Another process's exe link whose text names the launcher. That process runs a program on the loader path, the one
 * its EXCLAVE_EXEC names (7.4.5), which the kernel would name natively (7.6, 13 item 10).
 * - 1: text is replaced by the program's virtual path.
 * - 0: text is left as it is.
 * - -1: the link of a process the caller traces. Its text is the kernel's own, and a wrapper's is answered as the
 *   launcher it is. A debugger learns what it debugs from the link, the launcher and the script it carries (7.6). */
int other_exe(const struct scratch *S, const char *v, char *text)
{
    long pid = exe_link_pid(v, S->pid);
    if (!pid || pid == S->pid) return 0;
    if (traced_by(pid, S)) {
        /* a wrapper is the launcher under the program's name. Answer the launcher's own path, since an open of the
         * wrapper's reaches its original (7.4.4). */
        if (starts_dir(text, C.root)) scpy(text, C.launcher, PATH_MAX);
        return -1;
    }
    return xstrcmp(text, C.launcher) == 0 && exec_of_pid(pid, text);
}

/* ---------- the one-step host check (DESIGN.md 16.6 item 4) ----------
 * A walk through host directories lstats each for two reasons. It must follow a host symlink in virtual space (a link
 * into /usr reaches the exclave's), and it must see the tree's root by another name.
 *
 * Where the remaining directories are all plain host by the rule, one openat2 with RESOLVE_NO_SYMLINKS answers the
 * first question for all of them. It succeeds only if each is a directory reached without a link. The second needs no
 * question where the tree's filesystem is mounted once and its device is the tree's own. Within one mount a directory
 * has one path, and the rule has already refused the tree's own name.
 *
 * Anything else is the walk's: a link, a missing directory, a refusal, a second mount, a kernel without openat2. */
/* whether the tree's filesystem is mounted once with its device: 0 not yet known, 1 yes, -1 no or unknowable */
static int tree_once;
static int no_openat2;                                       /* the kernel predates openat2 (5.6) */

/* the length of the decoded mount point at f as a '/'-boundary prefix of the tree's real path, or -1. mountinfo
 * escapes a space, a tab, a newline and a backslash as \ooo. */
static long mount_prefix(const char *f, const char *fe)
{
    long k = 0;
    while (f < fe) {
        char c = *f++;
        if (c == '\\' && fe - f >= 3) {
            c = (char)(((f[0] - '0') << 6) | ((f[1] - '0') << 3) | (f[2] - '0'));
            f += 3;
        }
        if (C.root[k] != c) return -1;
        k++;
    }
    if (k == 1 && C.root[0] == '/') return 1;                 /* the root mount */
    return C.root[k] == '/' || C.root[k] == 0 ? k : -1;
}
/* One pass over /proc/self/mountinfo in buf (PATH_MAX).
 * - Pass 0 finds the mount holding the tree: the longest mount point that is a prefix of its path, the last of equals,
 *   since a later mount covers an earlier.
 * - Pass 1 counts the mounts of that device.
 * Answers 1 when answered, and 0 when no descriptor was free, to be asked again. Answers -1 when it cannot be answered
 * here: no /proc, an unreadable file, a line longer than the buffer, or no mount holding the tree, as in a chroot. */
static long mounts(char *buf, int pass, unsigned long *dev, long *count)
{
    long fd = sys_open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC, 0);
    if (fd == -EMFILE || fd == -ENFILE) return 0;
    if (fd < 0) return -1;
    long have = 0, best = -1, ok = 1;
    for (;;) {
        long n = sys_read((int)fd, buf + have, PATH_MAX - 1 - (size_t)have);
        if (n < 0) {
            ok = 0;
            break;
        }
        have += n;
        buf[have] = 0;
        char *l = buf, *nl;
        while ((nl = xstrchr(l, '\n'))) {
            /* id parent major:minor root mountpoint ... */
            char *f[5];
            int nf = 0;
            char *q = l;
            while (nf < 5 && q < nl) {
                while (q < nl && *q == ' ') q++;
                f[nf++] = q;
                while (q < nl && *q != ' ') q++;
            }
            if (nf == 5) {
                unsigned long ma = 0, mi = 0;
                char *d = f[2];
                while (*d >= '0' && *d <= '9') ma = ma * 10 + (unsigned long)(*d++ - '0');
                if (*d == ':') d++;
                while (*d >= '0' && *d <= '9') mi = mi * 10 + (unsigned long)(*d++ - '0');
                unsigned long md = ma << 32 | mi;
                if (pass == 0) {
                    char *e = f[4];
                    while (e < nl && *e != ' ') e++;
                    long k = mount_prefix(f[4], e);
                    if (k >= best && k > 0) {
                        best = k;
                        *dev = md;
                    }
                } else if (md == *dev) (*count)++;
            }
            l = nl + 1;
        }
        have -= l - buf;
        memmove(buf, l, (size_t)have + 1);
        if (n == 0) break;
        /* a line longer than the buffer */
        if (have >= PATH_MAX - 1) {
            ok = 0;
            break;
        }
    }
    sys_close((int)fd);
    return ok && (pass == 1 || best > 0) ? 1 : -1;
}
static int tree_mounted_once(char *buf)
{
    unsigned long dev = 0;
    long count = 0;
    /* no descriptor: asked again at the next walk. Anything else decides. */
    unsigned long was = signals_off();
    long r = mounts(buf, 0, &dev, &count);
    if (r > 0) r = mounts(buf, 1, &dev, &count);
    signals_on(was);
    if (r <= 0) return (int)r;
    unsigned long sd = C.root_dev;                            /* the stat encoding: glibc's major and minor */
    unsigned long ma = ((sd >> 8) & 0xfff) | ((sd >> 32) & ~0xfffUL), mi = (sd & 0xff) | ((sd >> 12) & ~0xffUL);
    /* a btrfs subvolume's device is not its mount's, so it is the walk's */
    return count == 1 && dev == (ma << 32 | mi) ? 1 : -1;
}
/* The answer to p, whose directories hold no link: EISDIR where each is a directory, the last one too, and otherwise an
 * error, ELOOP at a link. It asks to open a directory for writing, which the kernel refuses once it has walked there
 * (fs/namei.c, may_open), and anything else as a directory, which it refuses before (ENOTDIR). So no descriptor is ever
 * made, and a program's handler that lands here and jumps away leaves none open (7.5.7). */
static long probe_dirs(const char *p)
{
    unsigned long how[3] = {(unsigned long)(O_WRONLY | O_DIRECTORY | O_CLOEXEC), 0, RESOLVE_NO_SYMLINKS};
    long r = SC4(NR_openat2, AT_FDCWD, p, how, sizeof how);
    if (r == -ENOSYS) no_openat2 = 1; /* a kernel before 5.6 */
    if (r >= 0) die_invariant("the kernel opened a directory for writing", r);
    return r;
}
/* Whether the kernel takes an openat2, asked once. A filter above may refuse the call. */
int has_openat2(void)
{
    static int known; /* 1 yes, -1 no */
    if (!known) known = !no_openat2 && probe_dirs("/") == -EISDIR ? 1 : -1;
    return known > 0;
}
/* Whether the path p, longer than from bytes, passes the tree's root under another spelling, as x.exclave/TREE does on
 * a filesystem that folds case. On one mount and without a link only the directory as deep as the root can be it. One
 * that cannot be asked is the walk's. */
static int passes_root(char *p, unsigned from)
{
    char *q = p;
    for (const char *r = C.root; *r; r++)
        if (*r == '/') {
            if (!*q) return 0;
            q++;
            while (*q && *q != '/') q++;
        }
    if (q - p < (long)from) return 0; /* walked already */
    struct kstat st;
    char was = *q;
    *q = 0;
    long e = sys_lstat(p, &st);
    *q = was;
    return e < 0 || (st.st_dev == C.root_dev && st.st_ino == C.root_ino);
}
/* At the plain host directory cur, not the last component, with the rest of the path at *rpp, tries to stand in for
 * the walk through every directory before the final component.
 * - 1: it did. cur is then the last of them and *rpp the final component.
 * - 0: the chain does not qualify.
 * - -1: the openat2 was made and could not vouch for it. The walk remembers this until it restarts at a link, so a
 *   failing chain is not tried again at every component. */
static int host_chain(struct scratch *S, char *cur, char **rpp)
{
    if (no_openat2 || tree_once < 0) return 0;
    /* magic links and the process's own exe are the walk's */
    if (xstrncmp(cur, "/proc", 5) == 0 && (cur[5] == '/' || !cur[5])) return 0;
    char *p = S->real, *q = *rpp;
    size_t n = xstrlen(cur);
    int dirs = 1;
    xmemcpy(p, cur, n);
    for (;;) {
        while (*q == '/') q++;
        char *e = q;
        while (*e && *e != '/') e++;
        char *after = e;
        while (*after == '/') after++;
        if (!*after) break;                                    /* q is the final component */
        size_t cl = (size_t)(e - q);
        if (cl > NAME_MAX || n + 1 + cl + 1 >= PATH_MAX) return 0;   /* the walk's ENAMETOOLONG */
        /* "." and ".." are the walk's, by the rule */
        if (q[0] == '.' && (cl == 1 || (cl == 2 && q[1] == '.'))) return 0;
        p[n++] = '/';
        xmemcpy(p + n, q, cl);
        n += cl;
        dirs++;
        q = after;
    }
    p[n] = 0;
    if (dirs < 3) return 0;                                   /* fewer lstats are not worth the openat2 */
    const unsigned from = (unsigned)xstrlen(cur);
    if (!vis_plain_host_chain(p, from)) return 0;
    if (!tree_once) tree_once = tree_mounted_once(S->tmp);
    if (tree_once <= 0) return 0;
    long r = probe_dirs(p);
    if (r != -EISDIR) return no_openat2 ? 0 : -1;
    if (passes_root(p, from)) return -1;
    scpy(cur, p, PATH_MAX);
    *rpp = q;
    return 1;
}

/* Whether a relative walk may start resolved at its starting directory, as the kernel names it
 * (DESIGN.md 16.6 item 5). The kernel starts a relative lookup at the directory itself and never walks its ancestors
 * again. getcwd and /proc/self/fd/N name it without a link. It may not where the name could mislead:
 * - a tree directory known by a host name;
 * - a host name the rule does not plainly give the host;
 * - procfs;
 * - a host directory on a filesystem that could hold the tree's root under another name (the one-step check's
 *   condition). */
static int start_resolved(struct scratch *S, const char *v, int owned, int tree)
{
    if (xstrncmp(v, "/proc", 5) == 0 && (v[5] == '/' || !v[5])) return 0;
    if (owned || tree) return owned && tree;
    if (!vis_plain_host_chain(v, 2)) return 0;
    if (!tree_once) tree_once = tree_mounted_once(S->tmp);
    return tree_once > 0;
}

/* path relative to dfd spelt through the descriptor's magic link, /proc/self/fd/N/path or /proc/self/cwd/path. It is a
 * host path the kernel resolves itself from the directory, whatever its name is by then (7.4.3). */
int through_magic(struct scratch *S, const char *path, int dfd, char *out)
{
    char *n = S->comp;
    S->unseen = 1;
    if (dfd != AT_FDCWD) ltoa_(dfd, n);
    scpy(out, dfd == AT_FDCWD ? "/proc/self/cwd" : "/proc/self/fd/", PATH_MAX);
    if (dfd != AT_FDCWD) scat(out, n, PATH_MAX);
    if (xstrlen(out) + 1 + xstrlen(path) >= PATH_MAX) return -ENAMETOOLONG;
    scat(out, "/", PATH_MAX);
    scat(out, path, PATH_MAX);
    return 0;
}

/* what a walk leaves in S beside its path, as no walk leaves it */
void walk_forget(struct scratch *S)
{
    S->touched_exclave = 0; /* a walk that stays in the host's domain is the kernel's own to make (7.4.3) */
    S->follow_end = 0;
    S->missing = 0;
    S->hops = 0;
    S->unseen = 0;
}
/* a walk's state from one component to the next (canon) */
struct walk {
    char *rp;           /* the rest of the path, in S->rest */
    const char *base;   /* a scoped walk's root, S->v2; "" otherwise */
    unsigned rf;        /* openat2's resolve flags (7.4.3) */
    int magic_err;      /* the answer at a magic link the flags refuse (nd_jump_link), or 0 */
    int dom;            /* RESOLVE_NO_XDEV: the domain the walk is in, the exclave's (1) or the host's (0) */
    int hops;           /* links followed, at most MAXSYMLINKS */
    int chain_failed;   /* a one-step host check that could not vouch, not tried again until a link */
    /* the length of the starting directory a relative walk walks again from the root. Its own components cross no
     * mount for RESOLVE_NO_XDEV, since the kernel starts in that directory. */
    size_t start_len;
    /* The directories S->cur passes through are known to be searchable up to this length, since a name was looked up in
     * each. A . or a .. beyond it asks (dot_search). */
    size_t searched;
    const char *led; /* in S->rest, the end of the dots a relative path begins with, whose search is known; or 0 */
};

/* The length of the dots a relative path begins with, without the slashes after the last. *ups is how many are .., and
 * *more whether any follows the first of those. */
static size_t leading_dots(const char *path, int *ups, int *more)
{
    size_t n = 0;
    *ups = *more = 0;
    for (const char *p = path; *p == '.';) {
        size_t k = p[1] == '.' ? 2 : 1;
        if (p[k] && p[k] != '/') break;
        if (*ups) *more = 1;
        *ups += k == 2;
        n = (size_t)(p - path) + k;
        for (p += k; *p == '/';) p++;
    }
    return n;
}

/* The search permission a relative path's leading . and .. want, asked of the kernel from the directory itself. Its
 * ancestors' names would want theirs too, which the kernel does not. The starting directory's own is known (resolve),
 * so a single .. asks nothing. Answers 0 with w->led set, or EACCES. */
static int dots_led(struct scratch *S, struct walk *w, const char *path, int dfd)
{
    int ups, ask;
    size_t n = leading_dots(path, &ups, &ask);
    w->led = S->rest + n;
    if (!ask) return 0;
    struct kstat st;
    xmemcpy(S->comp, path, n);
    S->comp[n] = 0;
    return sys_fstatat(dfd, S->comp, &st, AT_SYMLINK_NOFOLLOW) == -EACCES ? -EACCES : 0;
}

/* A relative path from a deleted directory, which has no name. The directory is empty, so the dots the path begins with
 * are all that leads out of it. The directory they reach is named by the deleted one's old name with as many components
 * taken off, where the kernel says that the name leads there. The walk goes on from it by the rule, like any other
 * (7.4.3). Answers:
 * - 1 with that name in S->rest and *path what follows the dots;
 * - 0 for dots alone that reach a directory without a name, the deleted one or one above it deleted too. The kernel
 *   answers for it, through the magic link;
 * - -errno: the kernel's own at the dots, EXDEV where RESOLVE_NO_XDEV refuses a .. (walk_dotdot), EACCES where the
 *   caller may not search the way to the name (13 item 14), or ENOENT for a name in a directory without one. */
__attribute__((noinline)) static int climb_deleted(struct scratch *S, const struct walk *w, const char **path, int dfd)
{
    int ups, more;
    char *name = S->rest;
    size_t n = leading_dots(*path, &ups, &more);
    const char *after = *path + n;
    while (*after == '/') after++;
    if (ups) {
        struct kstat st, named;
        xmemcpy(S->tmp, *path, n);
        S->tmp[n] = 0;
        long r = through_magic(S, S->tmp, dfd, S->cur);
        if (r < 0 || (r = sys_stat(S->cur, &st)) < 0) return (int)r;
        r = dfd == AT_FDCWD ? sys_readlink("/proc/self/cwd", name, PATH_MAX - 1) : fd_real_path(dfd, name);
        if (r < 0) return (int)r;
        name[r] = 0;
        const int dom = in_tree(name) || is_exclave_path(name);
        for (; ups; ups--) {
            char *s = xstrrchr(name, '/');
            if (s) *s = 0;
            int d = !name[0] || in_tree(name) || is_exclave_path(name);
            if (d) S->touched_exclave = 1;
            if ((w->rf & RESOLVE_NO_XDEV) && d != dom) return -EXDEV;
        }
        if (!name[0]) scpy(name, "/", PATH_MAX);
        r = name[0] == '/' ? sys_lstat(name, &named) : -ENOENT;
        if (r == -EACCES) return -EACCES;
        if (r == 0 && named.st_dev == st.st_dev && named.st_ino == st.st_ino) {
            *path = after;
            return 1;
        }
    }
    return *after ? -ENOENT : 0;
}

/* where the walk starts. Answers 0 with S->cur the directory and S->rest the path from there, 1 when out already holds
 * the answer, a path spelt through a magic link, or -errno. */
static int walk_start(struct scratch *S, struct walk *w, const char *path, int dfd, char *out)
{
    char *rest = S->rest, *cur = S->cur;
    if (path[0] == '/') {
        if (w->rf & RESOLVE_BENEATH) return -EXDEV; /* nd_jump_root: an absolute path leaves the scope */
        S->touched_exclave = !w->base[0] || is_exclave_path(w->base); /* the root is the tree's, or the scope */
        scpy(rest, path, sizeof S->rest);
        scpy(cur, w->base, PATH_MAX);
        if (w->base[0]) w->dom = is_exclave_path(w->base);
        /* A path spelt through the tree's real root, as a program that finds its files from its argv[0] spells them.
         * The walk would lstat every directory above the tree and then see the tree's root by name. The launcher
         * resolved that name from /proc/self/exe, so the path starts at the root (DESIGN.md 16.6 item 7). */
        if (!w->rf && C.rootlen && xstrncmp(path, C.root, (size_t)C.rootlen) == 0 &&
            (path[C.rootlen] == '/' || !path[C.rootlen])) {
            /* the walk's own answer for the directories above the tree, which the kernel searches. EACCES where one is
             * not searchable, ENOENT where the exclave was moved while it runs. One question for six lstats. */
            long e = sys_faccessat(AT_FDCWD, C.dir, X_OK);
            if (e < 0) return (int)e;
            scpy(rest, path + C.rootlen, sizeof S->rest);
        }
        return 0;
    }
    int tree = 0, r = (dfd == AT_FDCWD) ? cwd_virtual_in(rest, &tree) : fd_virtual_in(dfd, rest, &tree);
    /* A directory deleted under the program, which the kernel still walks from and the handler cannot name. The walk
     * starts where the path climbs out of it, or the path never does and is spelt through the magic link. */
    if (r == -ENOENT) {
        if ((r = climb_deleted(S, w, &path, dfd)) == 0) {
            r = through_magic(S, path, dfd, out);
            return r < 0 ? r : 1;
        }
        if (r > 0) {
            tree = in_tree(rest);
            r = from_real(rest);
        }
    }
    if (r < 0) return r;
    int owned = is_exclave_path(rest);
    if (w->rf & RESOLVE_NO_XDEV) w->dom = owned;
    if (owned) S->touched_exclave = 1; /* the directory the walk starts from */
    if (!w->rf && rest[1] && start_resolved(S, rest, owned, tree)) {
        /* the walk starts in the directory, resolved */
        scpy(cur, rest, PATH_MAX);
        scpy(rest, path, sizeof S->rest);
        w->searched = xstrlen(cur); /* the starting directory, by resolve's check */
        if (!owned && (r = dots_led(S, w, path, dfd)) < 0) return r;
    } else {
        /* a directory and a path, each under PATH_MAX, fit rest together */
        w->start_len = xstrlen(rest);
        scat(rest, "/", sizeof S->rest);
        scat(rest, path, sizeof S->rest);
        cur[0] = 0;
    }
    return 0;
}

/* A walk that openat2's flags scope, or that refuses links or mounts, follows the links at and below an identity
 * directory itself, as the kernel would on a bind mount of the host's directory (8.4). BENEATH counts whatever its
 * scope, since nd_jump_root and follow_dotdot refuse at the root too. IN_ROOT counts at a scope below the root. */
static int scoped_walk(const struct walk *w)
{
    return (w->rf & (RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_BENEATH)) ||
           ((w->rf & RESOLVE_IN_ROOT) && w->base[0]);
}

/* The kernel's name for what path, relative to dfd, reaches by an open with flags and openat2's resolve flags. It goes
 * into out, with fd_real_path's answer in *n, or -1. Answers what the open answered. Its descriptor is closed. */
static long name_reached(int dfd, const char *path, int flags, unsigned resolve, char *out, long *n)
{
    unsigned long how[3] = {(unsigned long)(O_PATH | O_CLOEXEC | flags), 0, resolve & ~(unsigned)RESOLVE_CACHED};
    unsigned long was = signals_off();
    long fd = how[2] ? SC4(NR_openat2, dfd, path, how, sizeof how) : sys_openat(dfd, path, (int)how[0], 0);
    *n = fd >= 0 ? fd_real_path((int)fd, out) : -1;
    if (fd >= 0) sys_close((int)fd);
    signals_on(was);
    return fd;
}

/* whether e is an answer the call on the path gets too, rather than a failure of the open that asked. It is a lookup's
 * own, or openat2's from a kernel without it. */
static int call_fails_too(long e)
{ return e == -ENOENT || e == -ENOTDIR || e == -EACCES || e == -ELOOP || e == -EXDEV || e == -ENOSYS; }

/* Whether the kernel may end in the tree on path relative to dfd, a path the walk could not follow, with openat2's
 * resolve flags where there are any. The handler could not name a directory on the way. The kernel need not, so it is
 * asked for its own names (7.4.3). follow is canon's rule for the last component. Answers 1:
 * - where what the path leads to, or the path's directory, lies in the tree;
 * - where the call follows the last name, a link that leads nowhere, since a create makes a file there;
 * - where the kernel does not say, for want of a descriptor or for a rename that raced it.
 * Otherwise 0. */
int kernel_enters_tree(struct scratch *S, const char *path, int dfd, int follow)
{
    char *dir = S->cur, *name = S->tmp;
    const int follows = follow & WALK_FOLLOW;
    long n, fd;
    size_t l = xstrlen(path);
    while (l > 0 && path[l - 1] == '/') l--;
    while (l > 0 && path[l - 1] != '/') l--;
    /* the directory first, since most such paths lack it. A path of one name is in dfd's own, which is the host's. */
    if (l) {
        xmemcpy(dir, path, l);
        dir[l] = 0;
        fd = name_reached(dfd, dir, O_DIRECTORY, S->resolve, name, &n);
        if (call_fails_too(fd)) return 0;
        if (fd < 0 || n < 0 || in_tree(name)) return 1;
    }
    fd = name_reached(dfd, path, follows ? 0 : O_NOFOLLOW, S->resolve, name, &n);
    if (!call_fails_too(fd)) return fd < 0 || n < 0 || in_tree(name);
    return follows && name_reached(dfd, path, O_NOFOLLOW, S->resolve, name, &n) >= 0;
}

/* The search permission on the directory S->cur, which the kernel wants before a . or a .. there as before any name
 * (link_path_walk, may_lookup): 0, or EACCES. The kernel is asked by looking . up in it. The exclave's answer is
 * remembered under that name, which no component of a walk has. */
static int dot_search(struct scratch *S, struct walk *w)
{
    size_t l = xstrlen(S->cur);
    if ((w->led && w->rp <= w->led) || l <= w->searched || l + sizeof "/." > PATH_MAX) return 0;
    w->searched = l;
    int ours = is_exclave_path(S->cur);
    if (ours) {
        scpy(S->comp, S->cur, PATH_MAX);
        scat(S->comp, "/.", PATH_MAX);
        if (cache_get(S->comp, S->tmp)) return 0;
    }
    to_real_exec(S->cur, S->real);
    if (xstrlen(S->real) + sizeof "/." > PATH_MAX) return 0;
    scat(S->real, "/.", PATH_MAX);
    struct kstat st;
    long r = ours ? cache_classify(S->comp, S->real, S->tmp) : sys_lstat(S->real, &st);
    return r == -EACCES ? -EACCES : 0;
}

/* a ".." component: answers 0 with S->cur its parent, or EXDEV where the resolve flags refuse the step */
static int walk_dotdot(struct scratch *S, struct walk *w)
{
    char *cur = S->cur;
    /* At an identity directory whose host name is a link, which the walk passed by name, the kernel climbs from the
     * directory the link reaches. The walk does too, by the kernel's name for it (8.4). The link's own answers as the
     * kernel walks through it, ENOENT, ENOTDIR, ELOOP and EACCES, are the walk's. An error of the open's or the
     * read-back's own is no lookup's, and the walk climbs from the directory the kernel named at startup. */
    if (!scoped_walk(w) && vis_identity_dir_kind(cur) == 2) {
        long n, fd = name_reached(AT_FDCWD, cur, O_DIRECTORY, 0, S->tmp, &n);
        if (fd == -ENOENT || fd == -ENOTDIR || fd == -ELOOP || fd == -EACCES) return (int)fd;
        if (n <= 0 || S->tmp[0] != '/') {
            const char *at = vis_identity_link_reached(cur);
            if (!at) return -ENOENT; /* recorded for every such directory, by construction */
            scpy(S->tmp, at, PATH_MAX);
        }
        if (++w->hops > MAXSYMLINKS) return -ELOOP;
        /* the tree's directory, reached by its real name, is its virtual path */
        if (from_real(S->tmp) < 0) return -ENAMETOOLONG;
        scpy(cur, S->tmp[1] ? S->tmp : "", PATH_MAX);
        w->searched = 0;
        S->touched_exclave = 1;
    }
    /* at the scope's root, ".." stays there under IN_ROOT and is EXDEV under BENEATH */
    if (w->base[0] ? xstrcmp(cur, w->base) == 0 : cur[0] == 0) {
        if (w->rf & RESOLVE_BENEATH) return -EXDEV;
        if (w->rf & RESOLVE_IN_ROOT) return 0;
    }
    char *s = xstrrchr(cur, '/');
    if (s) *s = 0;
    else cur[0] = 0;
    w->start_len = 0; /* past the starting directory, which the kernel names without a .. */
    /* the tree's root or an exclave directory, reached from below, from an identity directory say (8.4). The walk is
     * the handler's, not the kernel's own. */
    int d = cur[0] ? is_exclave_path(cur) : 1;
    if (d) S->touched_exclave = 1;
    if (w->rf & RESOLVE_NO_XDEV) { /* follow_dotdot: leaving a mount upward is a crossing */
        if (d != w->dom) return -EXDEV;
        w->dom = d;
    }
    return 0;
}

/* puts text and a slash before the rest of the path, which the walk goes on with. Answers 0, or ENAMETOOLONG. */
static int walk_splice(struct scratch *S, struct walk *w, const char *text)
{
    char *rest = S->rest;
    size_t tl = xstrlen(text), rl = xstrlen(w->rp);
    if (tl + 1 + rl + 1 >= sizeof S->rest) return -ENAMETOOLONG;
    memmove(rest + tl + 1, w->rp, rl + 1);
    xmemcpy(rest, text, tl);
    rest[tl] = '/';
    w->rp = rest;
    return 0;
}

/* The walk goes on from S->cur as it stands. Either the one-step host check stood in for the directories before the
 * final component, or the component was the tree's root by another name and the walk is at /. */
enum { CK_ONWARD = CK_SPECIAL + 1 };

/* A host component, its real path in S->real, by its lstat. Answers one of:
 * - its kind, with its error in *err for CK_NONE and the link's text in S->tmp for CK_LINK;
 * - CK_ONWARD, at /, for the tree's root reached by another name;
 * - -errno. */
static int host_component(struct scratch *S, struct walk *w, int last, int *err)
{
    char *cur = S->cur, *real = S->real, *tmp = S->tmp;
    struct kstat st;
    long r = -ENOENT, n = 0;
    /* A link that is read to be none (EINVAL) has been replaced since the lstat, and is looked at again. */
    for (int looks = 0; looks < MAXSYMLINKS; looks++) {
        r = sys_lstat(real, &st);
        if (r < 0 || (st.st_mode & S_IFMT) != S_IFLNK) break;
        if ((n = sys_readlink(real, tmp, PATH_MAX - 1)) != -EINVAL) break;
    }
    if (r < 0) {
        *err = (int)r;
        if (last) S->missing = (int)r;
        return CK_NONE;
    }
    /* any spelling of the tree's root directory, through a bind mount or another link, is / */
    if ((st.st_mode & S_IFMT) == S_IFDIR && C.root_ino && st.st_dev == C.root_dev && st.st_ino == C.root_ino) {
        cur[0] = 0;
        S->touched_exclave = 1;
        return CK_ONWARD;
    }
    if ((st.st_mode & S_IFMT) == S_IFDIR) return CK_DIR;
    if ((st.st_mode & S_IFMT) != S_IFLNK) return (st.st_mode & S_IFMT) == S_IFREG ? CK_FILE : CK_SPECIAL;
    /* a link the walk must follow and cannot read answers its own error, EACCES for another process's magic link
     * (get_link). The last component is followed here too. */
    if (n < 0) return (int)n;
    tmp[n] = 0;
    /* a link below /proc/<pid>/ is a magic link. One at /proc/ is not. */
    int magic = xstrncmp(cur, "/proc/", 6) == 0 && xstrchr(cur + 6, '/');
    if (magic && w->magic_err) return w->magic_err;
    if (magic && pathless(real, tmp, n)) {
        /* reachable only through the link itself, so the walk ends here and the re-issue follows it */
        if (!last) return -ENOTDIR;
        S->follow_end = 1;
        return CK_FILE;
    }
    /* procfs links report real paths */
    if (xstrncmp(cur, "/proc/", 6) == 0 && from_real(tmp) < 0) return -ENAMETOOLONG;
    return CK_LINK;
}

/* A name at or below an identity directory, its host name in S->real, in a walk the kernel's links may be handed to
 * (8.4). Answers its kind by its lstat, with its error in *err for CK_NONE, CK_ONWARD where the walk goes on from
 * S->cur as it stands, or -errno.
 * - A link that is the last component is the kernel's to follow on the host, at the call.
 * - A link with components after it is opened on the host. Where the rule gives the kernel's name for the directory it
 *   reaches to the host, or that directory is the tree's, the walk goes on from it by that name. Otherwise the walk
 *   passes the link by name, and the kernel follows it at each call. */
static int identity_component(struct scratch *S, struct walk *w, int last, int *err)
{
    char *cur = S->cur, *real = S->real, *tmp = S->tmp;
    struct kstat st;
    long r = sys_lstat(real, &st);
    if (r < 0) {
        *err = (int)r;
        return CK_NONE;
    }
    if ((st.st_mode & S_IFMT) == S_IFDIR) return CK_DIR;
    if ((st.st_mode & S_IFMT) != S_IFLNK) return (st.st_mode & S_IFMT) == S_IFREG ? CK_FILE : CK_SPECIAL;
    if (last) {
        S->follow_end = 2;
        return CK_FILE;
    }
    long n, fd = name_reached(AT_FDCWD, real, O_DIRECTORY, 0, tmp, &n);
    /* the link's own answer as the kernel walks through it. An error of the open's own, EMFILE say, is no lookup's,
     * so the link is passed by its name and the re-issue answers. */
    if (fd == -ENOENT || fd == -ENOTDIR || fd == -ELOOP || fd == -EACCES) return (int)fd;
    if (fd < 0) return CK_DIR;
    if (++w->hops > MAXSYMLINKS) return -ELOOP;
    const char *hreal;
    if (n > 0 && tmp[0] == '/' && (starts_dir(tmp, C.root) || vis_is_host(tmp, &hreal))) {
        /* the tree's directory, reached by its real name, is its virtual path */
        if (from_real(tmp) < 0) return -ENAMETOOLONG;
        scpy(cur, tmp[1] ? tmp : "", PATH_MAX);
        w->chain_failed = 0;
        w->searched = 0;
        return CK_ONWARD;
    }
    return CK_DIR;
}
/* cache_classify for an exclave path without a trailing slash. The walk has passed the directory above v. A tree that
 * holds a file or a looping link there, on the way to an identity file (8.4), therefore lacks v like any other name:
 * ENOENT. */
static int exclave_kind(const char *v, const char *real, char *tmp)
{
    int k = cache_classify(v, real, tmp);
    if ((k != -ENOTDIR && k != -ELOOP) || !starts_dir(real, C.root)) return k;
    cache_put(v, CK_NONE, 0);
    return CK_NONE;
}

/* the component at the end of S->cur, by the rule and then by the cache or an lstat. Answers its kind as
 * host_component does, CK_ONWARD where the walk goes on from S->cur as it stands, or -errno. */
static int walk_classify(struct scratch *S, struct walk *w, int last, int *err)
{
    char *cur = S->cur, *real = S->real, *tmp = S->tmp;
    int idf, leads, idd, chain = 0;
    const char *hreal;
    /* the rule asked once for the candidate (DESIGN.md 16.6 item 3) */
    int host = vis_walk_facts(cur, &idf, &leads, &idd, &hreal);
    leads = leads && !last;
    if (idf || leads || idd || !host) S->touched_exclave = 1; /* anything but a plain host component */
    /* 8.4: an identity file is followed on the host, by its host name, at each call. Its host symlinks are not ours to
     * follow. */
    if (idf) {
        /* it is a symlink where the walk sees it */
        if ((w->rf & RESOLVE_NO_SYMLINKS) && vis_readlink_identity(cur, tmp) == 1) return -ELOOP;
        /* as the last component, the re-issue on the host name follows the host's link */
        if (last) S->follow_end = 2;
        return CK_FILE;
    }
    /* 8.4: an identity directory and the names below it. In a scoped walk (scoped_walk) a host link at the directory's
     * name is read and followed like any, not passed as a directory. */
    int scoped = scoped_walk(w);
    if (leads && !(idd == 2 && scoped)) {
        S->unseen = 1;
        return CK_DIR; /* on the way to an identity file or directory */
    }
    if (idd && !scoped) {
        S->unseen = 1;
        /* otherwise the directory is passed by name, and the kernel follows a host link there at each call. A ".."
         * after it climbs from where the link leads (walk_dotdot). */
        if (idd != 3 && !last) return CK_DIR;
        scpy(real, hreal, PATH_MAX);
        return identity_component(S, w, last, err);
    }
    if (!host) {
        /* 7.4.4: the exclave's components are remembered for the process's life. The real path is made only for a
         * component not yet remembered. */
        int kind = cache_get(cur, tmp);
        if (kind) return kind;
        /* to_real_exec's answer for an exclave path. cur is never "/" here. A name mapped outside the tree has no place
         * there and lies under the launcher, a file (vis.c tree_real_of). Its ENOTDIR is what a chroot answers for a
         * name under a file. */
        vis_exclave_real(cur, real);
        kind = exclave_kind(cur, real, tmp);
        if (kind > 0) return kind;
        *err = kind;
        return CK_NONE;
    }
    /* the one-step host check, standing in for the directories before the final component */
    if (!last && !w->rf && !w->chain_failed && (chain = host_chain(S, cur, &w->rp)) > 0) {
        w->searched = (size_t)(xstrrchr(cur, '/') - cur); /* the openat2 went through all but the last */
        return CK_ONWARD;
    }
    if (chain < 0) w->chain_failed = 1; /* the walk's, from here to the next link */
    scpy(real, hreal, PATH_MAX); /* to_real_exec's answer for a host path */
    return host_component(S, w, last, err);
}

int canon(struct scratch *S, const char *path, int dfd, int follow_last, char *out)
{
    char *cur = S->cur, *tmp = S->tmp;
    size_t pl = xstrlen(path);
    int trailing = pl > 1 && path[pl - 1] == '/';
    /* openat2's resolve flags (7.4.3):
     * - A scoped walk (RESOLVE_IN_ROOT, RESOLVE_BENEATH) cannot leave S->v2, the descriptor's directory.
     * - A magic link is ELOOP under NO_MAGICLINKS and NO_SYMLINKS, and then EXDEV under the scoped flags
     *   (nd_jump_link).
     * - NO_XDEV refuses to cross between the exclave's domain and the host's. That is where the kernel under a bind
     *   mount changes mounts. */
    struct walk w = {.rf = S->resolve, .base = "", .dom = 1};
    if (w.rf & (RESOLVE_IN_ROOT | RESOLVE_BENEATH)) w.base = S->v2;
    if (w.base[0] == '/' && w.base[1] == 0) w.base = "";
    w.magic_err = (w.rf & (RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)) ? -ELOOP
                  : (w.rf & (RESOLVE_BENEATH | RESOLVE_IN_ROOT))         ? -EXDEV
                                                                         : 0;
    walk_forget(S);
    int r = walk_start(S, &w, path, dfd, out);
    if (r) return r < 0 ? r : 0;
    w.rp = S->rest;
    for (;;) {
        while (*w.rp == '/') w.rp++;
        if (!*w.rp) break;
        char *e = w.rp;
        while (*e && *e != '/') e++;
        size_t cl = (size_t)(e - w.rp);
        if (cl > NAME_MAX) return -ENAMETOOLONG;
        char *comp = S->comp;
        xmemcpy(comp, w.rp, cl);
        comp[cl] = 0;
        w.rp = e;
        if (comp[0] == '.' && comp[1] == 0) {
            while (*w.rp == '/') w.rp++;
            /* a name after it is looked up in the same directory, which asks as much */
            if ((!*w.rp || w.rp[0] == '.') && (r = dot_search(S, &w)) < 0) return r;
            continue;
        }
        if (comp[0] == '.' && comp[1] == '.' && comp[2] == 0) {
            if ((r = dot_search(S, &w)) < 0) return r;
            if ((r = walk_dotdot(S, &w)) < 0) return r;
            continue;
        }
        size_t curl = xstrlen(cur);
        if (curl + 1 + cl + 1 >= PATH_MAX) return -ENAMETOOLONG;
        cur[curl] = '/';
        xmemcpy(cur + curl + 1, comp, cl + 1);
        /* the tree's real root directory is an alias of /. A path spelt through <exclave>/tree/ is the same path in
         * virtual space, with the same ownership and the same read-only rule. */
        if (C.rootlen && xstrcmp(cur, C.root) == 0) {
            cur[0] = 0;
            w.start_len = 0; /* the walk is at / now, past the starting directory */
            S->touched_exclave = 1;
            while (*w.rp == '/') w.rp++;
            continue;
        }
        while (*w.rp == '/') w.rp++;
        int last = (*w.rp == 0);
        /* an exclave path is re-issued under the tree's root prefix. One that would not fit PATH_MAX there is refused
         * here, ENAMETOOLONG, and never cut to a shorter name (13 item 13). */
        if (C.rootlen + (long)(curl + 1 + cl) + (last ? trailing : 0) >= PATH_MAX && is_exclave_path(cur))
            return -ENAMETOOLONG;
        /* The mount changes where the domain does, with two exceptions.
         * - An identity symlink that is not followed is the tree's own entry, and its host target is not reached.
         * - A last name with a trailing slash that a create refuses before any lookup (open_last_lookups, EISDIR) is
         *   never stepped into, so its mount is not met. */
        if (w.rf & RESOLVE_NO_XDEV) {
            int d = is_exclave_path(cur);
            /* the starting directory's own way, walked again. The kernel starts in it and crosses nothing there. */
            if (w.start_len && xstrlen(cur) > w.start_len) w.start_len = 0;
            if (!w.start_len && d != w.dom && !(last && trailing && (follow_last & WALK_PARENT)) &&
                !(last && !(follow_last & WALK_FOLLOW) && !trailing &&
                  ((vis_is_identity_file(cur) && vis_readlink_identity(cur, tmp) == 1) ||
                   vis_identity_dir_kind(cur) == 2)))
                return -EXDEV;
            w.dom = d;
        }
        /* The last component is the caller's where the kernel leaves it to the call (WALK_FOLLOW, WALK_PARENT). A
         * trailing slash means "a directory". A lookup follows it (lookup_last), and a call on the parent never looks
         * it up (filename_parentat). */
        if (last && (trailing ? (follow_last & WALK_PARENT) != 0 : !(follow_last & WALK_FOLLOW))) break;
        /* the process's own exe names the program, not the launcher (7.6). This holds on the loader path and for a
         * script whose exe is its interpreter. */
        if ((C.loader_mode || xstrcmp(C.exe, C.program) != 0) && is_self_exe(cur, S->pid)) {
            if (w.magic_err) return w.magic_err; /* a magic link, refused by the resolve flags */
            if (++w.hops > MAXSYMLINKS) return -ELOOP;
            S->touched_exclave = 1;
            if ((r = walk_splice(S, &w, C.exe)) < 0) return r;
            cur[0] = 0;
            w.start_len = 0;
            continue;
        }
        w.led = 0;
        w.searched = curl; /* by the lookup of this name, once it has answered */
        /* the component's kind: a directory, a symlink (text in tmp), absent, or something else */
        int err = -ENOENT, kind = walk_classify(S, &w, last, &err);
        if (kind < 0) return kind;
        if (kind == CK_ONWARD) {
            w.start_len = 0; /* the walk went on from where the step left it, past the starting directory */
            continue;
        }
        if (kind != CK_LINK) {
            /* An intermediate component must be a directory. The kernel says so before it looks further, and a
             * textual ".." must not hide that (oracle 17 item 2). The final component is the kernel's business. A
             * directory the exclave lacks on the way to a host identity file is the host's (8.4). */
            if (!last) {
                if (kind == CK_NONE) return err;
                if (kind != CK_DIR) return -ENOTDIR;
            }
            continue;
        }
        if (w.rf & RESOLVE_NO_SYMLINKS) return -ELOOP;
        if (++w.hops > MAXSYMLINKS) return -ELOOP;
        /* another process's exe that is the launcher names the program that process runs (7.6) */
        if (other_exe(S, cur, tmp) > 0) S->touched_exclave = 1;
        /* the kernel walks the final link's text as the rest of the path (link_path_walk), so a slash ending it is
         * the path's trailing slash. A directory is meant, and O_CREAT answers EISDIR (open_last_lookups). */
        if (last && tmp[0] && tmp[xstrlen(tmp) - 1] == '/') trailing = 1;
        w.chain_failed = 0; /* the walk restarts at the link's text */
        w.start_len = 0;
        if ((r = walk_splice(S, &w, tmp)) < 0) return r;
        if (tmp[0] == '/') {
            if (w.rf & RESOLVE_BENEATH) return -EXDEV; /* an absolute link target leaves the scope */
            scpy(cur, w.base, PATH_MAX); /* the scope's root is / for a scoped walk in root */
            w.searched = 0;
            if (!w.base[0] || is_exclave_path(w.base)) S->touched_exclave = 1; /* it restarts at the tree's root */
        } else {
            char *s = xstrrchr(cur, '/');
            if (s) *s = 0;
            else cur[0] = 0;
        }
    }
    if (!cur[0]) {
        cur[0] = '/';
        cur[1] = 0;
    }
    scpy(out, cur, PATH_MAX);
    if (trailing && !(out[0] == '/' && out[1] == 0)) scat(out, "/", PATH_MAX);
    S->hops = w.hops;
    return 0;
}

/* Completes S->t from a walk's end, S->v: whose it is, what it is and its real path. parent says the call looks the
 * last name up in its parent (WALK_PARENT). */
void target_from_walk(struct scratch *S, int parent)
{
    struct target *t = &S->t;
    size_t l = xstrlen(t->v);
    t->slash = l > 1 && t->v[l - 1] == '/';
    t->follow_end = S->follow_end;
    t->as_given = !S->touched_exclave && t->dfd != AT_FDCWD;
    t->ours = is_exclave_path(t->v);
    if (!t->ours) {
        to_real_exec(t->v, t->real);
        /* missing, as the walk's own lookup found. A path the kernel is to walk from a descriptor is the kernel's to
         * look up, and so is a name the call looks up in its parent. */
        t->err = t->as_given || parent ? 0 : S->missing;
        t->kind = t->err ? CK_NONE : 0;
        return;
    }
    /* 7.4.4: what an exclave path is, remembered. The lookup is of the name. A slash then asks for a directory, but
     * not of a call on the parent, which judges the slash itself. */
    vis_exclave_real(t->v, t->real);
    size_t rl = xstrlen(t->real);
    if (t->slash) t->v[l - 1] = 0, t->real[rl - 1] = 0;
    int k = exclave_kind(t->v, t->real, S->tmp);
    if (t->slash) t->v[l - 1] = '/', t->real[rl - 1] = '/';
    if (t->slash && !parent && k > CK_NONE && k != CK_DIR) k = -ENOTDIR;
    t->kind = k < 0 ? CK_NONE : k;
    t->err = k < 0 ? k : k == CK_NONE ? -ENOENT : 0;
    if (k == CK_WRAPPER && payload_of(t->real, S->tmp)) scpy(t->real, S->tmp, PATH_MAX);
}
