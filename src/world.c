/* world.c — the world of a run (DESIGN.md 8.1.7): all that the visibility rule is built from.
 *
 * It is the manifest's records, the tree's top-level entries, what the host has of the identity files and directories,
 * and the working directory the run started in. The launcher that starts a run gathers it, here, once. Every launcher
 * the run execs is told it in EXCLAVE_WORLD, and reads neither the manifest nor the tree's top level nor the host's
 * identity files again. The run's processes therefore have one view, whatever changes meanwhile (13 items 18 and 64).
 */
#include "common.h"

const char *const volatile_dirs[] = {"/proc", "/dev", "/sys", "/tmp", "/var/tmp", "/run", 0};
/* 8.1.5: the host's by default. An own record naming one exactly removes it. /etc/localtime is the host's zone, a TZif
 * file any libc reads through the host's link into its zoneinfo. TZ is dropped at the border (6.2). The trust bundles
 * and Java's keystores come in pairs, Debian's path and Red Hat's. */
static const char *const identity_files[] = {"/etc/passwd",
                                             "/etc/group",
                                             "/etc/nsswitch.conf",
                                             "/etc/host.conf",
                                             "/etc/resolv.conf",
                                             "/etc/hosts",
                                             "/etc/localtime",
                                             "/etc/ssl/certs/ca-certificates.crt",
                                             "/etc/pki/tls/certs/ca-bundle.crt",
                                             "/etc/ssl/certs/java/cacerts",
                                             "/etc/pki/java/cacerts",
                                             0};
_Static_assert(sizeof identity_files / sizeof identity_files[0] == N_IDENTITY + 1,
               "N_IDENTITY counts the identity files");
/* 8.1.5, 8.4: the identity directories, the host's by default, with the links at and below them followed on the host.
 * They are the two trust directories, where a host keeps its authorities one to a name, and SSSD's state, whose
 * socket and memory cache its lookup module reads (13 item 17). An own record naming one exactly removes it. */
static const char *const identity_dirs[] = {"/etc/ssl/certs", "/etc/pki/tls/certs", "/var/lib/sss", 0};
_Static_assert(sizeof identity_dirs / sizeof identity_dirs[0] == N_IDENTITY_DIRS + 1,
               "N_IDENTITY_DIRS counts the identity directories");

/* ---------- gathering ---------- */
/* Does the directory path, relative to dfd, hold anything but . and ..? 1 where it does, 0 where it is empty, or the
 * negative errno of a read that could not say.
 * - It reads until an entry or the end, since only a read that returns nothing proves a directory empty.
 * - A directory that cannot be listed is not a placeholder. It counts as the exclave's.
 * - A failure that is not the directory's own, no descriptor left or an I/O error, is an error, never a silent answer
 *   of "the host's" (6.3).
 * - The buffer is small: . and .., 24 bytes each, and one more entry of a short name, so a directory that holds
 *   anything mostly says so in its first read.
 * - An entry the buffer cannot hold makes getdents64 answer EINVAL (fs/readdir.c, filldir64). It is an entry all the
 *   same. */
static int dir_nonempty(int dfd, const char *path)
{
    unsigned long buf[11];
    long fd = sys_openat(dfd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd == -EACCES || fd == -EPERM) return 1;
    if (fd < 0) return (int)fd;
    int r = 0;
    while (!r) {
        long n = sys_getdents64((int)fd, buf, sizeof buf);
        if (n == -EINVAL) r = 1;
        else if (n < 0) r = (int)n;
        if (n <= 0) break;
        for (long o = 0; o < n && !r;) {
            const struct linux_dirent64 *d = (const struct linux_dirent64 *)((const char *)buf + o);
            r = !(d->d_name[0] == '.' && (d->d_name[1] == 0 || (d->d_name[1] == '.' && d->d_name[2] == 0)));
            o += d->d_reclen;
        }
    }
    sys_close((int)fd);
    return r;
}

/* 8.1.3: a top-level volatile directory, /tmp say, is the host's whatever the tree ships there, so whether it is a
 * placeholder decides nothing */
static int volatile_top(const char *name)
{
    for (int i = 0; volatile_dirs[i]; i++)
        if (xstrcmp(volatile_dirs[i] + 1, name) == 0) return 1;
    return 0;
}

/* 8.1.1: the exclave owns every top-level entry of its tree that is not an empty directory. The run's start reads the
 * tree's top level, so an edited tree needs no index to be refreshed.
 * - An entry that is not a directory is the exclave's. So is a directory that holds anything.
 * - An empty directory is a placeholder: ls / shows it, the host owns it, and it takes no slot of the table.
 * - A volatile directory is not read, and takes no slot (8.1.3).
 * The parser adds the manifest's own records before this runs. The listing is read into S->rest. */
static void own_from_tree(struct scratch *S)
{
    char *buf = S->rest;
    struct world *w = &C.w;
    const int records = w->nown;
    long fd = sys_open(C.root, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) die("cannot read tree/", C.root, fd);
    for (;;) {
        long n = sys_getdents64((int)fd, buf, sizeof S->rest);
        if (n < 0) die("cannot read tree/", C.root, n);
        if (n == 0) break;
        for (long o = 0; o < n;) {
            struct linux_dirent64 *d = (struct linux_dirent64 *)(buf + o);
            o += d->d_reclen;
            if (d->d_name[0] == '.' && (d->d_name[1] == 0 || (d->d_name[1] == '.' && d->d_name[2] == 0))) continue;
            if (volatile_top(d->d_name)) continue;
            int type = d->d_type;
            if (type == DT_UNKNOWN) {
                struct kstat st;
                if (sys_fstatat((int)fd, d->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) continue;
                type = (st.st_mode & S_IFMT) == S_IFDIR ? DT_DIR : DT_REG;
            }
            int r = type == DT_DIR ? dir_nonempty((int)fd, d->d_name) : 1;
            if (r < 0) {
                scpy(S->tmp, C.root, PATH_MAX);
                scat(S->tmp, "/", PATH_MAX);
                scat(S->tmp, d->d_name, PATH_MAX);
                die("cannot read a top-level directory of tree/", S->tmp, r);
            }
            if (!r) continue;
            if (w->nown - records >= MAX_TOP_LEVEL)
                die("more than " ASM_STR(MAX_TOP_LEVEL) " top-level entries in tree/", C.root, 0);
            size_t l = xstrlen(d->d_name);
            char *v = arena_alloc(l + 2);
            v[0] = '/';
            xmemcpy(v + 1, d->d_name, l + 1);
            w->own[w->nown++] = v;
        }
    }
    sys_close((int)fd);
}

static int owned_by_name(const char *v)
{
    for (int j = 0; j < C.w.nown; j++)
        if (xstrcmp(C.w.own[j], v) == 0) return 1;
    return 0;
}
/* the next place of the host table, which holds every record there can be, by construction */
static struct hostmap *host_add(struct world *w, const char *v)
{
    if (w->nhost >= (int)(sizeof w->host / sizeof w->host[0])) die("host table full", v, 0);
    w->host[w->nhost] = (struct hostmap){.v = v};
    return &w->host[w->nhost++];
}

/* A manifest's host record (8.1) or an identity file (8.1.5), resolved on the host: 1 where the host has it.
 * - A directory gives the host its subtree.
 * - A file, or a link the host resolves, stands for its one name. The host's name is its real path, so a call follows
 *   the host's link as the host has it at that moment, in the host's space (8.4).
 * - One the host lacks is the exclave's. */
static int host_name(struct world *w, const char *v)
{
    struct kstat st;
    long e = sys_lstat(v, &st);
    int is_dir = e == 0 && (st.st_mode & S_IFMT) == S_IFDIR;
    if (e == 0 && (st.st_mode & S_IFMT) == S_IFLNK && sys_stat(v, &st) < 0) {
        log_msg("host path unresolvable, using the exclave's", v);
        return 0;
    }
    if (e < 0) {
        log_msg("host path absent, using the exclave's", v);
        return 0;
    }
    host_add(w, v)->is_file = !is_dir;
    return 1;
}
/* 8.1.5, 8.4: an identity directory. One that is a host link stays an identity directory at its name, passed by name
 * and followed by the kernel at each call. The directory the host resolves it to, as the kernel names it, is one too
 * at its own name, where a working directory or a descriptor there is named. One that leads to no directory, to the
 * root itself, or that the kernel names outside this root, is the exclave's. */
static void identity_dir(struct scratch *S, struct world *w, const char *v)
{
    struct kstat st;
    long e = sys_lstat(v, &st);
    if (e < 0) {
        log_msg("host path absent, using the exclave's", v);
        return;
    }
    if ((st.st_mode & S_IFMT) == S_IFDIR) {
        host_add(w, v)->is_identity_dir = 1;
        return;
    }
    char *dir = S->tmp;
    long fd = (st.st_mode & S_IFMT) == S_IFLNK ? sys_open(v, O_PATH | O_CLOEXEC | O_DIRECTORY, 0) : -ENOTDIR;
    long len = fd >= 0 ? fd_real_path((int)fd, dir) : -1;
    if (fd >= 0) sys_close((int)fd);
    if (len <= 0 || dir[0] != '/' || !dir[1]) {
        log_msg("host path unresolvable, using the exclave's", v);
        return;
    }
    struct hostmap *h = host_add(w, v);
    h->is_identity_dir = 1;
    h->link = arena_str(dir, (size_t)len);
}

/* the real path of an exclave's name that has no place in the tree (tree_real_of), under a file */
static const char *unplaced(void)
{
    static const char name[] = "/unplaced";
    size_t l = xstrlen(C.launcher);
    char *real = arena_alloc(l + sizeof name);
    xmemcpy(real, C.launcher, l);
    xmemcpy(real + l, name, sizeof name);
    return real;
}
/* The real path in the tree of v, an exclave path in an identity directory the host has. Its directory is resolved
 * through the tree's links as a chroot would resolve it, a missing component taken as a directory, and its name
 * follows. That is where the tool places an identity file's copy (tool/layout.go, treeRealDir). A Fedora tree's link
 * /etc/ssl/certs -> /etc/pki/tls/certs is thus followed in the tree, not by the kernel on the host.
 *
 * The tool places nothing under a file, a loop, a link that cannot be read, a path too long or a directory under a
 * volatile one, so such a path has no place. It then fails as a path under the launcher, a file, does (ENOTDIR).
 *
 * Startup only, in the start's chunk. The walk's buffers keep the walk's roles: rest, cur, tmp for a link's text, and
 * real. */
static const char *tree_real_of(struct scratch *S, const char *v)
{
    char *cur = S->cur, *rest = S->rest, *text = S->tmp, *real = S->real;
    /* S->v holds, across calls, the longest path whose every component this start found a directory. map_names
     * empties it first. A component on it is not lstat'ed again when a link sends the resolution back over it, so the
     * start lstats each real path once (16.6 item 6). The tree does not change while an exclave process runs
     * (7.4.4). */
    char *known = S->v;
    const char *base = xstrrchr(v, '/');
    size_t dl = (size_t)(base - v);
    xmemcpy(rest, v, dl);
    rest[dl] = 0;
    cur[0] = 0;
    int hops = 0, placed = 1;
    for (char *rp = rest;;) {
        while (*rp == '/') rp++;
        if (!*rp) break;
        char *e = rp;
        while (*e && *e != '/') e++;
        size_t cl = (size_t)(e - rp), curl = xstrlen(cur);
        if (cl == 1 && rp[0] == '.') {
            rp = e;
            continue;
        }
        if (cl == 2 && rp[0] == '.' && rp[1] == '.') {
            char *s = xstrrchr(cur, '/');
            if (s) *s = 0;
            rp = e;
            continue;
        }
        if ((size_t)C.rootlen + curl + 1 + cl + 1 >= PATH_MAX) {
            placed = 0;
            break;
        }
        int extends = xstrcmp(cur, known) == 0; /* the component would lengthen the known chain */
        cur[curl] = '/';
        xmemcpy(cur + curl + 1, rp, cl);
        cur[curl + 1 + cl] = 0;
        rp = e;
        if (starts_dir(known, cur)) continue; /* a directory, found so already */
        scpy(real, C.root, PATH_MAX);
        scat(real, cur, PATH_MAX);
        struct kstat st;
        if (sys_lstat(real, &st) < 0) continue;
        if ((st.st_mode & S_IFMT) == S_IFDIR) {
            if (extends) scpy(known, cur, PATH_MAX);
            continue;
        }
        if ((st.st_mode & S_IFMT) != S_IFLNK) {
            placed = 0;
            break;
        }
        long n = sys_readlink(real, text, PATH_MAX - 1);
        size_t rl = xstrlen(rp);
        if (n <= 0 || ++hops > MAXSYMLINKS || (size_t)n + 1 + rl + 1 >= sizeof S->rest) {
            placed = 0;
            break;
        }
        text[n] = 0;
        cur[curl] = 0;
        if (text[0] == '/') cur[0] = 0;
        /* the link's text, a slash and what was left to walk. The rest lies in rest already and moves first. */
        memmove(rest + n + 1, rp, rl + 1);
        xmemcpy(rest, text, (size_t)n);
        rest[n] = '/';
        rp = rest;
    }
    /* a directory under a volatile one is the host's whatever the tree holds there (8.1.3), so it has no place */
    for (int i = 0; placed && volatile_dirs[i]; i++)
        if (starts_dir(cur, volatile_dirs[i])) placed = 0;
    scpy(real, C.root, PATH_MAX);
    scat(real, cur, PATH_MAX);
    if (!placed || xstrlen(real) + xstrlen(base) >= PATH_MAX) return unplaced();
    scat(real, base, PATH_MAX);
    return arena_str(real, xstrlen(real));
}

/* the length of the identity directory of the host's that v lies below, or 0 */
unsigned world_in_identity_dir(const char *v)
{
    for (int j = 0; j < C.w.nhost; j++) {
        const struct hostmap *h = &C.w.host[j];
        if (h->is_identity_dir && starts_dir(v, h->v) && xstrcmp(v, h->v) != 0) return (unsigned)xstrlen(h->v);
    }
    return 0;
}
/* The exclave's names inside an identity directory the host has, each at its place in the tree: an identity file the
 * host lacks (8.1.5), whose copy the tool put there, and a path an own record names. The walk reaches them through the
 * host's directory, so the tree's links on the way to them are followed in the tree (8.4). */
static void map_names(struct scratch *S, struct world *w)
{
    S->v[0] = 0; /* tree_real_of's known chain */
    for (int i = 0; i < w->nabsent + w->nown; i++) {
        const char *v = i < w->nabsent ? w->absent[i] : w->own[i - w->nabsent];
        int seen = 0;
        for (int k = 0; k < w->nmap && !seen; k++) seen = xstrcmp(w->map[k].v, v) == 0;
        if (seen || !world_in_identity_dir(v)) continue;
        /* the identity files and the own records bound the table, by construction */
        if (w->nmap >= (int)(sizeof w->map / sizeof w->map[0])) die("mapping table full", v, 0);
        w->map[w->nmap++] = (struct mapping){v, tree_real_of(S, v)};
    }
}

/* the world of a run that starts here, but for the working directory, which the rule must judge (vis_init). The
 * manifest's records are in C.w already. */
void world_gather(struct scratch *S)
{
    struct world *w = &C.w;
    const char *records[MAX_HOST_RECORDS];
    const int nrec = w->nhost;
    for (int i = 0; i < nrec; i++) records[i] = w->host[i].v;
    own_from_tree(S);
    w->nhost = 0;
    for (int i = 0; i < nrec; i++) host_name(w, records[i]);
    /* an own record naming an identity file or directory removes it (8.1.5) */
    for (int i = 0; i < N_IDENTITY; i++)
        if (!owned_by_name(identity_files[i]) && !host_name(w, identity_files[i]))
            w->absent[w->nabsent++] = identity_files[i];
    for (int i = 0; i < N_IDENTITY_DIRS; i++)
        if (!owned_by_name(identity_dirs[i])) identity_dir(S, w, identity_dirs[i]);
    /* A directory an identity directory's link reaches is an identity directory by its own name, unless the exclave
     * owns that name, by a record or as a top-level directory. */
    for (int i = 0, n = w->nhost; i < n; i++)
        if (w->host[i].link && !owned_by_name(w->host[i].link)) host_add(w, w->host[i].link)->is_identity_dir = 1;
    map_names(S, w);
}

/* ---------- telling ----------
 * EXCLAVE_WORLD's value, as a launcher of this exclave tells the ones it execs (7.4.5): the exclave's mark, then
 * records.
 * - The mark is the device and the inode of the tree's root, then of the launcher's file, then that file's change time,
 *   in decimal with dots between them. The root alone would be shared by two exclaves whose tree/ is one directory,
 *   mounted in both. The numbers alone would be shared by an exclave and one unpacked where it was, since a filesystem
 *   gives a removed file's inode again. No copy or unpacking sets a change time.
 * - A record is a letter, the length of a path in decimal, a colon and the path. The working directory given to the
 *   host comes first, where there is one, and W_END, alone, comes last.
 * - A world past WORLD_MAX is told as its working directory alone, without W_END, and each launcher gathers the rest.
 */
enum {
    W_CWD = 'w',
    W_OWN = 'o',
    W_DATA = 'd',
    W_HOST_FILE = 'f',
    W_HOST_DIR = 'h',
    W_IDENTITY_DIR = 'i',
    W_LINK = 'l', /* where the identity directory before it leads */
    W_ABSENT = 'a',
    W_MAP = 'm', /* a name of the exclave's in an identity directory, */
    W_PLACE = 'p', /* then its place below the tree's root. One without has no place (tree_real_of). */
    W_END = '.'
};
#define MARK {C.root_dev, C.root_ino, C.launcher_dev, C.launcher_ino, C.launcher_changed[0], C.launcher_changed[1]}
/* appends a record to out, whose first *at bytes are used. Where it would not fit in WORLD_MAX, *at is that. */
static void tell(char *out, size_t *at, int kind, const char *path)
{
    char len[24];
    size_t n = xstrlen(path), l;
    ltoa_((long)n, len);
    l = xstrlen(len);
    /* the letter, the colon, and W_END with a NUL after the last */
    if (*at >= WORLD_MAX || l + n + 4 > WORLD_MAX - *at) {
        *at = WORLD_MAX;
        return;
    }
    out[(*at)++] = (char)kind;
    xmemcpy(out + *at, len, l);
    *at += l;
    out[(*at)++] = ':';
    xmemcpy(out + *at, path, n);
    *at += n;
}
/* the variable, for every exec of the run */
char *world_tell(struct scratch *S)
{
    const struct world *w = &C.w;
    char *out = S->extra;
    _Static_assert(sizeof S->extra >= WORLD_MAX, "the scratch holds the longest");
    size_t at = 0;
    scpy(out, VAR_WORLD "=", WORLD_MAX);
    const unsigned long mark[] = MARK;
    for (size_t i = 0; i < sizeof mark / sizeof *mark; i++) {
        if (i) scat(out, ".", WORLD_MAX);
        ultoa_(mark[i], out + xstrlen(out));
    }
    at = xstrlen(out);
    if (w->cwd) tell(out, &at, W_CWD, w->cwd);
    const size_t alone = at;
    for (int i = 0; i < w->nown; i++) tell(out, &at, W_OWN, w->own[i]);
    for (int i = 0; i < w->ndata; i++) tell(out, &at, W_DATA, w->data[i]);
    for (int i = 0; i < w->nhost; i++) {
        const struct hostmap *h = &w->host[i];
        tell(out, &at, h->is_file ? W_HOST_FILE : h->is_identity_dir ? W_IDENTITY_DIR : W_HOST_DIR, h->v);
        if (h->link) tell(out, &at, W_LINK, h->link);
    }
    for (int i = 0; i < w->nabsent; i++) tell(out, &at, W_ABSENT, w->absent[i]);
    for (int i = 0; i < w->nmap; i++) {
        tell(out, &at, W_MAP, w->map[i].v);
        if (starts_dir(w->map[i].real, C.root)) tell(out, &at, W_PLACE, w->map[i].real + C.rootlen);
    }
    if (at < WORLD_MAX) out[at++] = W_END;
    else at = alone;
    return arena_str(out, at);
}

/* the value read, one checked bound for all of it */
struct told {
    const char *p, *end;
};
static int next_is(struct told *t, char c)
{
    if (t->p == t->end || *t->p != c) return 0;
    t->p++;
    return 1;
}
static int number(struct told *t, unsigned long *n)
{
    const char *from = t->p;
    for (*n = 0; t->p < t->end && *t->p >= '0' && *t->p <= '9'; t->p++) {
        if (*n > (~0UL - 9) / 10) return 0;
        *n = *n * 10 + (unsigned long)(*t->p - '0');
    }
    return t->p > from;
}
/* the next record: its kind, with *path in the arena, W_END, 0 at the value's end, or -1 for what is no record */
static int record(struct told *t, const char **path)
{
    unsigned long n;
    if (t->p == t->end) return 0;
    int kind = (unsigned char)*t->p++;
    if (kind == W_END) return t->p == t->end ? W_END : -1;
    if (!number(t, &n) || !next_is(t, ':')) return -1;
    if (n == 0 || n >= PATH_MAX || n > (unsigned long)(t->end - t->p) || *t->p != '/') return -1;
    *path = arena_str(t->p, n);
    t->p += n;
    return kind;
}
/* Reads the value v of n bytes into *w, whose tables are empty. Answers:
 * - WORLD_NONE for a value that is not this exclave's, or none at all: this process starts a run;
 * - WORLD_CWD where it names the run's working directory alone;
 * - WORLD_WHOLE for all of it;
 * - -1 for what no launcher writes under this exclave's mark. */
int world_told(struct world *w, const char *v, size_t n)
{
    struct told t = {v, v + n};
    const unsigned long mark[] = MARK;
    const char *path;
    if (!v) return WORLD_NONE;
    for (size_t i = 0; i < sizeof mark / sizeof *mark; i++) {
        unsigned long told;
        if ((i && !next_is(&t, '.')) || !number(&t, &told) || told != mark[i]) return WORLD_NONE;
    }
    int kind, before = 0;
    for (; (kind = record(&t, &path)) > 0; before = kind) {
        switch (kind) {
        case W_END: return WORLD_WHOLE;
        case W_CWD:
            if (before) return -1;
            w->cwd = path;
            break;
        case W_OWN:
            if (w->nown >= MAX_OWN_RECORDS + MAX_TOP_LEVEL) return -1;
            w->own[w->nown++] = path;
            break;
        case W_DATA:
            if (w->ndata >= MAX_DATA_RECORDS) return -1;
            w->data[w->ndata++] = path;
            break;
        case W_HOST_FILE:
        case W_HOST_DIR:
        case W_IDENTITY_DIR:
            if (w->nhost >= (int)(sizeof w->host / sizeof w->host[0])) return -1;
            *host_add(w, path) =
                (struct hostmap){.v = path, .is_file = kind == W_HOST_FILE, .is_identity_dir = kind == W_IDENTITY_DIR};
            break;
        case W_LINK:
            if (before != W_IDENTITY_DIR) return -1;
            w->host[w->nhost - 1].link = path;
            break;
        case W_ABSENT:
            if (w->nabsent >= N_IDENTITY) return -1;
            w->absent[w->nabsent++] = path;
            break;
        case W_MAP:
            if (w->nmap >= (int)(sizeof w->map / sizeof w->map[0])) return -1;
            w->map[w->nmap++] = (struct mapping){path, unplaced()};
            break;
        case W_PLACE:
            if (before != W_MAP) return -1;
            {
                size_t l = xstrlen(path);
                char *real = arena_alloc((size_t)C.rootlen + l + 1);
                xmemcpy(real, C.root, (size_t)C.rootlen);
                xmemcpy(real + C.rootlen, path, l + 1);
                w->map[w->nmap - 1].real = real;
            }
            break;
        default: return -1;
        }
    }
    /* no W_END: the working directory alone, or a value cut short */
    if (kind < 0 || w->nown || w->ndata || w->nhost || w->nabsent || w->nmap) return -1;
    return WORLD_CWD;
}
