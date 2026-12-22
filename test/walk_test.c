/* walk_test.c — the path walk (src/canon.c, DESIGN.md 7.4.4) and the visibility rule (src/vis.c, 8.1) against a plain
 * statement of each, on filesystems made in memory.
 *
 *     walk_test [SEED [SECONDS]]
 *
 * Each world is a host filesystem and a tree, both full of links, with a manifest's records, a working directory and
 * the host's identity files and directories, or some of them. Every path asked in it is resolved twice:
 * - by canon, whose syscalls __sc6_opaque answers from the world (SYS_FAKE, src/sys.h);
 * - by want_walk below, the pseudocode of 7.4.4 on the same world, with want_host for 8.1's list.
 *
 * The answers must agree: the error, the path, and whether the re-issue follows a link. The reference keeps no cache,
 * no table and no shortcut, which are what it checks. It is a reading of the design, and the kernel remains the judge
 * of the design itself (test/oracle_resolve.py, test/oracle_syscalls.py). openat2's resolve flags, procfs and a walk
 * from a descriptor are left to those.
 *
 * The gate runs a fixed number of worlds from seed 1. scripts/extra gives a seed of the moment and a time. A failure
 * prints the path and the smallest world that still shows it, and the same seed makes it again. The launcher's sources
 * are included whole, so that a world can start from their tables empty. */
#define SYS_FAKE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
/* NOLINTBEGIN(bugprone-suspicious-include): their static tables are emptied between worlds */
#include "../src/cache.c"
#include "../src/world.c"
#include "../src/vis.c"
#include "../src/canon.c"
/* NOLINTEND(bugprone-suspicious-include) */

struct exclave C;
static struct scratch S;

/* ---------- the world ---------- */
#define MAX_NODES 512
#define LEN 512 /* the paths of a world are short: a walk that outgrows this is a loop, which ELOOP ends first */
#define REST (64 * LEN) /* what is left to walk, once each of 40 links has put its text before it */
enum kind { NONE, DIR, FILE_, LINK };
struct node {
    char path[LEN]; /* its real path, "" for the root */
    char text[LEN];
    size_t len; /* the path's */
    enum kind kind;
    int wrapper; /* the launcher's inode under the name of a program with an original */
};
static struct node nodes[MAX_NODES];
static int n_nodes;
static char ex_dir[LEN], tree[LEN], cwd[LEN];
static char alias[LEN]; /* a second mount of the tree's root, or "" */
static char records[4][LEN]; /* the manifest's own records */
static int n_records;
static int openat2_works;
static unsigned long seed, world_no;
#define FDS 8
static char fds[FDS][LEN];
static int fd_open[FDS], fd_listed[FDS];

static uint64_t state;
static unsigned below(unsigned n)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return (unsigned)((state * 0x2545F4914F6CDD1DULL >> 33) % n);
}

static void show_world(void)
{
    printf("  seed %lu, world %lu: exclave %s, cwd %s, second mount %s\n", seed, world_no, ex_dir, cwd,
           alias[0] ? alias : "none");
    for (int i = 0; i < n_nodes; i++) {
        static const char *const names[] = {"none", "dir ", "file", "link"};
        printf("  %s %s%s%s%s\n", names[nodes[i].kind], nodes[i].path[0] ? nodes[i].path : "/",
               nodes[i].kind == LINK ? " -> " : "", nodes[i].text, nodes[i].wrapper ? " (wrapper)" : "");
    }
    for (int i = 0; i < n_records; i++) printf("  own  %s\n", records[i]);
}
__attribute__((noreturn, format(printf, 1, 2))) static void fail(const char *f, ...)
{
    va_list a;
    va_start(a, f);
    printf("FAIL walk: ");
    vprintf(f, a);
    printf("\n");
    va_end(a);
    show_world();
    exit(1);
}

/* the launcher's own ends, which no world here may reach */
void die(const char *what, const char *detail, long err) { fail("die: %s %s %ld", what, detail ? detail : "", err); }
void log_msg(const char *a, const char *b) { (void)a, (void)b; }
long open_borrowed(const char *path, int flags) { return sys_openat(AT_FDCWD, path, flags | O_CLOEXEC, 0); }

static void put(char *d, const char *s)
{
    size_t n = strlen(s);
    if (n >= LEN) fail("a path outgrew the test: %s", s);
    memcpy(d, s, n + 1);
}
static void join(char *d, const char *a, const char *b, const char *c)
{
    int n = snprintf(d, LEN, "%s%s%s", a, b, c);
    if (n < 0 || n >= LEN) fail("a path outgrew the test: %s%s%s", a, b, c);
}
static int under(const char *v, const char *p)
{
    size_t n = strlen(p);
    return strncmp(v, p, n) == 0 && (v[n] == '/' || !v[n]);
}
static void cut(char *d, const char *s, size_t n)
{
    if (n >= LEN) fail("a path outgrew the test: %s", s);
    memmove(d, s, n);
    d[n] = 0;
}
/* the node at a real path with no link on the way, by its first mount's name */
static struct node *node_at(const char *path)
{
    char p[LEN];
    if (alias[0] && under(path, alias)) join(p, tree, path + strlen(alias), "");
    else put(p, path);
    if (strcmp(p, "/") == 0) p[0] = 0;
    size_t len = strlen(p);
    for (int i = 0; i < n_nodes; i++)
        if (nodes[i].len == len && memcmp(nodes[i].path, p, len) == 0) return &nodes[i];
    return 0;
}

/* The kernel's own walk of a real path. Answers 0 with the node and its name, or -errno. A name that is missing in a
 * directory that exists is -ENOENT with its name. */
static int host_walk(const char *path, int follow, char *name, struct node **np)
{
    char rest[REST], cur[LEN] = "";
    int hops = 0;
    snprintf(rest, sizeof rest, "%s", path);
    *np = node_at("");
    for (char *r = rest;;) {
        r += strspn(r, "/");
        if (!*r) break;
        size_t n = strcspn(r, "/");
        char comp[LEN], cand[LEN];
        cut(comp, r, n);
        r += n;
        if ((*np)->kind != DIR) return -ENOTDIR;
        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            char *s = strrchr(cur, '/');
            if (s) *s = 0;
            *np = node_at(cur);
            continue;
        }
        join(cand, cur, "/", comp);
        int last = !r[strspn(r, "/")], slash = last && *r;
        struct node *c = node_at(cand);
        if (!c) {
            put(name, cand);
            return -ENOENT;
        }
        if (c->kind == LINK && (!last || follow || slash)) {
            if (++hops > MAXSYMLINKS) return -ELOOP;
            char next[REST];
            if (snprintf(next, sizeof next, "%s/%s", c->text, r) >= (int)sizeof next) return -ENAMETOOLONG;
            /* a slash the text or the path ends with asks for a directory, and one put between them does not */
            if (last && !slash) next[strlen(next) - 1] = 0;
            memcpy(rest, next, strlen(next) + 1);
            r = rest;
            if (c->text[0] == '/') cur[0] = 0;
            *np = node_at(cur);
            continue;
        }
        put(cur, cand);
        *np = c;
        if (slash && c->kind != DIR) return -ENOTDIR;
    }
    put(name, cur[0] ? cur : "/");
    return 0;
}

/* ---------- the kernel the launcher sees ---------- */
static int new_fd(const char *name)
{
    for (int i = 0; i < FDS; i++) {
        if (fd_open[i]) continue;
        fd_open[i] = 1;
        fd_listed[i] = 0;
        put(fds[i], name);
        return i + 3;
    }
    fail("a descriptor leaked");
}
static void fill_stat(struct kstat *st, const struct node *n)
{
    memset(st, 0, sizeof *st);
    st->st_dev = under(n->path, tree) ? 0x801 : 0x802;
    st->st_ino = n->wrapper ? 1 : 1UL << 63 | ((unsigned long)(n - nodes) + 2); /* some filesystems use every bit */
    st->st_mode = n->kind == DIR ? S_IFDIR | 0755 : n->kind == LINK ? S_IFLNK | 0777 : S_IFREG | 0755;
    st->st_size = n->wrapper ? 77777 : 1;
}
static const char *mountinfo(void)
{
    static char text[4 * LEN];
    int n = snprintf(text, sizeof text, "1 0 8:2 / / rw - ext4 a rw\n2 1 8:1 / %s rw - ext4 b rw\n", tree);
    if (alias[0]) snprintf(text + n, sizeof text - (size_t)n, "3 1 8:1 / %s rw - ext4 b rw\n", alias);
    return text;
}
static long list(int fd, char *buf, size_t size)
{
    if (fd_listed[fd - 3]++) return 0;
    size_t at = 0, dl = strcmp(fds[fd - 3], "/") == 0 ? 0 : strlen(fds[fd - 3]);
    for (int i = 0; i < n_nodes; i++) {
        const struct node *n = &nodes[i];
        if (!n->path[0] || strncmp(n->path, fds[fd - 3], dl) != 0 || n->path[dl] != '/') continue;
        const char *b = n->path + dl + 1;
        if (strchr(b, '/')) continue;
        size_t need = (offsetof(struct linux_dirent64, d_name) + strlen(b) + 1 + 7) & ~(size_t)7;
        if (at + need > size) return at ? (long)at : -EINVAL; /* the callers ask no more than whether it is empty */
        struct linux_dirent64 *d = (struct linux_dirent64 *)(void *)(buf + at);
        memset(d, 0, need);
        d->d_reclen = (unsigned short)need;
        /* a filesystem may not say what an entry is */
        d->d_type = below(4) == 0 ? DT_UNKNOWN : n->kind == DIR ? DT_DIR : n->kind == LINK ? DT_LNK : DT_REG;
        memcpy(d->d_name, b, strlen(b) + 1);
        at += need;
    }
    return (long)at;
}
static long fake_open(int dfd, const char *path, long flags, int no_links)
{
    char at[2 * LEN], name[LEN] = "";
    struct node *n;
    if (strcmp(path, "/proc/self/mountinfo") == 0) return new_fd(path);
    snprintf(at, sizeof at, "%s%s%s", dfd == AT_FDCWD ? "" : fds[dfd - 3], dfd == AT_FDCWD ? "" : "/", path);
    /* RESOLVE_NO_SYMLINKS: ELOOP at the first link, wherever it leads. The launcher asks it of plain names alone. */
    for (size_t i = 1; no_links && i <= strlen(path); i++) {
        char p[LEN];
        if (path[i] && path[i] != '/') continue;
        cut(p, path, i);
        const struct node *c = node_at(p);
        if (!c || (path[i] && c->kind != DIR && c->kind != LINK)) break;
        if (c->kind == LINK) return -ELOOP;
    }
    int r = host_walk(at, 1, name, &n);
    if (r < 0) return r;
    if ((flags & O_DIRECTORY) && n->kind != DIR) return -ENOTDIR;
    return new_fd(name);
}
static unsigned long asked_of_host; /* the launcher's calls, counted */
long __sc6_opaque(long nr, long a, long b, long c, long d, long e, long f)
{
    asked_of_host++;
    (void)e, (void)f;
    const char *path = (const char *)b;
    char name[LEN] = "", at[2 * LEN];
    struct node *n;
    int r;
    switch (nr) {
    case NR_newfstatat:
        snprintf(at, sizeof at, "%s%s%s", (int)a == AT_FDCWD ? "" : fds[a - 3], (int)a == AT_FDCWD ? "" : "/", path);
        if ((r = host_walk(at, !(d & AT_SYMLINK_NOFOLLOW), name, &n)) < 0) return r;
        fill_stat((struct kstat *)c, n);
        return 0;
    case NR_readlinkat: {
        const char *text;
        if (strncmp(path, "/proc/self/fd/", 14) == 0) {
            long fd = strtol(path + 14, 0, 10) - 3;
            if (fd < 0 || fd >= FDS || !fd_open[fd]) return -ENOENT;
            text = fds[fd];
        } else {
            if ((r = host_walk(path, 0, name, &n)) < 0) return r;
            if (n->kind != LINK) return -EINVAL;
            text = n->text;
        }
        size_t k = strlen(text) < (size_t)d ? strlen(text) : (size_t)d;
        memcpy((char *)c, text, k);
        return (long)k;
    }
    case NR_openat: return fake_open((int)a, path, c, 0);
    case NR_openat2: return openat2_works ? fake_open((int)a, path, ((const long *)c)[0], 1) : -ENOSYS;
    case NR_close: fd_open[a - 3] = 0; return 0;
    case NR_getdents64: return list((int)a, (char *)b, (size_t)c);
    case NR_read: {
        const char *text = mountinfo();
        size_t k = strlen(text);
        if (fd_listed[a - 3]++) return 0;
        if (k > (size_t)c) fail("the test's mountinfo is read in one call");
        memcpy((char *)b, text, k);
        return (long)k;
    }
    case NR_getcwd: put((char *)a, cwd); return (long)strlen(cwd) + 1;
    case NR_faccessat: return host_walk(path, 1, name, &n);
    default: fail("a syscall the test does not answer: %ld", nr);
    }
}

/* ---------- 8.1, stated plainly ---------- */
static const char *claim; /* rule 4's directory, or 0 */
static char reached[N_IDENTITY_DIRS][LEN]; /* where a host link at an identity directory's name leads, or "" */
static int idd_kind[N_IDENTITY_DIRS]; /* 1 a directory, 2 a link to one, 0 not the host's */
static int idf_host[N_IDENTITY]; /* the host has the identity file */

static int manifest_owns(const char *v)
{
    for (int i = 0; i < n_records; i++)
        if (strcmp(records[i], v) == 0) return 1;
    return 0;
}
/* rule 1: the tree's top-level entry v names or lies under, unless it is an empty directory */
static long top_len(const char *v)
{
    char p[LEN], q[LEN];
    size_t n = 1 + strcspn(v + 1, "/");
    cut(q, v, n);
    join(p, tree, q, "");
    const struct node *t = node_at(p);
    if (!t) return -1;
    if (t->kind != DIR) return (long)n;
    for (int i = 0; i < n_nodes; i++)
        if (under(nodes[i].path, p) && strcmp(nodes[i].path, p) != 0) return (long)n;
    return -1;
}
static int identity_file(const char *v)
{
    for (int i = 0; i < N_IDENTITY; i++)
        if (idf_host[i] && strcmp(identity_files[i], v) == 0) return 1;
    return 0;
}
/* the identity directory v is exactly, 1 more than its index and N_IDENTITY_DIRS more for the one a link reached */
static int idd_index(const char *v)
{
    for (int i = 0; i < N_IDENTITY_DIRS; i++)
        if (idd_kind[i] && strcmp(identity_dirs[i], v) == 0) return i + 1;
    for (int i = 0; i < N_IDENTITY_DIRS; i++)
        if (reached[i][0] && strcmp(reached[i], v) == 0) return N_IDENTITY_DIRS + i + 1;
    return 0;
}
/* an identity file inside an identity directory of the host's that the host lacks */
static int absent_inside(const char *v)
{
    for (int i = 0; i < N_IDENTITY; i++) {
        if (idf_host[i] || strcmp(identity_files[i], v) != 0 || manifest_owns(v)) continue;
        for (size_t n = strlen(v); n > 0; n--) {
            char p[LEN];
            if (v[n] != '/') continue;
            cut(p, v, n);
            if (idd_index(p)) return 1;
        }
    }
    return 0;
}
/* the longest prefixes of v: a host subtree's, and an owned path's */
static void prefixes(const char *v, long *host, long *own)
{
    *host = -1;
    *own = top_len(v);
    for (size_t n = 1; n <= strlen(v); n++) {
        char p[LEN];
        if (v[n] && v[n] != '/') continue;
        cut(p, v, n);
        if (idd_index(p)) *host = (long)n;
        if ((manifest_owns(p) || absent_inside(p)) && (long)n > *own) *own = (long)n;
    }
}
/* the list that ends 8.1 */
static int want_base(const char *v)
{
    if (strcmp(v, "/") == 0) return 0;
    if (identity_file(v)) return 1;
    for (int i = 0; volatile_dirs[i]; i++)
        if (under(v, volatile_dirs[i])) return 1;
    long host, own;
    prefixes(v, &host, &own);
    return host >= own;
}
static int want_host(const char *v)
{
    if (strcmp(v, "/") == 0) return 0;
    if (claim && (under(v, claim) || under(claim, v))) return 1;
    if (under(v, ex_dir) || under(ex_dir, v)) return 1;
    return want_base(v);
}
/* a directory on the way to an identity file or directory, which the walk takes as one whatever is there */
static int on_way(const char *v)
{
    for (int i = 0; i < N_IDENTITY; i++)
        if ((idf_host[i] || absent_inside(identity_files[i])) && under(identity_files[i], v) &&
            strcmp(identity_files[i], v) != 0) {
            if (idf_host[i]) return 1;
            /* only the directories between it and the identity directory are named for its sake */
            long host, own;
            prefixes(v, &host, &own);
            if (host > 0 && !idd_index(v)) return 1;
        }
    for (int i = 0; i < N_IDENTITY_DIRS; i++) {
        if (idd_kind[i] && under(identity_dirs[i], v) && strcmp(identity_dirs[i], v) != 0) return 1;
        if (reached[i][0] && under(reached[i], v) && strcmp(reached[i], v) != 0) return 1;
    }
    return 0;
}

/* what rules 4 and 5 find at the start of a run */
static void want_start(void)
{
    char name[LEN];
    struct node *n;
    memset(reached, 0, sizeof reached);
    memset(idd_kind, 0, sizeof idd_kind);
    memset(idf_host, 0, sizeof idf_host);
    claim = 0;
    for (int i = 0; i < N_IDENTITY; i++)
        idf_host[i] = !manifest_owns(identity_files[i]) && host_walk(identity_files[i], 1, name, &n) == 0;
    for (int i = 0; i < N_IDENTITY_DIRS; i++) {
        if (manifest_owns(identity_dirs[i]) || host_walk(identity_dirs[i], 0, name, &n) < 0) continue;
        if (n->kind == DIR) idd_kind[i] = 1;
        else if (n->kind == LINK && host_walk(identity_dirs[i], 1, name, &n) == 0 && n->kind == DIR && name[1])
            idd_kind[i] = 2;
    }
    for (int i = 0; i < N_IDENTITY_DIRS; i++) {
        if (idd_kind[i] != 2) continue;
        host_walk(identity_dirs[i], 1, name, &n);
        if (!manifest_owns(name) && top_len(name) != (long)strlen(name)) put(reached[i], name);
    }
    if (!under(cwd, tree) && strcmp(cwd, "/") != 0 && !want_base(cwd)) claim = cwd;
}

/* ---------- 7.4.4, stated plainly ---------- */
/* the tree's directory for v, as a chroot resolves it with what is missing taken as a directory (8.4), or -1 */
static int tree_dir(const char *v, char *out)
{
    char rest[REST], cur[LEN] = "";
    int hops = 0;
    snprintf(rest, sizeof rest, "%s", v);
    for (char *r = rest;;) {
        r += strspn(r, "/");
        if (!*r) break;
        size_t n = strcspn(r, "/");
        char comp[LEN], cand[LEN], real[LEN];
        cut(comp, r, n);
        r += n;
        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            char *s = strrchr(cur, '/');
            if (s) *s = 0;
            continue;
        }
        join(cand, cur, "/", comp);
        join(real, tree, cand, "");
        const struct node *c = node_at(real);
        if (c && c->kind == FILE_) return -1;
        if (c && c->kind == LINK) {
            char next[REST];
            if (++hops > MAXSYMLINKS || snprintf(next, sizeof next, "%s/%s", c->text, r) >= (int)sizeof next) return -1;
            memcpy(rest, next, strlen(next) + 1);
            r = rest;
            if (c->text[0] == '/') cur[0] = 0;
            continue;
        }
        put(cur, cand);
    }
    for (int i = 0; volatile_dirs[i]; i++)
        if (under(cur, volatile_dirs[i])) return -1;
    put(out, cur);
    return 0;
}
/* an exclave path's real path, before the wrapper redirect */
static void want_real(const char *v, char *out)
{
    for (size_t n = strlen(v); n > 0; n--) {
        char p[LEN], dir[LEN], d[LEN];
        if (v[n] && v[n] != '/') continue;
        cut(p, v, n);
        int inside = 0;
        for (size_t k = 1; k < n && !inside; k++) {
            if (p[k] != '/') continue;
            cut(d, p, k);
            inside = idd_index(d) != 0;
        }
        if (!inside || !(manifest_owns(p) || absent_inside(p))) continue;
        char *s = strrchr(p, '/');
        cut(d, p, (size_t)(s - p));
        if (tree_dir(d, dir) < 0) join(out, ex_dir, "/.exclave/launcher/unplaced", v + n);
        else {
            char tail[LEN];
            put(tail, v + (s - p));
            join(out, tree, dir, tail);
        }
        return;
    }
    join(out, tree, strcmp(v, "/") == 0 ? "" : v, "");
}
/* What lies at a virtual name, by its owner: 0 with the node, or -errno. A name the tree lacks is ENOENT, whatever
 * kept the kernel from it. Where a directory above the name is one for an identity file's sake, the working
 * directory's or the exclave's, and the tree has a link there, the kernel follows the tree's link (13 item 67). */
static int look(const char *v, char *name, struct node **n)
{
    char real[LEN];
    if (want_host(v)) return host_walk(v, 0, name, n);
    want_real(v, real);
    int r = host_walk(real, 0, name, n);
    return r < 0 && under(real, tree) ? -ENOENT : r; /* a name with no place answers the kernel's own (8.4) */
}
/* a real path's name inside, where it lies in the tree */
static void inside_name(char *p)
{
    char q[LEN];
    if (!under(p, tree)) return;
    put(q, p + strlen(tree));
    put(p, q[0] ? q : "/");
}
/* whether v is an identity directory or a host name below one */
static int at_identity(const char *v)
{
    long host, own;
    prefixes(v, &host, &own);
    return host > 0 && host >= own && want_host(v);
}

struct answer {
    int err;
    int host_follows; /* the kernel follows a link at the end, on the host (8.4) */
    char path[LEN];
};
static void want_walk(const char *path, int mode, struct answer *w)
{
    char rest[REST], cur[LEN] = "", name[LEN];
    int hops = 0, trailing = strlen(path) > 1 && path[strlen(path) - 1] == '/';
    struct node *n;
    memset(w, 0, sizeof *w);
    if (path[0] == '/') snprintf(rest, sizeof rest, "%s", path);
    else {
        char start[LEN];
        put(start, cwd);
        inside_name(start);
        snprintf(rest, sizeof rest, "%s/%s", start, path);
    }
    for (char *r = rest;;) {
        r += strspn(r, "/");
        if (!*r) break;
        size_t k = strcspn(r, "/");
        char comp[LEN], cand[LEN];
        cut(comp, r, k);
        r += k;
        r += strspn(r, "/");
        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            int id = idd_index(cur);
            if (id && id <= N_IDENTITY_DIRS && idd_kind[id - 1] == 2 && want_host(cur)) {
                if ((w->err = host_walk(cur, 1, name, &n)) < 0) return;
                if (++hops > MAXSYMLINKS) goto loop;
                inside_name(name);
                put(cur, strcmp(name, "/") == 0 ? "" : name);
            }
            char *s = strrchr(cur, '/');
            if (s) *s = 0;
            continue;
        }
        join(cand, cur, "/", comp);
        int last = !*r;
        if (strcmp(cand, tree) == 0) { /* the tree's root by its own name, before anything else is asked */
            cur[0] = 0;
            continue;
        }
        if (last && (trailing ? mode & WALK_PARENT : !(mode & WALK_FOLLOW))) {
            put(cur, cand);
            break;
        }
        if (identity_file(cand)) {
            if (!last) {
                w->err = -ENOTDIR;
                return;
            }
            w->host_follows = 1;
            put(cur, cand);
            continue;
        }
        if (!last && on_way(cand)) {
            put(cur, cand);
            continue;
        }
        if (at_identity(cand)) {
            if (!last && idd_index(cand)) {
                put(cur, cand);
                continue;
            }
            w->err = host_walk(cand, 0, name, &n);
            if (w->err < 0) {
                if (!last) return;
                w->err = 0;
            } else if (n->kind == LINK && last) w->host_follows = 1;
            else if (n->kind == LINK) {
                if ((w->err = host_walk(cand, 1, name, &n)) < 0) return;
                if (n->kind != DIR) {
                    w->err = -ENOTDIR;
                    return;
                }
                if (++hops > MAXSYMLINKS) goto loop;
                if (under(name, tree) || want_host(name)) {
                    inside_name(name);
                    put(cur, strcmp(name, "/") == 0 ? "" : name);
                    continue;
                }
            } else if (!last && n->kind != DIR) {
                w->err = -ENOTDIR;
                return;
            }
            put(cur, cand);
            continue;
        }
        int e = look(cand, name, &n);
        if (e < 0) {
            if (!last) {
                w->err = e;
                return;
            }
            put(cur, cand);
            continue;
        }
        if (n == node_at(tree) && want_host(cand)) { /* the tree's root by another name */
            cur[0] = 0;
            continue;
        }
        if (n->kind == LINK) {
            if (++hops > MAXSYMLINKS) goto loop;
            if (last && n->text[strlen(n->text) - 1] == '/') trailing = 1;
            char next[REST];
            if (snprintf(next, sizeof next, "%s/%s", n->text, r) >= (int)sizeof next) fail("a path outgrew the test");
            memcpy(rest, next, strlen(next) + 1);
            r = rest;
            if (n->text[0] == '/') cur[0] = 0;
            continue;
        }
        if (!last && n->kind != DIR) {
            w->err = -ENOTDIR;
            return;
        }
        put(cur, cand);
    }
    join(w->path, cur[0] ? cur : "/", trailing && cur[0] ? "/" : "", "");
    return;
loop:
    w->err = -ELOOP;
}

/* ---------- a world made ---------- */
static const char *const NAMES[] = {"a", "b", "usr", "etc", "lib", "ssl", "certs", "pki", "tls", "x", "tmp", "sss"};
#define COUNT(a) (sizeof(a) / sizeof *(a))
static const char *const DIRS[] = {"/usr",
                                   "/usr/lib",
                                   "/etc",
                                   "/etc/ssl",
                                   "/etc/ssl/certs",
                                   "/etc/pki",
                                   "/etc/pki/tls",
                                   "/etc/pki/tls/certs",
                                   "/etc/ssl/certs/java",
                                   "/var",
                                   "/var/lib",
                                   "/var/lib/sss",
                                   "/tmp",
                                   "/home",
                                   "/home/a",
                                   "/x",
                                   "/a",
                                   "/a/b",
                                   "/a/b/x"};

static struct node *add(const char *path, enum kind k)
{
    if (n_nodes == MAX_NODES) fail("the world outgrew the test");
    struct node *n = &nodes[n_nodes++];
    memset(n, 0, sizeof *n);
    put(n->path, path);
    n->len = strlen(path);
    n->kind = k;
    return n;
}
/* the directories on the way to path, made where they are missing. Answers 0 where something else is in the way. */
static int way(const char *path)
{
    for (size_t i = 1; path[i]; i++) {
        char p[LEN];
        if (path[i] != '/') continue;
        cut(p, path, i);
        const struct node *n = node_at(p);
        if (!n) add(p, DIR);
        else if (n->kind != DIR) return 0;
    }
    return 1;
}
/* a path a program or a link might name: an entry of the world by its virtual name, or names at random, then spoilt */
static void any_path(char *out, int relative)
{
    char p[LEN] = "";
    if (below(4)) {
        put(p, nodes[below((unsigned)n_nodes)].path);
        if (below(8)) inside_name(p);
        if (strcmp(p, "/") == 0) p[0] = 0;
    }
    unsigned more = below(3);
    for (unsigned i = 0; i < more; i++) {
        char q[LEN];
        const char *c = below(4) == 0 ? ".." : below(8) == 0 ? "." : NAMES[below(COUNT(NAMES))];
        if (strlen(p) > 80) break;
        join(q, p, below(8) ? "/" : "//", c);
        put(p, q);
    }
    if (!p[0]) put(p, "/");
    if (relative) {
        char q[LEN];
        const char *s = p + strspn(p, "/");
        /* the tail of it, sometimes up from where it is read */
        for (unsigned i = below(3); i > 0 && strchr(s, '/'); i--) s = strchr(s, '/') + strspn(strchr(s, '/'), "/");
        join(q, below(3) == 0 ? "../" : "", s, "");
        put(p, q[0] ? q : ".");
    }
    if (below(8) == 0 && p[strlen(p) - 1] != '/') join(out, p, "/", "");
    else put(out, p);
}
static void fill(const char *under_dir, int links)
{
    char p[LEN];
    for (size_t i = 0; i < COUNT(DIRS); i++) {
        if (below(3) == 0) continue;
        join(p, under_dir, DIRS[i], "");
        if (node_at(p) || !way(p)) continue;
        if (links && below(8) == 0) any_path(add(p, LINK)->text, below(2) == 0);
        else add(p, below(16) ? DIR : FILE_);
    }
    for (int i = 0; i < N_IDENTITY; i++) {
        join(p, under_dir, identity_files[i], "");
        if (below(2) || node_at(p) || !way(p)) continue;
        if (below(3) == 0) any_path(add(p, LINK)->text, below(2) == 0);
        else add(p, FILE_);
    }
    for (unsigned i = 8 + below(16); i > 0; i--) {
        join(p, under_dir, DIRS[below(COUNT(DIRS))], "/");
        size_t n = strlen(p);
        snprintf(p + n, sizeof p - n, "%s", NAMES[below(COUNT(NAMES))]);
        if (node_at(p) || !way(p)) continue;
        if (below(2)) any_path(add(p, LINK)->text, below(2) == 0);
        else add(p, below(2) ? DIR : FILE_);
    }
}
static void make_world(void)
{
    static const char *const homes[] = {"/x/e.exclave", "/home/a/e.exclave", "/usr/lib/e.exclave", "/a/b/x/e.exclave",
                                        "/etc/e.exclave"};
    char p[LEN];
    n_nodes = 0;
    alias[0] = 0;
    memset(fd_open, 0, sizeof fd_open);
    openat2_works = below(4) != 0;
    add("", DIR);
    put(ex_dir, homes[below(COUNT(homes))]);
    join(tree, ex_dir, "/tree", "");
    join(p, ex_dir, "/.exclave/launcher", "");
    way(p);
    add(p, FILE_)->wrapper = 1;
    add(tree, DIR);
    fill("", 1);
    fill(tree, 1);
    /* a program of the tree's, its wrapper and its original */
    join(p, tree, "/usr/lib/.real/prog", "");
    if (way(p)) {
        add(p, FILE_);
        join(p, tree, "/usr/lib/prog", "");
        add(p, FILE_)->wrapper = 1;
    }
    if (below(4) == 0) {
        const char *at = below(2) ? "/x/alias" : "/home/alias";
        if (!node_at(at) && way(at)) {
            add(at, DIR);
            put(alias, at);
        }
    }
    n_records = (int)below(4);
    for (int i = 0; i < n_records; i++) {
        if (below(3)) join(records[i], DIRS[below(COUNT(DIRS))], "/", NAMES[below(COUNT(NAMES))]);
        else put(records[i], below(2) ? identity_files[below(N_IDENTITY)] : identity_dirs[below(N_IDENTITY_DIRS)]);
    }
    put(cwd, "/");
    for (int i = 0; i < 20; i++) {
        const struct node *n = &nodes[below((unsigned)n_nodes)];
        if (n->kind != DIR || !n->path[0]) continue;
        put(cwd, n->path);
        break;
    }
}
/* The launcher's state as a new process has it, then its start in this world */
/* world_told on a told value with a byte changed, or cut short. Whatever it answers, it reads nothing past the value,
 * and it takes no cut one for the whole. */
static void misread(const char *told)
{
    static struct world w;
    char bad[WORLD_MAX];
    size_t n = strlen(told);
    if (!n) fail("a launcher tells nothing");
    for (int i = 0; i < 20; i++) {
        size_t len = i & 1 ? below((unsigned)n) : n;
        char *exact = malloc(len ? len : 1); /* its end is the sanitiser's to watch */
        memcpy(bad, told, n + 1);
        if (!(i & 1)) bad[below((unsigned)n)] = "0129:./wodfhilamp\xff"[below(18)];
        memcpy(exact, bad, len);
        memset(&w, 0, sizeof w);
        int r = world_told(&w, exact, len);
        if (len < n && r == WORLD_WHOLE) fail("a value cut at %zu read as whole: %s", len, told);
        free(exact);
    }
}
static int told_world; /* the launcher of this world is told it by another */
static void start(void)
{
    char p[LEN];
    arena_reset();
    memset(&C, 0, sizeof C);
    memset(rules, 0, sizeof rules);
    memset(first_slots, 0, sizeof first_slots);
    if (full_table.slot) memset(full_table.slot, 0, CACHE_SLOTS * sizeof(struct slot));
    live = &first_table;
    used = filled = 0;
    full = 0;
    rule_mask = RULE_SLOTS - 1;
    nrules = root_flags = 0;
    tree_once = no_openat2 = 0;
    memset(&S, 0, sizeof S);
    S.pid = S.tid = 1000;
    join(p, ex_dir, "/.exclave/launcher", "");
    C.dir = arena_str(ex_dir, strlen(ex_dir));
    C.root = arena_str(tree, strlen(tree));
    C.rootlen = (long)strlen(tree);
    C.launcher = arena_str(p, strlen(p));
    C.launcher_dev = 0x801;
    C.launcher_ino = 1;
    C.launcher_size = 77777;
    C.program = C.exe = "/usr/lib/prog";
    struct kstat st;
    const struct node *root = node_at(tree);
    if (!root) fail("the world has no tree");
    fill_stat(&st, root);
    C.root_dev = st.st_dev;
    C.root_ino = st.st_ino;
    /* half the time by a launcher that gathers the world, and half by one the first tells it (8.1.7) */
    static char told[WORLD_MAX];
    int how = WORLD_NONE;
    if (told_world) {
        const char *var = 0;
        for (int i = 0; i < n_records; i++) C.w.own[C.w.nown++] = records[i];
        vis_init(&S, WORLD_NONE);
        var = strchr(C.worldvar, '=') + 1;
        snprintf(told, sizeof told, "%s", var);
        memset(&C.w, 0, sizeof C.w);
        memset(rules, 0, sizeof rules);
        rule_mask = RULE_SLOTS - 1;
        nrules = root_flags = 0;
        misread(told);
        how = world_told(&C.w, told, strlen(told));
        if (how != WORLD_WHOLE) fail("a launcher reads %d of the world it is told: %s", how, told);
        asked_of_host = 0;
    } else
        for (int i = 0; i < n_records; i++) C.w.own[C.w.nown++] = records[i];
    vis_init(&S, how);
    if (told_world) {
        if (asked_of_host) fail("a launcher told the world made %lu syscalls for it", asked_of_host);
        if (strcmp(strchr(C.worldvar, '=') + 1, told) != 0) fail("told %s, a launcher tells %s", told, C.worldvar);
    }
    want_start();
}

static char why[4 * LEN + 128];
static unsigned long helds; /* the walks that left a descriptor */
#define DIFFERS(...) return snprintf(why, sizeof why, __VA_ARGS__) > 0
/* The target the handlers read (target_from_walk), against the world itself: whose the name is, what it is and where.
 * v is the walk's answer, with its trailing slash. */
static int target_differs(const char *v, int mode)
{
    static char tv[PATH_MAX], real[PATH_MAX];
    char bare[LEN], want[LEN], name[LEN];
    struct node *at;
    snprintf(tv, sizeof tv, "%s", v);
    S.t = (struct target){.v = tv, .real = real, .given = S.given, .dfd = AT_FDCWD};
    target_from_walk(&S, (mode & WALK_PARENT) != 0);
    const struct target *t = &S.t;
    size_t n = strlen(v);
    int slash = n > 1 && v[n - 1] == '/';
    cut(bare, v, n - (size_t)slash);
    int host = want_host(bare);
    if (strcmp(tv, v) != 0) DIFFERS("%.500s: the target's path is %.500s", v, tv);
    if (t->ours == host) DIFFERS("%.500s: the target is %s", v, host ? "ours" : "the host's");
    if (t->slash != slash) DIFFERS("%.500s: the target's slash is %d", v, t->slash);
    if (t->as_given) DIFFERS("%.500s: a path from the working directory is re-issued as given", v);
    if (host) {
        /* what the walk says is missing, where it is the walk that looks the name up, is so by the host's answer */
        if (!t->kind && !t->err) return 0;
        int looked = !(mode & WALK_PARENT) && ((mode & WALK_FOLLOW) || slash), e = host_walk(bare, 0, name, &at);
        if (t->kind != CK_NONE || !looked || t->err != e || e >= 0)
            DIFFERS("%.500s: a host path's target has kind %d and error %ld, not %d", v, t->kind, t->err, e);
        return 0;
    }
    /* a slash is a part of the lookup, unless the name is looked up in its parent */
    want_real(bare, want);
    int e = host_walk(want, 0, name, &at), kind = CK_NONE;
    /* a name is absent under a file or a looping link that the walk passed on the way to an identity file */
    if ((e == -ENOTDIR || e == -ELOOP) && under(want, tree)) e = -ENOENT;
    if (e == 0) kind = at->kind == DIR ? CK_DIR : at->kind == LINK ? CK_LINK : at->wrapper ? CK_WRAPPER : CK_FILE;
    if (e == 0 && slash && !(mode & WALK_PARENT) && at->kind != DIR) kind = CK_NONE, e = -ENOTDIR;
    if (t->kind != kind) DIFFERS("%.500s: the target's kind is %d, and the tree's is %d", v, t->kind, kind);
    if (t->err != e) DIFFERS("%.500s: the target's error is %ld, and the kernel's %d", v, t->err, e);
    return 0;
}
/* a path asked both ways in the world as it stands: 0 where the answers agree, 1 with why where they do not */
static int differs(const char *path, int mode)
{
    static char out[PATH_MAX], real[PATH_MAX], tmp[PATH_MAX];
    struct answer w;
    want_walk(path, mode, &w);
    int hold = below(2) ? WALK_HOLD : 0;
    int r = canon(&S, path, AT_FDCWD, mode | hold, out);
    /* a descriptor the walk leaves is asked for, and is on the very file the walk names, a host's and no link */
    if (S.held >= 0) {
        struct node *n;
        char name[LEN];
        fd_open[S.held - 3] = 0;
        helds++;
        if (!hold || r || strcmp(out, fds[S.held - 3]) != 0 || !want_host(out) || host_walk(out, 0, name, &n) < 0 ||
            n->kind == LINK)
            DIFFERS("canon answers %d %.500s, and holds %s", r, r ? "" : out, fds[S.held - 3]);
    }
    if (r != w.err) DIFFERS("canon answers %d, and the walk stated plainly %d %s", r, w.err, w.path);
    for (int i = 0; i < FDS; i++)
        if (fd_open[i]) DIFFERS("canon left %s open", fds[i]);
    if (r < 0) return 0;
    if (strcmp(out, w.path) != 0) DIFFERS("canon answers %.500s, and the walk stated plainly %s", out, w.path);
    if ((S.follow_end == 2) != w.host_follows) DIFFERS("%.500s: canon's follow_end is %d", out, S.follow_end);
    if (target_differs(out, mode)) return 1;
    size_t n = strlen(out);
    if (n > 1 && out[n - 1] == '/') out[--n] = 0;
    int host = want_host(out);
    if (is_exclave_path(out) == host)
        DIFFERS("%.500s is the %s, and vis.c says not", out, host ? "host's" : "exclave's");
    if (host) return 0;
    /* an exclave path never leaves the tree, but for one with no place (8.4) */
    char want[LEN], name[LEN];
    struct node *at;
    want_real(out, want);
    if (strcmp(to_real_exec(out, real), want) != 0) DIFFERS("%.500s is at %s, and vis.c says %.500s", out, want, real);
    if (host_walk(want, 0, name, &at) == 0 && at->wrapper && under(want, tree))
        join(want, tree, "/usr/lib/.real/prog", "");
    if (strcmp(to_real(out, real, tmp), want) != 0) DIFFERS("%.500s is re-issued at %s, not %.500s", out, want, real);
    return 0;
}
/* the same in the world begun again. It is asked twice, since the second answer comes from the cache. */
static int still(const char *path, int mode)
{
    start();
    if (differs(path, mode)) return 1;
    return differs(path, mode);
}
/* the difference in the smallest world that still shows one: every node and record it does without is taken away */
__attribute__((noreturn)) static void report(const char *path, int mode)
{
    static const char *const MODES[] = {"no-follow", "follow", "parent", "follow, parent"};
    static struct node kept[MAX_NODES];
    for (int again = 1; again;) {
        again = 0;
        for (int i = n_nodes - 1; i > 0; i--) {
            char gone[LEN];
            int n = n_nodes, j = 0;
            put(gone, nodes[i].path);
            if (under(tree, gone) || under(cwd, gone) || strstr(gone, "/.exclave") || nodes[i].wrapper) continue;
            memcpy(kept, nodes, sizeof kept);
            for (int k = 0; k < n; k++)
                if (!under(nodes[k].path, gone)) nodes[j++] = nodes[k];
            n_nodes = j;
            if (still(path, mode)) {
                again = 1;
                i = n_nodes;
                continue;
            }
            memcpy(nodes, kept, sizeof kept);
            n_nodes = n;
        }
        for (int i = n_records - 1; i >= 0; i--) {
            char gone[LEN];
            put(gone, records[i]);
            put(records[i], records[--n_records]);
            if (still(path, mode)) again = 1;
            else {
                put(records[n_records++], records[i]);
                put(records[i], gone);
            }
        }
    }
    if (!still(path, mode)) differs(path, mode);
    fail("%s (%s): %s", path, MODES[mode], why);
}

int main(int argc, char **argv)
{
    unsigned long worlds = 0, asked = 0, most = 400;
    double seconds = argc > 2 ? strtod(argv[2], 0) : 0;
    seed = argc > 1 ? strtoul(argv[1], 0, 10) : 1;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (;; worlds++) {
        if (seconds > 0) {
            clock_gettime(CLOCK_MONOTONIC, &b);
            if ((double)(b.tv_sec - a.tv_sec) >= seconds) break;
        } else if (worlds == most) break;
        world_no = worlds;
        state = (seed * 1000003 + worlds) * 0x9E3779B97F4A7C15ULL | 1;
        make_world();
        told_world = (int)(worlds & 1);
        start();
        for (int i = 0; i < 100; i++) {
            char path[LEN];
            any_path(path, below(4) == 0);
            int mode = (int)below(4);
            if (differs(path, mode)) report(path, mode);
            asked++;
        }
    }
    if (!helds && asked > 10000) fail("no walk of %lu left a descriptor on a host file", asked);
    printf("PASS walk: %lu paths in %lu worlds of links agree with the walk and the rule stated plainly\n", asked,
           worlds);
    return 0;
}
