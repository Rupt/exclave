/* vis.c — the visibility rule (DESIGN.md section 8) and wrapper redirect (7.4.4).
 *
 * Decides whether a virtual path is the host's or the exclave's, and turns it
 * into a real path. Startup builds the table once from the tree, the manifest,
 * the working directory and the host identity files.
 */
#include "common.h"

static const char *volatile_dirs[] = {"/proc", "/dev", "/sys", "/tmp", "/var/tmp", "/run", 0};
/* 8.1.5: the host's by default. An own record naming one exactly removes it. /etc/localtime is the host's zone, a TZif
 * file any libc reads through the host's link into its zoneinfo. TZ is dropped at the border (6.2). The trust bundles
 * and Java's keystores come in pairs, Debian's path and Red Hat's. */
static const char *identity_files[] = {"/etc/passwd",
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
static const char *identity_dirs[] = {"/etc/ssl/certs", "/etc/pki/tls/certs", "/var/lib/sss", 0};
_Static_assert(sizeof identity_dirs / sizeof identity_dirs[0] == N_IDENTITY_DIRS + 1,
               "N_IDENTITY_DIRS counts the identity directories");
/* identity files the host lacks, whose copies are the exclave's (8.1.5). Where one lies in an identity directory the
 * host has, the rule names it the exclave's (rule_build). */
static const char *absent[N_IDENTITY];
static int nabsent;
/* the real path of each such copy, and of each path an own record makes the exclave's inside an identity directory.
 * Its directory is the one the tree resolves, where the tool places a copy. */
static const char *absent_real[N_IDENTITY + MAX_OWN_RECORDS];
static size_t absent_real_len[N_IDENTITY + MAX_OWN_RECORDS];
/* the directory the kernel named at startup for each identity directory whose host name is a link (vis_init) */
static const char *link_reached[N_IDENTITY_DIRS];
static const char *mapped_v[N_IDENTITY + MAX_OWN_RECORDS]; /* the virtual path each stands for, for from_real */
static int nmapped;

/* a top-level directory of the tree that the start cannot read, by its real path */
static __attribute__((noreturn)) void top_die(const char *real, long err)
{ die("cannot read a top-level directory of tree/", real, err); }

/* Does the directory path, relative to dfd, hold anything but . and ..? 1 where it does, 0 where it is empty, or the
 * negative errno of a read that could not say.
 * - It reads until an entry or the end, since only a read that returns nothing proves a directory empty.
 * - A directory that cannot be listed is not a placeholder. It counts as the exclave's.
 * - A failure that is not the directory's own, no descriptor left or an I/O error, is an error, never a silent answer
 *   of "the host's" (6.3).
 * - The descriptor is borrowed under the hard limit where the soft one is full (7.4.5).
 * - The buffer is on the stack, the handler's as well as the start's (7.5.4). It is small: . and .., 24 bytes each,
 *   and one more entry of a short name, so a directory that holds anything mostly says so in its first read.
 * - An entry the buffer cannot hold makes getdents64 answer EINVAL (fs/readdir.c, filldir64). It is an entry all the
 *   same. */
static int dir_nonempty(int dfd, const char *path)
{
    unsigned long buf[11];
    long fd = open_borrowed(dfd, path, O_RDONLY | O_DIRECTORY);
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

/* the top-level directories of the tree the start has not read (8.1.1), or 0 for one read since. Each is held by its
 * virtual name, the tail of its real path in the arena, so the read needs no buffer to spell it. Startup's only: from
 * rule_build on, the rule's entry holds the name and says whether the directory was read (R_TOP). */
static const char *top[MAX_UNREAD_TOP];
static int ntop;
/* where the tree's entries start in C.own, after the manifest's own records. The tree has 256 slots of its own. */
static int own_at;

static void own_top(const char *v)
{
    if (C.nown - own_at >= MAX_TOP_LEVEL)
        die("more than " ASM_STR(MAX_TOP_LEVEL) " top-level entries in tree/", C.root, 0);
    C.own[C.nown++] = v;
}
/* startup: reads top[k] after all. It is the exclave's where it holds anything, and no longer waits. */
static void top_read_now(int k)
{
    const char *v = top[k];
    if (!v) return;
    top[k] = 0;
    int r = dir_nonempty(AT_FDCWD, v - C.rootlen);
    if (r < 0) top_die(v - C.rootlen, r);
    if (r) own_top(v);
}

/* 8.1.1: the exclave owns every top-level entry of its tree that is not an empty directory. The start reads the tree's
 * top level, so an edited tree needs no index to be refreshed.
 * - An entry that is not a directory is the exclave's.
 * - A directory is noted, to be read when a path first reaches it (rule_flags). A start that never names /srv need
 *   not learn whether it is empty (16.6 item 11).
 * - A volatile directory is neither read nor noted, and takes no slot (8.1.3).
 * - A directory past the MAX_UNREAD_TOP noted, or whose real path would not fit PATH_MAX, is read here, by its name in
 *   tree/.
 * - Where the entries and the directories noted could together exceed the table's 256, every directory is read here,
 *   since a placeholder takes no slot.
 * The parser adds the manifest's own records before this runs. The listing is read into S->rest. */
static void own_from_tree(struct scratch *S)
{
    char *buf = S->rest;
    long fd = sys_open(C.root, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) die("cannot read tree/", C.root, fd);
    own_at = C.nown;
    ntop = 0;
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
                type = (st.st_mode & S_IFMT) == S_IFDIR ? DT_DIR : (st.st_mode & S_IFMT) == S_IFLNK ? DT_LNK : DT_REG;
            }
            size_t l = xstrlen(d->d_name);
            if (type == DT_DIR && ntop < MAX_UNREAD_TOP && (size_t)C.rootlen + 1 + l < PATH_MAX) {
                char *real = arena_alloc((size_t)C.rootlen + 1 + l + 1);
                xmemcpy(real, C.root, (size_t)C.rootlen);
                real[C.rootlen] = '/';
                xmemcpy(real + C.rootlen + 1, d->d_name, l + 1);
                top[ntop++] = real + C.rootlen;
                continue;
            }
            if (type == DT_DIR) {
                int r = dir_nonempty((int)fd, d->d_name);
                if (r < 0) {
                    scpy(S->tmp, C.root, PATH_MAX);
                    scat(S->tmp, "/", PATH_MAX);
                    scat(S->tmp, d->d_name, PATH_MAX);
                    top_die(S->tmp, r);
                }
                /* a placeholder: ls / shows it, the host owns it */
                if (!r) continue;
            }
            char *v = arena_alloc(l + 2);
            v[0] = '/';
            xmemcpy(v + 1, d->d_name, l + 1);
            own_top(v);
        }
    }
    sys_close((int)fd);
    if (C.nown - own_at + ntop > MAX_TOP_LEVEL)
        for (int k = 0; k < ntop; k++) top_read_now(k);
}

/* 8.1.5: the identity files and directories join the host table unless an own record names one. By construction the
 * table has room for them after the manifest's records. */
static void host_default(const char *v, int is_dir)
{
    for (int j = 0; j < C.nown; j++)
        if (xstrcmp(C.own[j], v) == 0) return;
    if (C.nhost >= (int)(sizeof C.host / sizeof C.host[0])) die("host table full", v, 0);
    C.host[C.nhost].v = v;
    C.host[C.nhost].r = v;
    C.host[C.nhost].is_file = 0;
    C.host[C.nhost].is_identity_dir = is_dir;
    C.host[C.nhost].is_link = 0;
    C.nhost++;
}
static void identity_defaults(void)
{
    for (int i = 0; i < N_IDENTITY; i++) host_default(identity_files[i], 0);
    for (int i = 0; i < N_IDENTITY_DIRS; i++) host_default(identity_dirs[i], 1);
}

/* 6.2: a data directory is never executed and never a loader */
int vis_in_data(const char *v)
{
    for (int i = 0; i < C.ndata; i++)
        if (starts_dir(v, C.data[i])) return 1;
    return 0;
}

static void rule_build(struct scratch *S);
static void claim_cwd(struct scratch *S, const char *given);

void vis_init(struct scratch *S, const char *cwd)
{
    int nrec = C.nhost; /* the manifest's host records come first */
    identity_defaults();
    own_from_tree(S);
    /* identity files and directories and host records: resolve each on the host, and drop the ones the host lacks */
    int n = 0, nextra = 0;
    const char *extra[N_IDENTITY_DIRS] = {0};
    nabsent = 0;
    for (int i = 0; i < C.nhost; i++) {
        struct kstat st;
        const char *v = C.host[i].v;
        int idir = C.host[i].is_identity_dir, ifile = !idir && i >= nrec;
        if (sys_lstat(v, &st) < 0) {
            log_msg("host path absent, using the exclave's", v);
            if (ifile) absent[nabsent++] = v;
            continue;
        }
        if ((st.st_mode & S_IFMT) == S_IFDIR) {
            C.host[n] = C.host[i];
            C.host[n].is_file = 0;
            n++;
            continue;
        }
        /* An identity directory that is a host link. The name stays an identity directory, passed by name and
         * followed by the kernel at each call. The directory the host resolves it to, as the kernel names it, is one
         * too at its own name, where a working directory or a descriptor there is named (8.4). One that leads to no
         * directory, to the root itself, or that the kernel names outside this root, is the exclave's. */
        if (idir) {
            char *dir = S->tmp;
            long fd = (st.st_mode & S_IFMT) == S_IFLNK ? sys_open(v, O_PATH | O_CLOEXEC | O_DIRECTORY, 0) : -ENOTDIR;
            long len = fd >= 0 ? fd_real_path((int)fd, dir) : -1;
            if (fd >= 0) sys_close((int)fd);
            if (len <= 0 || dir[0] != '/' || !dir[1]) {
                log_msg("host path unresolvable, using the exclave's", v);
                continue;
            }
            /* one at most for each identity directory, by construction */
            if (nextra >= N_IDENTITY_DIRS) die("host table full", dir, 0);
            C.host[n] = C.host[i];
            C.host[n].is_file = 0;
            C.host[n].is_link = nextra + 1;
            n++;
            extra[nextra] = link_reached[nextra] = arena_str(dir, (size_t)len);
            nextra++;
            continue;
        }
        /* a file, or a link the host resolves. The host's name is its real path, so a call follows the host's link as
         * the host has it at that moment, in the host's space (8.4). */
        if ((st.st_mode & S_IFMT) == S_IFLNK && sys_stat(v, &st) < 0) {
            log_msg("host path unresolvable, using the exclave's", v);
            if (ifile) absent[nabsent++] = v;
            continue;
        }
        C.host[n].v = C.host[n].r = v;
        C.host[n].is_file = 1;
        C.host[n].is_identity_dir = 0;
        C.host[n].is_link = 0;
        n++;
    }
    for (int i = 0; i < nextra; i++) {
        /* An own record naming the directory reached removes it, as it removes any default (8.1.5). So does a
         * top-level directory of the tree by that name that holds anything, which is read here to say. */
        for (int k = 0; k < ntop; k++)
            if (top[k] && xstrcmp(top[k], extra[i]) == 0) top_read_now(k);
        int owned = 0;
        for (int j = 0; j < C.nown && !owned; j++) owned = xstrcmp(C.own[j], extra[i]) == 0;
        if (owned) continue;
        C.host[n].v = C.host[n].r = extra[i];
        C.host[n].is_file = 0;
        C.host[n].is_identity_dir = 1;
        C.host[n].is_link = 0;
        n++;
    }
    C.nhost = n;
    rule_build(S);
    claim_cwd(S, cwd);
}

/* The rule compiled (DESIGN.md 16.2, 16.6 item 3). One table built at startup holds every string the rule matches a
 * path against, with what it is: an owned path, a host record, an identity file, a volatile directory, and every
 * proper ancestor of an identity file.
 *
 * starts_dir(v, p) holds exactly when p is v cut at a '/' or at its end. One pass over v, hashing as it goes and
 * looking up each cut, therefore finds every prefix the rule can match. A path's answer costs one pass over its length.
 *
 * The table is written once before anything traps and only read afterwards, but for one word. The flags of a
 * top-level directory not yet read (R_TOP) change once, by a compare-and-swap, to what its read found (top_settle).
 * Whichever thread, nested handler or vfork child reads it first makes the change. No entry is added and no string
 * moves, so a lookup beside the change finds what it would have found before or after it. */
/* - R_IDDIR: an identity directory the host has (8.4). R_IDLINK where its host name is a link.
 * - R_EXREAL: an exclave path in an identity directory the host has, at absent_real[mapped], and its subtree
 *   (rule_build).
 * - R_TOP: a top-level directory of the tree that no path has reached, the exclave's if it holds anything (8.1.1).
 *   Its string is the tail of its real path. */
enum {
    R_OWN = 1,
    R_HOSTDIR = 2,
    R_HOSTFILE = 4,
    R_VOLATILE = 8,
    R_LEADS = 16,
    R_IDDIR = 32,
    R_IDLINK = 64,
    R_EXREAL = 128,
    R_TOP = 256
};
#define RULE_SLOTS 2048
static struct rule {
    const char *s;
    unsigned len;
    volatile unsigned flags;
    int host;   /* R_HOSTFILE: the index of the file's record */
    int mapped; /* R_EXREAL: the index of its real path in absent_real; R_IDLINK: of its target in link_reached */
} rules[RULE_SLOTS];
static int nrules;                                             /* entries placed, at most half the slots in use */
/* the slots in use, less one. They are the first of the table, enough for twice the entries rule_build can place, so
 * the pages a start touches are the ones its entries need (16.6 item 9). */
static unsigned rule_mask = RULE_SLOTS - 1;
/* a rule string "/", which starts_dir lets match every absolute path */
static int root_flags;
/* the exclave's directory's length, for the subtree there that vis_is_host gives the host */
static unsigned dir_len;

static unsigned long rule_hash(unsigned long h, char c) { return (h ^ (unsigned char)c) * 1099511628211UL; }
#define RULE_BASIS 1469598103934665603UL
static struct rule *rule_find(const char *v, unsigned len, unsigned long h)
{
    for (unsigned i = (unsigned)h & rule_mask, n = 0; n <= rule_mask; i = (i + 1) & rule_mask, n++) {
        if (!rules[i].s) return 0;
        if (rules[i].len == len && xmemcmp(rules[i].s, v, len) == 0) return &rules[i];
    }
    return 0;
}
static struct rule *rule_add(const char *v, unsigned len, unsigned flags, int host)
{
    if (len == 1 && v[0] == '/') {
        root_flags |= (int)flags;
        return 0;
    }
    unsigned long h = RULE_BASIS;
    for (unsigned i = 0; i < len; i++) h = rule_hash(h, v[i]);
    struct rule *r = rule_find(v, len, h);
    if (!r) {
        unsigned i = (unsigned)h & rule_mask;
        while (rules[i].s) i = (i + 1) & rule_mask;
        /* slack left, so that a probe always meets an empty slot */
        if (++nrules > (int)(rule_mask + 1) / 2) die("visibility table full", v, 0);
        r = &rules[i];
        r->s = v;
        r->len = len;
        r->host = -1;
        r->mapped = -1;
    }
    /* a file named twice keeps the first record the scans found */
    if ((flags & R_HOSTFILE) && !(r->flags & R_HOSTFILE)) r->host = host;
    r->flags |= flags;
    return r;
}
static const char *tree_real_of(struct scratch *S, const char *v);
/* an exclave path in an identity directory the host has, at its directory as the tree resolves it (8.4) */
static void rule_map(struct scratch *S, const char *v)
{
    /* the identity files and the own records bound the table, by construction */
    if (nmapped >= (int)(sizeof absent_real / sizeof absent_real[0])) die("mapping table full", v, 0);
    struct rule *r = rule_add(v, (unsigned)xstrlen(v), R_EXREAL, -1);
    if (!r || r->mapped >= 0) return;
    absent_real[nmapped] = tree_real_of(S, v);
    absent_real_len[nmapped] = xstrlen(absent_real[nmapped]);
    mapped_v[nmapped] = v;
    r->mapped = nmapped++;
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
    /* S->v holds, across calls, the longest path whose every component this start found a directory. rule_build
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
    if (placed && xstrlen(real) + xstrlen(base) < PATH_MAX) {
        scat(real, base, PATH_MAX);
        return arena_str(real, xstrlen(real));
    }
    scpy(real, C.launcher, PATH_MAX);
    scat(real, "/unplaced", PATH_MAX);
    return arena_str(real, xstrlen(real));
}

static void rule_build(struct scratch *S)
{
    S->v[0] = 0;                                              /* tree_real_of's known chain */
    dir_len = (unsigned)xstrlen(C.dir);
    unsigned most = (unsigned)C.nown + (unsigned)ntop + (unsigned)nabsent +
                    (unsigned)(sizeof volatile_dirs / sizeof volatile_dirs[0]);
    for (int i = 0; i < C.nhost; i++)
        for (const char *p = C.host[i].v; *p; p++) most += *p == '/';
    /* the directories on the way to an absent identity file, which the walk takes as directories */
    for (int i = 0; i < nabsent; i++)
        for (const char *p = absent[i]; *p; p++) most += *p == '/';
    while (rule_mask + 1 > 64 && rule_mask / 2 + 1 >= 2 * most) rule_mask /= 2;
    for (int i = 0; i < C.nown; i++) rule_add(C.own[i], (unsigned)xstrlen(C.own[i]), R_OWN, -1);
    /* A top-level directory not yet read. Its entry's string is the one in the arena, whatever record named the path
     * first. One an own record names is the exclave's whatever it holds, and is never read. */
    for (int k = 0; k < ntop; k++) {
        struct rule *r = top[k] ? rule_add(top[k], (unsigned)xstrlen(top[k]), 0, -1) : 0;
        if (!r || (r->flags & R_OWN)) continue;
        r->s = top[k];
        r->flags |= R_TOP;
    }
    for (int i = 0; volatile_dirs[i]; i++)
        rule_add(volatile_dirs[i], (unsigned)xstrlen(volatile_dirs[i]), R_VOLATILE, -1);
    for (int i = 0; i < C.nhost; i++) {
        const char *v = C.host[i].v;
        unsigned len = (unsigned)xstrlen(v);
        if (!C.host[i].is_file) {
            rule_add(v, len, R_HOSTDIR, -1);
            /* an identity directory's way is made of directories, as an identity file's is (8.1.5) */
            if (C.host[i].is_identity_dir) {
                struct rule *r = rule_add(v, len, R_IDDIR | (C.host[i].is_link ? R_IDLINK : 0), -1);
                if (C.host[i].is_link && r) r->mapped = C.host[i].is_link - 1; /* its index in link_reached */
                for (unsigned k = 1; k < len; k++)
                    if (v[k] == '/') rule_add(v, k, R_LEADS, -1);
                if (v[0] == '/') root_flags |= R_LEADS;
            }
            continue;
        }
        rule_add(v, len, R_HOSTFILE, i);
        /* the directories on the way to it */
        for (unsigned k = 1; k < len; k++)
            if (v[k] == '/') rule_add(v, k, R_LEADS, -1);
        /* and the root, which starts_dir lets lead to every absolute path */
        if (v[0] == '/') root_flags |= R_LEADS;
    }
    /* 8.1.5: an identity file the host lacks, in an identity directory the host has, is the exclave's copy. The walk
     * asks the rule of every name below the directory before the host's entry (8.4). The directories between are
     * directories to it, as the way to any identity file is, so it reaches the copy where the host lacks them. */
    for (int i = 0; i < nabsent; i++)
        for (int j = 0; j < C.nhost; j++) {
            const char *d = C.host[j].v;
            if (!C.host[j].is_identity_dir || !starts_dir(absent[i], d) || !xstrcmp(absent[i], d)) continue;
            unsigned len = (unsigned)xstrlen(absent[i]);
            rule_add(absent[i], len, R_OWN, -1);
            rule_map(S, absent[i]);
            for (unsigned k = (unsigned)xstrlen(d) + 1; k < len; k++)
                if (absent[i][k] == '/') rule_add(absent[i], k, R_LEADS, -1);
            break;
        }
    /* An own record inside an identity directory the host has. The walk reaches it through the host's directory, so
     * the tree's links on the way to it are followed in the tree, as for an identity file's copy. */
    for (int i = 0; i < C.nown; i++)
        for (int j = 0; j < C.nhost; j++) {
            const char *d = C.host[j].v;
            if (!C.host[j].is_identity_dir || !starts_dir(C.own[i], d) || !xstrcmp(C.own[i], d)) continue;
            rule_map(S, C.own[i]);
            break;
        }
}

/* 8.1.1: reads the top-level directory of r, an R_TOP entry. Answers its flags from then on, R_TOP gone and R_OWN set
 * where the directory holds anything. A read that could not say answers its negative errno and leaves the entry as it
 * was, for the next path to ask again. Whoever reads first decides. A thread, nested handler or vfork child that read
 * beside it takes the answer already there, so the word changes once. */
static long top_settle(struct rule *r)
{
    unsigned fl = r->flags;
    if (!(fl & R_TOP)) return fl;
    int k = dir_nonempty(AT_FDCWD, r->s - C.rootlen);
    if (k < 0) return k;
    unsigned now = (fl & ~(unsigned)R_TOP) | (k ? R_OWN : 0);
    unsigned was = __sync_val_compare_and_swap(&r->flags, fl, now);
    return was == fl ? now : was;
}
/* an entry's flags, reading a top-level directory not yet read first. Where that read fails, *err is its error and
 * the directory counts as the exclave's for this question.
 * - A walk answers the error (vis_owned, 13 item 64), since a handler does not end a program for a call it can refuse.
 * - A question with no error to give, of a descriptor's name say, fails closed, never to the host (6.3). */
static unsigned rule_flags(struct rule *r, int *err)
{
    unsigned fl = r->flags;
    if (!(fl & R_TOP)) return fl;
    long s = top_settle(r);
    if (s >= 0) return (unsigned)s;
    *err = (int)s;
    return (fl & ~(unsigned)R_TOP) | R_OWN;
}

/* what the rule's strings say of v: the identity file it is, the longest host record and owned path that are prefixes
 * of it, and whether a volatile directory is one */
struct facts {
    struct rule *exact;
    long best_host, best_own;
    long iddir; /* the longest identity directory that is a prefix, or -1 */
    int vol;
    int err; /* the error of a top-level directory's read, which then counts as the exclave's, or 0 (rule_flags) */
    unsigned len;
};
static void rule_facts(const char *v, struct facts *f)
{
    f->exact = 0;
    f->best_host = f->best_own = f->iddir = -1;
    f->vol = 0;
    f->err = 0;
    if (v[0] == '/') {                                         /* starts_dir(v, "/") */
        if (root_flags & R_OWN) f->best_own = 1;
        if (root_flags & R_HOSTDIR) f->best_host = 1;
        if (root_flags & R_VOLATILE) f->vol = 1;
    }
    unsigned long h = RULE_BASIS;
    for (unsigned i = 0;; i++) {
        char c = v[i];
        /* a trailing slash names the directory without it, to which the same rules apply */
        int end = c == 0 || (i > 0 && c == '/' && v[i + 1] == 0);
        if (i > 0 && (c == '/' || c == 0)) {
            struct rule *r = rule_find(v, i, h);
            if (r) {
                unsigned fl = rule_flags(r, &f->err);
                if (fl & R_OWN) f->best_own = i;
                if (fl & R_HOSTDIR) f->best_host = i;
                if (fl & R_IDDIR) f->iddir = i;
                if (fl & R_VOLATILE) f->vol = 1;
                if (end) f->exact = r;
            }
        }
        if (end) {
            f->len = i;
            break;
        }
        h = rule_hash(h, c);
    }
}
/* starts_dir(v, p) || starts_dir(p, v), v of length vl and p of length pl, neither "/" (vis_is_host answers it) */
static int on_the_way(const char *v, unsigned vl, const char *p, unsigned pl)
{
    if (pl == 1 && p[0] == '/') return starts_dir(v, p) || starts_dir(p, v);
    if (vl >= pl) return xmemcmp(v, p, pl) == 0 && (v[pl] == '/' || v[pl] == 0);
    return xmemcmp(p, v, vl) == 0 && p[vl] == '/';
}
static struct rule *rule_exact(const char *v)
{
    unsigned long h = RULE_BASIS;
    unsigned len = 0;
    for (; v[len]; len++) h = rule_hash(h, v[len]);
    return len ? rule_find(v, len, h) : 0;
}

/* 8.1 without the two subtrees given to the host: identity file > volatile > host records > own > default host. The
 * longest prefix wins. The root directory itself is the tree's, so ls / lists the tree and its placeholders (8.3). */
static int base_is_host_facts(const char *v, const struct facts *f, const char **real)
{
    if (v[0] == '/' && v[1] == 0) return 0;
    if (f->exact && (f->exact->flags & R_HOSTFILE)) {
        *real = C.host[f->exact->host].r;
        return 1;
    }
    if (f->vol) {
        *real = v;
        return 1;
    }
    /* includes the default: nothing owns it */
    if (f->best_host >= f->best_own) {
        *real = v;
        return 1;
    }
    return 0;
}
/* EXCLAVE_CWD's value, as a launcher of this exclave tells the ones it execs (7.4.5). It is the tree root's device and
 * inode in decimal with a dot between them, then the real path of the run's working directory, or nothing where the
 * run's was given to no one. Answers 1 with *path at the path or at the empty string. Answers 0 for a value that is
 * not this exclave's: another's, or none at all. */
static int told(const char *v, const char **path)
{
    unsigned long n[2] = {0, 0};
    for (int k = 0; k < 2; k++) {
        if (*v < '0' || *v > '9') return 0;
        while (*v >= '0' && *v <= '9') n[k] = n[k] * 10 + (unsigned long)(*v++ - '0');
        if (k == 0 && *v++ != '.') return 0;
    }
    if (n[0] != C.root_dev || n[1] != C.root_ino) return 0;
    if (*v && (*v != '/' || xstrlen(v) >= PATH_MAX)) return 0;
    *path = v;
    return 1;
}
/* 8.1.4: the working directory of the run, given to the host where it is the host's own.
 * - A run of an exclave starts where a process enters it, at the border or from another exclave's process. Its
 *   directory is the one that start finds itself in.
 * - Every launcher of the run is told the directory given by the launcher that exec'd it, and takes it in place of its
 *   own. Each process of the run then has one view wherever it was started.
 * - A launcher told nothing of this exclave's, another's value or none, starts a run.
 * - What a launcher tells in turn is what it gives the host, nothing where it gives nothing. A launcher of the run
 *   therefore never takes a directory of its own. */
static void claim_cwd(struct scratch *S, const char *given)
{
    char *real = S->real;
    const char *path;
    C.cwdclaim = 0;
    C.cwdclaim_len = 0;
    if (given && told(given, &path)) scpy(real, path, PATH_MAX);
    else if (sys_getcwd(real, PATH_MAX) <= 0) real[0] = 0;
    /* the workload's directory, for the dynamic check (10.3) */
    else if (C.boundary) log_msg("cwd", real);
    /* inside the tree: a virtual path, nothing given (8.1.4). The root itself is the tree's (8.3), nothing to give. */
    int own = real[0] && !starts_dir(real, C.root) && !(real[0] == '/' && real[1] == 0);
    if (own) {
        /* A real host path: give it to the host as a subtree if the base rule would otherwise hand it to the exclave.
         * The subtrees given do not count, or a cwd above the exclave's directory would never be given. */
        const char *r;
        struct facts f;
        rule_facts(real, &f);
        /* the start's failure to read the tree is fatal, as its every one is (6.3) */
        for (int k = 0; f.err && k < ntop; k++)
            if (top[k] && starts_dir(real, top[k])) top_die(top[k] - C.rootlen, f.err);
        own = !base_is_host_facts(real, &f, &r);
    }
    char id[24];
    size_t l = own ? xstrlen(real) : 0;
    char *v = C.cwdvar = arena_alloc(sizeof VAR_CWD + 2 * sizeof id + l + 1);
    scpy(v, VAR_CWD "=", sizeof VAR_CWD + 1);
    ltoa_((long)C.root_dev, id);
    scat(v, id, sizeof VAR_CWD + sizeof id);
    scat(v, ".", sizeof VAR_CWD + sizeof id + 1);
    ltoa_((long)C.root_ino, id);
    scat(v, id, sizeof VAR_CWD + 2 * sizeof id);
    v += xstrlen(v);
    xmemcpy(v, real, l);
    v[l] = 0;
    if (!own) return;
    C.cwdclaim = v;
    C.cwdclaim_len = (long)l;
    log_msg("cwd given to the host", real);
}

/* the full rule: the root, the identity files, the two subtrees given to the host (8.1.4, 8.1.6), then the base rule */
static int is_host_facts(const char *v, const struct facts *fp, const char **real)
{
    struct facts f = *fp;
    /* the root itself is the tree's (8.3), before the subtrees that pass through it */
    if (v[0] == '/' && v[1] == 0) return 0;
    if (f.exact && (f.exact->flags & R_HOSTFILE)) {
        *real = C.host[f.exact->host].r;
        return 1;
    }
    /* 8.1.4: a working directory given to the host is the host's as a subtree. So is every directory on the way to it,
     * or realpath and pwd -P could not walk the path the process was started in. */
    if (C.cwdclaim_len && on_the_way(v, f.len, C.cwdclaim, (unsigned)C.cwdclaim_len)) {
        *real = v;
        return 1;
    }
    /* 8.1.6: the exclave's own directory is the host's as a subtree, and so are the directories on the way to it. A
     * program that locates its files relative to its real executable path, as gcc does, must reach them wherever the
     * exclave lives, including under a prefix its own tree owns. */
    if (on_the_way(v, f.len, C.dir, dir_len)) {
        *real = v;
        return 1;
    }
    return base_is_host_facts(v, &f, real);
}
int vis_is_host(const char *v, const char **real)
{
    struct facts f;
    rule_facts(v, &f);
    return is_host_facts(v, &f, real);
}
int is_exclave_path(const char *v)
{
    const char *r;
    return !vis_is_host(v, &r);
}
int vis_owned(const char *v)
{
    struct facts f;
    const char *r;
    rule_facts(v, &f);
    return f.err ? f.err : !is_host_facts(v, &f, &r);
}
static int leads_facts(const char *v, const struct facts *f)
{
    /* starts_dir(file, "") and (file, "/") */
    if (!v[0] || (v[0] == '/' && !v[1])) return (root_flags & R_LEADS) != 0;
    return f->exact && (f->exact->flags & R_LEADS);
}
/* The one-step host check's question (DESIGN.md 16.6 item 4): is every '/'-boundary prefix of p at least from long
 * plain host? Plain host means the host's by the full rule, not an identity file, not on the way to one and not the
 * tree's root by its name. A walk through such prefixes would do nothing but lstat each and find a directory. One
 * pass, as rule_facts. */
int vis_plain_host_chain(const char *p, unsigned from)
{
    struct facts f;
    f.exact = 0;
    f.best_host = f.best_own = f.iddir = -1;
    f.vol = 0;
    f.err = 0;
    f.len = 0;
    if (p[0] != '/' || from < 2) return 0;
    if (root_flags & R_OWN) f.best_own = 1;
    if (root_flags & R_HOSTDIR) f.best_host = 1;
    if (root_flags & R_VOLATILE) f.vol = 1;
    unsigned long h = RULE_BASIS;
    for (unsigned i = 0;; i++) {
        char c = p[i];
        if (i > 0 && (c == '/' || c == 0)) {
            struct rule *r = rule_find(p, i, h);
            unsigned fl = r ? rule_flags(r, &f.err) : 0;
            /* a top-level directory that could not be read is left to the walk, which answers the error */
            if (f.err) return 0;
            if (fl & R_OWN) f.best_own = i;
            if (fl & R_HOSTDIR) f.best_host = i;
            if (fl & R_VOLATILE) f.vol = 1;
            if (i >= from) {                                   /* the candidate p[0..i), i >= 2: never the root */
                if (fl & (R_HOSTFILE | R_LEADS | R_IDDIR)) return 0;
                if (C.rootlen == (long)i && xmemcmp(p, C.root, i) == 0) return 0;
                struct facts g = f;
                g.exact = r;
                g.len = i;
                const char *real;
                if (!is_host_facts(p, &g, &real)) return 0;
            }
        }
        if (c == 0) return 1;
        h = rule_hash(h, c);
    }
}
/* The walk's questions of a candidate in one pass (7.4.4): is it an identity file, a directory on the way to one, an
 * identity directory or the host's below one, and whose is it? Answers 1 if the host's, with *real its real path.
 * *idd is (8.4):
 * - 1 at an identity directory the host has as a directory;
 * - 2 at one whose host name is a link;
 * - 3 below either, where the rule gives the name to the host;
 * - 0 otherwise.
 * Or answers the negative errno of reading the top-level directory v lies under, when v is the first path to reach it
 * (8.1.1), as vis_owned does, and says nothing else. */
int vis_walk_facts(const char *v, int *identity, int *leads, int *idd, const char **real)
{
    struct facts f;
    rule_facts(v, &f);
    if (f.err) return f.err;
    *identity = f.exact && (f.exact->flags & R_HOSTFILE);
    *leads = leads_facts(v, &f);
    int host = is_host_facts(v, &f, real);
    *idd = 0;
    if (host && f.exact && (f.exact->flags & R_IDDIR)) *idd = (f.exact->flags & R_IDLINK) ? 2 : 1;
    else if (host && f.iddir > 0 && f.iddir < (long)f.len && f.iddir >= f.best_own) *idd = 3;
    return host;
}

int is_wrapper_st(const char *real, const struct kstat *st, char *tmp)
{
    if ((st->st_mode & S_IFMT) != S_IFREG) return 0;
    if ((st->st_dev != C.launcher_dev || st->st_ino != C.launcher_ino) && st->st_size != C.launcher_size) return 0;
    /* the launcher's inode or a copy is a wrapper only where its original exists. .exclave/launcher is not one. */
    struct kstat pst;
    return payload_of(real, tmp) && sys_lstat(tmp, &pst) == 0;
}
int is_wrapper_real(const char *real, char *tmp)
{
    struct kstat st;
    return sys_lstat(real, &st) == 0 && is_wrapper_st(real, &st, tmp);
}
int payload_of(const char *wrapper, char *payload)
{
    const char *b = xstrrchr(wrapper, '/');
    if (!b) return 0;
    size_t dl = (size_t)(b - wrapper);
    if (dl + sizeof REAL_DIR + xstrlen(b) >= PATH_MAX) return 0;
    xmemcpy(payload, wrapper, dl);
    payload[dl] = 0;
    scat(payload, REAL_DIR, PATH_MAX);
    scat(payload, b, PATH_MAX);
    return 1;
}

char *to_real_exec(const char *v, char *out)
{
    const char *r;
    if (vis_is_host(v, &r)) {
        scpy(out, r, PATH_MAX);
        /* a trailing slash asks the kernel for a directory, whatever host path the rules map to */
        size_t vl = xstrlen(v), ol = xstrlen(out);
        if (vl > 1 && v[vl - 1] == '/' && ol > 0 && out[ol - 1] != '/') scat(out, "/", PATH_MAX);
        return out;
    }
    return vis_exclave_real(v, out);
}
/* an exclave path's real path: under the tree's root, or an identity file's copy where the tree places it (8.1.5) */
static struct rule *mapped_prefix(const char *v, unsigned *at);
char *vis_exclave_real(const char *v, char *out)
{
    unsigned at = 0;
    struct rule *best = nmapped ? mapped_prefix(v, &at) : 0;
    if (best) {
        scpy(out, absent_real[best->mapped], PATH_MAX);
        scat(out, v + at, PATH_MAX);
        return out;
    }
    scpy(out, C.root, PATH_MAX);
    if (!(v[0] == '/' && v[1] == 0)) scat(out, v, PATH_MAX);
    return out;
}
char *to_real(const char *v, char *out, char *tmp)
{
    to_real_exec(v, out);
    if (!C.rootlen || !starts_dir(out, C.root)) return out;
    int k = cache_classify(v, out, tmp);                       /* the wrapper check, remembered (7.4.4) */
    if ((k == CK_WRAPPER || (!k && is_wrapper_real(out, tmp))) && payload_of(out, tmp)) scpy(out, tmp, PATH_MAX);
    return out;
}
/* the longest prefix of v at a '/' boundary that the rule maps (R_EXREAL), with *at its length, or 0. As rule_facts. */
static struct rule *mapped_prefix(const char *v, unsigned *at)
{
    struct rule *best = 0;
    unsigned long h = RULE_BASIS;
    for (unsigned i = 0;; i++) {
        char c = v[i];
        if (i > 0 && (c == '/' || c == 0)) {
            struct rule *r = rule_find(v, i, h);
            if (r && (r->flags & R_EXREAL)) {
                best = r;
                *at = i;
            }
        }
        if (!c) return best;
        h = rule_hash(h, c);
    }
}
int from_real(char *r)
{
    if (!C.rootlen || xstrncmp(r, C.root, (size_t)C.rootlen) != 0) return 0;
    if (r[C.rootlen] == 0) {
        r[0] = '/';
        r[1] = 0;
        return 0;
    }
    if (r[C.rootlen] != '/') return 0;
    /* a mapped path, by the tree's name for it, is the virtual path it stands for (8.4), where the tree's plain name
     * would name something else, the host's or another mapped path */
    const char *plain = r + C.rootlen, *hreal;
    int best = -1;
    size_t bl = 0;
    for (int k = 0; k < nmapped; k++)
        if (absent_real_len[k] > bl && starts_dir(r, absent_real[k])) {
            best = k;
            bl = absent_real_len[k];
        }
    unsigned at;
    if (best >= 0 && (vis_is_host(plain, &hreal) || mapped_prefix(plain, &at))) {
        size_t vl = xstrlen(mapped_v[best]), rl = xstrlen(r + bl);
        if (vl + rl + 1 > PATH_MAX) return -ENAMETOOLONG;
        memmove(r + vl, r + bl, rl + 1);
        xmemcpy(r, mapped_v[best], vl);
    } else memmove(r, plain, xstrlen(plain) + 1);
    /* an original seen through /proc reports the wrapper's name: drop a final "/.real" directory */
    char *b = xstrrchr(r, '/');
    const long rd = (long)sizeof REAL_DIR - 1;
    if (b && b - r >= rd && xmemcmp(b - rd, REAL_DIR, (size_t)rd) == 0) memmove(b - rd, b, xstrlen(b) + 1);
    return 0;
}
/* the directory the kernel named at startup for an identity directory whose host name is a link, or 0 */
const char *vis_identity_link_reached(const char *v)
{
    struct rule *r = rule_exact(v);
    return r && (r->flags & R_IDLINK) && r->mapped >= 0 ? link_reached[r->mapped] : 0;
}
int vis_identity_dir_kind(const char *v)
{
    struct rule *r = rule_exact(v);
    if (!r || !(r->flags & R_IDDIR)) return 0;
    return (r->flags & R_IDLINK) ? 2 : 1;
}
int vis_is_identity_file(const char *v)
{
    struct rule *r = rule_exact(v);
    return r && (r->flags & R_HOSTFILE);
}
int vis_readlink_identity(const char *v, char *out)
{
    struct rule *r = rule_exact(v);
    if (!r || !(r->flags & R_HOSTFILE)) return 0;
    /* the host's link as it is now. The kernel answers EINVAL for a file, ENOENT for a name the host has removed. */
    long n = sys_readlink(C.host[r->host].v, out, PATH_MAX - 1);
    if (n < 0) return (int)n;
    out[n] = 0;
    return 1;
}
