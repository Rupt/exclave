/* vis.c — the visibility rule (DESIGN.md section 8) and wrapper redirect (7.4.4).
 *
 * Decides whether a virtual path is the host's or the exclave's, and turns it
 * into a real path. Startup builds the table once, from the world of the run
 * alone (world.c).
 */
#include "common.h"

/* 6.2: a data directory is never executed and never a loader */
int vis_in_data(const char *v)
{
    for (int i = 0; i < C.w.ndata; i++)
        if (starts_dir(v, C.w.data[i])) return 1;
    return 0;
}

static void rule_build(void);
static void claim_cwd(struct scratch *S, int told);

/* The rule, from the run's world. told is what world_told read of it: a launcher told the whole gathers nothing. */
void vis_init(struct scratch *S, int told)
{
    if (told != WORLD_WHOLE) world_gather(S);
    rule_build();
    claim_cwd(S, told);
    C.worldvar = world_tell(S);
}

/* The rule compiled (DESIGN.md 16.2, 16.6 item 3). One table built at startup holds every string the rule matches a
 * path against, with what it is: an owned path, a host record, an identity file, a volatile directory, and every
 * proper ancestor of an identity file.
 *
 * starts_dir(v, p) holds exactly when p is v cut at a '/' or at its end. One pass over v, hashing as it goes and
 * looking up each cut, therefore finds every prefix the rule can match. A path's answer costs one pass over its length.
 *
 * The table is written once, before anything traps, and only read afterwards. */
/* - R_IDDIR: an identity directory the host has (8.4). R_IDLINK where its host name is a link.
 * - R_EXREAL: an exclave path in an identity directory the host has, at the place C.w.map gives it, with its
 *   subtree. */
enum {
    R_OWN = 1,
    R_HOSTDIR = 2,
    R_HOSTFILE = 4,
    R_VOLATILE = 8,
    R_LEADS = 16,
    R_IDDIR = 32,
    R_IDLINK = 64,
    R_EXREAL = 128
};
#define RULE_SLOTS 2048
static struct rule {
    const char *s;
    unsigned len;
    unsigned flags;
    int host;   /* R_HOSTFILE: the index of the file's record in C.w.host */
    int mapped; /* R_EXREAL: the index of its mapping in C.w.map; R_IDLINK: of its record in C.w.host */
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
/* the directories on the way to v, from its first from bytes on, which the walk takes as directories (8.4) */
static void rule_way(const char *v, unsigned from)
{
    for (unsigned k = from; v[k]; k++)
        if (v[k] == '/') rule_add(v, k, R_LEADS, -1);
}
/* every string the rule matches, from C.w alone */
static void rule_build(void)
{
    const struct world *w = &C.w;
    dir_len = (unsigned)xstrlen(C.dir);
    unsigned most = (unsigned)w->nown + (unsigned)w->nabsent + 8 /* the volatile directories */;
    for (int i = 0; i < w->nhost; i++)
        for (const char *p = w->host[i].v; *p; p++) most += *p == '/';
    for (int i = 0; i < w->nabsent; i++)
        for (const char *p = w->absent[i]; *p; p++) most += *p == '/';
    while (rule_mask + 1 > 64 && rule_mask / 2 + 1 >= 2 * most) rule_mask /= 2;
    for (int i = 0; i < w->nown; i++) rule_add(w->own[i], (unsigned)xstrlen(w->own[i]), R_OWN, -1);
    for (int i = 0; volatile_dirs[i]; i++)
        rule_add(volatile_dirs[i], (unsigned)xstrlen(volatile_dirs[i]), R_VOLATILE, -1);
    for (int i = 0; i < w->nhost; i++) {
        const struct hostmap *h = &w->host[i];
        unsigned flags = h->is_file           ? R_HOSTFILE
                         : h->link            ? R_HOSTDIR | R_IDDIR | R_IDLINK
                         : h->is_identity_dir ? R_HOSTDIR | R_IDDIR
                                              : R_HOSTDIR;
        struct rule *r = rule_add(h->v, (unsigned)xstrlen(h->v), flags, i);
        if (h->link && r) r->mapped = i;
        /* the way to an identity file or directory is made of directories, and starts at the root, which starts_dir
         * lets lead to every absolute path */
        if (!h->is_file && !h->is_identity_dir) continue;
        rule_way(h->v, 1);
        root_flags |= R_LEADS;
    }
    /* 8.1.5: an identity file the host lacks, in an identity directory the host has, is the exclave's copy. The walk
     * asks the rule of every name below the directory before the host's entry (8.4). The directories between are
     * directories to it, as the way to any identity file is, so it reaches the copy where the host lacks them. */
    for (int i = 0; i < w->nabsent; i++) {
        unsigned dir = world_in_identity_dir(w->absent[i]);
        if (!dir) continue;
        rule_add(w->absent[i], (unsigned)xstrlen(w->absent[i]), R_OWN, -1);
        rule_way(w->absent[i], dir + 1);
    }
    for (int i = 0; i < w->nmap; i++) {
        struct rule *r = rule_add(w->map[i].v, (unsigned)xstrlen(w->map[i].v), R_EXREAL, -1);
        if (r) r->mapped = i;
    }
}

/* what the rule's strings say of v: the identity file it is, the longest host record and owned path that are prefixes
 * of it, and whether a volatile directory is one */
struct facts {
    struct rule *exact;
    long best_host, best_own;
    long iddir; /* the longest identity directory that is a prefix, or -1 */
    int vol;
    unsigned len;
};
static void rule_facts(const char *v, struct facts *f)
{
    f->exact = 0;
    f->best_host = f->best_own = f->iddir = -1;
    f->vol = 0;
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
                unsigned fl = r->flags;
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
        *real = C.w.host[f->exact->host].v;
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
/* 8.1.4: the working directory of the run, given to the host where it is the host's own.
 * - A run of an exclave starts where a process enters it, at the border or from another exclave's process. Its
 *   directory is the one that start finds itself in.
 * - Every launcher of the run is told the directory, or that there is none, and takes it in place of its own. Each
 *   process of the run then has one view wherever it was started. */
static void claim_cwd(struct scratch *S, int told)
{
    char *real = S->real;
    if (told != WORLD_NONE) scpy(real, C.w.cwd ? C.w.cwd : "", PATH_MAX);
    else if (sys_getcwd(real, PATH_MAX) <= 0) real[0] = 0;
    /* the workload's directory, for the dynamic check (10.3) */
    else if (C.boundary) log_msg("cwd", real);
    C.w.cwd = 0;
    C.w.cwd_len = 0;
    /* inside the tree: a virtual path, nothing given (8.1.4). The root itself is the tree's (8.3), nothing to give. */
    if (!real[0] || starts_dir(real, C.root) || (real[0] == '/' && real[1] == 0)) return;
    /* A real host path: give it to the host as a subtree if the base rule would otherwise hand it to the exclave. The
     * subtrees given do not count, or a cwd above the exclave's directory would never be given. */
    const char *r;
    struct facts f;
    rule_facts(real, &f);
    if (base_is_host_facts(real, &f, &r)) return;
    C.w.cwd_len = (long)xstrlen(real);
    C.w.cwd = arena_str(real, (size_t)C.w.cwd_len);
    log_msg("cwd given to the host", real);
}

/* the full rule: the root, the identity files, the two subtrees given to the host (8.1.4, 8.1.6), then the base rule */
static int is_host_facts(const char *v, const struct facts *fp, const char **real)
{
    struct facts f = *fp;
    /* the root itself is the tree's (8.3), before the subtrees that pass through it */
    if (v[0] == '/' && v[1] == 0) return 0;
    if (f.exact && (f.exact->flags & R_HOSTFILE)) {
        *real = C.w.host[f.exact->host].v;
        return 1;
    }
    /* 8.1.4: a working directory given to the host is the host's as a subtree. So is every directory on the way to it,
     * or realpath and pwd -P could not walk the path the process was started in. */
    if (C.w.cwd && on_the_way(v, f.len, C.w.cwd, (unsigned)C.w.cwd_len)) {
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
            unsigned fl = r ? r->flags : 0;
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
 * - 0 otherwise. */
int vis_walk_facts(const char *v, int *identity, int *leads, int *idd, const char **real)
{
    struct facts f;
    rule_facts(v, &f);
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
    struct rule *best = C.w.nmap ? mapped_prefix(v, &at) : 0;
    if (best) {
        scpy(out, C.w.map[best->mapped].real, PATH_MAX);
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
    if (k == CK_WRAPPER && payload_of(out, tmp)) scpy(out, tmp, PATH_MAX);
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
/* The length of r's prefix that is the tree's root by another real name, or 0. The root is named tree wherever its
 * exclave is moved while it runs, and a filesystem that folds case may spell it otherwise, as x.exclave/TREE. A
 * directory so named is asked for its inode, and no other. */
size_t root_elsewhere(char *r)
{
    static const char name[] = "tree";
    for (char *p = r; (p = xstrchr(p, '/')); p++) {
        size_t n = 0;
        while (n < sizeof name - 1 && (p[1 + n] | 0x20) == name[n]) n++;
        char *end = p + 1 + n;
        if (n < sizeof name - 1 || (*end && *end != '/')) continue;
        struct kstat st;
        const char was = *end;
        *end = 0;
        long e = sys_lstat(r, &st);
        *end = was;
        if (e == 0 && st.st_dev == C.root_dev && st.st_ino == C.root_ino) return (size_t)(end - r);
    }
    return 0;
}
/* A real name the kernel gives, in PATH_MAX, where it passes the tree's root by another name: spelt by the root's own.
 * One that would not fit so is left. */
void by_root(char *r)
{
    if (!C.rootlen || r[0] != '/' || starts_dir(r, C.root)) return;
    size_t at = root_elsewhere(r), l;
    if (!at || (l = xstrlen(r + at)) + (size_t)C.rootlen >= PATH_MAX) return;
    memmove(r + C.rootlen, r + at, l + 1);
    xmemcpy(r, C.root, (size_t)C.rootlen);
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
    for (int k = 0; k < C.w.nmap; k++)
        if (starts_dir(r, C.w.map[k].real) && xstrlen(C.w.map[k].real) > bl) {
            best = k;
            bl = xstrlen(C.w.map[k].real);
        }
    unsigned at;
    if (best >= 0 && (vis_is_host(plain, &hreal) || mapped_prefix(plain, &at))) {
        size_t vl = xstrlen(C.w.map[best].v), rl = xstrlen(r + bl);
        if (vl + rl + 1 > PATH_MAX) return -ENAMETOOLONG;
        memmove(r + vl, r + bl, rl + 1);
        xmemcpy(r, C.w.map[best].v, vl);
    } else memmove(r, plain, xstrlen(plain) + 1);
    /* an original seen through /proc reports the wrapper's name: drop a final "/.real" directory */
    char *b = xstrrchr(r, '/');
    const long rd = (long)sizeof REAL_DIR - 1;
    if (b && b - r >= rd && xmemcmp(b - rd, REAL_DIR, (size_t)rd) == 0) memmove(b - rd, b, xstrlen(b) + 1);
    return 0;
}
/* from_real for a name the kernel gives as the text of a link under /proc */
int from_proc(char *r)
{
    by_root(r);
    return from_real(r);
}
/* the directory the kernel named at startup for an identity directory whose host name is a link, or 0 */
const char *vis_identity_link_reached(const char *v)
{
    struct rule *r = rule_exact(v);
    return r && (r->flags & R_IDLINK) ? C.w.host[r->mapped].link : 0;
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
    long n = sys_readlink(C.w.host[r->host].v, out, PATH_MAX - 1);
    if (n < 0) return (int)n;
    out[n] = 0;
    return 1;
}
