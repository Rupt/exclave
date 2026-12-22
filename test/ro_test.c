/* ro_test.c — the read-only answers of DESIGN.md 8.2 (src/ro.c), every case there is. Built by scripts/gate's unit step
 * with src/ro.c.
 *
 * Each answer is asked for with every kind of file, owner, slash and lookup error, crossed with every flag that matters
 * to the call. It must:
 * - be the kernel's, where a plain statement of the kernel's order on a read-only mount says what that is. The
 *   statement of open below is written from fs/namei.c (path_openat, open_last_lookups, do_open, may_open, do_tmpfile)
 *   as a sequence of steps, as src/ro.c is not;
 * - never let through a call that changes the exclave's file;
 * - always let through a call on a host's path, but for what the kernel answers whoever owns the name.
 * The syscall probe compares the same answers with a real kernel's (17 item 7), on fewer cases. Prints one line per
 * failure and a summary; exit 0 when every case holds. */
#include <stdio.h>
#include "../src/common.h"

static int cases, fails;
static const struct {
    const char *name;
    int kind;
    long err;
} FILES[] = {
    {"absent", CK_NONE, -ENOENT},     {"under a file", CK_NONE, -ENOTDIR},
    {"unreadable", CK_NONE, -EACCES}, {"a directory", CK_DIR, 0},
    {"a link", CK_LINK, 0},           {"a file", CK_FILE, 0},
    {"a wrapper", CK_WRAPPER, 0},     {"a special file", CK_SPECIAL, 0},
};
#define NFILES (sizeof FILES / sizeof *FILES)

static struct target of(size_t file, int ours, int slash)
{
    /* a host's name is not looked up, so its target has no kind */
    return (struct target){
        .ours = ours, .kind = ours ? FILES[file].kind : 0, .err = ours ? FILES[file].err : 0, .slash = slash};
}
static void expect(long got, long want, const char *call, const char *file, long flags)
{
    cases++;
    if (got == want) return;
    if (fails++ < 20) printf("FAIL %s of %s, flags %#lo: got %ld, want %ld\n", call, file, flags, got, want);
}

/* The kernel's answer to an open on a read-only mount. RO_KERNEL is an open that succeeds, or whose refusal has nothing
 * to do with the mount. */
static long kernel_open(int kind, long err, long flags)
{
    long acc = flags & O_ACCMODE;
    /* build_open_flags: 3 asks for both permissions, and O_TRUNC for the write one */
    int may_write = acc != O_RDONLY || (flags & O_TRUNC), fmode_write = acc == O_WRONLY || acc == O_RDWR;
    /* path_openat: O_TMPFILE, O_PATH and the rest go their own ways */
    if ((flags & O_TMPFILE) == O_TMPFILE && !(flags & O_PATH)) {
        if (kind == CK_NONE) return err;
        if (kind != CK_DIR) return -ENOTDIR;
        return -EROFS; /* mnt_want_write */
    }
    if (flags & O_PATH) {
        if (kind == CK_NONE) return err;
        return (flags & O_DIRECTORY) && kind != CK_DIR ? -ENOTDIR : RO_KERNEL;
    }
    /* open_last_lookups, lookup_open */
    if (kind == CK_NONE) {
        if (err != -ENOENT) return err;
        return flags & O_CREAT ? -EROFS : -ENOENT;
    }
    /* do_open */
    if (flags & O_CREAT) {
        if (flags & O_EXCL) return -EEXIST;
        if (kind == CK_DIR) return -EISDIR;
    }
    if ((flags & O_DIRECTORY) && kind != CK_DIR) return -ENOTDIR;
    int regular = kind == CK_FILE || kind == CK_WRAPPER;
    if (regular && (flags & O_TRUNC)) return -EROFS; /* mnt_want_write, before may_open */
    /* may_open */
    if (kind == CK_LINK) return -ELOOP;
    if (kind == CK_DIR && may_write) return -EISDIR;
    if (kind == CK_SPECIAL) return RO_KERNEL;
    /* inode_permission, then do_dentry_open's mnt_get_write_access */
    return regular && fmode_write ? RO_PERMISSION : RO_KERNEL;
}

static void opens(void)
{
    static const long BITS[] = {O_CREAT, O_EXCL, O_TRUNC, O_DIRECTORY, O_TMPFILE & ~O_DIRECTORY, O_PATH, O_NOFOLLOW};
    const unsigned nbits = sizeof BITS / sizeof *BITS;
    for (unsigned m = 0; m < 4U << nbits; m++) {
        long flags = m & 3;
        for (unsigned b = 0; b < nbits; b++)
            if (m >> (b + 2) & 1) flags |= BITS[b];
        /* what the flags' own check refuses before any lookup, or drops (open_flags_check) */
        if ((flags & O_PATH) && (flags & ~(long)O_PATH_FLAGS)) continue;
        if ((flags & O_DIRECTORY) && (flags & O_CREAT)) continue;
        if ((flags & O_TMPFILE & ~O_DIRECTORY) && (!(flags & O_DIRECTORY) || (flags & O_ACCMODE) == O_RDONLY)) continue;
        for (size_t f = 0; f < NFILES; f++) {
            struct target t = of(f, 0, 0);
            expect(ro_open(&t, flags), RO_KERNEL, "open", "a host's file", flags);
            t = of(f, 1, 0);
            long got = ro_open(&t, flags), want = kernel_open(t.kind, t.err, flags);
            /* an open that changes nothing may be left to the kernel, whose answer it then is */
            if (got == RO_KERNEL && !open_changes(flags & ~(long)O_CREAT) && (t.kind != CK_NONE || !(flags & O_CREAT)))
                want = RO_KERNEL;
            expect(got, want, "open", FILES[f].name, flags);
            if (got == RO_KERNEL && open_changes(flags & ~(long)O_CREAT) && t.kind != CK_SPECIAL)
                expect(1, 0, "a changing open let through", FILES[f].name, flags);
        }
    }
}

int main(void)
{
    opens();
    for (size_t f = 0; f < NFILES; f++)
        for (int slash = 0; slash < 2; slash++) {
            const char *name = FILES[f].name;
            struct target t = of(f, 1, slash), host = of(f, 0, slash), own = of(f, -1, slash);
            int absent = t.kind == CK_NONE;
            for (int flag = 0; flag < 2; flag++) {
                expect(ro_create(&host, flag), RO_KERNEL, "create", "a host's name", flag);
                /* filename_create: the lookup's error, EEXIST, the slash, then the mount */
                long want = !absent ? -EEXIST : t.err != -ENOENT ? t.err : slash && !flag /* dir */ ? -ENOENT : -EROFS;
                expect(ro_create(&t, flag), want, "create", name, flag);
                expect(ro_change(&host, flag), RO_KERNEL, "change", "a host's file", flag);
                expect(ro_change(&t, flag), absent ? t.err : flag ? -EINVAL : -EROFS, "change", name, flag);
                /* do_unlinkat, do_rmdir: the special names, then the mount, and the lookup never */
                static const long RMDIR[] = {-EROFS, -EINVAL, -ENOTEMPTY, -EBUSY};
                for (int sp = LAST_NAME; sp <= LAST_ROOT; sp++) {
                    want = sp && !flag ? -EISDIR : RMDIR[sp];
                    expect(ro_delete(&t, sp, flag), want, "delete", name, sp);
                    expect(ro_delete(&host, sp, flag), sp ? want : RO_KERNEL, "delete", "a host's name", sp);
                }
            }
            /* vfs_truncate: S_ISDIR, !S_ISREG, inode_permission, mnt_want_write */
            long want = absent ? t.err : t.kind == CK_DIR ? -EISDIR : RO_PERMISSION;
            if (t.kind == CK_LINK || t.kind == CK_SPECIAL) want = -EINVAL;
            expect(ro_truncate(&t), want, "truncate", name, 0);
            expect(ro_truncate(&host), RO_KERNEL, "truncate", "a host's file", 0);
            /* a file whose owner was never asked is not the host's to change */
            expect(ro_change(&own, 0) == RO_KERNEL || ro_truncate(&own) == RO_KERNEL || ro_create(&own, 0) == RO_KERNEL,
                   0, "a change let through", "a file of no known owner", 0);
            /* two names, whatever either is */
            for (size_t g = 0; g < NFILES; g++) {
                struct target u = of(g, 1, slash);
                expect(ro_link(&host, &host), RO_KERNEL, "link", "a host's file", 0);
                expect(ro_link(&t, &host), -EXDEV, "link", name, 0);
                expect(ro_link(&host, &u), ro_create(&u, 0), "link", FILES[g].name, 0);
                expect(ro_link(&t, &u), ro_create(&u, 0), "link", FILES[g].name, 0);
                for (int m = 0; m < 32; m++) {
                    int a = m & 3, b = m >> 2 & 3, keep = m >> 4;
                    expect(ro_rename(&host, a, &host, b, keep), RO_KERNEL, "rename", "a host's file", m);
                    expect(ro_rename(&t, a, &host, b, keep), -EXDEV, "rename", name, m);
                    expect(ro_rename(&host, a, &u, b, keep), -EXDEV, "rename", FILES[g].name, m);
                    want = a ? -EBUSY : b && keep ? -EEXIST : b ? -EBUSY : -EROFS;
                    expect(ro_rename(&t, a, &u, b, keep), want, "rename", name, m);
                }
            }
        }
    printf("%s ro: %d cases of the read-only answers, %d wrong\n", fails ? "FAIL" : "PASS", cases, fails);
    return fails != 0;
}
