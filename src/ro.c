/* ro.c — what a call that would change an exclave's file answers (DESIGN.md 8.2).
 *
 * The answers are the kernel's on a read-only bind mount, in the kernel's order. Each function here is told what the
 * path names (struct target) and what the call asks, and makes no syscall, so test/ro_test.c can ask for every case
 * there is. It answers one of:
 * - RO_KERNEL: the call is re-issued. That is every host path, and a call that changes nothing;
 * - RO_PERMISSION: the file's own permission first, EACCES, then EROFS;
 * - the call's -errno. */
#include "common.h"

/* Whether an open could change the file, or make one: a write access, O_TRUNC, a create or O_TMPFILE. The access mode
 * 3 opens for neither reading nor writing, for ioctl alone. O_PATH opens nothing. */
int open_changes(long flags)
{
    long acc = flags & O_ACCMODE;
    if (flags & O_PATH) return 0;
    return acc == O_WRONLY || acc == O_RDWR || (flags & (O_CREAT | O_TRUNC | (O_TMPFILE & ~O_DIRECTORY))) != 0;
}

/* open, its flags checked (open_flags_check). O_CREAT on a file that exists changes nothing by itself, and the caller
 * drops it from the re-issue. */
long ro_open(const struct target *t, long flags)
{
    if (!t->ours || (flags & O_PATH)) {
        /* do_open: O_DIRECTORY wants a directory, O_PATH or not */
        return t->ours && (flags & O_DIRECTORY) && t->kind != CK_NONE && t->kind != CK_DIR ? -ENOTDIR : RO_KERNEL;
    }
    int absent = t->kind == CK_NONE, dir = t->kind == CK_DIR, creat = (flags & O_CREAT) != 0;
    /* do_tmpfile looks up a directory (path_lookupat, LOOKUP_DIRECTORY), then wants the mount writable */
    if ((flags & O_TMPFILE) == O_TMPFILE) return absent ? t->err : dir ? -EROFS : -ENOTDIR;
    /* the lookup's own error comes before the read-only answer to a create (lookup_open) */
    if (absent) return creat && t->err == -ENOENT ? -EROFS : creat || open_changes(flags) ? t->err : RO_KERNEL;
    /* do_open, path_lookupat: ENOTDIR comes before may_open's answers, a symlink's ELOOP among them, and before the
     * write access a read-only mount refuses */
    if ((flags & O_DIRECTORY) && !dir) return -ENOTDIR;
    if (creat && (flags & O_EXCL)) return -EEXIST;
    if (creat && dir) return -EISDIR;
    if (!open_changes(flags & ~(long)O_CREAT)) return RO_KERNEL;
    if (dir) return -EISDIR; /* may_open */
    if (t->kind == CK_LINK) return -ELOOP; /* may_open */
    /* A special file is opened as the kernel opens it, since the read-only mount does not protect it: ENXIO for a
     * socket, a FIFO's own rules. */
    if (t->kind == CK_SPECIAL) return RO_KERNEL;
    /* do_open: O_TRUNC on a regular file wants the mount writable before anything. Otherwise the permission comes
     * first (may_open), and the mount after it (do_dentry_open). */
    return flags & O_TRUNC ? -EROFS : RO_PERMISSION;
}

/* A create (filename_create): mkdir, mknod, symlink, link's new name and bind. The name is looked up first. EEXIST for
 * what exists and the name's own error therefore come before EROFS. A trailing slash on something that is not a
 * directory being made is ENOENT. */
long ro_create(const struct target *t, int is_dir)
{
    if (!t->ours) return RO_KERNEL;
    if (t->kind != CK_NONE) return -EEXIST;
    if (t->err != -ENOENT) return t->err;
    return t->slash && !is_dir ? -ENOENT : -EROFS;
}

/* A change of a file's attributes, times or extended attributes. The file must exist, so its absence answers first.
 * bad_times says the times are out of range, which vfs_utimes refuses before the mount is asked. */
long ro_change(const struct target *t, int bad_times)
{
    if (!t->ours) return RO_KERNEL;
    return t->kind == CK_NONE ? t->err : bad_times ? -EINVAL : -EROFS;
}

/* truncate (vfs_truncate): EISDIR and EINVAL for what cannot be truncated, then the permission, then the mount */
long ro_truncate(const struct target *t)
{
    if (!t->ours) return RO_KERNEL;
    switch (t->kind) {
    case CK_NONE: return t->err;
    case CK_DIR: return -EISDIR;
    case CK_LINK:
    case CK_SPECIAL: return -EINVAL;
    default: return RO_PERMISSION;
    }
}

/* unlink and rmdir. do_unlinkat and do_rmdir answer a last component that is special (last_special) before any lookup,
 * whoever owns it. EROFS comes before the last component is looked up at all. */
long ro_delete(const struct target *t, int special, int is_rmdir)
{
    if (special && !is_rmdir) return -EISDIR;
    switch (special) {
    case LAST_NAME: return t->ours ? -EROFS : RO_KERNEL;
    case LAST_DOT: return -EINVAL;
    case LAST_DOTDOT: return -ENOTEMPTY;
    default: return -EBUSY;
    }
}

/* rename, in do_renameat2's order (oracles 17 item 1 and 17 item 7):
 * - different mounts first, the exclave's against the host's;
 * - then, for two names the exclave owns, a last component that is special;
 * - then the write check.
 * Two names the host owns are the kernel's own, the special last component kept. The host's mounts may differ among
 * themselves, which the kernel sees before the name (oracle 17 item 7). */
long ro_rename(const struct target *old, int old_special, const struct target *new, int new_special, int noreplace)
{
    if (!old->ours != !new->ours) return -EXDEV;
    if (!old->ours) return RO_KERNEL;
    if (old_special) return -EBUSY;
    if (new_special) return noreplace ? -EEXIST : -EBUSY;
    return -EROFS;
}

/* link, both names looked up: the read-only rule for a new name the exclave owns, then EXDEV for an old one */
long ro_link(const struct target *old, const struct target *new)
{
    long r = ro_create(new, 0);
    return r ? r : old->ours ? -EXDEV : RO_KERNEL;
}
