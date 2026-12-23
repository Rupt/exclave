"""Regression tests of ownership, identity files and the log (DESIGN.md 17 item 4).

Run by test/run.py, on the fixtures test/suite.py makes.
"""

import os
import re
import shlex
import shutil
import subprocess
import sys

import kernel
import kernel_answers
import tree
from harness import expect, read_bytes, read_text, run, skip, test
from suite import TOOL, VOLATILE, Ctx, copy_exclave, hello_source, inside, no_strace, wrapper


@test
def identity(ctx: Ctx) -> None:
    rc, out, err = run([wrapper(ctx, "cat"), "/etc/passwd"], cwd=ctx.work, env=ctx.env)
    expect(rc == 0 and out == read_text("/etc/passwd"), "passwd differs from the host")
    rc, out, err = run([wrapper(ctx, "cat"), "/etc/hostname"], cwd=ctx.work, env=ctx.env)
    if os.path.lexists(os.path.join(ctx.root, "etc", "hostname")):
        expect(
            rc == 0 and out == read_text(os.path.join(ctx.root, "etc", "hostname")),
            f"an exclave shipping /etc/hostname shows its own: {out!r} {err!r}",
        )
    else:
        expect(rc != 0 and "No such file" in err, f"host /etc/hostname must be invisible: {err!r}")
    # 6.2, 8.4: the time zone is the host's, read from /etc/localtime, and a TZ set outside is
    # dropped at the border. The host's own answer is the pinned Python's with TZ unset.
    host = subprocess.run(
        [sys.executable, "-c", "import time; print(time.strftime('%Z %z'))"],
        env={k: v for k, v in os.environ.items() if k != "TZ"},
        capture_output=True,
        text=True,
        check=False,
    )
    rc, out, err = run(
        [wrapper(ctx, "sh"), "-c", 'date "+%Z %z"; echo "TZ=${TZ-unset}"'],
        cwd=ctx.work,
        env=dict(ctx.env, TZ="Asia/Tokyo"),
    )
    expect(
        rc == 0 and out == host.stdout.strip() + "\nTZ=unset\n",
        f"the zone inside is the host's and TZ is dropped: {out!r} {err!r}, host {host.stdout!r}",
    )
    if os.path.exists("/etc/localtime"):
        # the host's own bytes rather than a TZif header, since a host may keep an odd file
        # there, as GitHub's runners keep a world-writable one
        rc, out, err = run(
            [wrapper(ctx, "head"), "-c", "4", "/etc/localtime"], cwd=ctx.work, env=ctx.env
        )
        expect(
            rc == 0 and out.encode() == read_bytes("/etc/localtime", 4),
            f"the host's /etc/localtime is read inside: {out!r} {err!r}",
        )


@test
def exclave_directory_visible(ctx: Ctx) -> None:
    """8.1: the exclave's real location resolves as a host path from any working directory.

    It does so even under a prefix the exclave owns (/home here), so a program can reach its files
    relative to its executable's real path.
    """
    real = os.path.join(ctx.root, ctx.vbin("true").lstrip("/"))
    rc, out, err = run([wrapper(ctx, "ls"), real], cwd="/", env=ctx.env)
    expect(
        rc == 0 and out.strip() == real, f"real exclave path from cwd /: rc={rc} {out!r} {err!r}"
    )
    rc, out, err = run(
        [
            wrapper(ctx, "sh"),
            "-c",
            "cd {} && pwd && ls tree{}".format(ctx.exclave, ctx.vbin("true")),
        ],
        cwd="/",
        env=ctx.env,
    )
    expect(
        rc == 0 and out == "{}\ntree{}\n".format(ctx.exclave, ctx.vbin("true")),
        f"cd into the exclave dir: rc={rc} {out!r} {err!r}",
    )
    rc, out, err = run(
        [wrapper(ctx, "cat"), os.path.join(ctx.root, "usr", "share", "exclave-test-marker")],
        cwd="/",
        env=ctx.env,
    )
    expect(out == "marker\n", f"a file inside tree/ by its real path: {out!r} {err!r}")


@test
def identity_link_consistency(ctx: Ctx) -> str | None:
    """lstat, readlink and the link's target agree for each identity file that is a host symlink.

    The file's first bytes are compared as od prints them: a Red Hat host's /etc/pki/java/cacerts
    is a link to a keystore, which is not text.
    """
    links = [f for f in tree.IDENTITY_FILES if os.path.islink(f)]
    if not links:
        skip("no host identity file is a symlink")
    for link in links:
        target = os.readlink(link)
        # the content is read through the identity name. Its host target is not an exclave path
        # (8.4): /etc/localtime's lies under the host's /usr, which inside is the exclave's.
        head = read_bytes(link, 8)
        _rc, out, err = run(
            [
                wrapper(ctx, "sh"),
                "-c",
                f"test -L {link} && echo link; readlink {link}; head -c 8 {link} | od -An -tx1",
            ],
            cwd=ctx.work,
            env=ctx.env,
        )
        got = out.split("\n", 2)
        expect(
            got[:2] == ["link", target] and bytes.fromhex("".join(got[2:])) == head,
            f"identity link {link}: {out!r} {err!r}",
        )
    return None


@test
def identity_retargeted(ctx: Ctx) -> None:
    """8.4, 13 item 18: an identity file follows the host's link as the host has it at each call.

    A VPN client or a change of resolver retargets /etc/resolv.conf, or replaces the link with a
    file, under programs already running. The test binds a directory of its own on /etc in a user
    namespace and takes these steps in turn through fifos:

    - a shell inside the exclave reads /etc/resolv.conf;
    - the host retargets the link, and the shell reads it again;
    - the host renames a file over the link, and the shell reads it and tests for a link a third
      time.

    Skipped without user namespaces.
    """
    if not tree.user_namespaces():
        skip("no user namespaces")
    pid = os.getpid()
    base = os.path.join(ctx.work, f"retarget-{pid}")
    shutil.rmtree(base, ignore_errors=True)
    etc = os.path.join(base, "etc")
    os.makedirs(etc)
    if os.path.exists("/etc/ld.so.cache"):  # the host's tools run under the bound /etc
        shutil.copy("/etc/ld.so.cache", etc)
    for name, n in (("a", 1), ("b", 2)):
        with open(os.path.join(base, name), "w", encoding="utf-8") as f:
            f.write(f"nameserver 192.0.2.{n}\n")
    os.symlink(os.path.join(base, "a"), os.path.join(etc, "resolv.conf"))
    for fifo in ("ready1", "ready2", "go1", "go2"):
        os.mkfifo(os.path.join(base, fifo))
    inner = (
        'read l </etc/resolv.conf; echo "1 $l"; [ -L /etc/resolv.conf ] && echo "1 link"; '
        "echo >ready1; "
        'read x <go1; read l </etc/resolv.conf; echo "2 $l"; echo >ready2; '
        'read x <go2; read l </etc/resolv.conf; echo "3 $l"; '
        '[ -L /etc/resolv.conf ] || echo "3 file"'
    )
    script = (
        f"mount --bind {etc} /etc || exit 99; "
        f"{wrapper(ctx, 'sh')} -c '{inner}' & read x <ready1; "
        f"ln -sfn {base}/b /etc/resolv.conf.new && mv -T /etc/resolv.conf.new /etc/resolv.conf "
        "&& echo >go1; read x <ready2; "
        "echo 'nameserver 192.0.2.3' >/etc/resolv.conf.new && mv -T /etc/resolv.conf.new "
        "/etc/resolv.conf && echo >go2; wait"
    )
    rc, out, err = run(
        ["unshare", "-Urm", "sh", "-c", script], cwd=base, env=dict(ctx.env, PATH="/usr/bin:/bin")
    )
    if rc == 99:
        skip(f"no bind mount on /etc in a user namespace here: {err.strip()[-120:]}")
    want = [
        "1 nameserver 192.0.2.1",
        "1 link",
        "2 nameserver 192.0.2.2",
        "3 nameserver 192.0.2.3",
        "3 file",
    ]
    expect(out.splitlines() == want, f"/etc/resolv.conf retargeted under a shell: {out!r} {err!r}")


def native_identity_run(ctx: Ctx, hostdir: str, paths: list[str]) -> list[str]:
    """Run identity_nofollow natively, so the kernel itself answers, and return its lines.

    It runs through the tree's own loader and libc, as the probe's native run does, since the
    host's libc is not the tree's.
    """
    loader = ctx.payload(ctx.interp)
    libdir = (
        os.path.dirname(ctx.payload(ctx.libc)) if ctx.libc is not None else os.path.dirname(loader)
    )
    prog = os.path.join(ctx.progs, "identity_nofollow")
    rc, out, err = run([loader, "--library-path", libdir, prog, hostdir, *paths], cwd=ctx.work)
    expect(rc == 0, f"identity_nofollow natively: rc={rc} {err!r}")
    return out.splitlines()


@test
def identity_link_nofollow(ctx: Ctx) -> str | None:
    """8.4: a call that does not follow the last component reaches an identity file's host link.

    An identity file that is a host symlink is the host's own link. A no-follow call on it is the
    host's own call on that link, and the kernel answers for the link:

    - EPERM for a user attribute, EOPNOTSUPP for its mode;
    - a watch on the link;
    - a hard link to the link;
    - a delete of the link that leaves its target.

    test/progs/identity_nofollow.c issues every such call and the follow calls beside them. The
    native run of the same program on the same files is the expectation, line for line. The files
    are a link the test makes, given to a `host` record of a copy, which the launcher resolves at
    startup like an identity file (8.1 rule 5), and the host's own identity files, which this user
    cannot write.
    """
    pid = os.getpid()
    ex2 = os.path.join(ctx.work, "idlink.exclave")
    copy_exclave(ctx.exclave, ex2)
    link, target = (
        os.path.join(ctx.work, f"idlink-{pid}"),
        os.path.join(ctx.work, f"idtarget-{pid}"),
    )
    with open(os.path.join(ex2, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write(f'exclave 1\n\nhost "{link}"\n')
    hostdir = os.path.join(ctx.work, f"idhost-{pid}")

    def fresh() -> None:
        for p in (link, target):
            if os.path.lexists(p):
                os.remove(p)
        with open(target, "w", encoding="utf-8") as f:
            f.write("target\n")
        os.symlink(target, link)
        if os.path.isdir(hostdir):
            for n in os.listdir(hostdir):
                os.remove(os.path.join(hostdir, n))
        else:
            os.makedirs(hostdir)

    def after(world: str) -> None:
        expect(not os.path.lexists(link), f"{world}: the delete of the link left it")
        expect(read_text(target) == "target\n", f"{world}: the delete of the link took its target")

    fresh()
    native = native_identity_run(ctx, hostdir, [link])
    after("natively")
    # the kernel's rules for a link, which the native run shows or the oracle is wrong
    for want in (
        f"{link} lstat: ret=0 errno=0 lnk",
        f"{link} lsetxattr: ret=-1 errno=1",
        f"{link} utimensat_nofollow: ret=0 errno=0 link_mtime=set",
        f"{link} inotify_dont_follow: ret=0 errno=0 distinct_from_follow",
        f"{link} linkat: ret=0 errno=0 new=lnk",
        f"{link} renameat: ret=0 errno=0 new=lnk old=absent",
        f"{link} unlink: ret=0 errno=0 after=absent",
    ):
        expect(want in native, f"the native run on the test's own link: {want!r} not in {native}")
    fresh()
    prog = os.path.join(ctx.progs, "identity_nofollow")
    rc, out, err = run(
        [os.path.join(ex2, ".exclave", "launcher"), prog, hostdir, link], cwd=ctx.work, env=ctx.env
    )
    expect(rc == 0, f"identity_nofollow on a host record's link: rc={rc} {err!r}")
    after("the launcher")
    got = out.splitlines()
    bad = [f"{o!r}, the kernel says {n!r}" for n, o in zip(native, got, strict=True) if n != o]
    expect(not bad, "a host record's link: " + "; ".join(bad))
    # the identity files the host has and this user cannot change, since the native run changes
    # what it may
    files = [f for f in tree.IDENTITY_FILES if os.path.lexists(f) and not os.access(f, os.W_OK)]
    if os.geteuid() == 0 or not files:
        return "the host's identity files not compared: this user could change them"
    fresh()
    native = native_identity_run(ctx, hostdir, files)
    fresh()
    rc, out, err = inside(ctx, prog, [hostdir, *files])
    expect(rc == 0, f"identity_nofollow on the host's identity files: rc={rc} {err!r}")
    got = out.splitlines()
    bad = [f"{o!r}, the kernel says {n!r}" for n, o in zip(native, got, strict=True) if n != o]
    expect(not bad, "the host's identity files: " + "; ".join(bad))
    return None if any(os.path.islink(f) for f in files) else "no host identity file is a symlink"


@test
def ownership_fails_closed(ctx: Ctx) -> None:
    """8.1: a top-level directory the launcher cannot list is the exclave's, not a placeholder.

    A spawn with no descriptor to spare fails loudly instead of running on the host. One with a
    single descriptor to spare runs the exclave's libc or fails as loudly, since a start reads one
    file at a time, and a top-level directory when a path first reaches it.
    """
    ex2 = os.path.join(ctx.work, "perm.exclave")
    copy_exclave(ctx.exclave, ex2)
    secret = os.path.join(ex2, "tree", "secret")
    os.makedirs(secret)
    with open(os.path.join(secret, "file"), "w", encoding="utf-8") as f:
        f.write("data\n")
    cat = os.path.join(ex2, "tree", ctx.vbin("cat").lstrip("/"))
    os.chmod(secret, 0)
    try:
        rc, out, err = run([cat, "/secret/file"], cwd=ctx.work, env=ctx.env)
        expect(
            "Permission denied" in err and "No such file" not in err,
            f"an unlistable directory must be the exclave's: {err!r}",
        )
    finally:
        tree.make_executable(secret)
    # built by the exclave's gcc: runs inside, like every built program
    press = os.path.join(ctx.progs, "fdpress")
    # the exclave's libc as the maps show it
    libc_real = ".real/" + (os.path.basename(ctx.libc) if ctx.libc is not None else ctx.ldso_name)
    for spare in ("0", "1"):
        rc, out, err = inside(ctx, press, [spare, cat, "/proc/self/maps"])
        # the exec's own open fails, or the launcher's, and musl's posix_spawn wants a pipe first
        loud = rc != 0 and (
            "Too many open files" in err or (ctx.musl and "No file descriptors" in err)
        )
        ran = rc == 0 and libc_real in out
        expect(
            loud and not out if spare == "0" else loud or ran,
            f"with {spare} spare descriptors the launcher must fail loudly or run the exclave's "
            f"libc, never the host's: rc={rc} {out[:200]!r} {err!r}",
        )
    rc, out, err = inside(ctx, press, ["4", cat, "/proc/self/maps"])
    expect(
        rc == 0 and libc_real in out,
        f"with four spare descriptors the exclave runs: rc={rc} {err!r}",
    )


@test
def root_listing_is_the_tree(ctx: Ctx) -> None:
    """8.3: the root directory itself is the tree's.

    ls / lists the tree's entries, and cd into a placeholder works whether or not the host has the
    name. A new top-level name is the host's (8.1.2), so creating one meets the host's refusal,
    Permission denied, not the exclave's read-only one.
    """
    rc, out, err = run([wrapper(ctx, "ls"), "-A", "/"], cwd=ctx.work, env=ctx.env)
    expect(
        rc == 0 and sorted(out.split()) == sorted(os.listdir(ctx.root)),
        f"ls / must list the tree: {out!r}",
    )
    rc, out, err = run(
        [
            wrapper(ctx, "sh"),
            "-c",
            "cd /srv && pwd && cd / && pwd && touch /x 2>&1 || echo refused",
        ],
        cwd=ctx.work,
        env=ctx.env,
    )
    expect(
        out.startswith("/srv\n/\n") and "refused" in out,
        f"cd into a placeholder and a create at the root: {out!r} {err!r}",
    )
    expect(
        "Permission denied" in out,
        f"a new top-level name is the host's, refused as the host refuses it: {out!r}",
    )


@test
def log_path_rules(ctx: Ctx) -> None:
    """6.2: EXCLAVE_LOG names a host file by its absolute path, never one inside the exclave.

    A relative value is refused by name, since each launcher would read it against the program's
    working directory, often inside the tree. A log in the exclave, made new, already there, under
    .exclave/ or reached through a symlink, is never written. An absolute log outside takes every
    launcher's lines, and /dev/stderr works as a log.
    """
    ex2 = os.path.join(ctx.work, "logpath.exclave")
    copy_exclave(ctx.exclave, ex2)
    sh = os.path.join(ex2, "tree", ctx.vbin("sh").lstrip("/"))
    share = os.path.join(ex2, "tree", "usr", "share")
    script = f"cd /usr/share && {ctx.vbin('true')}"

    def with_log(value: str) -> tuple[int, str, str]:
        return run([sh, "-c", script], cwd=ctx.work, env=dict(ctx.env, EXCLAVE_LOG=value))

    rc, _, err = with_log("rel.log")
    expect(
        rc == 127 and "EXCLAVE_LOG must be an absolute path" in err,
        f"a relative log: rc={rc} {err!r}",
    )
    expect(
        not os.path.exists(os.path.join(ctx.work, "rel.log"))
        and not os.path.exists(os.path.join(share, "rel.log")),
        "a refused relative log was made",
    )
    marker = os.path.join(share, "exclave-test-marker")
    before = read_text(marker)
    for value in (os.path.join(share, "new.log"), marker, os.path.join(ex2, ".exclave", "x.log")):
        rc, _, err = with_log(value)
        expect(
            rc == 127 and "EXCLAVE_LOG is inside the exclave" in err,
            f"a log in the exclave, {value}: rc={rc} {err!r}",
        )
    expect(
        not os.path.exists(os.path.join(share, "new.log"))
        and not os.path.exists(os.path.join(ex2, ".exclave", "x.log"))
        and read_text(marker) == before,
        "a log in the exclave was written",
    )
    # not named .log: the fixture is pruned from every .log in the work directory
    link = os.path.join(ctx.work, "logpath-link")
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(os.path.join(share, "via.log"), link)
    with_log(link)
    os.remove(link)
    expect(
        not os.path.exists(os.path.join(share, "via.log")), "a symlink led the log into the tree"
    )
    log = os.path.join(ctx.work, "logpath.log")
    if os.path.exists(log):
        os.remove(log)
    rc, _, err = with_log(log)
    text = read_text(log) if os.path.exists(log) else ""
    expect(
        rc == 0 and "launcher 2 border" in text and "launcher 2 inside" in text,
        f"one log for every launcher: rc={rc} {err!r} {text[-300:]!r}",
    )
    rc, _, err = with_log("/dev/stderr")
    expect(
        rc == 0 and "launcher 2 border" in err, f"/dev/stderr as the log: rc={rc} {err[-300:]!r}"
    )


@test
def log_names_and_escapes(ctx: Ctx) -> None:
    """6.2, 13 item 34: a failed resolution logs the path as given.

    A path with a newline, a backslash or another control byte is escaped in the log, so no name
    can end a line or move a terminal's cursor. The tool undoes the escapes, so prune keeps the
    file the workload opened, and prune refuses a log that names no program.
    """
    log = os.path.join(ctx.work, "names.log")
    if os.path.exists(log):
        os.remove(log)
    rc, out, err = run(
        [wrapper(ctx, "cat"), "/usr/share/no/such/file"],
        cwd=ctx.work,
        env=dict(ctx.env, EXCLAVE_LOG=log),
    )
    text = read_text(log)
    expect(
        "open -2 /usr/share/no/such/file" in text,
        "a failed intermediate component must be logged by name: " + text[-300:],
    )
    ex2 = os.path.join(ctx.work, "odd.exclave")
    copy_exclave(ctx.exclave, ex2)
    odd = os.path.join(ex2, "tree", "usr", "share", "odd")
    os.makedirs(odd)
    # the third a backslash before an n, not a newline; the last a terminal's colour and a return
    names = ("with\nnewline", "back\\slash", "back\\nslash", "esc\x1b[31m\rred\x7f")
    for name in names:
        with open(os.path.join(odd, name), "w", encoding="utf-8") as f:
            f.write(name)
    log2 = os.path.join(ctx.work, "odd.log")
    for name in names:
        rc, out, err = run(
            [os.path.join(ex2, "tree", ctx.vbin("cat").lstrip("/")), "/usr/share/odd/" + name],
            cwd=ctx.work,
            env=dict(ctx.env, EXCLAVE_LOG=log2),
        )
        expect(out == name, f"cat of the odd name: {out!r} {err!r}")
    lines = read_text(log2).split("\n")
    expect(
        any(line == "open 3 /usr/share/odd/with\\nnewline" for line in lines)
        and any(line == "open 3 /usr/share/odd/back\\\\slash" for line in lines)
        and any(line == "open 3 /usr/share/odd/esc\\x1b[31m\\x0dred\\x7f" for line in lines),
        f"escapes in the log: {[line for line in lines if 'odd' in line]!r}",
    )
    src = hello_source(ctx)
    rc, out, err = run(
        [
            os.path.join(ex2, "tree", ctx.vbin(ctx.gcc).lstrip("/")),
            "-O1",
            src,
            "-o",
            os.path.join(ctx.work, "hello-odd"),
        ],
        cwd=ctx.work,
        env=dict(ctx.env, EXCLAVE_LOG=log2),
    )
    expect(rc == 0, err)
    rc, o, e = run([*TOOL, "prune", ex2, log2])
    expect(rc == 0, "prune: " + o + e)
    expect(
        sorted(os.listdir(odd)) == sorted(names),
        f"the odd names must survive pruning: {os.listdir(odd)!r}",
    )
    empty = os.path.join(ctx.work, "empty.log")
    open(empty, "w", encoding="utf-8").close()
    before = sum(1 for _ in tree.walk_files(os.path.join(ex2, "tree")))
    rc, o, e = run([*TOOL, "prune", ex2, empty])
    expect(
        rc != 0
        and "name no program" in o + e
        and sum(1 for _ in tree.walk_files(os.path.join(ex2, "tree"))) == before,
        f"an empty log must be refused: {o[-200:]} {e[-200:]}",
    )


@test
def ownership_from_tree(ctx: Ctx) -> None:
    """8.1: the ownership set is read from the tree, by each start for itself.

    A file added under a placeholder makes the directory the exclave's with nothing to refresh. An
    empty placeholder stays the host's.
    """
    ex2 = os.path.join(ctx.work, "own.exclave")
    copy_exclave(ctx.exclave, ex2)
    sh = os.path.join(ex2, "tree", ctx.vbin("sh").lstrip("/"))
    _rc, out, err = run(
        [sh, "-c", "cat /opt/exclave-probe 2>&1; ls /srv"], cwd=ctx.work, env=ctx.env
    )
    expect(
        "No such file" in out,
        f"before: /opt is the host's, the probe does not exist there: {out!r}",
    )
    os.makedirs(os.path.join(ex2, "tree", "opt"), exist_ok=True)
    with open(os.path.join(ex2, "tree", "opt", "exclave-probe"), "w", encoding="utf-8") as f:
        f.write("probe\n")
    _rc, out, err = run(
        [sh, "-c", "cat /opt/exclave-probe; touch /opt/x 2>&1 || echo refused"],
        cwd=ctx.work,
        env=ctx.env,
    )
    expect(
        out.startswith("probe\n") and "Read-only file system" in out and "refused" in out,
        f"after: /opt is the exclave's, read-only, with no index refreshed: {out!r} {err!r}",
    )
    _rc, out, err = run(
        [
            sh,
            "-c",
            (
                f"ls -d /srv && touch /srv/exclave-probe-{os.getpid()} "
                f"&& rm /srv/exclave-probe-{os.getpid()} && echo host"
            ),
        ],
        cwd=ctx.work,
        env=ctx.env,
    )
    expect(
        out.strip().endswith("host") or "Permission denied" in err,
        f"an empty placeholder stays the host's: {out!r} {err!r}",
    )


def reach_exclave(ctx: Ctx, name: str, own: int, empty: int) -> tuple[str, list[str], list[str]]:
    """Copy the exclave with `own` new top-level directories holding a file and `empty` empty ones.

    Returns the copy, a path to each directory's file and the placeholders' paths. No host has
    these names, so a path answers ok where the exclave owns the directory and ENOENT where the host
    does. The copy's tree holds test/progs/top_reach.c built, at /usr/bin/top_reach.
    """
    ex2 = os.path.join(ctx.work, name)
    copy_exclave(ctx.exclave, ex2)
    root2 = os.path.join(ex2, "tree")
    files: list[str] = []
    holders: list[str] = []
    for i in range(own):
        os.makedirs(os.path.join(root2, f"reach-own-{i}"))
        with open(os.path.join(root2, f"reach-own-{i}", "marker"), "w", encoding="utf-8"):
            pass
        files.append(f"/reach-own-{i}/marker")
    for i in range(empty):
        os.makedirs(os.path.join(root2, f"reach-empty-{i}"))
        holders.append(f"/reach-empty-{i}")
    shutil.copy(os.path.join(ctx.progs, "top_reach"), os.path.join(root2, "usr", "bin"))
    return ex2, files, holders


@test
def world_gathered_once(ctx: Ctx) -> str | None:
    """8.1.7, 16.6 item 11: a run's first launcher gathers its world, and no later one does.

    A copy has 40 new top-level directories that hold a file and 40 that are empty, and one whose
    only entry has a name longer than the read's buffer. Each path into them gets the tree's
    answer, in the run's first process and in a program a program of it starts.

    Under strace, a shell starts programs through another shell. One launcher alone reads the
    manifest and asks the host for the identity files. Each top-level directory of the tree is
    opened at most once, and no volatile one is.
    """
    ex2, own, empty = reach_exclave(ctx, "reach.exclave", 40, 40)
    root2 = os.path.join(ex2, "tree")
    long_name = "n" * 200
    os.makedirs(os.path.join(root2, "reach-long"))
    with open(os.path.join(root2, "reach-long", long_name), "w", encoding="utf-8"):
        pass
    own.append("/reach-long/" + long_name)
    launcher = os.path.join(ex2, ".exclave", "launcher")
    sh, true = ctx.vbin("sh"), ctx.vbin("true")
    ask = f"for p in {' '.join([*own, *empty])}; do [ -e $p ] && echo $p; done; :"
    rc, out, err = run(
        [launcher, sh, "-c", f"{ask}; {sh} -c {shlex.quote(ask)}"], cwd=ctx.work, env=ctx.env
    )
    expect(
        rc == 0 and out.split() == own * 2,
        f"paths into 81 new top-level directories, by the tree: rc={rc} {out!r} {err!r}",
    )
    if (why := no_strace()) is not None:
        return f"{why}: what a run reads is unchecked"
    tr = os.path.join(ctx.work, f"reach-{os.getpid()}.trace")
    calls = "trace=openat,newfstatat,stat,lstat,read,pread64"
    trace = ["strace", "-f", "-y", "-s", "4096", "-o", tr, "-e", calls]
    script = f"{true}; {sh} -c '{true}; {true}'; {true}"
    # by the shell's own wrapper: the launcher's entry at the border is no process of the run
    shell = os.path.join(root2, sh.lstrip("/"))
    rc, _out, err = run([*trace, shell, "-c", script], cwd=ctx.work, env=ctx.env)
    expect(rc == 0, f"a run of five programs under strace: {err!r}")
    real = os.path.realpath(root2)
    manifest = os.path.join(os.path.dirname(real), ".exclave", "manifest")
    tops = {os.path.join(real, n) for n in os.listdir(real)}
    volatile = {real + v for v in VOLATILE}
    opens: dict[str, int] = {}
    askers: dict[str, set[str]] = {}
    readers: set[str] = set()
    with open(tr, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"(\d+) +p?read(?:64)?\(\d+<([^>]*)>", line)
            if m and m.group(2) == manifest:
                readers.add(m.group(1))
            m = re.match(r'(\d+) +(\w+)\((?:(?:AT_FDCWD|\d+)(?:<[^>]*>)?, )?"([^"]*)"', line)
            if not m:
                continue
            pid, call, name = m.groups()
            # a name relative to a descriptor is taken from the tree, which a start holds open
            p = os.path.join(real, name)
            if call == "openat" and p in tops:
                opens[p] = opens.get(p, 0) + 1
            elif call != "openat" and name in tree.IDENTITY_FILES:
                askers.setdefault(name, set()).add(pid)
    expect(len(readers) == 1, f"the manifest is read by {len(readers)} launchers of a run")
    read = [p for p in opens if os.path.basename(p).startswith("reach-")]
    expect(len(read) == 81, f"the run's start reads each new directory: {len(read)} of 81")
    again = {p: n for p, n in opens.items() if n > 1}
    expect(not again, f"top-level directories read more than once in a run: {again!r}")
    expect(not volatile & set(opens), f"volatile directories read: {volatile & set(opens)!r}")
    many = {p: len(who) for p, who in askers.items() if len(who) > 1}
    expect(bool(askers) and not many, f"identity files asked for by several launchers: {many!r}")
    return None


@test
def top_level_known_without_descriptor(ctx: Ctx) -> None:
    """8.1 rule 1: whose a top-level directory is needs no descriptor to say.

    With every descriptor in use, a path into a directory no path has reached, a path into the
    host's work directory and a call on a descriptor there answer as the kernel's walk does, which
    the namespace oracle asserts of the kernel.
    """
    ex2, _own, empty = reach_exclave(ctx, "reach-limit.exclave", 0, 2)
    # the suite's own record for the work directory's top-level name (suite.py) would own it
    with open(os.path.join(ex2, ".exclave", "manifest"), "wb") as f:
        f.write(b"exclave 1\n")
    host = os.path.join(ctx.work, f"reach-in-{os.getpid()}")
    with open(host, "w", encoding="utf-8") as f:
        f.write("x\n")
    launcher = os.path.join(ex2, ".exclave", "launcher")
    with open(host, "rb") as stdin:
        rc, out, err = run(
            [launcher, "/usr/bin/top_reach", empty[0] + "/none", empty[1] + "/none", host],
            cwd="/",
            env=ctx.env,
            stdin=stdin,
        )
    bad = kernel_answers.top_reach_limit_wrong(out)
    expect(rc == 0 and not bad, f"rc={rc} " + "; ".join(bad) + f" {err!r}")


@test
def run_keeps_its_world(ctx: Ctx) -> str | None:
    """8.1.7, 13 items 18 and 64: a run has one view, whatever changes while it runs.

    A copy's manifest gives the host a file the host lacks when a shell starts, and its tree has an
    empty top-level directory. While the shell waits, the host gets the file, the directory gets
    one, a top-level directory is added and the manifest gives the host a second file, which the
    host has. The shell, a program it starts and a shell started from it answer as before. A run
    started then has all four.
    """
    ex2, _own, empty = reach_exclave(ctx, "world.exclave", 0, 1)
    root2 = os.path.join(ex2, "tree")
    manifest = os.path.join(ex2, ".exclave", "manifest")
    late, given = (os.path.join(ctx.work, f"world-{n}-{os.getpid()}") for n in ("late", "given"))
    names = [empty[0] + "/marker", "/reach-added/marker"]
    if ctx.cwd_given:
        names += [late, given]
    records = f'exclave 1\n\nown "/{ctx.work.split("/")[1]}"\nhost "{late}"\n'
    with open(manifest, "w", encoding="utf-8") as f:
        f.write(records)
    with open(given, "w", encoding="utf-8"):
        pass
    sh, ls = ctx.vbin("sh"), ctx.vbin("ls")
    test = f"for p in {' '.join(names)}; do [ -e $p ] && echo $p; done"
    ask = f"{test}; {ls} {' '.join(names)} 2>/dev/null; echo asked"
    launcher = os.path.join(ex2, ".exclave", "launcher")
    script = f"{ask}; read line; {ask}; {sh} -c {shlex.quote(ask)}"
    with subprocess.Popen(
        [launcher, sh, "-c", script],
        cwd="/",
        env=ctx.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as p:
        assert p.stdin is not None
        assert p.stdout is not None
        first = p.stdout.readline()
        for made in (
            os.path.join(root2, empty[0][1:], "marker"),
            os.path.join(root2, "reach-added", "marker"),
            late,
        ):
            os.makedirs(os.path.dirname(made), exist_ok=True)
            with open(made, "w", encoding="utf-8"):
                pass
        with open(manifest, "w", encoding="utf-8") as f:
            f.write(f'{records}host "{given}"\n')
        out, _ = p.communicate("go\n", timeout=20)
    expect(first == "asked\n", f"before the change: {first!r}")
    expect(out == "asked\nasked\n", f"a run under way does not see the change: {out!r}")
    rc, out, err = run([launcher, sh, "-c", test + "; :"], cwd="/", env=ctx.env)
    expect(rc == 0 and out.split() == names, f"a run started then does: rc={rc} {out!r} {err!r}")
    return None if ctx.cwd_given else "the work directory is the host's: no host record tested"


@test
def replaced_exclave_starts_a_run(ctx: Ctx) -> None:
    """8.1.7, 13 item 64: an exclave put in another's place is not taken for it.

    A shell waits while its exclave changes under it, and starts a program after each change. The
    program is of the exclave that is there, and starts a run of it, with the top-level directory
    that one adds. The shell keeps its own view.

    - The first change is what a filesystem that gives inodes again leaves: the tree's root and the
      launcher have the numbers they had, and the launcher's change time is another. The program
      once took the shell's world for its own.
    - The second moves the exclave aside and another into its place.
    """
    ex2, _own, _empty = reach_exclave(ctx, "replace.exclave", 0, 0)
    other, _own, _empty = reach_exclave(ctx, "replace-other.exclave", 0, 0)
    launcher = os.path.join(ex2, ".exclave", "launcher")
    names = ["/reach-again/marker", "/reach-other/marker"]
    sh = ctx.vbin("sh")
    test = f"for p in {' '.join(names)}; do [ -e $p ] && echo $p; done; echo asked"
    ask = f"{test}; {sh} -c {shlex.quote(test)}"

    def add(ex: str, name: str) -> None:
        p = os.path.join(ex, "tree", name[1:])
        os.makedirs(os.path.dirname(p))
        with open(p, "w", encoding="utf-8"):
            pass

    add(other, names[1])
    with subprocess.Popen(
        [launcher, sh, "-c", f"{ask}; read line; {ask}; read line; {ask}"],
        cwd="/",
        env=ctx.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as p:
        assert p.stdin is not None
        assert p.stdout is not None
        stdout = p.stdout

        def answers() -> list[str]:
            """What the shell and then its program said, each up to its last word."""
            said: list[str] = []
            while said.count("asked") < 2 and (line := stdout.readline()):
                said.append(line.strip())
            return said

        got = answers()
        add(ex2, names[0])
        was = os.stat(launcher)
        while os.stat(launcher).st_ctime_ns == was.st_ctime_ns:  # by the kernel's coarse clock
            os.chmod(launcher, was.st_mode)
        p.stdin.write("go\n")
        p.stdin.flush()
        got += answers()
        os.rename(ex2, ex2 + ".old")
        os.rename(other, ex2)
        out, _ = p.communicate("go\n", timeout=20)
    got += out.split()
    want = ["asked"] * 2 + ["asked", names[0], "asked"] + ["asked", names[1], "asked"]
    expect(got == want, f"the shell, then its program, as the exclave changes: {got!r}")


@test
def moved_tree_is_still_the_runs(ctx: Ctx) -> None:
    """7.4.4, 13 item 64: a tree moved while a program is in it stays read-only to that program.

    The program waits in /usr/share while its exclave is moved, to another depth, and another is
    put in its place. Its working directory and its descriptors are then in the tree by a real name
    the launcher never had. They keep their names inside, and each call that would change the tree
    by one is EROFS. They were once a host directory's, and the calls changed it. A shell's create
    by the tree's new name is EROFS too.
    """
    ex2, other = (os.path.join(ctx.work, n) for n in ("moving.exclave", "moving-other.exclave"))
    aside = os.path.join(ctx.work, "aside", "deeper", "moved.exclave")
    for p in (ex2, other, os.path.join(ctx.work, "aside")):
        shutil.rmtree(p, ignore_errors=True)
    for p in (ex2, other):
        copy_exclave(ctx.exclave, p)
        with open(os.path.join(p, "tree", "usr", "share", "victim"), "w", encoding="utf-8") as f:
            f.write("the tree's\n")
    share = os.path.join(aside, "tree", "usr", "share")
    victim = os.path.join(share, "victim")
    launcher = os.path.join(ex2, ".exclave", "launcher")
    script = f"echo ready; read line; (: > {share}/made) 2>/dev/null && echo wrote; echo done"
    programs = [
        subprocess.Popen(
            [launcher, *argv],
            cwd=ctx.work,
            env=ctx.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for argv in (
            [os.path.join(ctx.progs, "climb_out"), "moved"],
            [ctx.vbin("sh"), "-c", script],
        )
    ]
    ready = [p.stdout.readline() for p in programs if p.stdout is not None]
    before = sorted(os.listdir(os.path.join(ex2, "tree", "usr", "share")))
    mode = os.stat(os.path.join(ex2, "tree", "usr", "share", "victim")).st_mode
    os.makedirs(os.path.dirname(aside))
    os.rename(ex2, aside)
    os.rename(other, ex2)
    out, shell = (p.communicate("go\n", timeout=20)[0] for p in programs)
    expect(ready == ["ready\n"] * 2, f"before the move: {ready!r}")
    want = (
        *kernel_answers.CLIMB_IN,
        "fchmod: EROFS",
        "getcwd: /usr/share",
        "listing: entries, 0 .real",
    )
    bad = kernel_answers.same_lines_wrong("\n".join(sorted(out.splitlines())), tuple(sorted(want)))
    expect(not bad, f"the program in the tree that was moved: {bad!r}")
    expect(shell == "done\n", f"a create by the tree's new name: {shell!r}")
    same = sorted(os.listdir(share)) == before and read_text(victim) == "the tree's\n"
    expect(same and os.stat(victim).st_mode == mode, "the tree that was moved was changed")


@test
def world_is_one_exclaves(ctx: Ctx) -> None:
    """7.4.5: an exclave started inside another that shares its tree/ starts a run of its own.

    The first's tree/ is mounted over the second's. An empty top-level directory in it is the
    host's to the first, and no host has it. The second's manifest owns it, so a create there is
    EROFS. The second's launcher answers that from the border and from a shell of the first. The
    first's mark once matched the second's, whose program then had the first's rule.
    """
    first, _own, empty = reach_exclave(ctx, "mark-first.exclave", 0, 1)
    second, _own, _empty = reach_exclave(ctx, "mark-second.exclave", 0, 0)
    with open(os.path.join(second, ".exclave", "manifest"), "a", encoding="utf-8") as f:
        f.write(f'own "{empty[0]}"\n')
    touch = f'"$2/.exclave/launcher" {ctx.vbin("touch")} {empty[0]}/made 2>&1'
    script = (
        f'mount --bind "$1/tree" "$2/tree" || exit 99; {touch}; '
        f'exec "$1/.exclave/launcher" {ctx.vbin("sh")} -c {shlex.quote(touch)} sh "$1" "$2"'
    )
    rc, out, err = run(
        ["unshare", "-Urm", "sh", "-c", script, "sh", first, second],
        cwd=ctx.work,
        env=dict(ctx.env, PATH="/usr/bin:/bin"),
    )
    if rc == 99 or (not out and "unshare" in err):
        skip(f"no user namespace here: {err.strip()[-120:]}")
    lines = out.splitlines()
    expect(
        len(lines) == 2 and all("Read-only file system" in x for x in lines),
        f"the second's own directory: rc={rc} {out!r} {err!r}",
    )


@test
def world_too_long_to_tell(ctx: Ctx) -> None:
    """8.1.7: a run whose world outgrows its variable tells its programs the cwd alone.

    A copy's manifest owns 200 long names, more than the variable's 8 KB. A program a shell starts
    after a cd to / gathers the rest itself. It has the shell's view, the working directory given
    to the host included, and the names are the exclave's to it.
    """
    ex2, _own, _empty = reach_exclave(ctx, "world-long.exclave", 0, 0)
    names = [f"/usr/{'long-' * 12}{i}" for i in range(200)]
    records = [f"/{ctx.work.split('/')[1]}", *names] if ctx.cwd_given else names
    with open(os.path.join(ex2, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write("exclave 1\n\n" + "".join(f'own "{n}"\n' for n in records))
    probe = os.path.join(ctx.work, f"world-long-{os.getpid()}")
    with open(probe, "w", encoding="utf-8") as f:
        f.write("of the run\n")
    sh, cat = ctx.vbin("sh"), ctx.vbin("cat")
    told = "tr '\\0' '\\n' < /proc/$$/environ | grep -a ^EXCLAVE_WORLD= | wc -c"
    rc, out, err = run(
        [
            os.path.join(ex2, ".exclave", "launcher"),
            sh,
            "-c",
            f"cd /; {cat} {probe}; {sh} -c {shlex.quote(f'{cat} {probe}; {told}; :')}",
        ],
        cwd=ctx.work,
        env=ctx.env,
    )
    lines = out.split("\n")
    expect(
        rc == 0 and lines[:2] == ["of the run"] * 2 and int(lines[2]) < len(ctx.work) + 100,
        f"programs of a run with a long world: rc={rc} {out!r} {err!r}",
    )


@test
def host_and_own_records(ctx: Ctx) -> str | None:
    """8.1: host and own records at run time, in the decision order.

    The copy's manifest holds both kinds, and the test runs from / so that the working directory
    gives the host nothing:

    - a host record on a directory gives the host its subtree, read and refused as the host's own
      directory is;
    - a host record wins over the tree's top-level directory of the same length;
    - a volatile directory stays the host's whatever an own record says;
    - own on an identity file gives the name back to the tree;
    - a host record whose path the host lacks is dropped, and the exclave answers, read-only;
    - a host record on a file stands for that file.

    Each answer is taken from the host or from the tree.
    """
    pid = os.getpid()
    ex2 = os.path.join(ctx.work, "records.exclave")
    copy_exclave(ctx.exclave, ex2)
    absent = f"/usr/share/zz-absent-{pid}"
    expect(not os.path.lexists(absent), f"{absent} exists on the host")
    records = [
        'host "/etc/hostname"',
        'host "/usr/share/doc"',
        f'host "{absent}"',
        'host "/var"',
        "",
        'own "/etc/hosts"',
        'own "/home"',
        'own "/tmp"',
    ]
    with open(os.path.join(ex2, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write("exclave 1\n\n" + "".join(r + "\n" for r in records))
    # the tree's own /etc/hosts, unlike the host's; a new file, since the copy's are hard links
    hosts = os.path.join(ex2, "tree", "etc", "hosts")
    if os.path.lexists(hosts):
        os.remove(hosts)
    with open(hosts, "w", encoding="utf-8") as f:
        f.write(f"the exclave's hosts {pid}\n")
    sh = os.path.join(ex2, "tree", ctx.vbin("sh").lstrip("/"))

    def at_root(cmd: str) -> tuple[int, str, str]:
        return run([sh, "-c", cmd], cwd="/", env=ctx.env)

    rc, out, err = at_root("ls -A /var")
    expect(
        rc == 0 and sorted(out.split("\n")[:-1]) == sorted(os.listdir("/var")),
        f'host "/var" wins over the tree\'s /var at equal length: {out[:200]!r} {err!r}',
    )
    if os.path.isdir("/usr/share/doc"):
        rc, out, err = at_root("ls -A /usr/share/doc")
        expect(
            rc == 0 and sorted(out.split("\n")[:-1]) == sorted(os.listdir("/usr/share/doc")),
            f'host "/usr/share/doc", the longer prefix, is the host\'s: {out[:200]!r} {err!r}',
        )
        if not os.access("/usr/share/doc", os.W_OK):
            rc, out, err = at_root(f"touch /usr/share/doc/x-{pid}")
            expect(
                rc and "Permission denied" in err,
                f"a create in the host's /usr/share/doc is the host's refusal: {err!r}",
            )
    tmp = f"/tmp/exclave-records-{pid}"
    try:
        rc, out, err = at_root(f"touch {tmp}")
        expect(
            rc == 0 and os.path.exists(tmp),
            f"/tmp stays the host's whatever own says (8.1.3): {err!r}",
        )
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    rc, out, err = at_root("cat /etc/hosts")
    expect(
        out == f"the exclave's hosts {pid}\n",
        f"own on an identity file gives it back to the tree: {out[:200]!r} {err!r}",
    )
    rc, out, err = at_root(f"mkdir {absent}")
    expect(
        rc and "Read-only file system" in err and not os.path.lexists(absent),
        f"a host record the host lacks is dropped and the exclave answers: {err!r}",
    )
    if not os.path.isfile("/etc/hostname"):
        return 'host "/etc/hostname" not run: the host has no /etc/hostname'
    rc, out, err = at_root("cat /etc/hostname")
    expect(
        rc == 0 and out == read_text("/etc/hostname"),
        f'host "/etc/hostname" stands for the host\'s file: {out!r} {err!r}',
    )
    return None


@test
def directory_service_state(ctx: Ctx) -> None:
    """8.1.5, 13 item 17: SSSD's /var/lib/sss is the host's by default, and own gives it back.

    SSSD's lookup module finds the daemon by its socket and memory cache under /var/lib/sss. The
    tree's /var would otherwise hide them, and a user the host knows from LDAP would be unknown
    inside. The test mounts a tmpfs on /var/lib in a user namespace, with a marker where the socket
    would be:

    - the directory is seen inside;
    - an own record makes it the tree's again;
    - a host link there to a directory, by a relative or an absolute text, is followed to the
      host's directory;
    - a tree with a /var but no /var/lib reaches it all the same, its way made of directories as
      an identity file's is.

    Skipped without user namespaces.
    """
    if not tree.user_namespaces():
        skip("no user namespaces")
    pid = os.getpid()
    owned = os.path.join(ctx.work, "sss-own.exclave")
    copy_exclave(ctx.exclave, owned)
    with open(os.path.join(owned, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write('exclave 1\n\nown "/var/lib/sss"\n')
    bare = os.path.join(ctx.work, "sss-novarlib.exclave")
    copy_exclave(ctx.exclave, bare)
    shutil.rmtree(os.path.join(bare, "tree", "var", "lib"), ignore_errors=True)
    expect(
        os.path.isdir(os.path.join(bare, "tree", "var")), "the copy without /var/lib keeps its /var"
    )

    def sh_of(ex: str) -> str:
        return os.path.join(ex, "tree", ctx.vbin("sh").lstrip("/"))

    show = "cat /var/lib/sss/pipes/marker"
    cases = [
        ("a directory", "mkdir -p /var/lib/sss/pipes", wrapper(ctx, "sh"), f"sss-{pid}"),
        ("a directory, own on it", ":", sh_of(owned), "rc=1"),
        ("a directory, the tree without /var/lib", ":", sh_of(bare), f"sss-{pid}"),
        (
            "a relative link",
            "rm -r /var/lib/sss && ln -s real /var/lib/sss",
            wrapper(ctx, "sh"),
            f"sss-{pid}",
        ),
        (
            "an absolute link",
            "rm /var/lib/sss && ln -s /var/lib/real /var/lib/sss",
            wrapper(ctx, "sh"),
            f"sss-{pid}",
        ),
    ]
    script = (
        "mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/real/pipes && "
        f"echo sss-{pid} >/var/lib/real/pipes/marker || exit 99; "
    )
    for i, (_what, prepare, sh, _want) in enumerate(cases):
        mark = f" && echo sss-{pid} >/var/lib/sss/pipes/marker" if i == 0 else ""
        script += f"{prepare}{mark}; echo '== {i}'; {sh} -c '{show}' 2>&1 || echo rc=$?; "
    rc, out, err = run(
        ["unshare", "-Urm", "sh", "-c", script],
        cwd=ctx.work,
        env=dict(ctx.env, PATH="/usr/bin:/bin"),
    )
    if rc == 99:
        skip(f"no tmpfs on /var/lib in a user namespace here: {err.strip()[-120:]}")
    got = {}
    for block in out.split("== ")[1:]:
        n, _, rest = block.partition("\n")
        got[int(n)] = rest.strip().split("\n")
    for i, (what, _prepare, _sh, want) in enumerate(cases):
        expect(
            want in got.get(i, []), f"/var/lib/sss on the host as {what}: {got.get(i)!r} {err!r}"
        )


def tree_stat_case(root: str, tag: str, v: str) -> dict[str, str]:
    """trustdir.c's four lines for v as the tree answers them: stat, lstat, readlink and open."""
    d = os.path.join(root, tree.resolve(root, os.path.dirname(v)).lstrip("/"))
    at = os.path.join(d, os.path.basename(v))
    final = os.path.join(root, tree.resolve(root, v).lstrip("/"))
    if not os.path.lexists(at):
        return {f"{k} {tag}": "ENOENT" for k in ("stat", "lstat", "readlink", "open")}
    out = {f"lstat {tag}": "link" if os.path.islink(at) else "file"}
    out[f"readlink {tag}"] = os.readlink(at) if os.path.islink(at) else "EINVAL"
    if not os.path.exists(final):
        out[f"stat {tag}"] = out[f"open {tag}"] = "ENOENT"
        return out
    with open(final, "rb") as f:
        data = f.read(11)
    out[f"stat {tag}"] = f"file size>0={int(os.path.getsize(final) > 0)}"
    text = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data)
    out[f"open {tag}"] = text or "(empty)"
    return out


@test
def trust_directory_host(ctx: Ctx) -> None:
    """8.4, 13 item 55: the host's trust directory inside, its links followed on the host.

    test/progs/trustdir.c, on /etc/ssl/certs:

    - lists the directory;
    - follows a subject-hash link and the .pem link it names to the host's certificate;
    - opens the hash link again through Debian's /usr/lib/ssl/certs;
    - climbs out by ..;
    - tries openat2's resolve flags from the directory and from the root;
    - works from inside the directory and writes there.

    Natively the kernel answers each case on the host. Inside, every answer is the same but where a
    read-only bind of the directory at its name answers otherwise, as the kernel would under bwrap:

    - a .. at the directory climbs into the exclave, so ../openssl.cnf is the tree's
      /etc/ssl/openssl.cnf, and RESOLVE_NO_XDEV refuses the crossing into it;
    - an identity file there that the host lacks, the bundle or Java's keystore, is the tree's
      (8.1 rule 5).

    The path through Debian's /usr/lib/ssl/certs is compared only where the tree's leads there,
    and openat2's cases only where the kernel has the call (test/kernel.py). Skipped where the host
    has no hash link there, and for a user who can write the directory, root among them, since the
    cases that write would change the host.
    """
    found = tree.host_trust_link()
    if not found:
        skip("the host's /etc/ssl/certs has no subject-hash link to a .pem link")
    if os.geteuid() == 0 or os.access("/etc/ssl/certs", os.W_OK):
        skip("this user can write the host's trust directory, which is not the test's to change")
    hash_, pem = found
    loader = ctx.payload(ctx.interp)
    libdir = (
        os.path.dirname(ctx.payload(ctx.libc)) if ctx.libc is not None else os.path.dirname(loader)
    )
    prog = os.path.join(ctx.progs, "trustdir")
    rc, out, err = run([loader, "--library-path", libdir, prog, hash_, pem], cwd=ctx.work)
    expect(rc == 0, f"trustdir natively: rc={rc} {err!r}")
    native = dict(line.split(": ", 1) for line in out.splitlines())
    rc, out, err = inside(ctx, prog, [hash_, pem])
    expect(rc == 0, f"trustdir inside: rc={rc} {err!r}")
    got = dict(line.split(": ", 1) for line in out.splitlines())
    expect(list(native) == list(got), f"the cases differ: {list(native)} {list(got)}")
    # the bind's answers: the climb lands where /etc/ssl/openssl.cnf is inside, and the crossing
    # into the directory is a mount's
    cnf = got.get("stat cnf", "")
    bind = {
        "openat2 noxdev hash": "EXDEV",
        "openat2 noxdev dir": "EXDEV",
        "openat2 noxdev rel dotdot": "EXDEV",
        "relative dotdot cnf": "ok" if cnf.startswith("file") else cnf,
    }
    root = os.path.join(ctx.exclave, "tree")
    for k in ("stat", "lstat", "readlink", "open"):
        bind[f"{k} dotdot_cnf"] = got.get(f"{k} cnf", "")
        bind[f"{k} cnf"] = got.get(f"{k} cnf", "")  # the tree's by rule, and the reference
    for tag, v in (
        ("bundle", "/etc/ssl/certs/ca-certificates.crt"),
        ("java", "/etc/ssl/certs/java/cacerts"),
    ):
        if not os.path.exists(v):
            bind.update(tree_stat_case(root, tag, v))
    skipped = set()
    if tree.resolve(root, "/usr/lib/ssl/certs") != "/etc/ssl/certs":
        skipped = {f"{k} libssl_hash" for k in ("stat", "lstat", "readlink", "open")}
    if not kernel.has("openat2"):
        skipped |= {case for case in native if case.startswith("openat2 ")}
    bad = [
        f"{case}: {got.get(case)!r}, the kernel says {bind.get(case, n)!r}"
        for case, n in native.items()
        if case not in skipped and got.get(case) != bind.get(case, n)
    ]
    expect(not bad, "the trust directory: " + "; ".join(bad))
    # and not vacuously: what was read through the hash link inside is what the host's file holds
    with open(os.path.join("/etc/ssl/certs", hash_), "rb") as f:
        head = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in f.read(11))
    expect(
        got.get("open hash") == (head or "(empty)"),
        f"the hash link's file: {got.get('open hash')!r}, the host's holds {head!r}",
    )


@test
def trust_directory_rules(ctx: Ctx) -> str | None:
    """8.1 rule 5, 8.4: the identity directory's rules, on a trust directory made in a namespace.

    A user namespace has tmpfs on /etc/ssl/certs and /usr/local/share/ca-certificates, as
    directory_service_state makes SSSD's. In it:

    - a hash link to a .pem link to an authority under /usr/local, which the tree lacks, reads the
      host's;
    - a link to a directory there is passed by name;
    - realpath resolves the link's text in the exclave, the limitation of 13 item 55, where
      realpath is coreutils';
    - a create there is the host's own;
    - the bundle the host lacks is the exclave's copy, not listed;
    - Java's keystore the host lacks is the tree's;
    - own on the directory gives it back, and own on a name in it gives that name back;
    - a walk under RESOLVE_NO_XDEV relative to a host record nested in an exclave directory
      crosses nothing to its name and leaves its mount by ..;
    - where the host's directory is a link into another directory, the names below it, the
      exclave's copy among them, answer the same. readlink answers the host's text, the directory
      it reaches is the host's at its own name, and a .. at the name climbs from there.

    openat2's cases are judged where the kernel has the call (test/kernel.py). Skipped without user
    namespaces.
    """
    if not tree.user_namespaces():
        skip("no user namespaces")
    pid = os.getpid()
    marks = os.path.join(ctx.work, f"trust-{pid}.exclave")
    copy_exclave(ctx.exclave, marks)
    root = os.path.join(marks, "tree")
    certs = os.path.join(root, tree.resolve(root, "/etc/ssl/certs").lstrip("/"))
    os.makedirs(os.path.join(certs, "java"), exist_ok=True)
    for name, text in (("java/cacerts", f"tree-java-{pid}"), ("mine.pem", f"tree-mine-{pid}")):
        q = os.path.join(certs, name)
        if os.path.lexists(q):
            os.remove(q)
        with open(q, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    owned = os.path.join(ctx.work, f"trust-own-{pid}.exclave")
    copy_exclave(marks, owned)
    with open(os.path.join(owned, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write('exclave 1\n\nown "/etc/ssl/certs"\n')
    mine = os.path.join(ctx.work, f"trust-mine-{pid}.exclave")
    copy_exclave(marks, mine)
    with open(os.path.join(mine, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write('exclave 1\n\nown "/etc/ssl/certs/mine.pem"\n')
    local = "/usr/local/share/ca-certificates"
    # a host record nested in the exclave's /usr/share, which every tree has
    doc = "/usr/share/doc"
    hrec = os.path.join(ctx.work, f"trust-host-{pid}.exclave")
    copy_exclave(marks, hrec)
    with open(os.path.join(hrec, ".exclave", "manifest"), "w", encoding="utf-8") as f:
        f.write(f'exclave 1\n\nhost "{doc}"\n')
    # a walk under RESOLVE_NO_XDEV relative to it: its name crosses nothing, and its .. leaves its
    # mount (7.4.4)
    noxdev = " ".join(
        [
            os.path.join(hrec, ".exclave", "launcher"),
            os.path.join(ctx.progs, "trustdir"),
            "h p",
            doc,
            "local.crt",
        ]
    )

    def sh_of(ex: str) -> str:
        return os.path.join(ex, "tree", ctx.vbin("sh").lstrip("/"))

    sh = sh_of(marks)
    c = "/etc/ssl/certs"
    # the realpath case asserts coreutils' walk of the link's text, which fails at the authority's
    # directory the tree lacks. busybox's realpath, given a link whose target is missing, joins
    # the link's relative text to the working directory instead, natively as inside (Alpine's,
    # measured under bwrap). On such a tree the case says nothing of the exclave.
    busybox_realpath = os.path.basename(ctx.payload("realpath")) == "busybox"
    cases: list[tuple[str, str, str, str]] = [
        ("a hash link to the host's /usr/local", sh, f"cat {c}/abcd0000.0", f"local-{pid}"),
        ("the bundle", sh, f"cat {c}/ca-certificates.crt", f"bundle-{pid}"),
        ("a link to a directory, passed by name", sh, f"cat {c}/sub/local.crt", f"local-{pid}"),
        *(
            []
            if busybox_realpath
            else [
                (
                    "realpath, the link's text in the exclave",
                    sh,
                    f"realpath {c}/abcd0000.0 || echo none",
                    "none",
                )
            ]
        ),
        ("a create, the host's own", sh, f"touch {c}/new && echo made", "made"),
        ("Java's keystore the host lacks", sh, f"cat {c}/java/cacerts", f"tree-java-{pid}"),
        (
            "a name of the tree the host's directory hides",
            sh,
            f"cat {c}/mine.pem || echo hidden",
            "hidden",
        ),
        ("own on a name in it", sh_of(mine), f"cat {c}/mine.pem", f"tree-mine-{pid}"),
        ("own on the directory", sh_of(owned), f"cat {c}/java/cacerts; ls {c} | grep -c abcd", "0"),
        ("the bundle the host lacks", sh, f"rm {c}/ca-certificates.crt", ""),
        ("  is the exclave's copy", sh, f"test -e {c}/ca-certificates.crt && echo copy", "copy"),
        ("  and is not listed", sh, f"ls {c} | grep -c ca-certificates", "0"),
        ("RESOLVE_NO_XDEV from a host record, its name", "", noxdev, "openat2 noxdev dir name: ok"),
        ("  and its ..", "", noxdev, "openat2 noxdev dir dotdot: EXDEV"),
    ]
    script = (
        f"mount -t tmpfs tmpfs /etc/ssl/certs && mount -t tmpfs tmpfs {local} "
        f"&& mount -t tmpfs tmpfs {doc} && echo doc >{doc}/local.crt "
        f"&& echo local-{pid} >/usr/local/share/ca-certificates/local.crt "
        f"&& ln -s {local}/local.crt /etc/ssl/certs/x.pem "
        "&& ln -s x.pem /etc/ssl/certs/abcd0000.0 "
        f"&& ln -s {local} /etc/ssl/certs/sub "
        f"&& echo bundle-{pid} >/etc/ssl/certs/ca-certificates.crt || exit 99; "
    )
    for i, (_what, shell, cmd, _want) in enumerate(cases):
        line = f"{shell} -c '{cmd}'" if shell else cmd
        script += f"echo '== {i}'; {line} 2>&1 || echo rc=$?; "
    # a host whose directory is a link at its name into another directory, as Red Hat's are. The
    # same names answer below it, a .. there climbs from the directory the link reaches, however
    # it is spelt, and a scoped walk follows the link itself. The link is first an absolute text,
    # as RHEL 9's is, into a directory of /tmp, a tmpfs of the namespace's own, then a relative
    # one, as CentOS 7's is.
    t = f"/tmp/exclave-trust-{pid}"
    scoped = os.path.join(marks, ".exclave", "launcher") + " " + os.path.join(ctx.progs, "trustdir")
    scoped += " --scoped"
    link_cases: list[tuple[str, str, str, str]] = [
        ("a link at the name: readlink", sh, f"readlink {c}", f"{t}/real"),
        ("  a hash link below it", sh, f"cat {c}/abcd0000.0", f"local-{pid}"),
        (
            "  the bundle the host lacks, the exclave's copy",
            sh,
            f"test -e {c}/ca-certificates.crt && echo copy",
            "copy",
        ),
        (
            "  the directory it reaches, the host's at its name",
            sh,
            f"cd {c} && pwd -P && ls | grep -c abcd",
            "1",
        ),
        ("  a .. at the name, from where it leads", sh, f"cd -P {c}/.. && pwd -P", t),
        ("  a .. after ., from where it leads", sh, f"cd -P {c}/./.. && pwd -P", t),
        ("  a .. after a name below", sh, f"cd -P {c}/sub/../.. && pwd -P", t),
        ("  RESOLVE_NO_SYMLINKS at the name", "", scoped, "openat2 nosym name: ELOOP"),
        ("  RESOLVE_NO_SYMLINKS below it", "", scoped, "openat2 nosym below: ELOOP"),
        ("  RESOLVE_BENEATH from /, the text absolute", "", scoped, "openat2 beneath root: EXDEV"),
        (
            "  RESOLVE_IN_ROOT in /etc, the text in the scope",
            "",
            scoped,
            "openat2 inroot etc: ENOENT",
        ),
        (
            "  RESOLVE_NO_XDEV on the name, not followed",
            "",
            scoped,
            "openat2 noxdev nofollow name: ok",
        ),
        ("  RESOLVE_NO_XDEV through it", "", scoped, "openat2 noxdev through: EXDEV"),
    ]
    script += (
        f"mount -t tmpfs tmpfs /tmp && mkdir -p {t}/real/sub && echo plain >{t}/real/plain.pem "
        f"&& ln -s {local}/local.crt {t}/real/x.pem && ln -s x.pem {t}/real/abcd0000.0 "
        f"&& mount -t tmpfs tmpfs /etc/ssl && ln -s {t}/real /etc/ssl/certs || exit 98; "
    )
    for i, (_what, shell, cmd, _want) in enumerate(link_cases, len(cases)):
        line = f"{shell} -c '{cmd}'" if shell else cmd
        script += f"echo '== {i}'; {line} 2>&1 || echo rc=$?; "
    rel_cases: list[tuple[str, str, str, str]] = [
        (
            "a relative link at the name: RESOLVE_BENEATH from /",
            "",
            scoped,
            "openat2 beneath root: ok",
        ),
        ("  RESOLVE_IN_ROOT in /etc", "", scoped, "openat2 inroot etc: ok"),
        ("  RESOLVE_NO_SYMLINKS at the name", "", scoped, "openat2 nosym name: ELOOP"),
        ("  RESOLVE_NO_XDEV through it", "", scoped, "openat2 noxdev through: EXDEV"),
    ]
    script += (
        "rm /etc/ssl/certs && mkdir /etc/ssl/real && echo plain >/etc/ssl/real/plain.pem "
        "&& ln -s real /etc/ssl/certs || exit 98; "
    )
    for i, (_what, _shell, cmd, _want) in enumerate(rel_cases, len(cases) + len(link_cases)):
        script += f"echo '== {i}'; {cmd} 2>&1 || echo rc=$?; "
    rc, out, err = run(
        ["unshare", "-Urm", "sh", "-c", script],
        cwd=ctx.work,
        env=dict(ctx.env, PATH="/usr/bin:/bin"),
    )
    if rc == 99:
        skip(f"no tmpfs over the trust directory in a user namespace here: {err.strip()[-120:]}")
    expect(rc != 98, f"the host's link at the trust directory's name could not be made: {err!r}")
    got = {}
    for block in out.split("== ")[1:]:
        n, _, rest = block.partition("\n")
        got[int(n)] = rest.strip().split("\n") if rest.strip() else [""]
    wanted = [(w, want) for w, _, _, want in cases + link_cases + rel_cases]
    openat2 = kernel.has("openat2")
    for i, (what, want) in enumerate(wanted):
        if want.startswith("openat2 ") and not openat2:
            continue
        expect(
            want in got.get(i, []), f"the trust directory, {what.strip()}: {got.get(i)!r} {err!r}"
        )
    return "realpath is busybox's: its case not run" if busybox_realpath else None


@test
def trust_directory_tree_link(ctx: Ctx) -> None:
    """8.1 rule 5, 8.4, 10.1: a tree whose trust directory is a link, as Fedora's is.

    A copy of the exclave has tree/etc/ssl/certs as an absolute link to /etc/pki/tls/certs, as
    Fedora 42 ships it, and is wrapped again. wrap places Java's keystore copy in the directory the
    link reaches, as the tree resolves it, never through the link on the host. Inside, on a host
    that has the trust directory and lacks the keystore:

    - the keystore and the names own records keep there, a file and a directory, are the tree's,
      followed through the tree's link and not the host's /etc/pki;
    - a working directory in the kept directory is named by the tree's plain name where that name
      is the tree's, and by the own record's where the host has it;
    - .. from it climbs in the tree.

    Skipped where the host lacks /etc/ssl/certs or has the keystore. A chain of relative links
    places and finds the copy at its end. A link into a volatile directory gives it no place, which
    wrap says and the launcher answers with ENOTDIR.
    """
    if not os.path.isdir("/etc/ssl/certs") or os.path.exists("/etc/ssl/certs/java/cacerts"):
        skip("the host lacks /etc/ssl/certs or has Java's keystore there")
    pid = os.getpid()

    def shaped(name: str, links: dict[str, str], manifest: str = "exclave 1\n") -> tuple[str, str]:
        """A copy with links (tree/etc/ssl/certs among them), rewrapped: its tree, wrap's output."""
        ex = os.path.join(ctx.work, f"trust-{name}-{pid}.exclave")
        copy_exclave(ctx.exclave, ex)
        rc, out, err = run([*TOOL, "unwrap", ex])
        expect(rc == 0, f"unwrap: {out!r} {err!r}")
        root = os.path.join(ex, "tree")
        certs = os.path.join(root, "etc", "ssl", "certs")
        if os.path.islink(certs):
            os.remove(certs)
        elif os.path.isdir(certs):
            shutil.rmtree(certs)
        shutil.rmtree(os.path.join(root, "etc", "pki"), ignore_errors=True)
        for v, text in links.items():
            at = os.path.join(root, v.lstrip("/"))
            os.makedirs(os.path.dirname(at), exist_ok=True)
            os.symlink(text, at)
        path = os.path.join(ex, ".exclave", "manifest")
        os.remove(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(manifest)
        rc, out, err = run([*TOOL, "wrap", ex])
        expect(rc == 0, f"wrap of a tree whose trust directory is a link: {out[-400:]!r} {err!r}")
        return root, out

    def inside_sh(root: str, cmd: str) -> tuple[int, str, str]:
        sh = os.path.join(root, ctx.vbin("sh").lstrip("/"))
        return run([sh, "-c", cmd], cwd=ctx.work, env=ctx.env)

    c = "/etc/ssl/certs"
    # Fedora's shape: an absolute link, and own records for a file and a directory there
    root, _ = shaped(
        "abs",
        {c: "/etc/pki/tls/certs"},
        'exclave 1\n\nown "/etc/ssl/certs/kept"\nown "/etc/ssl/certs/kept.pem"\n',
    )
    pki = os.path.join(root, "etc", "pki", "tls", "certs")
    copy = os.path.join(pki, "java", "cacerts")
    expect(os.path.isfile(copy), "wrap places the keystore's copy where the tree's link leads")
    os.remove(copy)
    os.makedirs(os.path.join(pki, "kept"))
    for name, text in (("java/cacerts", "java"), ("kept.pem", "kept"), ("kept/f", "dir")):
        with open(os.path.join(pki, name), "w", encoding="utf-8") as f:
            f.write(f"tree-{text}-{pid}\n")
    # the working directory, as getcwd names it (env pwd, not a shell's own), is the tree's plain
    # name where that name is the tree's, and the own record's where the host has the plain name
    kept = f"{c}/kept" if os.path.isdir("/etc/pki/tls/certs") else "/etc/pki/tls/certs/kept"
    for cmd, want in (
        (f"cat {c}/java/cacerts", f"tree-java-{pid}"),
        (f"cat {c}/kept.pem", f"tree-kept-{pid}"),
        (f"cd {c}/kept && env pwd -P && cat f", f"{kept}\ntree-dir-{pid}"),
        ("cd /etc/pki/tls/certs/kept && cd .. && env pwd -P", "/etc/pki/tls/certs"),
    ):
        if cmd.startswith("cd /etc/pki") and os.path.isdir("/etc/pki/tls/certs"):
            continue  # the host's identity directory there
        rc, out, err = inside_sh(root, cmd)
        expect(rc == 0 and out.strip() == want, f"{cmd}: rc={rc} {out!r} {err!r}")
    # a chain of relative links, the last directory made by wrap
    root, _ = shaped("rel", {c: "../hop1", "/etc/hop1": "hop2/certs"})
    copy = os.path.join(root, "etc", "hop2", "certs", "java", "cacerts")
    expect(os.path.isfile(copy), "wrap places the keystore's copy at the end of a relative chain")
    os.remove(copy)
    with open(copy, "w", encoding="utf-8") as f:
        f.write(f"tree-rel-{pid}\n")
    rc, out, err = inside_sh(root, f"cat {c}/java/cacerts")
    expect(rc == 0 and out.strip() == f"tree-rel-{pid}", f"a relative chain: {out!r} {err!r}")
    # a link into a volatile directory, the host's whatever the tree holds, leaves no place for the
    # copy. wrap says so, and the launcher answers with an error.
    root, out = shaped("run", {c: "/run/exclave-trust"})
    expect(
        f"identity file {c}/java/cacerts not placed: its directory resolves under a volatile"
        in out,
        f"wrap says the keystore has no place: {out[-600:]!r}",
    )
    rc, out, err = inside_sh(root, f"cat {c}/java/cacerts")
    expect(rc != 0 and "Not a directory" in err, f"no place, an error: rc={rc} {out!r} {err!r}")


@test
def nested_and_log(ctx: Ctx) -> None:
    log = os.path.join(ctx.work, "exclave.log")
    if os.path.exists(log):
        os.remove(log)
    rc, out, err = run(
        [wrapper(ctx, "sh"), "-c", ctx.gcc + " --version"],
        cwd=ctx.work,
        env=dict(ctx.env, EXCLAVE_LOG=log),
    )
    expect(rc == 0 and out.strip(), out + err)
    text = read_text(log)
    expect(
        "launcher 2 border " + ctx.sh_exe in text
        and "launcher 2 inside " + ctx.vreal(ctx.vbin(ctx.gcc)) in text,
        "log: " + text[:400],
    )
