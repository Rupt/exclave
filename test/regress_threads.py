"""Signals and threads: a group of the regression suite (DESIGN.md 17 item 4).

Run by test/run.py, on the fixtures test/suite.py makes.
"""

import os
import platform
import shutil
import subprocess

import kernel
import kernel_answers
import tree
from harness import expect, run, skip, test
from suite import REPO, Ctx, copy_exclave, exerciser, exerciser_wrong, inside, wrapper


@test
def signals(ctx: Ctx) -> None:
    rc, out, err = inside(ctx, os.path.join(ctx.progs, "signals"))
    expect(rc == 0 and "FAIL" not in out, out + err)


@test
def signal_calls_in_order(ctx: Ctx) -> None:
    """7.5.2: the trapped signal syscalls answer in the kernel's order.

    rt_sigaction, rt_sigprocmask, rt_sigsuspend and the waits that carry a mask each get a wrong
    set size, a bad pointer, an invalid how or timeout, or a signal the kernel owns, beside another
    fault. The order of the checks then shows:
    - the timeout is read and checked before the mask;
    - the old mask is written after the new one is in force;
    - an install for SIGSYS reads its action before it is ignored.

    A restorer the program supplies, SA_RESETHAND, SA_NODEFER and unknown flag bits round-trip.
    The answers are the kernel's (test/kernel_answers.py), which the namespace oracle confirms
    under bwrap.
    """
    wrong = exerciser_wrong(ctx, "sigcalls")
    expect(not wrong, "\n".join(wrong))


@test
def signals_during_traps(ctx: Ctx) -> None:
    """7.5.3: signals arriving during trapped syscalls.

    - A 1 ms timer rains on loops of stat, open, readlink and execve of a missing file. The signal
      comes with and without SA_RESTART, blocked, ignored, with a handler that traps and with one
      that siglongjmps out.
    - kill from a child process and tgkill from a sibling thread run in tight loops. The second
      is a thread-directed signal pending at the trap itself, which the kernel dequeues after the
      synchronous SIGSYS.
    - The restart rules of pause, sigsuspend, ppoll, pselect and a blocking open.
    - The mask inside a handler across its own traps.
    - A path that faults in a file mapping past its end or runs off its mapping is EFAULT, with
      no signal.

    Every answer is the call's result, as the kernel gives it (test/kernel_answers.py), confirmed
    under bwrap by the namespace oracle.
    """
    wrong = exerciser_wrong(ctx, "sigrain")
    expect(not wrong, "\n".join(wrong))


@test
def signals_during_a_stat(ctx: Ctx) -> None:
    """7.5.7: a signal that lands while the launcher works on a call that does not wait.

    A timer of 500 ns to 10 us rains on stats of a deep host path.
    - A handler that siglongjmps out leaves no descriptor behind.
    - The lowest free descriptor a handler finds is the program's.
    - The signal keeps its siginfo, one with SA_RESETHAND runs its handler once, and real-time
      signals keep their order.
    - A handler finds its own sa_mask in force and no more, whatever else is pending, and leaves no
      more blocked by _longjmp.
    - Two signals raining on stats and opens leave the program's mask as it was.
    """
    wrong = exerciser_wrong(ctx, "sighold")
    expect(not wrong, "\n".join(wrong))


@test
def handlers_that_leave(ctx: Ctx) -> None:
    """7.5.7, 13 item 58: a handler that siglongjmps out of a call leaves no descriptor.

    - The handler is an ordinary one, one with SA_RESETHAND, one for SIGTRAP or for SIGSEGV, or an
      ordinary one beside a second thread.
    - The calls are stats of a deep host path and of a missing name, execs of a missing file and of
      a file that is no program, a climb out of an identity directory, and a link to another
      process's program or to one that runs a script.
    - The second thread reads the first's mask during the calls. The launcher never blocks the
      signal there, since the kernel would then give it to the second.
    """
    wrong = exerciser_wrong(ctx, "sigleave")
    expect(not wrong, "\n".join(wrong))


@test
def redirected_calls_write_nothing(ctx: Ctx) -> None:
    """7.5.7: a handler sends the program away from a call and reuses the call's buffer.

    Nothing writes to the buffer afterwards, for a stat, a readlink or a getcwd, and an
    rt_sigprocmask that was not made leaves the mask as it was. Where the handler only edits a
    register, a call that answers has written its buffer.
    """
    wrong = exerciser_wrong(ctx, "redirect_write")
    expect(not wrong, "\n".join(wrong))


@test
def signals_in_pairs(ctx: Ctx) -> None:
    """7.5.2, 7.5.7: two signals, or two threads, about one trapped call.

    - A signal sent to the process while one thread blocks it stays with the process.
    - A handler runs with the mask its frame shows, whatever else is pending. One of a real-time
      signal with another of its number queued does too.
    - A handler finds a call already made as made, and the mask it leaves in its frame is the
      program's, whatever another blocks.
    """
    wrong = exerciser_wrong(ctx, "sigpairs")
    expect(not wrong, "\n".join(wrong))


@test
def alternate_stacks(ctx: Ctx) -> str:
    """7.5.3, 13 items 30 and 51: the alternate signal stack under the launcher.

    - A handler traps on an alternate stack of each size from MINSIGSTKSZ to 16 KB, above a guard
      page. The kernel passes every size, the launcher 8 KB and up, since the trap adds the
      kernel's frame and the handler's budget (13 item 30).
    - A handler that does nothing runs on every size that holds the kernel's frame on the machine
      and what installing the handler takes, since that install is itself a trap on that stack.
      4 KB holds both on the reference machine.
    - A 5 KB handler without SA_ONSTACK lands during traps beside an 8 KB alternate stack.
      Natively it runs on the main stack. Under the launcher it runs on the alternate stack, into
      the guard page (13 item 51).
    - SS_AUTODISARM, sigaltstack queried and changed inside a handler, traps nested on the
      alternate stack, and traps from a handler on the main stack while one is armed. All are the
      kernel's answers (test/kernel_answers.py), confirmed under bwrap by the namespace oracle.
    """
    out = exerciser(ctx, "sigstack")
    wrong = kernel_answers.sigstack_wrong(out)
    expect(not wrong, "\n".join(wrong))
    small = [
        line.split(": ")[1]
        for line in out.splitlines()
        if line.startswith("alternate stack of 6 KB, handler traps")
    ]
    return "a handler trapping on 6 KB: " + (small[0] if small else "?")


@test
def clones_trapping(ctx: Ctx) -> None:
    """7.5.4, 7.5.5: threads and clones trapping.

    - A vfork child and clone(CLONE_VM) children trap before they exit, on stacks of 64 KB down to
      2 KB above a guard page. 4 KB and below cannot hold the kernel's frame and the handler
      (13 item 30). Each small one starts from a forked process, since before 5.16 a child's
      core-dumping death takes every process sharing its memory.
    - A thread with a 16 KB stack, and one with the least its libc allows, which is killed on
      musl's 2 KB (13 item 30).
    - 64 threads trap while the main thread sends each a SIGUSR1 whose handler traps.
    - pthread_cancel of a thread blocked in a trapped open, which the libc judges by the counter
      the trampoline presents (7.5.7), and of one looping over traps with asynchronous
      cancellation.
    - A sibling exits while a trap blocks.
    - exit_group and pthread_exit from a handler that interrupted a blocking trap.

    The answers are the kernel's (test/kernel_answers.py), confirmed under bwrap by the namespace
    oracle.
    """
    wrong = exerciser_wrong(ctx, "clones")
    expect(not wrong, "\n".join(wrong))


@test
def signal_frames(ctx: Ctx) -> None:
    """7.5.7: what a program's handler finds in its frame when its signal lands during a trap.

    - A sibling signals a thread blocked in a trapped open of a FIFO, with SA_RESTART and without.
      The frame holds the counter at the syscall instruction or after it, as the kernel left the
      call. It holds the stack pointer, a callee-saved and a vector register the program set, and
      the mask.
    - The same outside any trap.
    - A rain of signals on stats of a long path, none landing in the launcher.
    - A query reports the launcher's installation, the stub as the handler (13 item 20). The
      action an install replaces is as the program wrote it. A handler called by another through
      the stub a query returned runs with the arguments given.
    - Handlers move the counter, block a signal or every signal in their frame, or siglongjmp out.
      One moves the counter when it finds it at a listing's call, which is then not made. A second
      signal lands as that handler returns, on the launcher's way out of the trap.
    - Installs from two threads at once and from a vfork child, SA_RESETHAND, a bad oldact, and an
      ignored signal across execve.

    The answers are the kernel's (test/kernel_answers.py), confirmed under bwrap by the namespace
    oracle.
    """
    wrong = exerciser_wrong(ctx, "sigframe")
    expect(not wrong, "\n".join(wrong))


@test
def unwind_through_frames(ctx: Ctx) -> None:
    """7.5.7, 13 item 58: an unwind from a handler during a trapped call reaches the trap site.

    Built with -fexceptions, as Fedora builds C. The test is the measurement of 7.5.7:
    - A deferred pthread_cancel of a thread blocked in a trapped open runs the cleanup handler it
      pushed. glibc's cancellation reaches it by unwinding from its handler through the frame the
      trampoline presents.
    - A forced unwind of libgcc's, from a handler for a signal landing in such an open, runs a
      caller's cleanup on its way to the end of the stack.
    """
    exe = os.path.join(ctx.work, f"unwind_frame-{os.getpid()}")
    src = os.path.join(ctx.work, "src", "unwind_frame.c")
    rc, out, err = run(
        [wrapper(ctx, ctx.gcc), "-O1", "-g", "-fexceptions", "-pthread", "-o", exe, src],
        cwd=ctx.work,
        env=ctx.env,
    )
    if rc and "-fexceptions" in err:
        skip(f"the exclave's compiler takes no -fexceptions: {err.strip()[-200:]}")
    expect(rc == 0, f"unwind_frame.c does not build: {err.strip()[-400:]}")
    d = os.path.join(ctx.work, f"hostdir-unwind-{os.getpid()}")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    rc, out, err = inside(ctx, exe, [d], timeout=60)
    wrong = kernel_answers.unwind_frame_wrong(out, musl=ctx.musl)
    if wrong:
        wrong.append(f"rc {rc}, output {out!r}, stderr {err!r}")
    expect(rc == 0 and not wrong, "\n".join(wrong) + err)


@test
def threads(ctx: Ctx) -> None:
    """7.5.5: threads, TLS, dlopen, and 64 threads trapping at once, each answered for its path."""
    rc, out, err = inside(ctx, os.path.join(ctx.progs, "threads"))
    expect(rc == 0 and "FAIL" not in out, out + err)


@test
def relative_to_a_renamed_directory(ctx: Ctx) -> str | None:
    """A descriptor-relative host path resolves while the directory's parent is renamed (7.4.3).

    Both forms of the walk run:
    - from the directory itself, where the one-step host check vouches for it;
    - from the root, lstat by lstat, where it cannot (16.6 item 5). A second mount of the tree's
      filesystem in a user namespace makes this form here, as on a btrfs host. It runs where bwrap
      and user namespaces are available.
    """
    d = os.path.join(ctx.work, f"hostdir-race-{os.getpid()}")
    os.makedirs(d, exist_ok=True)
    prog = os.path.join(ctx.progs, "rename_race")
    rc, out, err = inside(ctx, prog, [d], timeout=120)
    expect(rc == 0 and "FAIL" not in out, "from the directory: " + out + err)
    if (
        shutil.which("bwrap") is None
        or subprocess.run(
            ["bwrap", "--dev-bind", "/", "/", "true"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
    ):
        return "the walk from the root not run: no bwrap or user namespaces"
    rc, out, err = run(
        ["bwrap", "--dev-bind", "/", "/", "--bind", ctx.exclave, "/mnt", ctx.launcher, prog, d],
        cwd=ctx.work,
        env=dict(ctx.env),
        timeout=120,
    )
    expect(rc == 0 and "FAIL" not in out, "from the root: " + out + err)
    return None


@test
def fifo(ctx: Ctx) -> None:
    d = os.path.join(ctx.work, "hostdir")
    os.makedirs(d, exist_ok=True)
    rc, out, err = inside(ctx, os.path.join(ctx.progs, "fifo"), [d], timeout=60)
    expect(rc == 0 and "FAIL" not in out, out + err)


@test
def longjmp_out_of_trapped_open(ctx: Ctx) -> None:
    """7.5.4: siglongjmp out of a handler that interrupted a trapped blocking open, 80 times.

    Each round leaves the handler's frame behind. 80 rounds pass the handler's nesting limit of
    64, which a launcher that did not release what a left frame held would reach.
    """
    d = os.path.join(ctx.work, "hostdir")
    os.makedirs(d, exist_ok=True)
    rc, out, err = inside(
        ctx, os.path.join(ctx.progs, "ljmp"), [os.path.join(d, "ljfifo"), "80"], timeout=60
    )
    expect(
        rc == 0 and out == "timed out 80 of 80 rounds\n", f"longjmp rounds: rc={rc} {out!r} {err!r}"
    )


@test
def spawn_threads(ctx: Ctx) -> str:
    """7.5.4: the handler under concurrency.

    - Threads trap throughout posix_spawns from another thread, so a vfork child's handler runs
      beside the parent's. Every copy from program memory names the trap's own pid, never a
      process-wide one the child overwrote.
    - A forked child's traps nest, a timer's handler trapping inside a trapped stat. Meanwhile
      threads blocked in the parent hold every chunk the pool had, so the child's pool grows under
      nesting. A lock left held by the fork would have hung it.
    """
    d = os.path.join(ctx.work, "spawnhost")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    rc, out, err = inside(
        ctx, os.path.join(ctx.progs, "spawn_threads"), [d, ctx.vbin("true")], timeout=120
    )
    expect(
        rc == 0
        and "spawns beside trapping threads: 200 spawned, 0 failures" in out.splitlines()
        and "hung" not in out,
        f"spawn_threads: rc={rc} {out!r} {err!r}",
    )
    return out.strip().splitlines()[-1]


@test
def go_paths(ctx: Ctx) -> str | None:
    """17 item 4: a Go program doing path syscalls from goroutines.

    Go issues syscalls raw, makes threads with clone, and installs its own handler for every
    signal, SIGSYS included (7.5.2). It runs on small stacks beside a goroutine collecting garbage,
    whose preemption signal lands in the launcher's handler mid-trap (7.5.3). The program is built
    static with cgo off and runs inside as a host program. The image from 0x10000 that Go's aarch64
    linker lays out is low_image's (13 item 24).

    The go that tree.go_toolchain finds builds it here, the pinned one in .go/ before the host's.
    Otherwise it comes from build/go/<machine>, where the matrix puts the one it built for a VM
    without go. With neither, the test skips with the reason.
    """
    go, prebuilt = tree.go_toolchain(), os.path.join(REPO, "build", "go", platform.machine())
    if go is not None:
        try:
            exes = tree.go_build(go, ctx.progs, platform.machine(), ctx.work)
        except RuntimeError as e:
            msg = str(e)
            raise AssertionError(msg) from e
    elif all(os.path.exists(os.path.join(prebuilt, n)) for n, f in tree.GO_BUILDS):
        # copied under the work directory, which the exclave lets through
        exes = [
            (n, shutil.copy2(os.path.join(prebuilt, n), os.path.join(ctx.progs, n)))
            for n, f in tree.GO_BUILDS
        ]
    else:
        skip("no go toolchain (golang-go) and nothing in build/go/" + platform.machine())
    for name, exe in exes:
        rc, out, err = inside(ctx, exe)
        expect(rc == 0 and "FAIL" not in out, f"{name}: {out}{err}")
    return None


@test
def go_forwarding(ctx: Ctx) -> str | None:
    """7.5.7, 13 item 20: Go forwards a fault in C code to the handler C installed first.

    Go's runtime queries each action at its start and keeps a handler it finds there. The query
    passes to the kernel, which answers with the launcher's stub. On a fault in C code, Go calls
    the kept handler as a function. The stub, called rather than delivered to, runs the C handler
    with the signal and siginfo given.

    The program is built static with cgo by the toolchain tree.go_toolchain finds, the pinned one
    in .go/ before the host's. Where there is no toolchain or no C compiler for cgo, it comes from
    build/go/<machine>, where the matrix puts the one it cross-built for a VM without go. With
    neither, the test skips.
    """
    go, prebuilt = tree.go_toolchain(), os.path.join(REPO, "build", "go", platform.machine())
    exe = None
    if go is not None:
        try:
            exe = tree.go_build_cgo(
                go, os.path.join(ctx.work, f"go_fwd-{os.getpid()}"), platform.machine(), ctx.work
            )
        except RuntimeError as e:
            msg = str(e)
            raise AssertionError(msg) from e
    if exe is None and os.path.exists(os.path.join(prebuilt, "go_fwd")):
        # copied under the work directory, which the exclave lets through
        exe = shutil.copy2(
            os.path.join(prebuilt, "go_fwd"), os.path.join(ctx.progs, f"go_fwd-{os.getpid()}")
        )
    if exe is None:
        skip(
            ("no C compiler for cgo" if go is not None else "no go toolchain")
            + " and no go_fwd in build/go/"
            + platform.machine()
        )
    rc, out, err = inside(ctx, exe)
    want = "the C handler Go forwards to: ran with its signal and siginfo\n"
    expect(rc == 0 and out == want, f"rc {rc}, {out!r} {err!r}")
    return None


@test
def working_directory_races(ctx: Ctx) -> str:
    """8.2, 13 item 14: relative creates while another thread changes the working directory.

    The working directory moves back and forth between a host directory and /usr/share while four
    threads create the same name relative to it. Each create succeeds or is EROFS, as it resolves
    against one or the other. The tree is never written. It would be if a relative path were
    re-issued as given and resolved against the directory current by then. The program stops once
    it has seen each answer a thousand times.

    The creates are opens, and then binds of sockets, whose relative names the kernel is given as
    the program gave them where it has one thread (13 item 31).
    """
    d = os.path.join(ctx.work, f"hostdir-cwd-race-{os.getpid()}")
    os.makedirs(d, exist_ok=True)
    share = os.path.join(ctx.root, "usr", "share")
    said = []
    for how in ("open", "bind"):
        args = [d] if how == "open" else [d, how]
        rc, out, err = inside(ctx, os.path.join(ctx.progs, "cwd_race"), args, timeout=60)
        in_tree = [n for n in os.listdir(share) if n.startswith("cwdrace-")]
        for n in in_tree:
            os.remove(os.path.join(share, n))
        expect(not in_tree, f"relative {how}s wrote {len(in_tree)} names in {share}: {out}{err}")
        expect(rc == 0 and "FAIL" not in out and out.endswith(" 0 other\n"), f"{how}: {out}{err}")
        said.append(f"{how}: {out.strip().splitlines()[-1]}")
    return "; ".join(said)


@test
def swapped_names(ctx: Ctx) -> None:
    """7.4.3, 13 item 69: opens for writing while a name on the path is made a link into the tree.

    A thread exchanges a host file with a link to a file of the tree, by its real path, and a host
    directory with a link to a directory there. Each open is the host's or EROFS, as openat and as
    openat2, and the tree is never written. The kernel was once left to follow the link, and a walk
    that read a link just replaced answered EINVAL.
    """
    if not kernel.has("openat2"):
        skip("no openat2, which alone refuses a link on the way (13 item 69)")
    d = os.path.join(ctx.work, "swap-race")
    ex2 = os.path.join(ctx.work, "swap-race.exclave")
    for p in (d, ex2):
        shutil.rmtree(p, ignore_errors=True)
    os.makedirs(d)
    copy_exclave(ctx.exclave, ex2)
    share = os.path.join(ex2, "tree", "usr", "share")
    victim = os.path.join(share, "victim")
    with open(victim, "w", encoding="utf-8") as f:
        f.write("the tree's\n")
    before = sorted(os.listdir(share))
    launcher = os.path.join(ex2, ".exclave", "launcher")
    prog = os.path.join(ctx.progs, "swap_race")
    rc, out, err = run([launcher, prog, d, share], cwd=ctx.work, env=ctx.env, timeout=60)
    with open(victim, encoding="utf-8") as f:
        held = f.read()
    expect(held == "the tree's\n", f"the tree's file was written, {len(held)} bytes: {out}")
    expect(sorted(os.listdir(share)) == before, f"a file was made in the tree: {out}")
    expect(rc == 0 and out.count(": ok\n") == 12, f"rc={rc} {out}{err}")
