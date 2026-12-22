# The working plan

This is the working plan for exclave. It lists the items of work, in
the order they are taken, and the decisions behind them. It is edited
as items land.

`docs/DESIGN.md` is the specification and states what is true. This
document states what is to be done. It does not decide when a release
is made: the user does, and `docs/RELEASE.md` has the steps.

## Decisions

Taken in November 2026 with the user, each with its reason:

- **The audience** is as general as reasonable. Compilers and build
  tools come first. Python, a Java JDK and TeX Live are the applications
  a release should serve. Sandboxes that use seccomp's `TRAP` action
  (browsers, Electron, tor; DESIGN 13 items 5 and 23) are left for
  later.
- **Versions are ordinals.** `VERSION` holds the last release's whole
  number, and a release is tagged `vN`. The version names a
  build, with its commit. The formats carry versions of their own
  (DESIGN 6.7).
- **Releases are for x86-64, and aarch64 is experimental.** The
  aarch64 launcher stays built and gated on GitHub's aarch64 runner. It
  is labelled experimental and not fully supported (DESIGN 13
  item 66). An aarch64 release follows later, made on an aarch64
  machine as its exclaves are. The emulated arm64 rows are very costly
  on the laptop and run only with the user's permission.
- **No release is a compatibility baseline yet.** No version promises
  to read what another wrote until a point declared later. Nothing
  therefore holds a commit to a release's files. The format versions
  stay, since they make a build refuse by name what it does not know
  (DESIGN 6.7).
- **The archive is zstd only** (`NAME.exclave.tar.zst`), for the reason
  DESIGN 10.5 gives. The consumer's recipe gives the portable form for
  hosts whose `tar` lacks `--zstd`.
- **The trust directory is generalised.** Identity extends from files
  to directories. `/etc/ssl/certs` and its kind are then the host's,
  with their links followed on the host, as the identity files' are
  (DESIGN 13 item 55). The design comes first, reviewed against kernel
  facts. The implementation follows, reviewed again.
- **Other hosts stay untested.** DESIGN 12 states snap-confined
  terminals, gVisor and WSL1 as untested, and they get no matrix row
  now.
- **Locales wait.** `exclave caches` does not make locales until a real
  exclave needs one. The border's `C.UTF-8` serves the three
  applications of the audience unless the sweep finds otherwise. An
  exclave that wants another locale ships the data and a wrapper script
  (DESIGN 13 item 35).
- **Figures in the documents.** A figure that development moves is
  removed rather than kept current:
  - counts of tests, probe cases, packages and files;
  - per-row matrix counts;
  - the version numbers the code owns.

  A duration or a measured ratio of durations is not quoted at all,
  since it moves with the machine and its load. The documents say what
  is slower and why (DESIGN 16).

  What stays:
  - a count or a size that supports a claim, with the conditions it was
    taken under, taken again when a change moves it;
  - a constant that is the design's own;
  - a figure inside a quoted transcript.

## Items

Each item follows the method of `AGENTS.md`: measure, fix, regression,
documents, gate, one commit per item. Status is in brackets.

1. **The documents brought in line with the code** [done]. First came
   the versions table of 6.7, the portability table of 12, the matrix
   table of 12.1, and the README's page-size and release-contents
   statements. Then the figures rule was applied throughout
   `docs/DESIGN.md`, `README.md` and the exclave README.
2. **Versioning** [done]: ordinals (DESIGN 6.7).
3. **The compatibility baseline** [withdrawn]. Two things are removed
   until a compatibility point is declared: the record of a baseline
   release in `scripts/inputs`, and the compatibility test, a step of
   the gate that could only skip. Git keeps them, `test/compat_test.py`
   last at 7ad8079.
4. **The consumer's recipe on every kernel of the matrix** [done]. Each
   matrix VM unpacks and checks a release of the gcc exclave
   with the release's own command, and each host's answer is recorded
   (old hosts lack `tar --zstd`). The README's consumer section says
   what the recipe needs.
5. **The trust directory** [done]. Three identity directories and eleven
   identity files, Java's keystores among them, are the host's, with
   their links followed on the host. The work was designed, reviewed
   against kernel facts, implemented and reviewed three times more.
   Item 55 states what remains (DESIGN 8.4).
6. **The sweep over Python, a JDK and TeX Live** [done]. Real exclaves
   of the three run against the kernel's answers. Each gap is a rule
   in `unpack`, a generator of `exclave caches` with a test, or a new
   limitation. The gaps going in were TeX's in-place configuration and
   formats (item 56) and Java's certificate keystore. Both are closed.
   `exclave caches` writes TeX's files in place, and an `unpack` rule
   makes the keystore. The CA bundle rule now fires on Ubuntu 24.04
   (10.1, 13 items 48, 56 and 57).
7. **Investigations, after the items above** [done].
   - The spawn's kernel side is profiled with kernel symbols in a matrix
     VM (`scripts/profile-spawn`, DESIGN 16.9). DESIGN 16.7 names the
     candidate cuts and decides none.
   - The defect hunt covered memory placement, descriptors and
     processes. It found the launcher's image charged against a small
     data limit, which is now mapped as it fills, and stated what
     remains (DESIGN 13 items 59 to 63).
8. **What a release needs** [done]: the gate, and the hosted workflow
   with the matrix, whose machines take a release as a user does. Both
   pass on the release's commit, with `docs/DESIGN.md` and `README.md`
   consistent with it. `scripts/release-prepare` and
   `scripts/release-publish` run them.
9. **The suite on the Alpine exclave** [done]. The suite had not run on
   musl since an exerciser took glibc's stack-end symbol. That is
   fixed, as are four tests that asserted glibc's wording, stack minimum
   and `raise`. The suite passes on every kind. The fifth failure was a
   launcher limitation, now 13 item 58.
11. **A program handler's view of a trapped call** [done]. The launcher
    installs a program's handlers behind trampolines. A trampoline
    presents the trap site's frame, a frame of the kernel's layout from
    the page's handler-call slot, so that unwinders walk into the
    program's frames.
    It carries what the handler decides back into the trapped call.
    - An `rt_sigaction` install traps. A query passes to the kernel and
      returns the stub. Called directly, as Go's forwarding and a chain
      of handlers call it, the stub runs the program's handler (13 item
      20 states what a query reports).
    - The filter's version moved; the page generation did not (7.5.7).
    - A deferred `pthread_cancel` of a thread blocked in a trapped open
      now acts on musl and glibc 2.41.
10. **The positional entry's spellings** [done]. `.exclave/launcher
    ./PATH`, `../PATH` and a host symlink to a wrapper die with
    "cannot exec the wrapper" where the absolute spelling ran. The walk
    of the spelling overwrote the wrapper's real path, so the entry
    exec'd a directory. It is fixed, with a regression over every
    spelling, and item 57 names the entry as a way to run a venv from
    outside.
12. **The start's memory** [done]: the first of the profile's candidate
    cuts (item 7). The start keeps its buffers in the scratch chunk the
    first trapped call takes, and the exclave's paths in the arena. A
    process started inside touches two dozen pages fewer. The image's
    `.bss` is half what it was, which lowers the data limit a wrapper
    runs under (DESIGN 7.2, 16.4, 16.6 item 10, 13 item 60).
13. **Top-level directories read on reach** [done]: the second of the
    profile's candidate cuts (item 7). A start lists the tree's top
    level and reads a directory when a path first reaches it. A process
    that names no placeholder reads none: thirty syscalls fewer in a
    start. The rule's table stays one its readers never lock, and a
    directory's entry changes once, by a compare-and-swap. The late read
    needed a descriptor, a limitation of its own. Item 28 has since
    replaced it.
14. **A program where the kernel's exec would put it** [done, the
    64 KB-page row on it due]: of the limitations the defect hunt stated
    (item 7), the break.
    - The kernel's record of the image it exec'd takes the program's
      through `PR_SET_MM_MAP`, which needs no capability. So the loader
      can place a position-independent program two thirds up the
      address space with its break above it, as the kernel does. It
      uses the kernel's own addresses, without randomization.
    - The record's code, data and stack are the program's too (DESIGN
      7.3, 13 items 24, 50 and 59).
    - The auxiliary vector could go with the record, and stays the
      launcher's. gdb attached to a program reads it beside the
      launcher's file, and refuses to continue when it describes the
      program (13 item 62, `gdb_attach`).
15. **One working directory for a run** [done]: of the same
    limitations, the view. Rule 4 gives the host the directory a run
    starts in. Each launcher now tells it to the ones it execs, under
    the exclave's mark, in the variable of item 28. A program started after a
    `chdir` elsewhere sees it as its parent does. Before, each process
    had a view of its own start (DESIGN 8.1 rule 4, 7.4.5, 13 item 63).
16. **One mapping at the start** [done]: another of the profile's
    candidate cuts (item 7). The cache's lock page, the first scratch
    chunk and the reserve are one span. It is mapped in one call and
    opened in a second: two calls and one mapping fewer in every start
    (DESIGN 16.6 item 12).

17. **The syscall page from the launcher's own file** [done; on
    aarch64 the gate and named tests]. The page is a page of the
    launcher's text moved into place, never writable. A launcher
    therefore starts under a policy against memory made executable,
    systemd's `MemoryDenyWriteExecute` and SELinux's `deny_execmem`.
    Under such a policy every program once died without a word (DESIGN
    7.4.2).
18. **One filter version** [done; on aarch64 the gate and named
    tests]. A launcher runs under an inherited filter of its own
    version alone, and refuses another's by name. This replaces the
    rules by which launchers of different versions nested (DESIGN
    7.4.2, 13 item 45).
19. **The environment** [done]. The border drops `PYTHONHOME`, and the
    design states what the home directory and the rest of the
    environment bring (DESIGN 6.2, 13 item 65).
20. **First use from the commands alone** [done]:
    - `help`, `--help` and `--version` answered;
    - `exclave-fetch`'s usage written with its defaults;
    - `unpack` and `wrap` pointing at `exclave caches`;
    - dangling links counted;
    - the README's path for someone who holds only the two commands.
21. **A release of the commands alone** [done]:
    - `scripts/release` with no exclave;
    - the commands named by machine;
    - `LICENSE` and Go's licence beside them;
    - a directory that is not empty refused;
    - a tree with uncommitted changes refused;
    - no signature and no sums file: a release is its files (DESIGN
      10.5).

## The correctness round

Decided with the user in December 2026. The high-level design stays.
What several places must each get right moves into one place, and two of
the changes also save time. The items are taken in this order, one gated
commit each. Status is in brackets.

22. **The invariants on record** [done]: DESIGN 7.9.
23. **The walk and the rule tested on the host** [done]: `canon.c` and
    `vis.c` against filesystems made in memory and a plain reference,
    in the gate's unit step, and for longer in `scripts/extra`
    (`test/walk_test.c`). It found an error that changed once the cache
    held it, and the limitation now DESIGN 13 item 67.
24. **A typed target** [done]: the walk answers whose the path is, what
    it is, its error, its real path and how to re-issue it, in place of
    a string and flags each handler reads again.
25. **One re-issue point** [done]: every path call leaves through one
    function, which ends the process where a call that changes a file
    would carry a tree path.
26. **One lookup for a miss** [done]: a tree path the walk found
    missing is answered without the kernel asked again.
27. **The read-only answers as a function** [done] of the call and the
    target, its cases enumerated in the unit step.
28. **One world for a run** [done]. The manifest, the tree's top level
    and the host's identity files are read once, where the run starts,
    and told to every launcher of the run beside the working directory,
    in one variable (`src/world.c`). The visibility rule is built from
    that alone. A program started from a shell already open inside does
    not see an exclave edited since, nor an identity file that has come
    or gone. This takes the place of item 13's reads on reach, and a
    spawn is cheaper (DESIGN 8.1 rule 7, 16.6 item 11, 13 items
    18 and 64).
29. **Host paths in one open** [not done]. A `stat` or an `open` of a
    host path is re-issued on the path, after the walk has looked at its
    last component. A `stat` answered by a descriptor or by the walk is
    somewhat cheaper, and leaves a program's handler a descriptor or a late
    write (item 30). For `open`, a prototype that answered it
    from the `openat2` itself gained more. But an attempt that failed
    would show a program's signal handler an error the program's call
    never had, and a FIFO's open would block outside the re-issue slot
    (DESIGN 7.4.4, 7.5.7, 16.6 item 4).
30. **A walk without a descriptor** [done]: the one-step host check asks
    a question the kernel always refuses, so a handler that jumps out of
    a deep host `stat` leaves nothing open, whatever its signal and
    whatever other threads there are. No signal waits for the launcher
    (DESIGN 7.4.4, 7.5.7).
31. **The walk's errors in the kernel's order** [done]. The walk asks
    for the search permission before a `.` or a `..`. A create, a delete
    and a rename walk to a host's last name before they judge its dot or
    slash (DESIGN 7.4.3, 13 items 14 and 22).
32. **A run's world told to its own exclave alone** [done]. The mark
    names the launcher's file beside the tree's root, so two exclaves
    that share a `tree/` keep a rule each (DESIGN 7.4.5).

## Later

- An aarch64 release, built on an aarch64 machine.
- Sandboxes that use the `TRAP` action (13 items 5 and 23), a design
  project of its own.
- Locales in `exclave caches`, when an exclave needs them.
- Further sweeps as real exclaves show the next gaps (DESIGN 18 item 1).
