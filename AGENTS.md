# Working in this repository

If a rule prevents you from improving or maintaining exclave, ignore it.
Everything below is a preference with its reason beside it; weigh the
cost and the benefit and use your judgement.

Start with `README.md`, then `docs/DESIGN.md` in full; `docs/PLAN.md` is
the working plan, edited as items land, and
`docs/RELEASE.md` the steps of a release, the README holding none:
`scripts/release-prepare N` then `scripts/release-publish N`, which the
user runs, since when to release is the user's call. The design
document is the specification, written for the public: it states what
is true, not how it came to be, so it carries no revision markers,
change lists or review IDs, and history lives in git. Section 19 lists
decisions that are settled, which the user reopens and an agent usually
leaves alone. Source comments cite its sections and the numbered items
of 13, 16.6 and 17 by number, so those numbers stay put: a new
limitation is a new item at the end of 13, and nothing is renumbered.

## How a change is usually made

The loop that has served well, in the order it pays:

1. **Measure first.** A limitation or a suspected wrong answer gets an
   exerciser: a small C program in `test/progs/` that prints one line
   per case. `scripts/exercise --exclave EXCLAVE PROG.c ARGS` runs it
   under `bwrap` with the unwrapped tree read-only at `/`, where the
   kernel answers, and under the launcher, and marks the lines that
   differ. The kernel's column is the expectation. For a trapped
   syscall, its cases go into `test/oracle_syscalls.py` too, and a probe
   run before the fix puts the differences on record.
2. **Fix in the kernel's order.** The handler tends to answer what the
   kernel answers on a read-only bind mount, check by check
   (`fs/namei.c` is the reference); a difference that is the oracle's
   own construction or a stated limitation goes into the probe's
   `EXPECTED` list with the rule that makes it right, since a
   difference accepted without a reason hides the next defect.
3. **Regression.** The exerciser becomes a named test in `test/regress_*.py`
   asserting the kernel's answers: its table and judge go in
   `test/kernel_answers.py`, with a record in `EXERCISERS` there, which
   registers the program once for the suite and for the namespace
   oracle; an answer an older kernel gives otherwise is told by what
   `test/kernel.py` says the kernel has, never by the program's own
   refusal. A test that asserts what the tree
   says rather than what Debian says (`test/tree.py`, `tree_facts`)
   passes on every exclave kind, and an exclave kind that cannot answer
   can skip with its reason.
4. **Documents.** The design's rule (7 or 8), its limitation (13),
   the regression list (17 item 4), performance (16) and section 19 are
   where a change is recorded; figures there are measured rather than
   guessed, because the documents are what a reader trusts.
5. **Gate, commit, push; the rest when it is worth it.** `scripts/gate
   EXCLAVE` on the gcc exclave at zero failures, then the commit. It is
   the one gate, and it is fast: every step is a test, which fails on a
   case with the answer expected, in seconds (`docs/DESIGN.md` 17 lists
   the steps and `test/affected.py` names them); it runs the steps the
   change can affect, in seconds for a
   document or a script, `--full` all of them, and says when the
   change reaches the VMs. Pushing a gated series is an agent's to do.
   The workflow `.github/workflows/ci.yml` is too: dispatched as
   `gh workflow run ci.yml -f matrix=true` (`false`: the gate alone) on
   the pushed `main`, it runs the gate on x86-64 and natively on
   aarch64 and the x86-64 rows under KVM, never at a push, and is
   worth a dispatch when a pushed series reaches the VMs or before the
   work is called done; it is read as failures and the end (`gh run
   view ID --json jobs`, `--log-failed`). What runs on this laptop
   stays the user's to start, since the laptop is in use meanwhile:
   `scripts/extra EXCLAVE...` (the suite on the other exclaves, on the
   debug launcher and under the plain terminal's label, the fuzz
   budget and the release test), `scripts/matrix --exclave EXCLAVE` (the
   kernels; the emulated arm64 rows run only here) and the examples;
   a hand VM to settle one x86-64 kernel is fine. arm64 emulation, a
   row, a hand VM or a named test under TCG, is very expensive here
   and runs only with the user's permission; aarch64 is experimental
   (`docs/DESIGN.md` 13 item 66), and a release is x86-64's. A commit does not wait for
   any of them, and asking names the commits they have not seen. When one of
   them finds a bug, the bug gets a fast reproduction as a test in the
   gate, an exerciser and then a named test; the run that found it
   stays where it is and never becomes a gate step, since a long
   integrated run fails slowly and names a stage, not a cause. One
   commit per item.

## Preferences

- **Commits**: one short status line, imperative, the length of a
  subject line and not a paragraph folded onto one line, no body, no
  `Co-Authored-By`. Name what changed and let the diff, the design
  and the tests carry the detail; much of the history here is
  overlong, so match the intent rather than that habit. Commit each
  gated item, push the series to `main` and dispatch the workflow
  without asking; a rewrite of pushed history stays the user's call.
- **Documents stay self-contained and canonical.** `docs/DESIGN.md`
  should read without the conversation that produced it, so a design
  change goes into it rather than a side note, and earlier states live
  in git history rather than archive files, review notes or change
  lists. Comments in code are held to the same: no review IDs or
  revision numbers.
- **Few options.** The launcher has one environment knob, `EXCLAVE_LOG`,
  the commands that make an exclave take paths, `format --check` their
  one flag today, and the fetchers take the arguments a download needs.
  This is a preference for the least complexity, not a law against
  flags: weigh a flag, a mode or a manifest key against the rule that
  would make it unnecessary and against a stated limitation, and add it
  where it is the simpler answer. An exclave is a directory at every
  stage, so what a user can do to it with `cp`, `ln` and an editor
  between `unpack` and `wrap` need not be a feature of the tool. Test
  scripts may take arguments.
- **The launcher is freestanding C**: no libc, raw syscalls from
  `src/sys.h`, every syscall issued through the syscall page (a bare
  `syscall` or `svc` instruction belongs only in the bootstrap and the
  filter-version probe, since the filter recognises the page and the
  probe must not be allowed by it). One source builds both launchers:
  `src/sys.h` holds the kernel's ABI and `src/common.h` the launcher's
  own interface, and what differs by architecture sits best in those
  two and in `#if` blocks named for it; the aarch64 build leaves
  `x28` alone (`-ffixed-x28`), where a Go program keeps its goroutine
  while the handler runs (7.5.3). `scripts/build` builds `build/launcher-aarch64`
  when `aarch64-linux-gnu-gcc` is installed; it is tested in the arm64
  VM (`scripts/matrix --exclave EXCLAVE --exclave
  DIR/gcc13-arm64.exclave --only noble-arm64 --docker-profile FILE`,
  the arm64 exclave `scripts/inputs` makes) and natively by the
  workflow's aarch64 gate, since user-mode emulation has no seccomp. A syscall the handler
  re-issues is best one the oldest kernel of the matrix has (`renameat`,
  not `renameat2`, for a plain rename).
- **Handler buffers come from `struct scratch`** rather than the stack,
  because the handler runs on whatever alternate stack a program set
  up, and Rust's is 8 KB including the kernel's frame.
  `test/stackcheck.py`, the gate's stack step, walks gcc's call graph
  from `on_sigsys` and fails over 3 KB or on a recursion other than
  `exec_target`'s, so a new function is counted without a list; a call
  through a pointer would have no edge, and the launcher makes none.
  Program memory is read through `copy_in` and written through
  `copy_out`, paths and vectors alike. Environment strings the launcher
  hands a program should be writable.
- **The filter's trap set is versioned.** A launcher runs under an
  inherited filter of its own version alone and refuses another's by
  name (`docs/DESIGN.md` 7.4.2); `scripts/build` also builds
  `build/launcher-old`, the same sources under another version number,
  for the regression of that refusal. The version moves whenever the
  trap set changes or the syscall page or its slots do, and the move
  records the new set's digest in `SHIPPED` (`test/syscalls.py`). A new syscall the
  kernel adds is trapped by the filter's ceiling and answered `ENOSYS`
  until it is classified in `test/syscalls.py` and, if it takes a path,
  handled in `src/handler.c` and listed in `src/filter.c`; the unit
  step holds the three to one another and the numbers of `src/sys.h` to
  the kernel's.
- **The tool is Go**, in `tool/`: one static file per architecture,
  `build/exclave`, that `scripts/build` builds with the pinned toolchain
  in `.go/` (`scripts/install-go`, checked against a committed checksum,
  as uv is); it carries its launcher (copied to `tool/launcher-ARCH` for
  `go:embed`, so the Go is checked after a build) and the exclave
  README, takes a directory holding `tree/` and holds no network code;
  paths are bytes and every list it prints or hashes is in the order of
  their bytes. The Python drivers judge it through its commands; a Go
  test stands where a parser wants a fuzz target or a pure function
  states a rule. The format the command and unpack both write is one
  package, `tool/format`. The step
  before it is its subcommand, `unpack/` (`exclave unpack`,
  `scripts/exclave unpack`), which makes a tree from package files; the step
  before that is `exclave-fetch`, a program of its own from `fetch/`
  (`build/exclave-fetch debs|apks|rpms`, `scripts/exclave-fetch`). Their delicate parsers are Go's standard library's
  where it has them, with
  xz, zstd and OpenPGP from the pure-Go modules `go.mod` pins and no
  cgo; `fetch/verify.go` checks signatures in-process under apt's rule,
  neither expiry nor revocation consulted. A package reader
  (`unpack/deb`, `apk`, `rpm`) has one interface, `unpack/reader`'s
  `Reader`, and is chosen by the file. `scripts/check` runs gofmt, go
  fix, go vet, staticcheck and deadcode; the gate's go step runs `go
  test`, whose fuzz targets `scripts/extra` fuzzes for ten seconds each. The fetchers
  download through Go's own client; `curl` or `wget` is `lib.sh`'s
  `download` alone, for the install scripts and `scripts/inputs`. `src/gdb.py`
  is data the launcher carries for gdb, not code it runs, and it runs
  on gdb's own Python (ruff targets 3.7 there).
- **Python runs only through the pinned uv**, never the machine's
  `python3`: `scripts/install-uv` puts uv in `.uv/` (a static musl build
  per architecture, checked against a committed checksum), uv installs
  the Python `.python-version` names (3.15) and the dev tools `uv.lock`
  pins, and every command is a POSIX `sh` wrapper in `scripts/` that
  sources `scripts/lib.sh`, but for the wrappers of the two built
  programs and `scripts/clean-tmp`, which need nothing of it. A test driver imports its helpers as a
  script's siblings, never by editing `sys.path`. Python files are
  programs the wrappers run, without shebangs or executable bits. The
  matrix carries the same Python into its VMs.
  Running Python by hand: `.uv/bin/uv run python FILE` with the
  environment `scripts/lib.sh` sets.
- **The Python is ruff- and ty-clean**, as `scripts/check` checks
  (ruff, ty, shellcheck, shfmt, taplo): every function annotated with
  modern types, a rule ignored in `pyproject.toml` only with its reason
  beside it, and a `# noqa` or `# ty: ignore[rule]` only where fixing
  would be wrong, with its reason on the line.
- **`scripts/build` builds the launchers and the command**, the C with
  the flags `scripts/lib.sh` gives every C build, and nothing is built
  when they are up to date; the gate runs it first. The unit tests' C
  is the gate's unit step's to build, from `lib.sh`'s `unit_tests`
  table, and the fuzz target `scripts/extra`'s.
- **A parser takes a pointer and a length** and reads through one
  checked bound, so the bound lives in one place, and it answers every
  input: a refusal is an answer, an exit or a crash is not. An invariant
  of the code's own, as opposed to an input, is asserted and allowed to
  fail loudly, never checked and papered over, since a quiet wrong
  answer hides the next defect. The fuzz step of `scripts/extra`
  (`test/fuzz.c`) mutates an exclave's files through the launcher's parsers under the sanitisers,
  and a new one gets a line in its target (`test/launcher_fuzz.c`); a
  Go parser gets a fuzz target beside its tests.
- **The C is clang-formatted and clean under gcc's strict warnings,
  gcc's analyser and clang-tidy**, as `scripts/check` checks
  (`.clang-format`, `lib.sh`'s flags, `-fanalyzer` at -O0 with the
  syscalls opaque to it, `.clang-tidy`);
  `scripts/check --fix` formats. A trailing
  comment that does not fit in 120 columns goes above its statement,
  and a table stays one between `clang-format off` and `on`. A check is
  turned off in `.clang-tidy` with its reason, and a `NOLINT(check)`
  carries its reason on the line. The gate's unit step runs the unit
  tests under ASan and UBSan, and `scripts/extra` runs the suite on
  `build/launcher-debug`, whose UBSan checks trap.
- **Hashes are BLAKE3-256**, `lukechampine.com/blake3`'s in the command and
  `test/b3.py`'s, from the specification, in the tests, since the standard
  library has none. Manifest and hashes file use the strict
  grammar of `docs/DESIGN.md` 6.2, and `format` output is the accepted spelling.
  There is no index: the launcher reads the manifest and the tree, and
  anything the tree can say is best not written down anywhere else.
- **Claims and measurements.** Figures in `docs/DESIGN.md` are current
  and measured on the reference machine; a change that moves one
  measures it again, and a number the current code has not produced is
  better left out than quoted. A figure that development moves, a
  count of tests, cases, packages or files, a duration, a version the
  code owns, is removed rather than kept current; what stays is a
  count or a size that supports a claim, with its conditions, a constant
  that is the design's own, and a figure inside a quoted transcript.
  No duration and no measured ratio of durations is quoted, since both
  move with the machine and its load: a document says what is slower and
  why, in broad terms. A change made for speed is still measured, by
  alternated runs or by counts (`docs/DESIGN.md` 16.9).
- **The gate.** `scripts/gate EXCLAVE` (`EXCLAVE_TEST_INPUTS=DIR`,
  the directory `scripts/inputs` filled, gives the steps that need
  more than the one exclave their inputs: the Docker profile, the SSSD
  lookup, the caches test and the gdb tests; a
  step without its input, or one that cannot run on the machine, is a
  SKIP, by exit status 77) runs, of its steps, the ones the changed
  paths can affect (`--full`: all of them), two steps at a time (`--jobs N`; this laptop is in use
  meanwhile) on copies with its time printed, and a 30 s budget per
  test. `scripts/extra EXCLAVE...` runs the same step runner
  (`scripts/steps.sh`) over the broader and slower set. Every driver
  runs `build/launcher`
  on a copy of its own, the suite an exclave it wraps from the given
  exclave's tree and the others `tree.fresh_exclave`, a copy relinked
  with `build/launcher`, since the launcher an exclave carries is the
  one it was wrapped with; a copy kept between runs (`test/exercise.py`)
  is relinked again when the build has changed. A hand-made copy has
  neither: relink it. The suite runs on the exclave pruned to what it
  touches, made by the first run on an exclave and kept under
  `build/fixtures/`, one per exclave, stamped with the sources of the
  suite, its programs, the tool and the launcher. A fixture made with
  other sources is still used, and is almost always enough; a test that
  fails on it runs again on the whole exclave, which decides, and the
  stale fixture goes for the next run to remake. After rebuilding the launcher,
  `scripts/exclave relink EXCLAVE` refreshes an exclave; replacing
  `.exclave/launcher` alone leaves the wrappers linked to the old file.
- **Tests are independent.** A test of `test/run.py` makes what it
  needs and leaves the shared context alone; the fixtures are the exclave,
  the compiled programs and the environment made at setup, so `-k
  NAME` runs any single test. Several suites run at once in
  `scripts/extra`, so a name in a shared namespace, an abstract socket
  or a file in `/tmp`, carries the pid.
- **Local, as an exclave is.** exclave makes software local and portable,
  and its tooling keeps to the same design: what it makes stays inside
  the repository's tree, the pinned uv and Go and their caches in `.uv/`
  and `.go/`, uv's environment in `.venv/`, the launcher the command
  embeds in `tool/launcher-ARCH`, builds, images, inputs, temporary files (`TMPDIR` is
  `build/tmp`, which `scripts/clean-tmp` empties) and locks under
  `build/`, or in a `DIR` the user gives.
  Nothing goes in the home directory or `/tmp` unless the user asks, and
  a tool whose default is elsewhere gets its path in `scripts/lib.sh`.
  The exceptions are the network of `scripts/inputs`, the install
  scripts and the matrix's images; the machine's own tools, which are
  run, not written to; and the tests of the host's `/tmp`, which is the
  host's by rule (8.1).
- **Shell commands with absolute paths.** The shell's working directory
  persists between commands and has drifted into scratch directories
  before; `pkill -f` with an anchored pattern avoids killing the shell
  that runs it.

## Reference machine facts

Ubuntu 24.04, kernel 7.0, x86-64, glibc 2.39; `gcc-aarch64-linux-gnu`,
`qemu-system-arm` and `qemu-efi-aarch64` are installed for the arm64
row, which runs under TCG far below native speed; the Go
regression is built by the pinned Go, and rustc from rustup builds the
Rust one. From a plain terminal user namespaces are denied by AppArmor;
`aa-exec -p unconfined` reproduces that label from a session that is
otherwise permitted. `gdb -p` on a non-descendant is refused by Yama.
`perf` cannot read the maps of a process under a different AppArmor
label. Docker's default seccomp profile was checked syscall by
syscall; the results are in `docs/DESIGN.md` section 15. The archive
mirror configured on this machine is `http://gb.archive.ubuntu.com/ubuntu`;
`archive.ubuntu.com` has served this machine at 13 kB/s.

## Scratch space

Every development input is made by `scripts/inputs DIR`, which holds the
exact fetch commands: the gcc exclave of the gate and the Alpine,
Fedora and clang exclaves of `scripts/extra`, the arm64 gcc exclave,
the SSSD lookup's `sss.exclave`, the caches test's `caches.exclave`
and `alpine-caches.exclave`, the gdb tests' `gdb.exclave` and Docker's
seccomp profile, from the
package archives and GitHub alone, which is all the CI workflow
fetches; `scripts/inputs DIR examples` adds the examples' inputs, the
CentOS 7 rpms for `test/sysroot.py`, the workloads' exclaves and the
sources of `test/realsoft.py`, `test/bench.py` and `test/workloads.py`,
some from their authors' sites, which CI must not fetch. It is the one
script that downloads: a test takes its inputs as paths and touches no
network, and the repository holds no file of someone else's but the
distributions' archive keys `exclave-fetch` carries (`fetch/keys`), so a
third-party input is fetched there, pinned by its hash.
`build/inputs` is a good `DIR`; the fetchers cache in `DIR/packages`,
and nothing goes in the home directory unless the user asks. Nothing
under `build/` or the session scratchpad is assumed to persist: the
scratchpad lost every exclave once, so an input is best not kept only
there, nor put where a script will remove it, and refetching beats
hunting. The scratchpad suits traces and one-off trees; a driver worth running twice belongs in `test/`.
`scripts/inputs` makes the arm64 gcc exclave here too (`gcc13-arm64.exclave`,
wrapped with the cross-built launcher), and the matrix's VM only runs it; the suite, the oracles and `test/exercise.py` make
their own copies under `build/` (ignored by git). Cloud images for the
matrix live in `build/images`; QEMU with KVM and
`cloud-image-utils` are installed, and this user can open `/dev/kvm`.
