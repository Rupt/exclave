# exclave: design

This document is exclave's design and specification. It describes the
format of an exclave, what the launcher does and why, and the rules a
program inside sees. It also covers the `exclave` command, where it
runs, its limitations, its performance and how it is tested.
`README.md` is the guide to using exclave. This document is the
reference behind it, and it reads on its own.

Source comments cite this document by section number, "(7.4.5)", and
by numbered item, "(13 item 31)", "(17 item 4)". Those numbers are
stable. The code also uses two short forms. "8.1.N" means rule N of
8.1, and "17.N" means item N of section 17.

**Contents.** Sections 1 to 5 say what exclave is for and name its
parts. Sections 6 to 10 specify it, 11 to 13 bound it, and 14 to 19
justify and measure it.

| Section | What it holds |
|---|---|
| 1. Summary | the design in a page |
| 2. Status | what exists and how it is tested |
| 3. Goals and non-goals | what exclave is for, and what it will not do |
| 4. Problem analysis | why a program is bound to its host |
| 5. Concepts and names | the words the rest uses |
| 6. The exclave format | the directory, the manifest, the hashes file, their versions |
| 7. The launcher | the filter, the handler, the loader, exec |
| 8. Visibility rule | which paths are the exclave's and which the host's |
| 9. Compilers specifically | toolchains, sysroots and their outputs |
| 10. The `exclave` command | unpack and the fetchers, wrap, relink, the checks, caches, pruning, the command as one file |
| 11. Layers | why there are none |
| 12. Portability envelope | the kernels and hosts it runs on, measured |
| 13. Limitations and risks | each numbered, each with its cause |
| 14. Alternatives considered | what was tried or weighed, and why not |
| 15. Related work | the relatives, each with what it shares |
| 16. Performance | where the time goes, measured |
| 17. Testing | the gate, the oracles, the matrix |
| 18. Roadmap | what is open |
| 19. Design decisions | what is settled, and where it is specified |

## 1. Summary

exclave turns Linux software that depends on its environment,
compilers included, into a directory that behaves like a single static
executable. The directory can be copied anywhere, and any program in it
runs by path.

The software inside never touches a host library, header or loader.
Of the host's configuration it reads only eleven identity files and
three identity directories (8.4). They say who the users are, how
names resolve, which certificate authorities are trusted and what the
time zone is.

exclave has no daemon, image store, package manager, installation step
or host binary. It needs no privilege of any kind: no root, no setuid
helper, no user or mount namespaces. It has one run-time knob,
`EXCLAVE_LOG`, which only logs.

An **exclave** is that directory, `name.exclave/`:

```
name.exclave/
  tree/              the filesystem the software sees as /
  .exclave/
    launcher         one static, freestanding binary
    manifest         a short text file: CPU level, visibility overrides
    hashes           every input, the launcher, the manifest and the tree by hash
  README             what an exclave is, for whoever finds one
```

Every executable file in `tree/`, ELF or script, is a **wrapper**. A
wrapper is a hard link to the launcher at the program's own path, and
the **original** stands beside it in `.real/`. The launcher needs no
libc and no loader of its own (7.1). It needs only a Linux kernel with
seccomp filtering and `/proc` (12).

**What happens when a program runs.** Running
`name.exclave/tree/usr/bin/gcc` from any shell goes like this:

1. The wrapper is a hard link to the launcher, so the kernel executes
   the launcher under gcc's name. The kernel, `ps` and `/proc` see
   gcc's process identity (7.2).
2. The launcher walks up from its own path, `/proc/self/exe`, to the
   directory that holds `.exclave/manifest`. It parses the manifest and
   checks the CPU level (7.2, 7.7).
3. It reads the top level of `tree/` and compiles the **visibility
   rule**. The rule decides for every path whether the tree or the host
   answers for it (8).
4. It installs the **translator**: a `SIGSYS` handler, and a seccomp
   filter that traps every path-taking syscall (7.4).
5. It maps `.real/gcc` into the process, with the loader its
   `PT_INTERP` names, the exclave's own `ld.so`. Then it jumps to the
   loader (7.3).

From then on every path syscall of gcc traps. The handler either
rewrites the path, so that `tree/` is projected onto `/`, or leaves it
to the host. Then it re-issues the call. The filter stays in force
across `fork` and `execve`, so `cc1`, `as`, `ld` and every other
descendant is translated too, whatever its file (7.4.5).

Inside an exclave there is one world and one libc. Every program,
wherever its file lives, sees the exclave's tree and runs on the
exclave's loader.

The exclave owns the top-level entries its tree ships, such as `/usr`
and `/etc`. The host owns everything else (8.1). That includes
`/home`, the kernel's volatile directories (`/proc`, `/tmp` and the
rest), and the identity files and directories, such as `/etc/passwd`,
`/etc/resolv.conf` and `/etc/ssl/certs`.

Paths the exclave owns are read-only. The handler refuses every write
to them with the error the kernel gives on a read-only bind mount
(8.2). The manifest can move a path to either side. The launcher reads
from the tree anything the tree can say about itself, so the manifest
holds little else (6.2, 6.3).

The **`exclave` command** (10) is one static executable per
architecture, and it carries its launcher (10.5). Its commands take a
directory, and it holds no network code. The fetchers, the step before
it, are a program of their own, **`exclave-fetch`** (10.1).

`wrap`'s input is an unwrapped exclave: a plain directory holding
`tree/`, which ordinary tools can edit. `unpack`, the step before
`wrap`, makes one from `.deb`, `.apk` or `.rpm` packages, and `tar` or
`debootstrap` make others (10.1).

`wrap` turns any such tree into a runnable exclave. It puts the
wrappers in place, and checks statically that every ELF file resolves
inside the exclave and names one loader. It records every input and
the output by hash. The command also checks an exclave against the
logs of real runs, and prunes it to what traced workloads touched.

exclave is not a security sandbox. A program that wants to escape the
translation can (3, 13). exclave makes software hermetic and
relocatable without asking the host for anything.

**Reading this document.** To use exclave, start with `README.md`.
What a program inside sees is the format (6) and the visibility rule
(8). How the launcher achieves it is 7, and what compilers need is 9.
The command is 10, where exclaves run is 12, and what does not work
is 13. Why not another approach is 14 and 15, and the cost is 16. A
contributor wants 17, how a change is tested, and 19, what is settled.

## 2. Status

exclave is experimental software. It works and is tested as described
below. A release holds the commands for x86-64 alone (10.5, 13 item
66), and no version promises to read what another version wrote (6.7).
The commit gate and the kernel matrix run on the reference machine, or
on GitHub's hosted runners when a maintainer dispatches the workflow
(17).

Versions are ordinals. Everything one build reads that another wrote
carries a version, so a reader refuses a version it does not know
rather than misreading it (6.7).

What is built and tested:

- **The launcher** for x86-64 and aarch64, from one freestanding C
  source (7).
- **The `exclave` command**, which reads Debian and Ubuntu `.deb`,
  Alpine `.apk` and `.rpm` packages through one reader interface
  (10.1). Beside it, `exclave-fetch` downloads a package closure from a
  Debian, Ubuntu, Alpine or rpm repository, and checks every file
  against the repository's signatures (10.1).
- **Four exclave kinds**, made from distribution packages (9, 17):
  - a gcc exclave from Ubuntu 24.04, which builds zlib, Lua, SQLite and
    re2c from source with their own configure scripts;
  - an Alpine exclave on musl;
  - a Fedora exclave;
  - a clang exclave that compiles C and C++.
- **A glibc sysroot as a data directory**: CentOS 7's glibc sits inside
  the gcc exclave and is never executed. The exclave links outputs
  against it, glibc 2.17, and they run natively on any later glibc (9).
- **aarch64, experimental**: the launcher runs there. The gate tests it
  on GitHub's aarch64 runner. Emulated rows of the kernel matrix test
  it on kernels with 4 KB and with 64 KB pages (12.1, 13 item 43). The
  exclave it runs can be made on either architecture (10.1). aarch64 is
  not fully supported, and a release does not carry it (13 item 66).
- **gdb** debugs a program in an exclave through a script the launcher
  carries, once the exclave is in gdb's auto-load safe-path (7.6, 13.1).
- **The command as one file**: `build/exclave` is static Go and carries
  its launcher. With nothing beside it, it unpacks packages and wraps,
  checks and prunes an exclave. `build/exclave-fetch` beside it fetches
  the packages (10.5).
- **Trace pruning**: in `scripts/example`, pruning to a hello-world
  compile against the CentOS 7 sysroot keeps a few hundred of the gcc
  exclave's files and symlinks, the originals in `.real/` included. The
  pruned copy compiles the program again (10.4).

`scripts/example` walks from a clean checkout to a program built inside
an exclave that runs on any glibc since 2.17, showing every command.

How it is tested (17):

- **The regression suite**: named tests, most of them programs that
  compute, run on the gcc, Alpine, Fedora and clang exclaves (17 item
  4).
- **Kernel oracles**, where user namespaces are available: the same
  workloads under `bwrap` with the tree bound read-only, and path
  resolution against `openat2` with `RESOLVE_IN_ROOT` (17 items 1
  and 2).
- **The syscall probe**: every trapped path and descriptor syscall,
  with every flag and path form, runs under `bwrap` and under the
  launcher, and the two are compared case by case. Each difference from
  the kernel is fixed, accepted under a named reason or listed as an
  open defect (17 item 7).
- **Docker's default seccomp profile**: a workload in each exclave runs
  under it, standing for a CI container where user namespaces are
  blocked (17 item 5).
- **The commit gate**: `scripts/gate` runs the unit tests, the suite,
  the oracles and the probe on the gcc exclave. `scripts/extra` runs
  the broader and slower checks on the four exclaves, when asked. An
  oracle that cannot run on the machine, for want of `bwrap` or user
  namespaces, is reported as SKIP, not as passing (17).
- **The kernel matrix**: the gcc exclave passes the suite in QEMU
  virtual machines of distributions from CentOS 7 at kernel 3.10 to
  a current Ubuntu. Alpine's musl userland and Fedora's enforcing
  SELinux are among them. On experimental aarch64 (13 item
  66), an arm64 gcc exclave passes the suite in an emulated arm64
  Ubuntu 24.04. Every oracle a row's kernel can run passes. CentOS 7,
  without user namespaces, runs none (12.1).

**The reference machine.** Unless a section says otherwise, figures in
this document were measured in October 2026 on one machine: an AMD
Ryzen AI 7 350 (Zen 5, 8 cores, 16 threads), Ubuntu 24.04, kernel 7.0,
glibc 2.39, a ZFS filesystem. From an ordinary terminal there, AppArmor
denies user namespaces (4.3).

## 3. Goals and non-goals

Goals:

1. **Isolation.** Programs see the exclave's files plus what the
   visibility rule allows. Host libraries and loaders are invisible,
   and so is host configuration, except the eleven identity files and
   three identity directories that describe the host (8.1 rule 5).
2. **Relocatability.** Any path, any filesystem, any machine of the same
   architecture and CPU level. An exclave moves with `cp -a`, `tar` or
   `rsync -aH`, and nothing in it names its location.
3. **No privileges.** No `sudo`, no setuid helper, no policy change, no
   kernel module, no daemon, on any host.
4. **No host binaries.** Not a container runtime, not FUSE, not the
   host's libc or loader.
5. **Programs are files.** Every executable in the tree is a path that
   can be run, symlinked or handed to another program, from anywhere.
6. **Software unmodified.** Compiled-in absolute paths, multi-process
   drivers, `dlopen`, locale and NSS loading, scripts and static
   binaries work without rebuilding or patching. Originals stay
   byte-identical.
7. **Uniform behaviour.** One mechanism, one world, one libc, one shape
   of exclave, one code path. The same exclave behaves the same on
   every host and every medium. The launcher has one run-time knob,
   `EXCLAVE_LOG`, which only logs. The tool's commands take paths, and
   flags only where a rule cannot do without one, as `format --check`. `exclave-fetch`, the step before
   the tool, takes the arguments a download needs.
8. **Verifiability.** Isolation and libc homogeneity are checkable by
   the tool, statically and by trace.

Non-goals:

- **Security sandboxing.** A program that wants to can bypass the
  translation, so untrusted code needs a real sandbox. A program's own
  seccomp sandbox inside an exclave confines the program's own calls.
  It does not confine an attacker who has gained code execution in the
  program. The syscall page at a fixed address holds `syscall; ret`,
  and the program's filter lets every call from it through (7.4.2, 13
  item 5).
- **Resource control, networking and process namespaces.**
- **Anything but little-endian 64-bit Linux**, and cross-architecture
  emulation, including 32-bit programs in a 64-bit exclave.
- **GPU and other host-driver software** (13).

## 4. Problem analysis

### 4.1 Four bindings to the host

A Linux program is bound to the machine it was built for in four ways:

1. **The ELF interpreter.** `PT_INTERP` is an absolute path and cannot be
   relative to the executable. This is why AppImage borrows the host's
   loader and why Nix needs `/nix/store` at a fixed path.
2. **Shared libraries**, found through `RPATH`, `LD_LIBRARY_PATH`,
   `/etc/ld.so.cache` and compiled-in directories.
3. **Compiled-in data paths**: `cc1` under `/usr/libexec/gcc`, headers
   under `/usr/include`, startup objects under `/usr/lib/<triplet>`,
   glibc's locale, gconv and NSS files.
4. **The environment**: `PATH` for `as` and `ld`; `LD_*` and the
   handful of libc variables that name files.

Static linking addresses only the second. Modern software adds habits
of its own on top. glibc's `posix_spawn`, for one, asks the kernel
through `clone3` to reset signal handlers in the child, and a
translator in the process has to account for that (7.5.5).

### 4.2 Existing approaches

| Approach | Fails on |
|---|---|
| Static linking | Only binding 2. |
| Docker, Podman | Daemon or system binary, global image store, root or user-namespace setup. |
| AppImage | Host loader and libc; FUSE or extraction. |
| Nix, Guix | A store at a fixed absolute path is global state. `guix pack -RR` picks the best of user namespaces, PRoot and fakechroot per host. The design is defensible, but its behaviour varies by host, the criticism 4.3 makes of a second backend. |
| Conda, Spack, Linuxbrew, uninative | Absolute paths patched in; a fixed prefix or re-patching on every move. |
| PRoot, CARE, CDE | A ptrace supervisor on every syscall; the ptrace slot taken. |
| Zig | Owns the compiler source. Not applicable to software one did not write. |

The generalisation is this. **An exclave is the tree the program
expects, plus a manifest, plus entry points. The design question is how
that tree is projected onto the paths the binaries contain.** Section
15 covers the related systems in detail, including the precedents for
shadow wrappers.

### 4.3 The privilege constraint, measured

User plus mount namespaces would be the obvious projection. On the
reference machine, a test binary run from an ordinary terminal calls
`unshare(CLONE_NEWUSER)`, which succeeds. It then gets `EACCES` on
`/proc/self/setgroups`, `EPERM` on `uid_map` and `EPERM` on `mount`.
AppArmor moves an unconfined process that creates a user namespace into
a profile that denies all capabilities.

Docker's default seccomp profile blocks user namespaces inside
containers. Many HPC clusters, RHEL 7 and hardened kernels disable
them. Escaping any of these needs root, or a setuid helper such as the
`bwrap` some distributions ship. The design declines to depend on such
a helper.

A second backend for hosts that do allow namespaces would make
behaviour vary by machine and double the code. It would gain nothing
where it matters most, since a compute-bound compile already runs
within noise of native under the launcher (16). Namespaces are
therefore not part of the design. Where they are available they serve
as the test oracle (17 item 1).

## 5. Concepts and names

| Name | What it is |
|---|---|
| **exclave** | The project, its repository and the bundle format. The bundle is a directory, `name.exclave/`, the unit one copies, shares and runs. In geography an exclave is a piece of one country inside another. Its own rules hold within its border and the host's everywhere else, as the visibility rule (8) does for paths. |
| **tree** | `name.exclave/tree/`, the tree the software sees as `/`. |
| **`.exclave/`** | The format's own files, in a hidden directory so that a shortcut never collides with one. |
| **manifest** | `.exclave/manifest`, the one file the launcher reads besides the tree. It holds the CPU level (`cpu`) and the visibility overrides (`data`, `host`, `own`). `exclave 1` alone is a valid manifest (6.2). |
| **hashes** | `.exclave/hashes`: every input, the launcher, the manifest and the tree by hash. Its records begin `hashes 1` and name the `tool` and the `launcher`. A record, not a locator (6.4). |
| **shortcut** | A symlink the maker puts at the top of the exclave, pointing at a wrapper in the tree. A convention, not a record. |
| **README** | `name.exclave/README`: what an exclave is and how to run it, for whoever finds one. The tool writes it where the exclave has none, and nothing reads it. |
| **launcher** | `.exclave/launcher`, one static freestanding `ET_DYN` binary: wrapper, loader and resident translator (7). |
| **wrapper** | A hard link to the launcher at an executable's own path in the tree. |
| **original** | The original executable, at `<dir>/.real/<name>` beside its wrapper. |
| **translator** | The launcher's resident part: the seccomp filter and the **handler**, its `SIGSYS` handler, together (7.4). |
| **syscall page** | The page at the fixed address `0x7fe00000` through which the launcher makes every syscall of its own; the filter allows a call from it untranslated (7.4.2). |
| **filter version** | The number a launcher's filter answers the version probe with. A launcher runs under an inherited filter of its own version alone and refuses another's by name (7.4.2, 13 item 45). |
| **handler-call slot** | The slot of the syscall page from which a trampoline calls a program's handler. The call is followed by the restorer's two instructions, which the handler's return runs, and the filter answers their `rt_sigreturn` from there with an error (7.4.2, 7.5.7). |
| **re-issue slot** | The slot of the syscall page through which the handler makes every call on the program's behalf. The slot makes no call once a program's handler has redirected the program (7.4.2, 7.5.7). |
| **trampoline** | The launcher's code that the kernel runs in place of a program's signal handler. Outside a trapped call it jumps to the handler as the kernel would. Inside one it gives the handler the trap site's frame and ends the call as the handler decides (7.5.7). |
| **version probe** | The `uname` with a magic argument that a launcher issues at startup. An inherited filter answers with its version, and `EFAULT` means none (7.2, 7.4.2). |
| **positional entry** | `name.exclave/.exclave/launcher PROGRAM ARGS...`, which runs a program that has no wrapper, a host tool or a built output, inside the exclave (7.2). |
| **loader path** | How a program without a wrapper runs inside an exclave. The handler, or the positional entry, re-execs the launcher with the target in `EXCLAVE_EXEC`, and that launcher loads it with the exclave's loader (7.4.5, 7.6). |
| **one-step host check** | One `openat2` with `RESOLVE_NO_SYMLINKS` in place of an `lstat` of each of three or more plainly host-owned directories in a path walk. The launcher uses it where the tree's mount allows it (7.4.4). |
| **run** | A program started from the host, or from another exclave's process, and every process of the exclave it leads to (8.1 rule 7). |
| **world** | All that the visibility rule is built from, gathered once in a run: the manifest's records, what the tree's top level holds, what the host has of the identity files and directories, and the working directory given to the host (8.1 rule 7). |
| **exclave path** | A path the tree answers for, read-only (8.1, 8.2). |
| **host path** | A path the host answers for, as it would without the exclave (8.1). `host` and `own` records in the manifest move a path to either side. |
| **placeholder** | An empty top-level directory of the tree, which the exclave does not own; the tool ships placeholders for `/home`, `/tmp`, `/proc` and the other conventional host names (8.1). |
| **identity file** | One of eleven files, such as `/etc/passwd` and `/etc/resolv.conf`, that describe the host and are the host's by default (8.1 rule 5, 8.4). |
| **identity directory** | One of three directories, `/etc/ssl/certs`, `/etc/pki/tls/certs` and `/var/lib/sss`, that are the host's by default. The host's directory stands at its name, and its links are followed on the host at each call, as an identity file's chain is. `..` at its root climbs in the exclave (8.1 rule 5, 8.4). |
| **border** | Where a program passes from the host into the exclave, its launcher finding no inherited filter. The environment is set there (6.2). |
| **data directory** | An exclave path that is never executed or loaded, named by a `data` record: a sysroot, headers, documentation (6.2). |
| **`exclave`** (command) | The build tool: `wrap`, `unwrap`, `relink`, `check`, `caches`, `prune`, `hash`, `format`, `version` and `help`, with `unpack`. It takes a directory holding `tree/` and fetches nothing (10). |
| **`exclave-fetch`** | The step before `unpack`, a program of its own. Its subcommands `debs`, `apks` and `rpms` download a package closure from a repository and verify it. It is the one program of exclave that opens a connection (10.1). |
| **`unpack`** | The step before the tool, which turns package files into an unwrapped exclave. It is the command's subcommand `exclave unpack` (10.1). |
| **unwrapped** | An exclave before `wrap`: a plain tree, editable with ordinary tools. After `wrap` it is wrapped. |
| **`EXCLAVE_LOG`** | The one run-time knob, which only logs (6.2). `EXCLAVE_EXEC`, `EXCLAVE_EXECFN`, `EXCLAVE_COMM`, `EXCLAVE_TRACED` and `EXCLAVE_WORLD` are the launcher's own protocol, never an interface. The test scripts' inputs are `EXCLAVE_TEST_…`. |
| **syscall probe** | The differential test of 17 item 7: every trapped syscall, flag and path form, run under `bwrap` and under the launcher and compared case by case. "The probe" always means this one. |
| **fixture** | The exclave the suite runs on: a copy of the given exclave pruned to what the suite touches, one per exclave under `build/fixtures/`, stamped with the sources of the suite, its programs, the command and the launcher. A fixture with another stamp is still used. When a test that failed on it passes on the whole exclave, the fixture goes for the next run to remake (17). |

## 6. The exclave format

An exclave is a directory. This section describes what it holds, the
grammar of its two text files, and what the launcher reads from it.

### 6.1 Layout

```
gcc-13.exclave/
  gcc             -> tree/usr/bin/gcc-13    shortcuts the maker added, conveniences
  g++             -> tree/usr/bin/g++-13
  README                                    for whoever finds the exclave; the tool's text unless the maker wrote one
  .exclave/
    launcher                                ET_DYN, one per architecture
    manifest                                edited by people, 6.2; `exclave 1` when nothing is overridden
    hashes                                  6.4
    caches/                                 only while exclave caches runs: its staging directory (10.1)
  tree/
    usr/bin/gcc-13                          hard link to .exclave/launcher: the wrapper
    usr/bin/.real/gcc-13                    the original, byte-identical to upstream
    usr/bin/which.debianutils               a script: wrapped the same way
    usr/bin/.real/which.debianutils         #!/bin/sh ...
    usr/libexec/gcc/x86_64-linux-gnu/13/cc1         wrapper
    usr/libexec/gcc/x86_64-linux-gnu/13/.real/cc1   original
    usr/lib/x86_64-linux-gnu/libc.so.6      wrapper (it is executable); original in .real/
    usr/lib/x86_64-linux-gnu/libgmp.so.10   plain library, untouched
    lib -> usr/lib   lib64 -> usr/lib64   bin -> usr/bin
    etc/  var/
    home/  root/  boot/  mnt/  media/  srv/  tmp/  proc/  dev/  sys/  run/   empty placeholders
    opt/                                    a placeholder too, unless the packages fill it
    opt/musl-sysroot/                       a data directory: nothing wrapped, nothing checked
```

`tree/` is what the software sees as `/`. A **wrapper** is a hard link
to `.exclave/launcher` at an executable's own path. The **original** it
stands for is at `<dir>/.real/<name>` beside it. A **shortcut** is a
symlink at the top of the exclave into the tree, which the maker adds
by hand. It is a convention, recorded nowhere.

- Every file with an executable bit outside data directories is
  wrapped, ELF or script. The tool refuses to wrap a file its user
  could not execute, since the wrapper's mode is the launcher's.
- `wrap` and `check` refuse a symlink in the tree whose text names the
  exclave's own location, and name the `ln` that fixes it. Moving the
  exclave would break such a link (3, goal 2). Packages never make one.
- A shortcut must name its file by a relative path that begins
  `tree/`. It must resolve, as the host resolves it, to a file of the
  tree. However the exclave's path is spelled, `wrap` and `check`
  refuse a shortcut that:
  - is absolute;
  - goes another way (`../x.exclave/tree/...` breaks when the exclave
    is renamed);
  - dangles; or
  - leaves the tree.

  The kernel follows a shortcut by the host's resolution. A shortcut to
  a link in the tree with an absolute target would therefore run the
  host's program (13 item 37).
  dpkg's `/usr/bin/cc -> /etc/alternatives/cc` in a tree from
  `debootstrap` is such a link. Nothing hashes the shortcuts.
- `.real/` is a hidden sibling. From the host, `find`, `du`, `tar` and
  directory scanners see it. Inside the exclave no listing of the tree
  shows it, so a program sees upstream's tree (8.3). A program can
  still open it by name.

  Hard links cost nothing. A copy that breaks them, by `cp -r`, `git`
  or `zip -y`, makes each wrapper a copy of the launcher, larger by the
  launcher's size per wrapper. Whether a file is a wrapper is read from
  the file (7.4.4), so both forms run. `git` also drops the empty
  placeholders, which changes the tree hash (6.4). `zip` without `-y`
  copies a symlinked directory's contents in its place.
- Nothing in `tree/` is patched. Verification against upstream compares
  the files in `.real/`. From the host, tools see the launcher at every
  executable path. From inside, they see the original (7.4.4).
- An original run directly from the host, `tree/usr/bin/.real/gcc-13`,
  runs on the host's loader and may half-work. The wrapper beside it is
  the supported way.
- `.real/` is the only reserved name in the tree. The tool refuses a
  package that ships one. `wrap`, `unwrap` and `check` refuse a file
  under `.real/` with no wrapper beside it. `relink` leaves such a file
  alone. The tree hash hashes it under its own name, so nothing under
  the reserved name is ever invisible.
- There is no cache directory, at any stage.
- `README` explains the exclave to someone who has never heard of
  exclaves and finds the directory. It says:
  - what an exclave is and needs, that running it changes nothing and
    leaves nothing behind, and that it is not a sandbox;
  - what each name at the top is;
  - how to run a program: by path, by a symlink, or through
    `.exclave/launcher`;
  - which paths are the exclave's and which the host's, and the fixed
    locale and time zone;
  - that setuid programs and `noexec` mounts do not work;
  - how to move, copy and remove the exclave;
  - how `b3sum` checks the hashes file's hashes without the
    tool, and what the tool's `check`, `unwrap`, `wrap` and `relink`
    do;
  - where the packages' licence texts are, and how to print the
    launcher's own.

  Its text is the tool's, the same in every exclave. Therefore it says
  nothing the tree or the hashes file could say, and it cannot go stale
  against them. `wrap` and `relink` write it where the exclave has
  none. They leave alone a maker's own README, or a shortcut of that
  name.

  Like the shortcuts, it is not hashed, and the launcher never reads
  it. The launcher run with no arguments points to it. A launcher
  outside any exclave says what it is and where it runs.
- `.exclave/` is a hidden directory so that a shortcut can never
  collide with a format file. The `.exclave` suffix on the directory's
  name is a convention, as the shortcuts are.
- An **unwrapped** exclave is the same directory before its executables
  are wrapped. `tree/` holds the tree as it came from the packages or
  from the maker's hands, and `.exclave/hashes` lists the inputs. There
  is no wrapper to trip over. `exclave wrap` wraps it and `exclave
  unwrap` unwraps it again. Both are idempotent. A plain directory
  holding only `tree/` becomes an exclave when it is wrapped.

### 6.2 Manifest grammar

The grammar's requirements:

- UTF-8 text;
- every byte sequence a Linux path or file name can contain must be
  representable, including spaces, newlines, quotes and invalid UTF-8;
- exactly one canonical spelling, so that formatted files are
  byte-comparable;
- parseable by a few hundred lines of freestanding C.

Lexical structure, shared by the manifest and the hashes file:

```
file     = { line LF }                 ; at least one record, the first `exclave 1` or `hashes 1`
line     = record | comment | blank
blank    = ""                          ; an empty line
comment  = "#" { utf8-char except LF }
record   = key { " " field }           ; exactly one space between fields
key      = lowercase-letter { lowercase-letter | digit | "-" }
field    = string | token
token    = 1*( letter | digit | "_" | "." | "+" | "-" )   ; integers and keywords only
string   = '"' { raw | escape } '"'
raw      = utf8-char except '"', '\', LF, code points below U+0020,
           and U+007F to U+009F
escape   = '\\' | '\"' | '\n' | '\t' | '\x' hex hex        ; hex lowercase
```

`utf8-char` is a well-formed UTF-8 sequence as defined by Unicode
Table 3-7: no overlong forms, no surrogates, nothing above U+10FFFF, no
bytes C0, C1 or F5 to FF. A byte order mark is a parse error. A comment
block may precede a record, and it belongs to that record. A comment
after the last record is a parse error.

Field types are fixed per key. The format version of `exclave 1` and
`hashes 1` is a token. Every other field, whether a path, a name, a
package version or a hash, is a string. A string denotes a byte
sequence through this encoding:

```
encode(bytes):
    '"' -> \"    '\' -> \\    LF -> \n    TAB -> \t
    a maximal well-formed UTF-8 sequence encoding a code point >= U+0020
        other than U+007F to U+009F                -> emitted raw
    any other byte                                  -> \xHH
```

Stated precisely, `encode` is injective, and `decode(encode(b)) = b`
for every byte sequence `b`. The parser accepts non-canonical spellings
such as `\x41` for `A`. `format` normalises them, and `format` is
idempotent. The property tests check those three statements. They also
feed malformed variants to both parsers, the launcher's and the
tool's, which must agree (17 item 3).

Strict parsing, in the launcher and the tool alike, rejects:

- CR;
- tabs outside strings;
- leading or trailing whitespace, and multiple spaces;
- an unterminated string, an unknown escape and uppercase hex;
- a missing final LF;
- malformed UTF-8 anywhere, comments included;
- an unknown key, a wrong field count and a wrong field type;
- a duplicate of a key that may appear once;
- a path that is not absolute, contains NUL, ends in a slash other
  than `/` itself, or has an empty, `.` or `..` component;
- more than 256 `own` records, more than 32 `host` records or more
  than 32 `data` records, which are the sizes of the launcher's tables
  (8.1);
- a field of more than 4095 bytes, a string's counted as it decodes;
- a key of more than 31 characters, or a record of more than eight
  fields, which no key and no record of the grammar reaches.

A path of more than 4095 bytes is `ENAMETOOLONG` to the kernel anyway,
and the field bound lets the launcher hold the largest manifest the
limits allow. A path has one spelling because the visibility rule
matches a path by its spelling, and would silently match no other (13
item 34).

Every error names its line and column. The column counts characters
from 1, so it is the same whatever the bytes before it. An error for a
field or a key too long, or for a field too many, names the character
that takes it past the bound. Records are checked in the file's order,
each as it is read, so the launcher and the tool name the same place
for every error. Nothing is guessed.

`exclave format` produces the canonical form, `exclave format --check`
requires it, and `exclave wrap` enforces it before it wraps an exclave:

- Each key is its own group. Groups appear in the fixed order below,
  separated by exactly one blank line. There is no blank line
  elsewhere. The `exclave` record is the first record.
- Within a group, records are sorted by the bytes of their first string
  field, then the second.
- A comment block belongs to the record that follows it and moves with
  it. A comment block before the first record stays at the top.
- Strings are always quoted.

Manifest keys, in canonical order:

```
exclave 1                                      format version, first record

cpu "x86-64-v3"                                the CPU level the binaries need (7.7); the architecture's baseline when absent

data "/opt/musl-sysroot"                       never executed or loaded: exec there is EACCES, a loader there is refused; not wrapped, not checked

host "/usr/local/share/fonts"                  a host path, at its own path

own "/etc/hosts"                               a path the exclave owns (removes a default host file or directory)
```

`exclave` and `cpu` may appear once, and `data`, `host` and `own` may
repeat. `cpu` holds no NUL. Without a `cpu` record the level is the
architecture's baseline, `x86-64` or `aarch64`, so an exclave that
says nothing runs on any machine of its architecture.

That is the whole manifest, and `exclave 1` alone is a valid one. The
manifest cannot make the tree writable, remap a host path to another
name, set an environment variable, or put a directory on `PATH`.

A wrapper script inside the exclave sets variables. A symlink inside the
tree remaps a path, since `data -> /srv/data` resolves to a host-owned
path by the ordinary rule. A symlink in the exclave's own
`/usr/local/bin` puts a program on `PATH`. The launcher reads
everything else it needs from the tree (6.3).

**Environment.** The **border** is where a program passes from the
host into the exclave. There a process with no exclave filter of its
own starts a wrapper, and the version probe detects that (7.4.2).

At the border the launcher passes the environment through unchanged,
except for two groups of variables and its own. Its own are
`EXCLAVE_EXEC`, `EXCLAVE_EXECFN`, `EXCLAVE_COMM`, `EXCLAVE_TRACED` and
`EXCLAVE_WORLD`. Every launcher removes them before a program runs,
inside the exclave too (7.4.5).

The launcher removes the first group, the variables that steer the
loader or libc to host files: `LD_*`, `GLIBC_TUNABLES`, `GCONV_PATH`,
`LOCPATH`, `NLSPATH`, `RESOLV_HOST_CONF`, `HOSTALIASES`, `TZDIR`,
`GCC_EXEC_PREFIX`, `COMPILER_PATH` and `LIBRARY_PATH`. It also removes
`PYTHONHOME`, which gives a Python a library in place of its own.

Every other variable a language or a tool reads passes as the user set it
(13 item 65).

The launcher removes `TZ` as well. A zone name in it selects data under
`/usr/share/zoneinfo` that the exclave may lack. glibc then keeps the
name with an offset of zero, so `TZ=Europe/Paris date +%Z` prints
`Europe` in a tree without `tzdata`. `/etc/localtime`, by contrast, is
an identity file (8.4). It is the host's TZif file, which any libc
reads with `TZ` unset.

The time zone inside an exclave is therefore the
host's, as its users are.

The second group is three variables that name what the exclave decides
for itself. The launcher replaces them with values that are the same in
every exclave on every host:

| Variable | Value | Why |
|---|---|---|
| `PATH` | `/usr/local/bin:/usr/bin:/bin` | a host tool in the user's home directory is never found by name |
| `LANG` | `C.UTF-8`, with `LANGUAGE` and every `LC_*` dropped | one UTF-8 locale with code-point collation and English messages, whatever the user's. Locale data has a format tied to the glibc that wrote it, so the data must be the exclave's. A variable that selects data the exclave may lack is a promise it cannot keep |
| `SHELL` | `/bin/sh` | programs that spawn the user's shell find one |

These are the values reproducible builds fix by hand. An exclave that
wants another locale or shell ships the data and a wrapper script that
sets the variable before it execs the program. It needs the script
because the launcher changes nothing inside the border (13 item 35).
An exclave that wants a fixed zone
takes `/etc/localtime` back with `own` and ships the zone there.

`C.UTF-8` needs no locale files on musl. Nor does it on the reference
machine's glibc 2.39, which accepts `setlocale(LC_ALL, "C.UTF-8")` with
an empty `LOCPATH`. glibc's release notes date the built-in locale to
2.35. For a glibc older than that, the static check warns when the tree
lacks the `C.utf8` locale directory (10.3).

Path-valued variables the user passes, such as `CPATH` or
`SSL_CERT_FILE`, resolve inside the exclave like any other path. That
is why passing them is safe. `SOURCE_DATE_EPOCH`, `MAKEFLAGS` and
`CFLAGS` pass through because their values are the build's to know,
not the exclave's.

Inside an exclave, exec passes the rest of the environment through
untouched. Therefore `ldd`, libtool wrappers, `fakeroot` and sanitizer
runtimes that set `LD_*` for their children work. `EXCLAVE_LOG` passes
through everywhere and is visible to the program.

**`EXCLAVE_LOG=<file>`** is the one run-time knob. It names a host
file by its absolute path. Every launcher of a run opens the file for
itself, untranslated. A relative path would be read against each
process's working directory, often inside the tree, so a launcher
refuses one by name.

A launcher also refuses by name a log inside its exclave, whether the
path names the tree or `.exclave/` or a symlink leads there. It makes
a new log only where no symlink stands. These two rules leave the
exclave as it was. A log that cannot be opened is not kept, and the
run goes on.

The launcher appends two kinds of line:

- its decisions, as lines beginning `launcher 2`, where the 2 is the
  log format's version;
- every translated syscall, as `<syscall> <result> <virtual path>`, on
  one line, in one write unless the path needs more than two escapes.

A syscall whose path could not be resolved is logged with the path as
the program gave it. An exec is logged as `exec 0` when the handler
hands it to the kernel, since one that succeeds never returns. One that
fails adds a second line with its error.

In a path, a newline is written as `\n`, a backslash as `\\`, and
every other control byte, below `0x20` or `0x7f`, as `\x` and two
lowercase hex digits. Therefore no name can end a line or move a
terminal's cursor.

The tool undoes the escapes when it reads a log (10.3, 10.4). It also
reads format 1, which escaped the newline and the backslash alone,
since a run's log may hold an older exclave's launcher's lines beside
a newer one's.

The launcher at the border also logs the working directory it started
in. The log changes nothing else. The lines are these, and the
spellings the command reads are part of the format (6.7). The
launcher's own lines are:

- `border` or `inside`, with the program, at each launcher's start;
- `cwd` with the border's working directory, or `cwd given to the host`
  with it when the run's working directory is given to the host (8.1),
  both of which `check` reads (10.3);
- `host path absent, using the exclave's` and `host path unresolvable,
  using the exclave's`, for an identity path (8.4);
- the pipe copy's notice (7.5.6);
- the refusal of a launcher without the judge rule (7.4.2);
- `fatal`, with a dying launcher's reason.

A translated syscall's line names its kind: `open`, `stat`, `access`,
`readlink`, `exec`, `chdir`, `getcwd`, `mkdir`, `mknod`, `unlink`,
`rename`, `link`, `symlink`, `attr`, `xattr`, `ioctl`, `watch`,
`statfs`, `listing`, `signal`, `bind`, `connect`, and `trap` for any
other. `load` is a file the loader maps, a program or its loader.
`check` and `prune` read `open`, `exec` and `load` (10.3, 10.4).

Every launcher of a run writes a line when it starts, so a log several
launchers share says each one's version. `check` and `prune` refuse by
name a log with a launcher line of a later version, rather than
misread it.

### 6.3 What the launcher reads

The launcher reads the manifest and the tree, once in a run (8.1 rule
7). It finds its exclave as the nearest directory above its own path
that holds `.exclave/manifest`, so the manifest must exist. `wrap`
writes `exclave 1` where there is none.

There is no generated file between the manifest and the tree. An index
of what the tool computed from the tree would go stale whenever the
tree is edited. And every record such an index could hold is either
unused by the launcher or readable from the tree in microseconds.

- **The ownership set** (8.1) is every top-level entry of `tree/` that
  is not an empty directory, plus the manifest's `own` records. A
  run's first launcher lists the top level and reads each directory
  there up to its first entry. An edited tree therefore needs nothing
  refreshed: the next run reads it as it is.
- **The loader** is each program's own `PT_INTERP`, resolved in the
  exclave as the kernel would resolve it in a chroot (7.3). The tool
  checks statically that every ELF in an exclave names one loader, and
  so one libc (10.3). That is not a run-time rule.
- **The architecture** is the ELF header of the program, which the
  loader reads anyway. A foreign original fails with a message naming
  the file. An exclave built for another architecture does not start
  at all, since its launcher is of that architecture too.
- **The host table** (8.4) is the eleven identity files and the three
  identity directories, compiled into the launcher, minus any that the
  manifest's `own` records name, plus the manifest's `host` records.

The launcher reads the `data` records to enforce them. No file under a
data directory is executed, and none is a loader (7.3, 7.4.5).

If the tree and the manifest disagree, there is nothing to decide. The
manifest holds only what the tree cannot say.

Reading fails closed. A top-level directory the launcher cannot list
is the exclave's. A failure that is not the directory's own, such as
no descriptor left or an I/O error, is never a silent answer of "the
host's": it is fatal, with a message, before any program of the run
starts.

### 6.4 Hashes file

```
hashes 1

tool "1+1a2b3c4"

launcher "b3:<blake3-256 of .exclave/launcher>"

pkg "gcc-13" "13.3.0-6ubuntu2~24.04.1" "amd64" "b3:<blake3-256 hex of the .deb>"
pkg "libc6" "2.39-0ubuntu8.8" "amd64" "b3:..."

manifest "b3:<blake3-256 of the manifest bytes>"

tree "b3:<blake3-256 of the serialised listing>"
```

The hashes file uses the grammar of 6.2. Its keys, in canonical order,
are `hashes`, `tool`, `launcher`, `pkg`, `manifest` and `tree`. Each
appears once, but for `pkg`, whose four strings are a package's name,
version, architecture and hash.

`tool` names the build of the command that wrote the file. It gives
the project's version and the commit the build came from, with
`-dirty` when the checkout had uncommitted changes. `exclave version`
prints the same name, and the launcher's `.exclave.version` section
carries it (7).

The hashes file is a record of an exclave's inputs and its output, not
a way to obtain either.

| Command | What it does to the hashes file |
|---|---|
| `unpack` (10.1) | writes the file with only the `pkg` records, one per package file it was given. Each holds the name, version and architecture from the file's own control data, and the file's hash |
| `wrap` | adds the `launcher`, `manifest` and `tree` hashes |
| `unwrap` | drops those three, since an unwrapped exclave has no output yet |
| `prune`, `relink` | recompute the `launcher` and `tree` hashes from the exclave as it then stands and keep the `manifest` hash, which neither changes |
| `check` | compares the tree with the recorded hash and reports a difference |

Nothing reads the hashes file to rebuild. A rebuild is the same files
given to the same tool. The hashes say whether the files were the
same, and whether the tree came out the same.

A hash verifies, and a name locates. Locating is the job of whatever
fetched the files, and its record of origin, such as a mirror, a
snapshot date or a checkout, lives outside the exclave. An exclave
wrapped from a tree made otherwise has no `pkg` records, but has a
tree hash. A hashes file with no `tree` record marks an unwrapped
exclave.

All hashes are BLAKE3-256, written as `b3:` followed by lowercase hex,
so `b3sum` checks any of them without the tool. BLAKE3 hashes one file
on many cores, so a large file is not a tree hash's floor (10.5).

The `tree` hash is the BLAKE3-256 of a byte string built from every
entry under `tree/` except `.real/` directories. Originals stand in
place of wrappers. A `.real/` file with no wrapper beside it stands
under its own path (6.1). Entries are sorted by the bytes of the
relative path. For each entry the string holds:

```
relative path, NUL, one of f x d l, NUL,
    f, x: the lowercase hex BLAKE3-256 of the content
    l:    the link target bytes
    d:    nothing
NUL
```

`x` is a regular file with any executable bit. The hash excludes other
mode bits, mtimes, ownership, xattrs and hard-link identity, so it
survives `cp -a`, `tar` and extraction. It does not survive `git`,
which drops empty directories. It is the same for an exclave wrapped
or unwrapped.

Every file must be readable for the hash to be computed. The launcher
and `.exclave/` are excluded from the tree hash, and the launcher has
its own record.

`exclave hash` prints the tree hash of an exclave as it stands. Given a
file, it prints the file's hash as these records write it, so the
command checks any of them with nothing beside it.

### 6.5 The formatter

`exclave format` parses strictly, re-encodes every string, orders the
records, and writes the canonical file. It tells a hashes file from a
manifest by its first record, not by the file's name. `exclave format
--check` names each file that is not canonical and fails. `exclave
wrap` refuses a manifest that is not canonical, since its hash goes
into the hashes file.

The launcher enforces the lexical and typing
rules on the manifest it reads. It accepts non-canonical spellings and
order, and refuses to run on any error.

### 6.6 Single-file form

There is none. An exclave is a directory, and `tar` makes it one file.
A launcher with an appended archive that extracts itself on first run
would need a cache directory, and the format has none (6.1). A
`noexec` temporary directory would also make its failure ugly.

### 6.7 Versions

exclave's versions are ordinals. The file `VERSION` holds a whole
number, 0 until the first release. A release's commit sets the next
number, N, and carries the tag `vN`. A build names itself by that
number and its commit, `exclave N+COMMIT` (7, 10), so a build made
between two releases has a name of its own.

No version promises that a later build reads what an earlier one
wrote, or that an earlier build reads a later one's. That promise
waits for a point this document will declare.

Until then, one build may refuse an exclave that another made. The
exclave is then made again from its package files, as it was made.
Where the versions below
have not moved, `exclave relink` with the newer command is enough,
since only the launcher differs (10).

A build never reads another's files as its own. Whatever one build
reads that another wrote carries a version, and a build that does not
know that version refuses the file.

| What | Its version | Written by | Read by |
|---|---|---|---|
| The layout: `.exclave/` holding `launcher`, `manifest` and `hashes`, `tree/`, an original in `.real/` beside its wrapper (6.1) | the manifest's | `wrap`, `unwrap`, `relink`, `prune` | the launcher, every command |
| The manifest (6.2) | `exclave 1` | people, `wrap` | the launcher the exclave carries, every command |
| The hashes file and the tree hash (6.4) | `hashes 1` | `unpack`, `wrap`, `unwrap`, `relink`, `prune` | `check`, `hash`, anyone with `b3sum` |
| `EXCLAVE_LOG` (6.2) | the number in each `launcher` line, 2 | every launcher of a run | `check`, `prune`, which read 1 as well |
| One launcher running another's programs (7.4.2) | the filter version, which the filter answers and the launcher's note carries (7) | each launcher | each launcher |

- **A reader refuses by name a version it does not know**, rather
  than reading it as one it does:
  - both parsers refuse a manifest or hashes file of another version;
  - `check` and `prune` refuse a log whose launcher lines carry another
    number;
  - a launcher refuses the filter of a launcher of another filter
    version, whichever of the two is the later (7.4.2, 13 item 45).
- **A version moves when a reader of the old one would misread the
  new.**
  - A new manifest key is `exclave 2`, since the strict grammar refuses
    an unknown key.
  - A new hashes key, hash function or serialisation of the tree is
    `hashes 2`.
  - A log line whose meaning changes moves the log's number. A line of
    a new kind does not, since a reader passes over it.
  - A change to the filter's trap set, to the syscall page or to the
    layout of its slots moves the filter version (7.4.2).
- **The launcher reads only its own exclave's manifest**, which was
  wrapped with it. A newer key therefore reaches an older launcher only
  through `relink` with that launcher, and that launcher refuses the
  manifest by its version.
- **The command's version names a build, not a format.** `exclave
  version` and the hashes file's `tool` record give it with the commit
  (6.4). The versions above say what the build reads.

## 7. The launcher

The launcher is one static, freestanding, `ET_DYN` binary with no
libc and no `PT_INTERP`. It relocates itself. Every executable in an
exclave's tree is a hard link to it, called a *wrapper*. The program a
wrapper stands for, its *original*, sits beside it in `.real/` (6.1).
Besides its code, the launcher carries:

- **An ELF note** in a `.note.exclave` section, named `exclave`. By it
  one launcher recognises another in a file (7.4.5). The note's word is
  the launcher's filter version (7.4.2), for a person to read.
  `readelf -n` shows it.
- **The MIT licence text**, in a `.exclave.license` section that is not
  loaded, since the licence's text goes with every copy.
- **Its version**, in `.exclave.version`. This is `exclave` and the
  build's name, which is the project's version and the commit it was
  built from. `exclave version` prints the same, and the hashes file's
  `tool` record says it (6.4). `readelf -p .exclave.version` shows it.
- **gdb's script**, in `.debug_gdb_scripts`, and six exported names for
  it to read (7.6).

The build of either architecture strips everything else, and fails if
any of these did not survive. `build/launcher.debug` and
`build/launcher-aarch64.debug` keep the symbols.

### 7.1 Why freestanding and why `ET_DYN`

The launcher is freestanding because the `SIGSYS` handler (7.4) runs
inside arbitrary programs. Their thread-local storage, `errno` and
stack canary belong to another libc or to none, so the handler must
make raw syscalls through the syscall page (7.4.2). One discipline for
the whole binary avoids an invisible boundary inside it. The launcher
also runs whatever the host's libc.

It is `ET_DYN` because the kernel then places it at a random base, so
nested exclaves, and one launcher loading another, never collide. The
loader (7.3) maps `ld.so` and originals around it without
fixed addresses. The syscall page is the one fixed address.

The build compiles with `-nostdlib -ffreestanding -fno-stack-protector
-fPIC -fvisibility=hidden` and links with `-shared -e _start
-Bsymbolic`. It fails if the result has a PLT or an undefined symbol,
which would be a call left for a libc or libgcc. Startup applies the
relative relocations from `_DYNAMIC` itself. x86-64 adds
`-mno-red-zone`, since every syscall is a `call` into the page, which
pushes below the stack pointer. aarch64 adds `-ffixed-x28` (7.5.3).

x86-64 and aarch64 build from the same sources, and each launcher runs
only programs of its own machine (7.3). Architecture-specific code
lives in `src/sys.h`, `src/common.h` and a few `#if` blocks:

- the syscall instruction and table;
- the syscall page's code;
- `_start`;
- the relocation type;
- the signal-frame offsets;
- the trampolines' stubs and the handler's entry stub (7.5.7);
- x86-64's protection-key register;
- the loader's final jump;
- the CPU check.

### 7.2 Startup

The kernel has executed the launcher at some path. The launcher:

1. Maps the syscall page and relocates itself (7.4.2).
2. Runs the version probe for an inherited filter (7.4.2). It refuses,
   by name, a filter of any version but its own, before any other call
   (13 item 45).
3. Unblocks `SIGSYS` in the inherited mask (7.5.1). A parent that
   blocks signals in its children would otherwise kill the first trap.
   It also raises a soft descriptor limit below 16 to the hard one, for
   its own opens (7.4.5).
4. Reads `/proc/self/exe` and walks up until a directory holds
   `.exclave/manifest`. That directory is the exclave. Without one, the
   launcher says so and exits. It then opens `EXCLAVE_LOG` if set, and
   refuses a log inside the exclave it has just found (6.2).
5. Takes the run's world as the launcher that exec'd it tells it
   (7.4.5). The run's first launcher, which is told none, parses the
   manifest (6.2) and checks `cpu` (7.7).
6. Decides what it runs. If `/proc/self/exe` lies below `tree/`, it
   runs a wrapper, whose virtual path is the path below `tree/`.
   Otherwise it runs a program named by `EXCLAVE_EXEC` (7.4.5), and
   otherwise the positional entry (below). The wrapper case is decided
   first, so the variable is inert in anyone's environment.
7. With no inherited filter, this process is the *border*, and the
   environment policy of 6.2 applies. Inside, the launcher removes only
   its own variables (7.4.5).
8. In the run's first launcher, gathers the rest of the world (8.1
   rule 7): the ownership set from the top level of `tree/`, the
   identity files and directories the host has (8.4) and the working
   directory (8.1 rule 4). Every launcher compiles the visibility rule
   into one table from the world alone.
9. Installs the `SIGSYS` handler, then, at the border alone, the
   filter. Under an inherited filter, which is of its own version, it
   installs nothing (7.4.2).
10. Loads the original and its loader (7.3) and jumps. A wrapper whose
    original is a script parses its `#!` line as 7.4.5 does. It then
    loads the interpreter's original, after the checks an exec of the
    interpreter makes (below).

A wrapper run directly from outside any exclave goes through exactly
these steps. Shortcuts (6.1) point at wrappers and add nothing.

The start keeps no buffer in the launcher's image. From step 4 to the
jump, it holds one scratch chunk (7.5.4) and builds every path there,
a step at a time. What it keeps is stored as strings of the arena
beside the manifest's, each as long as it is: the exclave's directory,
tree and launcher, and the program's names. Inside, where no variable
is added, the program's environment is the kernel's vector closed up
in place. The pages a start touches are then mostly the ones the
program's first trapped call would touch (16.4).

**The positional entry.** `gcc.exclave/.exclave/launcher PROGRAM
ARGS...` runs a program that has no wrapper, such as a host tool or a
built output, inside the exclave. It works from outside the exclave or
inside. The launcher re-execs itself once, as a handler does for such
a program (7.4.5), with `PROGRAM` taken as `execve` would take it. The
program's `argv`, `cmdline` and `comm` are then its own.

The re-exec'd launcher resolves the target and makes an inside exec's
checks in their order. It refuses a program in a data directory, a
directory or a special file, and the kernel's `X_OK` answer is final.
It checks each interpreter a script names the same way before loading
it, as the kernel opens it to run. The exit status is a shell's: 126
for a file that exists and cannot run, 127 for one that does not.

A target that is a wrapper is exec'd as itself, by the name the caller
spelt, when the kernel would reach that wrapper by that name. The name
may be relative or absolute, and may pass through `./`, `../` or host
symlinks. The kernel then gives the program its identity. An absolute
link of the tree on the way would lead the kernel to the host's file
instead. In that case the launcher execs the wrapper by its resolved
path, and `comm` is the name the link leads to.

Only a program without a wrapper reaches the loader. Without an
argument, the launcher says what it is. It takes no other argument and
no flag.

### 7.3 The loader

The loader replicates the kernel's `load_elf_binary` for the original
and its loader. It takes what the kernel takes: an `ET_EXEC` or an
`ET_DYN` whose `e_machine` is its own, with program headers of the
kernel's size. It does not read the class byte, as the kernel's
`elf_check_arch` does not read it.

It maps each `PT_LOAD`. An `ET_EXEC` goes at its address with
`MAP_FIXED_NOREPLACE`, and the loader checks where it landed, since an
older kernel takes the flag as a hint. An `ET_DYN` goes at a base
chosen by reserving its span, where the kernel's exec would put it
(below). Segments are rounded to the kernel's page size from
`AT_PAGESZ`, as the kernel rounds them. That size is 16 or 64 KB on
some aarch64 kernels (13 item 43).

What the kernel meets past its point of no return kills the new image
with `SIGSEGV` (`bprm_execve`). The loader does the same, after a
message naming the segment, for:

- a segment with file bytes whose address and offset differ within a
  page, which the kernel's own `mmap` refuses (a segment without file
  bytes is memory at its page whatever its offset, as `elf_load` places
  it since 6.7);
- a segment with more file than memory, or past the address space
  (`EINVAL` in `load_elf_binary`);
- a segment at an address the kernel will not map: zero, or one already
  in use;
- no `PT_LOAD` at all;
- a `.bss` the kernel cannot give.

The oracle's `exec_elf` measures each against the kernel (17 item 4).
The loader refuses an address already in use on every machine, as
x86-64's kernel refuses it. aarch64's kernel maps a second, identical
`PT_LOAD` over the first and runs the image.

The loader zeroes the tail of the last file-backed page, maps
anonymous memory for the rest of `.bss`, and makes the stack executable
where `PT_GNU_STACK` asks. It builds the initial stack with `argc`,
`argv`, `envp` and a copy of the launcher's own auxiliary vector.

In the copy, `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`, `AT_BASE` and
`AT_EXECFN` are overridden to describe the original. `AT_EXECFN` is
the name the program was exec'd by, as the kernel spells it (7.4.5).
The loader then sets `comm` (7.6) and jumps to the loader's entry, or
to the original's for a static binary. It takes only 64-bit ELF of its
own machine.

The launcher keeps its large tables out of its own image, since the
kernel charges the image's writable memory to `RLIMIT_DATA` at the
exec. The arena of startup's strings and buffers has a first block of
32 KB in the image, which an ordinary start does not outgrow. The rest
of the arena, the cache's strings and the cache's full table are one
reserve, mapped without access and opened as each fills (7.4.4, 13
item 60).

A start maps the reserve in one span, with the cache's lock page and
the first scratch chunk before it. It opens the span from its
start through the cache's first strings (16.6 item 12).

**Where the image and its break lie.** The kernel's exec places an
image and its break as follows:

- A position-independent program that names a loader goes two thirds
  up the address space (`ELF_ET_DYN_BASE`), at a random offset of
  `mmap`'s width, aligned down to the largest alignment a segment asks
  for.
- A program linked at an address goes where it is linked.
- Either one's break lies past its image's end by a random distance
  under 1 GB.

Without randomization, under `personality(ADDR_NO_RANDOMIZE)` as gdb
runs a program, the offset and the distance are none.

The loader does the same by a draw of its own from `getrandom`: 28
bits of pages on x86-64 and 1 GB on aarch64, the kernels' usual
defaults. It tells whether the kernel randomizes from the end of the
stack, which the kernel moves down by a random number of pages when it
does. As a result, the image, the break above it and the loader, which
`mmap` places, lie as they do natively. Without randomization they lie
at the kernel's own addresses.

Under `setarch -R`, Ubuntu 24.04's `cat` wrapped in an exclave lies at
`0x555555554000`, with its `[heap]` from `0x55555555f000`. That is
where the reference machine's own `cat`, the same build, lies
(November 2026).

The launcher cannot place the break by a call of `brk`, which only
grows it. The break is a field of the kernel's record of the image it
exec'd (`mm_struct`). The record also holds the bounds of the code and
the data, the start of the stack, and the places of the argument and
environment strings. From it the kernel answers `/proc/<pid>/stat`,
names `[heap]` and `[stack]`, and counts the break against
`RLIMIT_DATA`.

The kernel filled the record for the launcher. `prctl(PR_SET_MM,
PR_SET_MM_MAP)` takes the record whole, without a capability, where
the kernel has the call: from Linux 3.18, built with
`CONFIG_CHECKPOINT_RESTORE`, as the reference machine's kernel is. The
loader gives it the program's record: its code and data, the break
above its image, its first stack pointer, and the strings where the
kernel laid them.

The loader reserves the image's place, gives the
record and then maps the image, so the break moves only above an image
that is there.

Where the kernel refuses the record, the loader gives the place up,
since an image two thirds up would stand in the way of the break the
kernel left there. Where the place is in use, or the kernel has no
`getrandom` (before 3.17), the loader reserves none. The image then
goes where `mmap` puts it, and the break stays the launcher's (13 item
59). They lie the same way on a kernel that itself loads a static PIE
two thirds up: 4.1 to 4.12, and older ones without randomization.
There the place and the room above it are the launcher's own.

The kernel maps a position-independent program that names no loader,
such as a static PIE or the loader run as a program, where `mmap`
does, with its break two thirds up. The launcher is such a program, so
its own break already lies there. The loader leaves the record's
auxiliary vector out of the call, so the kernel's copy stays the
launcher's (13 item 62). A start is two syscalls longer, for the draw
and the record.

The loader is whatever the original's `PT_INTERP` names. The launcher
resolves it in the exclave as the kernel would resolve it in a chroot.
It opens it through the wrapper redirect (7.4.4), since `ld.so` is
itself a wrapper. `ldd`'s `ld.so --verify` and a direct `ld.so --list`
load it as an original with no interpreter.

The resolved loader must be the exclave's own file: one whose virtual
path is an exclave path outside every data directory. An original may
name a loader the exclave lacks, or one on a host path, such as a Nix
or Guix binary or anything linked with `--dynamic-linker`. It then
fails before anything runs, with a message naming the loader, so there
is never a second loader in the world. The static check's rule is that
every ELF in an exclave names the same loader (10.3). The launcher's
rule is that the loader is the exclave's.

### 7.4 The resident translator

#### 7.4.1 Idea

Every fact a program learns about its filesystem arrives through a
path-taking syscall. A seccomp filter returns `SECCOMP_RET_TRAP` for
those. The `SIGSYS` handler, in the same process, canonicalises the
path in virtual space (7.4.4). It applies the visibility rule (8.1) and
the read-only rules (8.2), and re-issues the call through the syscall
page. It writes the result into the saved result register of the
signal frame, `rax` or `x0`.

Syscalls without a path, the overwhelming majority, never trap. With
`EXCLAVE_LOG` set, the handler writes one line per trap (6.2).

#### 7.4.2 The filter

The filter is one classic-BPF program, installed at the border and
inherited across `fork` and `execve`. A foreign syscall ABI, meaning an
`arch` other than the launcher's own or the x32 bit, kills the process.
The failure is loud, never a silent host access.

**The syscall page.** The filter allows a call whose instruction
pointer lies in the page at `0x7fe00000`, except a call from the
page's judge slot (below). The page's bytes are a block of the
launcher's own text that holds nothing else. The block is as large and
as aligned as the architecture's largest page: 4 KB on x86-64 and 64 KB
on aarch64. The kernel's page at the block's start is then the block's
alone, whatever the kernel's page size.

Before anything else runs, every launcher holds the address with a
mapping of no access, made with `MAP_FIXED_NOREPLACE`. It moves that
page of its text over the address with `mremap`. The page is then the
kernel's own mapping of the launcher's file, and was never writable, so
a policy that refuses memory made executable has nothing to refuse.
One such policy is `prctl(PR_SET_MDWE)`, which systemd's
`MemoryDenyWriteExecute=` sets and `execve` inherits. Under it, a page
written and then made executable would never run.

The move also leaves the page mapped where it was (`MREMAP_DONTUNMAP`,
which Linux 5.13 takes for a file's mapping). On an older kernel, a
mapping of no access holds the place the page left. Either way, the
launcher's text stays one range of addresses that no other mapping
enters, and an instruction pointer in that range is the launcher's
(7.5.7).

The page holds five slots:

- **At offset 0**, `syscall; ret` (`svc #0; ret`). Every later syscall
  of the launcher is made through it, by a `call` into the page, or a
  `blr` on aarch64.
- **At 16**, the same two instructions: the *judge slot*.
- **At 32**, the signal restorer, `rt_sigreturn` by a bare
  instruction. The kernel jumps to it after the handler. A call would
  break it, since the kernel reads the frame from the stack.
- **At 48**, the *handler-call slot*, 32 bytes, from which a trampoline
  calls a program's handler (7.5.7). It holds the call, then the
  restorer's own two instructions, then a jump back into the
  trampoline. The handler's return runs the restorer's instructions.
  The filter answers the `rt_sigreturn` they make with an error, for
  the one instruction pointer after them, 60 bytes into the page on
  both architectures.
- **At 80**, the *re-issue slot*, 32 bytes, through which the handler
  makes every call on the program's behalf (7.5.7). The slot reads the
  trap's record first. When a program's handler has redirected the
  program, it makes no call and answers `EINTR`. After the call, it
  stores the answer in the record.

A call's instruction pointer, the address after its syscall
instruction, lies in its own slot on both architectures.

Only two pieces of the launcher's text use a bare syscall instruction:
the bootstrap that puts the page in place, and the version probe below.
After an `execve` under a program's own filter, that filter judges the
bootstrap's `mmap` and `mremap`, as it would a native program's first
calls. That filter's prologue allows the probe (below).

The address is a constant, so the border's filter holds for every
launcher that an `execve` starts under it. The address lies:

- above program images, which linkers start low (GNU ld and Go's
  x86-64 linker at `0x400000`, Go's aarch64 linker at `0x10000`);
- below `0x7fff8000`, where ASan's x86-64 shadow begins, so every
  sanitizer counts it as the program's own low memory;
- outside the ranges Wine's preloader reserves;
- on a 64 KB boundary, for aarch64 kernels with 64 KB pages.

If the launcher cannot hold the address or move the page, it says so
and exits. `EEXIST` means another launcher is resident. A program whose
image covers the address cannot run in an exclave (13 item 24).

The page is an address rather than a marker in a spare register. A
signal handler that interrupted a launcher syscall would inherit such a
marker, and its own first path syscall would go to the host
untranslated.

The page at a fixed address is a gadget. A program can trivially
exempt itself, from the translation and from its own seccomp filter
alike, by jumping through it, so neither contains an attacker with code
execution in the process. An exclave is not a security
boundary (3, 13 item 5).

**No forced speculation mitigation.** The launcher installs the filter
with `SECCOMP_FILTER_FLAG_SPEC_ALLOW`. Where a kernel before 4.17
answers `EINVAL` to the flag, it installs the filter without it.
Without the flag, a filter forces Speculative Store Bypass Disable on
the process and its descendants wherever the kernel's default is
`spec_store_bypass_disable=seccomp`. That slows code whose loads follow
its stores by up to several times (16.5).

Installation sets
`PR_SET_NO_NEW_PRIVS` first, as seccomp requires without privilege (13
item 3). Before kernel 3.17, it falls back to `prctl(PR_SET_SECCOMP)`.

**Refusals.**

- `clone3` returns `ENOSYS` (7.5.5). The launcher cannot honour it:
  `CLONE_CLEAR_SIGHAND` removes the handler in the child, whose own
  `execve` then traps before any handler exists. `clone3`'s own
  extensions, `CLONE_INTO_CGROUP` and `set_tid`, serve container
  runtimes, which are out of scope. `CLONE_PIDFD` is available through
  `clone` from 5.2.
- `io_uring_setup` returns `ENOSYS`, so file operations cannot bypass
  translation.
- The launcher installs a program's own filter for it (below), or
  refuses it with `ENOSYS`.
- The rest are in the table of 7.4.3.

**A program's own filter.** `seccomp(2)` and `prctl(PR_SET_SECCOMP)`
trap, except for the two queries, `SECCOMP_GET_ACTION_AVAIL` and
`SECCOMP_GET_NOTIF_SIZES`, which stay allowed. The kernel runs every
filter of a thread on each call and takes the action of highest
precedence (`seccomp_run_filters`). The launcher's trap outranks a
program's `ERRNO`, so the program's filter alone would never refuse a
call the launcher translates.

The handler therefore installs, on the program's behalf, a filter
built around the program's, and lets the kernel judge each trapped
call by it:

- **The installed filter** is a prologue, the program's body and an
  epilogue.

  The prologue answers the probe, `uname` with the magic argument,
  before the body can. From the judge slot it answers
  `ERRNO(MARK_PRESENT)`, 4093. From anywhere else it allows the probe,
  so that a launcher exec'd under the filter reads the launcher
  filter's answer to its version probe. The prologue then clears A
  with `and #0`, as the kernel starts a program, and falls into the
  body.

  The body is the program's, instruction for instruction, except for
  each return of an action other than `ALLOW`. Each such return
  becomes a jump to a stub, which loads the action into X and jumps to
  the epilogue. The epilogue allows a call from the syscall page, the
  launcher's own and its restorer's. A call from the judge slot, or
  from anywhere else, gets the body's action.

  Only that path reads the instruction pointer, so a number the
  program's body allows by itself stays a constant for the kernel's
  action cache, as natively. The exception is `uname`, whose argument
  the prologue reads. The cache models only loads of the number and the
  architecture, jumps on constants, `and` with a constant, and a
  constant return (`seccomp_is_const_allow`). That is why the prologue
  clears A with `and #0`: an `ld #0` would put every number out of the
  cache's reach, in the process and its descendants.

  Jumps are relative, and the kernel bounds them within the body, so
  each stays where the body put it. The handler checks those bounds
  itself, and checks that the body ends in a return. Inside a longer
  program, the kernel's own check would not see a body that runs off
  its end.
- **The judge.** In a process where a program's filter may exist, the
  handler first re-issues each trapped call unchanged, its number and
  six arguments, from the judge slot. The launcher's filter answers any
  call from there with `ERRNO(MARK_NONE)`, 4094, ahead of the page's
  `ALLOW`, so a judge call never executes.

  The kernel evaluates the thread's whole chain: the program's
  filters, any outer filter such as Docker's, and the launcher's. It
  takes the action of highest precedence and, among `ERRNO` answers,
  the newest filter's. A program's filters are newer than the
  launcher's, so the judge returns `-MARK_NONE` when none of them
  refuses the call. The handler then translates the call as for any
  program. Otherwise the judge returns the refusal's errno, or 0, and
  the handler returns it to the program untranslated.

  Any `ERRNO` outranks an `ALLOW` in whichever filter, as natively. A
  `KILL` for the original call outranked the trap, so the kernel killed
  the process before the handler ran. A `KILL` that a concurrent
  install by `TSYNC` adds is the kernel's to apply. An outer filter's
  `ERRNO` applies to the re-issue as it did before.
- **The flag.** Whether to judge is one word of the launcher's data,
  copied by `fork` and shared by threads. The handler sets it before an
  install, so that a thread a `TSYNC` install reaches is judged from
  its next trap. Nothing clears it. A thread whose own chain lacks the
  filter, or an install that fails, costs a judge call that answers
  `-MARK_NONE`. A process that installs no filter makes no judge call.

  After an `execve`, the new launcher, under an inherited filter,
  issues the probe from the judge slot. A program filter's prologue
  answers it `MARK_PRESENT`, and the launcher sets the flag.

  A launcher of another filter version might know no judge slot, and
  would re-issue every trapped call through the page unjudged. It never
  runs under the filter: it refuses to start, as under any launcher's
  filter but its own version's (below).
- **Installed as given.** The re-issue uses the form the program used,
  `seccomp` or `prctl`, so kernels before 3.17 keep working. It carries
  the program's flags: `TSYNC`, `TSYNC_ESRCH`, `LOG` and `SPEC_ALLOW`.
  The handler returns the re-issue's answer, which for a failed `TSYNC`
  is the offending thread's id.

  The kernel's refusals that do not depend on the body's instructions
  come first, in the kernel's order:

  - the flags, checked by asking the kernel with no program (`EINVAL`,
    or `EFAULT`, which the handler takes as the flags' acceptance);
  - the header's address (`EFAULT`);
  - a length of 0 or above 4 096, or a null program (`EINVAL`);
  - the program's address (`EFAULT`);
  - the jump bounds and the final return (`EINVAL`).

  The launcher's refusals below come next. The kernel's checks of the
  instructions themselves come last, on the installed filter: an
  opcode it does not admit, a misaligned load, a read of scratch memory
  before a write (`EINVAL`). A body with faults of both kinds is
  `ENOSYS` here, where natively it is `EINVAL`.

  `LOG` on a kernel before 4.14, which kills on it, is refused as well.
  The handler asks the kernel whether the action is available. The body
  and the built filter live in a transient anonymous mapping of up to
  64 KB, which the install makes and removes.
- **Refused with `ENOSYS`**, visibly, at install:
  - strict mode, in either form;
  - the flags `NEW_LISTENER` and `WAIT_KILLABLE_RECV`, and any flag the
    launcher does not know;
  - a return of A;
  - any action but `ALLOW`, `LOG`, `ERRNO`, `KILL_PROCESS` and
    `KILL_THREAD`. `TRAP`'s `SIGSYS` is the launcher's (13 item 23),
    `TRACE` and `USER_NOTIF` need a supervisor, and an undefined action
    kills;
  - `ERRNO(MARK_NONE)`;
  - a read of the instruction pointer, which a judged call would see as
    the judge slot's;
  - a body longer than 4 096 instructions less the prologue's 14, the
    epilogue's 10 and two for each distinct action other than `ALLOW`
    (13 item 5).

**Argument checks.** Some syscalls trap only for certain arguments:

- `rt_sigaction` traps only when it installs an action. A query passes
  to the kernel (7.5.7).
- `rt_sigprocmask` and `rt_sigsuspend` always trap.
- `ppoll`, `pselect6`, `epoll_pwait`, `epoll_pwait2` and
  `io_pgetevents` trap when they carry a mask.
- `ioctl` traps for `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR`, the
  `chattr` requests, and nothing else.
- `ptrace` traps for `PTRACE_TRACEME`, request 0, and no other request.
  This check is by equality on the whole word, where the others trap on
  a non-zero argument. It is for a `vfork` child's request, which waits
  for its exec (7.4.5).

**Two stages.** The first stage is a binary tree on the syscall number
alone. Its leaf for every number the rule does not single out is
`ALLOW`, so the kernel's action cache (5.11) proves those syscalls
allowed and skips the filter. A kernel without the cache runs
about a dozen instructions.

The other numbers go to the second stage, which is the rule, in order:

- the argument checks that can only allow (an `ioctl` other than
  `chattr`'s, a wait without a mask, a `ptrace` request other than
  `PTRACE_TRACEME`, a `prctl` other than seccomp's, the two `seccomp`
  queries), and the version probe;
- an `rt_sigreturn` from the handler-call slot, answered with an error,
  and every other `rt_sigreturn`, allowed;
- the judge slot and the syscall page;
- the refusals;
- the trap.

On x86-64, four in five of the numbers up to the ceiling are allowed by
number alone. The cache no longer proves `rt_sigreturn` allowed, so it
runs the second stage at every signal's return, the trap's own included
(16.2). 16.3 gives the reason for a tree, and what an untrapped syscall
costs.

`test/filter_test.c` runs the program in an interpreter against the
rule written out on its own, for every number and the arguments each
check reads. `test/syscalls.py` matches the lists in `src/filter.c`
against the running kernel's table, so a new path-taking syscall is
noticed rather than discovered (17).

**The ceiling.** The filter's table ends at 471 (`rseq_slice_yield`).
A syscall numbered above it traps, and the handler answers it `ENOSYS`,
like any trap it does not know. A path-taking syscall that a future
kernel adds cannot reach the host untranslated.

The table test reads the running kernel's own table where its headers
are installed, and asks the running kernel about the numbers above the
table. It does not trust a userspace header, which lags the kernel by
years. A syscall the running kernel has and the table does not
classify fails the gate's unit step until it is classified.

**One filter version.** The filter answers a `uname` whose argument is
a magic 64-bit value with `SECCOMP_RET_ERRNO`, carrying `0x800` plus
its version. The *version probe* at startup issues that `uname` with a
bare syscall instruction, not through the page. An errno of that form
names the inherited filter's version. `EFAULT` means there is none.

A launcher installs its filter at the border alone. Under an inherited
filter of its own version, it installs nothing. Under one of another
version, it refuses to start, by name, before any other call. A filter
cannot be removed, and under another version's filter a launcher would
be sent traps it does not answer, or go without ones its handler relies
on.

The message says which of the two exclaves holds the older
launcher, and `exclave relink` gives both the same launcher (13 item
45). From the host nothing nests: each wrapper starts at the border,
under its own filter.

The version moves whenever the trap set changes, or the syscall page,
or the layout of its slots, whose addresses the filter names.
`test/syscalls.py` records, for the version, a digest of the set, the
page's address and the slots the filter names. It fails when any of
them changes under the same version. Two builds of one version nest,
and a set changed between them would send a call that one of them
translates to the host as it is.

`scripts/build` also builds `build/launcher-old`, the same sources
under another version number. The regression of 17 item 4 starts each
launcher under the other's filter, where each refuses, whether a
program's own filter is in force or not. It also runs both launchers
from the host.

#### 7.4.3 Intercepted syscalls

| Group | Syscalls | Treatment |
|---|---|---|
| Path, follow final symlink | `openat`, `openat2` (below), `newfstatat`, `statx`, `faccessat`, `faccessat2`, `truncate`, `chdir`, `statfs`, `utimensat`, `fchmodat`, `fchmodat2`, `fchownat`, `*xattr` and the `*xattrat` family, `file_getattr`, `file_setattr`, `inotify_add_watch`, `fanotify_mark`, `execve`, `execveat`, and their legacy forms | translate, apply the read-only rules, re-issue |
| Path, no follow | `readlinkat`, `l*xattr`, `lchown`, `lstat`, `linkat`'s old name unless `AT_SYMLINK_FOLLOW`, `open` with `O_NOFOLLOW` | translate all but the final component, which a trailing slash follows, since the slash asks for a directory (`lookup_last`) |
| Path, on the parent | `unlinkat`, `mkdirat`, `mknodat`, `symlinkat` (the link's path; its target is stored verbatim), `renameat2`, `linkat`'s new name, `bind`, `open` with `O_CREAT` | translate all but the final component. The kernel looks that up by name in its parent and never follows it, trailing slash or not (`filename_parentat`). The call judges the slash: `EISDIR` for `O_CREAT` before any lookup, `EEXIST` for a create of what exists (a symlink included), `ENOENT` for a non-directory create of what does not, `ENOTDIR` for `rmdir` and `unlink` of what is not a directory, and `rename`'s own rules. `O_CREAT` without `O_EXCL` or `O_NOFOLLOW` then follows what the lookup found |
| Descriptor-addressed | any of the above with an empty path and `AT_EMPTY_PATH`, or with a NULL path where the kernel accepts one (`fstatat` and `statx` since 6.11, the `*xattrat` family, `file_getattr` and `file_setattr` under `AT_EMPTY_PATH`, `utimensat(fd, NULL, ...)` behind `futimens`), `EFAULT` elsewhere; also `fchmod`, `fchown`, `fsetxattr`, `fremovexattr`, `fstatfs` and the `chattr` ioctls (`ftruncate` needs a writable descriptor, which an exclave file never has). The empty-path forms are behind Rust's `File::metadata` and `fexecve` | resolve the descriptor through `/proc/self/fd`, with no component walk and no trailing-slash rule. Re-issue the call through the descriptor as given, so the kernel applies its own rule for `AT_EMPTY_PATH` (`linkat` wants `CAP_DAC_READ_SEARCH` before 6.10). `AT_FDCWD` is the working directory. Apply the read-only rules. An `O_PATH` descriptor is `EBADF` for the five attribute calls, as natively. For `execveat`, a descriptor on a symlink itself is `ELOOP`, and one on anything but a regular file, a pipe or a socket included, is `EACCES`. An original's descriptor given to `execveat` is mapped back to its wrapper. A descriptor whose file has no path (a pipe, a socket, a memfd, an unlinked file or directory) names nothing the exclave owns. `linkat` with `AT_EMPTY_PATH` on one is then the kernel's own through the descriptor: a link of the file, `EXDEV` or `EPERM`, after the read-only rule for the new name |
| A path inside a structure | `bind` and `connect` with an `AF_UNIX` address whose path is not abstract | below |
| A listing of the tree | `getdents64` and `getdents` on a directory of the tree | the kernel's listing, written into the program's buffer and rewritten without `.real/` (8.3) |
| A directory's stat | `fstat`, and every stat above, of a directory of the tree that holds `.real/` | the kernel's answer with a link fewer and, on ZFS, btrfs and tmpfs, a size an entry smaller (8.3) |
| Reverse-translate results | `getcwd`; `readlinkat` of `/proc/self/{exe,cwd,fd/*}` and of the process's own pid; `readlinkat` of an identity file; `statfs` and `fstatfs` on exclave paths | strip the tree's prefix, and the `.real/` of an original, which then names its wrapper. Answer the program's virtual path for `exe` on the loader path (7.6), and the host's link text for an identity file (8.4). Report `ST_RDONLY`. Any other link's text is returned as stored, as the kernel returns it |
| Self-defence | `rt_sigaction` with a new action; the mask-carrying calls above | scrub `SIGSYS` from the mask (7.5.1), with no canonicalisation |
| Deferred to the exec | `ptrace(PTRACE_TRACEME)` in a `vfork` child | recorded and answered 0, or `EPERM` for a second request, and made right before the exec's re-issue (7.4.5). In any other process, re-issued at once |
| A program's own filter | `seccomp(SECCOMP_SET_MODE_FILTER)` and `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`; every trapped call while one may be in force | install a filter built around the program's, through the page with the program's flags, or answer `ENOSYS` for what cannot be honoured, strict mode included. Judge each trapped call first by re-issuing it from the judge slot, and return a refusal untranslated (7.4.2) |
| Denied | `clone3`, `io_uring_setup`, `uselib`, the mount API (`open_tree`, `open_tree_attr`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`) | `ENOSYS` |
| Denied | `mount`, `umount2`, `pivot_root`, `chroot`, `acct` | `EPERM` |
| Deferred | `name_to_handle_at` | `ENOSYS`. No program seen issues it, and a handle would name a real inode |
| Unknown | anything a newer ancestor filter traps | `ENOSYS`, logged |

Which error comes first on an exclave path, as the kernel orders them
on a read-only bind mount, is 8.2's.

**The target.** A handler resolves its path into one record, `struct
target` (`src/common.h`): whose the path is, what an exclave path is or
the error of its lookup, its real path, and whether the call is
re-issued on that or as given. The handler answers from the record, and
`reissue` puts it in the call's arguments, by a table of where each call
keeps its path and its no-follow flag. A call on two paths goes through
`reissue_two`, and `bind` through the same check of whose the path is.
An exec changes no file and builds its own call (7.4.5).

**The legacy forms.** x86-64 keeps calls from before the `*at` calls,
such as `open`, `stat`, `access` and `unlink`. In the kernel, each is
its `*at` call, relative to the working directory, with the flag its
name stands for:

- `lstat` is `newfstatat` with `AT_SYMLINK_NOFOLLOW`;
- `rmdir` is `unlinkat` with `AT_REMOVEDIR`;
- `creat` is `openat` with `O_CREAT | O_WRONLY | O_TRUNC`;
- `utimes` is `futimesat`.

The handler's dispatch does the same, so each call has one handler,
written for the `*at` shape. A legacy form cannot answer otherwise
than its `*at` call does. Some calls are handled as
themselves: `utime`, whose times are a structure of its own, and the
calls with no such twin on every kernel, namely `truncate`, `chdir`,
`statfs` and the extended attributes by path. aarch64 has none of the
legacy forms.

**Relative paths.** The handler starts a relative path with the
kernel's own search check on the directory it starts from,
`faccessat(dfd, ".", X_OK)`. The kernel makes that check before any
lookup (`link_path_walk`), and an absolute re-issue would skip it. A
working directory that has lost its execute bit answers `EACCES`. A
descriptor that is not a directory answers `ENOTDIR`, and a closed one
`EBADF`. The check costs one syscall per relative path.

The handler then resolves the path from the virtual working directory,
or from the descriptor's directory read through `/proc/self/fd/<dfd>`.
It re-issues the path absolute, which closes the `..`-and-symlink
escape from `tree/` (13 items 13 and 14).

The walk starts in that directory as the kernel names it, a name that
holds no symlink. It does not walk the directory's ancestors again, as
the kernel never does. It walks them only where the name could
mislead:

- a tree directory known by a host name;
- a host name the rule does not plainly give the host;
- `/proc`;
- a host directory on a filesystem that could hold the tree's root
  under another name (the condition of the one-step check, 7.4.4);
- an `openat2` with `resolve` flags.

A deleted directory has no path to name. The handler then spells the
relative path through the directory's magic link,
`/proc/self/fd/<dfd>/` or `/proc/self/cwd/`, and the kernel resolves
it. `.` and `..` keep working, and a walk from there stays the host's.

The handler performs `chdir` for real, so that `getcwd` has a real
directory to reverse-translate. Translation preserves a trailing slash,
so that `stat("/file/")` fails as the kernel would. `O_EXCL` without
`O_CREAT` follows symlinks, as the kernel does.

`open` and `openat` make the kernel's checks on the flag word before
any lookup, as `openat2` does (`build_open_how`, `build_open_flags`):

- a flag the kernel does not know is dropped;
- `O_PATH` drops every companion but `O_DIRECTORY`, `O_NOFOLLOW` and
  `O_CLOEXEC`;
- `O_DIRECTORY` with `O_CREAT` is `EINVAL`;
- so is `O_TMPFILE` without `O_DIRECTORY` or without write access.

After the walk, `O_DIRECTORY` on what is not a directory is `ENOTDIR`
(`do_open`, `path_lookupat`). That answer comes before `may_open`'s
answers, a symlink's `ELOOP` among them. It also comes before the
refusal of write access by the read-only rule, the loaded program's
`ETXTBSY` included.

A program on the loader path answers `ETXTBSY` when the process that
loaded it write-opens or truncates its file, as the kernel answers for
the programs it executes. That answer comes before any read-only
answer. It comes after the permission the kernel checks first:
`EACCES` where the file's mode forbids the access (`may_open`,
`vfs_truncate`). `O_TRUNC` asks for write access under any access mode
(`build_open_flags`). A write by another process is 13 item 29 on an
exclave path (`EROFS`), and 13 item 40 on a host path (it succeeds).

**`openat2`** is the same open as `openat`, after the kernel's checks
on `struct open_how`. The handler makes those checks first, in the
kernel's order:

- the struct's size and its zero tail;
- the flag word against the set the kernel accepts;
- the `resolve` bits;
- the exclusive scoping flags;
- the mode;
- `O_DIRECTORY` with `O_CREAT`;
- `O_TMPFILE`'s and `O_PATH`'s companions.

Some walks never touch the exclave's domain. Such a walk starts in the
host's domain, passes only host components, rewrites no magic link,
restarts at no root and climbs to none by `..`. The handler re-issues
it as given, descriptor, path and struct, with `RESOLVE_CACHED`
dropped. The kernel then applies the flags itself on the host's real
mounts (13 item 22).

The handler re-issues the same way a walk scoped by `RESOLVE_IN_ROOT`
or `RESOLVE_BENEATH` to a descriptor whose file has no path: a removed
directory, a memfd, an `O_TMPFILE` file, a pipe or a socket. The
handler cannot name that scope.

The kernel's walk from the descriptor itself (`path_init`) never
reaches the exclave, since a removed directory is empty and the rest is
no directory at all. That walk opens the removed directory as `.`, and
as `..` in root. It answers `EXDEV`
for `..` beneath, `EISDIR` for a write of the directory, `ENOENT` for
a name in it, and `ENOTDIR` for the rest.

Otherwise the walk of 7.4.4 honours the `resolve` flags, which are
dropped from the re-issue:

- `RESOLVE_IN_ROOT` and `RESOLVE_BENEATH` scope the walk to the
  descriptor's directory. There `..` stays or is `EXDEV`, and an
  absolute path or link target starts again at the scope or is `EXDEV`.
- `RESOLVE_NO_XDEV` is `EXDEV` where the walk crosses between the
  host's domain and the exclave's. It crosses at a component, or at a
  `..` that climbs out of one domain into the other (`follow_dotdot`).
  That is where the kernel under a bind mount changes mounts. Two cases
  are excepted: an identity symlink that is not followed, and a last
  name with a trailing slash that `O_CREAT` refuses before looking it
  up (`EISDIR`, as under `RESOLVE_NO_SYMLINKS`). The host's own mount
  boundaries are not seen (13 item 22).
- `RESOLVE_NO_SYMLINKS` is `ELOOP` at any link the walk would follow,
  including the tree's own links, an identity file's host link and a
  link in an identity directory. It comes after `O_CREAT`'s `EISDIR`
  for a trailing slash, which comes before the last name is looked up
  at all (`lookup_fast_for_open`). A magic link, one below
  `/proc/<pid>/`, is `ELOOP` under `RESOLVE_NO_MAGICLINKS` and
  `RESOLVE_NO_SYMLINKS`. Otherwise it is `EXDEV` under the scoped
  flags, in the kernel's order (`nd_jump_link`).
- `RESOLVE_CACHED` with `O_CREAT`, `O_TRUNC` or `O_TMPFILE` is
  `EAGAIN` before any lookup, after the struct's other checks
  (`build_open_flags`), since no cached lookup can create or truncate.
  Otherwise the handler drops it. A resolved path is opened without it,
  and openat2(2) permits a caller to see success where the kernel
  might have said `EAGAIN`.

The handler re-issues the resolved path as `openat2` itself, so that a
kernel without it answers `ENOSYS`, as it would natively. The syscall
probe (17 item 7) measures every flag against the kernel.

**`bind` and `connect`.** The handler copies the `sockaddr_un` in, with
the kernel's length rules. It translates `sun_path` like any path, a
relative one from the working directory. It re-issues as given an
abstract name, an unnamed address or another family.

At an exclave path, the read-only rules apply. A `bind` is a create:
`EADDRINUSE` for an existing name and `EROFS` otherwise. A `connect`
answers from the lookup, `ENOENT` or `ENOTDIR`, then `EACCES` without
write permission. It answers `ECONNREFUSED` for what exists, since
nothing can bind there.

A host path whose walk never touched the exclave is re-issued as
given, including a path relative to a host working directory of any
depth, so `getsockname` answers the program's own name.

Any other host path, reached through an exclave symlink or a magic
link, is re-issued as its real path in a rebuilt structure. A real
path past `sun_path`'s 107 bytes goes as `/proc/self/fd/N/NAME`,
through an `O_PATH` descriptor of its directory, which the kernel walks
as it walks the path. A datagram destination in `sendto` or `sendmsg`
is not read (13 item 31).

Every other path syscall follows the same rule for a path relative to
a descriptor. If the path's walk never touched the exclave, it is
re-issued as given, relative to that descriptor. The kernel then
resolves it from the directory itself, so a rename of the directory's
ancestors meanwhile changes nothing, as natively.

A walk from such a descriptor may fail at a host component, with any
error but a length's. The handler then re-issues it the same way,
spelt through the descriptor's magic link, as for a walk from a deleted
directory. The launcher walked from its own reading of the directory's
name, which the rename can have made stale. The kernel's answer from
the directory itself is the one the program would get natively.

A path relative to the working directory is re-issued as its real
path, since the working directory can change under the walk (13 item
14).

#### 7.4.4 Canonicalisation

Translation works in virtual space and resolves symlinks there, as the
kernel would inside a bind-mounted root:

```
canon(path, dfd, follow_last):
    if path is NULL, or empty with AT_EMPTY_PATH: return virtual(dfd)
    parts = split(absolute ? path : virtual(dfd or cwd) + "/" + path)
    cur = "/"
    while parts:
        p = pop_front(parts)
        "." -> continue
        ".." -> if cur is an identity directory whose host name is a link and the walk is not
                    scoped, cur = from_real(the kernel's name for it, opened on the host) (8.4)
                cur = parent(cur); continue
        cand = cur + "/" + p
        if no parts left and (trailing slash ? on the parent : not follow_last): cur = cand; break
        if cand is an identity directory, the walk not scoped (below), and parts are left:
            cur = cand; continue                   # passed by name; the kernel follows a host link (8.4)
        if cand is one, or the host's below one, the walk not scoped, and lstat(cand) is a symlink:
            if no parts left: cur = cand; break    # re-issued following it: the kernel's, on the host
            h = the kernel's name for cand, opened as a directory on the host
            cur = (h is the host's or under tree) ? from_real(h) : cand; continue
        if lstat(to_real(cand)) is a symlink:
            t = readlink(to_real(cand))
            if cand under /proc: t = from_real(t)    # procfs reports real paths
            parts = split(t) + parts; cur = t absolute ? "/" : cur
            if ++hops > 40: ELOOP
        else cur = cand
    return cur, with the original trailing slash if any

to_real(v):   v host-owned (8.1) ? v : tree + v, or for an exclave path in an identity
              directory the tree's resolved directory + the rest (8.4)
              then wrapper -> original, except for execve and execveat
from_real(r): r under tree ? r without the prefix and a final .real/, or the virtual
              path of a resolved directory it lies in : r
```

An intermediate component must be a directory, so a textual `..`
cannot hide a missing one.

A procfs magic link below `/proc/<pid>/` to an object with no path ends
the walk. Such an object is a pipe, a socket or an anonymous inode,
whose link text is not a path, or an unlinked file, whose text ends
` (deleted)` and leads nowhere else. A file that is really named so is
found by its name. A walk that ends at such a link is re-issued on the
link, followed, as the kernel follows it. `stat` of `/dev/stdin` then
finds the pipe, and `linkat` with `AT_SYMLINK_FOLLOW` links an
`O_TMPFILE` file.

An `openat2` walk (7.4.3) carries a scope and its resolve flags. The
scope replaces `/` for absolute paths and link targets, and stops `..`.
Each flag is checked at the component it concerns, in the order the
kernel checks it. At and below an identity directory, such a walk
counts as scoped, and follows the host's links itself, when it carries:

- `RESOLVE_NO_SYMLINKS`;
- `RESOLVE_NO_XDEV`;
- `RESOLVE_BENEATH`, whatever its scope;
- `RESOLVE_IN_ROOT`, with a scope other than the root (8.4).

A relative walk under `RESOLVE_NO_XDEV` walks its starting directory's
own components again, without counting a crossing there, since the
kernel starts in that directory.

An identity directory the host has is a directory to the walk, decided
at startup, so a path through it costs no `lstat` of it. The names
below it are host names, `lstat`ed as any host component is.

A walk that ends at a link there is marked as one the re-issue follows,
as for an identity file. The call keeps its own following of the last
component, and the kernel follows the link on the host. The read-only
rules see a host path and leave it to the kernel. A link to a directory
with components after it costs an `open`, a `readlink` of its
descriptor and a `close`.

A walk at or below an identity directory, or one whose `..` lands on an
exclave path, is not the kernel's own walk from the program's
descriptor (7.4.3), even from a descriptor in the host's domain, so
the handler re-issues the path as the walk resolved it.

A symlink's target is a virtual path, whoever created the link. A host
link `/tmp/x -> /usr/bin/gcc` reaches the exclave's gcc, as it would
under bwrap. An exclave link `/var/run -> /run` reaches the host's
`/run` by 8.1 rule 3. The identity files and the links in the identity
directories of 8.4 are the one place a host symlink keeps its host
meaning. The kernel follows them on the host, not here.

The real path of `tree/` is an alias of `/` (8.1 rule 6), and so is
any directory with the tree root's device and inode. A program that
finds its files from its `argv[0]` spells paths that begin with the
tree's real path. Such a path starts at the root, after one
`faccessat(X_OK)` on the exclave's directory. That check answers for
the directories above, as the walk would.

**Wrapper redirect.** A final real path is a wrapper if both hold:

- it is a regular file with the launcher's inode or, for copied
  exclaves, the launcher's size;
- a `.real/` sibling of the same name exists, which
  `.exclave/launcher` itself lacks.

For every syscall except `execve` and `execveat`, the real path then
becomes the original's. `open`, `stat`, `ldd`, checksum tools and
`ld.so` see the original's bytes and metadata, and only the kernel's
exec sees the wrapper.

`stat` of a wrapper reports the original's mode and owner, while the
kernel's exec check uses the launcher's. The tool refuses to wrap files
the user could not execute, which keeps the two consistent (6.1).

**Cache.** Nothing inside an exclave modifies an exclave path (8.2),
so a per-process table of what each path is (absent, a directory, a
symlink and its text, a file, a wrapper) never needs invalidation.
Warm translations cost hash lookups and no `lstat` walk. Readers never
lock. An insert that finds the lock held is skipped, so
a nested handler cannot deadlock on it.

The lock lives on a page the kernel wipes at `fork` (`MADV_WIPEONFORK`,
4.14+), so a child forked while another thread held the lock starts
with it free. An inherited copy would be held for the child's
life, and every insert there skipped. A `vfork` child shares the page,
and the parent's release reaches it. Host-owned paths are never cached.

The assumption is stated: nothing outside the exclave modifies the
tree while an exclave process runs.

**The one-step host check.** Host directories are not cached, so a
walk through them `lstat`s each one. It does so to follow a host
symlink in virtual space, and to see the tree's root under another
name. One `openat2` with `O_PATH` and `RESOLVE_NO_SYMLINKS` stands in
for those `lstat`s where both hold:

- at least three directories lie ahead of the final component;
- every one is plainly the host's by the rule: not an identity file or
  directory, not on the way to one, not the tree's root by name, not
  under `/proc`, and no `.` or `..`.

Where the walk is to look the final component up as well, and the rule
gives that plainly to the host too, the `openat2` is of the whole path.
It succeeds only if no component is a link, and the walk is then done:

- a `stat`, by `newfstatat` or by a `statx` with `AT_NO_AUTOMOUNT`, is
  asked of the descriptor the `openat2` gave, which the handler then
  closes;
- any other call is re-issued on the path. An `open` is, since its
  descriptor must be the lowest free one, and since it may block, on a
  FIFO say, where a signal must find it the program's call (7.5.7).

Otherwise a second `openat2`, with `O_DIRECTORY`, is of the directories
alone, and the final component is the walk's. Where the first answered
`ENOENT` and the second succeeds, the final component is what is
missing, and the walk does not look it up again.

Another spelling of the tree's root needs a bind mount, a second mount
of its filesystem, or a filesystem that folds case, where
`x.exclave/TREE` is the tree's root on the same mount. The handler
therefore uses the check only where `/proc/self/mountinfo` shows the
tree's filesystem mounted once, with the tree's own device number. It
reads that file when first needed, and then the answer holds for the
process. A btrfs subvolume, and a chroot that does not see the mount,
fail this test.

After the `openat2` succeeds, the kernel's name for what it reached,
read back from `/proc/self/fd`, must be the path itself. A case-folded
spelling of the tree's root fails this, since the tree's root, pinned
by the program's mappings, keeps its own name. Any failure, a kernel
before 5.6 included, leaves the directories to the walk until it
restarts at a link.

The assumption is the cache's: no second mount of the tree's
filesystem appears while an exclave process runs, by the host's hand or
by a program's `setns` into a namespace that has one. Inside, `mount`
is refused (7.4.3).

#### 7.4.5 `execve`: one world

The handler canonicalises the target. Before loading anything, it
checks what the kernel would check:

- `EACCES` for a file without execute permission, a directory, a
  special file or a `noexec` mount (the kernel's own `X_OK` answer);
- `ENOEXEC` for a file that is neither ELF nor `#!`;
- `ENOENT` and `ELOOP` from resolution.

It parses `#!` as the kernel does, from the same 256 bytes. The result
is the interpreter, its optional argument, the script's path as given,
and the remaining arguments. Five interpreters may nest, and the sixth
is `ELOOP`. With no newline among the 256 bytes, an interpreter path
that no blank ends within the first 255 is `ENOEXEC`, never a shorter
path.

An `execveat` flag the kernel does not know is `EINVAL` before the
name is read. `AT_EXECVE_CHECK` (6.14) asks whether the file could be
run, and runs nothing. The handler re-issues it on the file the walk
found, so the kernel answers it and the process is never replaced.

Then:

- **A target in a data directory** is `EACCES`, never executed (6.2).
- **A wrapper** is `execve`d: the kernel runs the launcher under the
  program's name, and identity is the kernel's.
- **A file carrying a launcher's note**, under either name, is another
  launcher. It is `execve`d as it is, with the launcher's variables
  below, as for a wrapper. One of another filter version refuses, by
  name, the filter it finds at its start (7.4.2).
- **Anything else** re-execs the launcher with the original `argv`
  unchanged and the virtual target path in `EXCLAVE_EXEC`. The child
  launcher resolves the target as an exec would. It loads the target
  with whatever loader the target's own header names, resolved in the
  exclave (7.3).

  Before that exec, the handler answers what `execve` itself would. It
  gives `load_elf_binary`'s answers before the kernel's point of no
  return, in the kernel's order:

  - `ENOEXEC` for a header the loader cannot load, a type that is
    neither `ET_EXEC` nor `ET_DYN`, another machine, or program headers
    of another size, none at all, or more than it holds;
  - `ENOEXEC` for a `PT_INTERP` of under two bytes, over `PATH_MAX` or
    without its NUL, and `EIO` for one the file does not hold whole;
  - then, for the loader the first `PT_INTERP` names, the kernel's
    `open_exec` answer: `ENOENT` for one that is not there, `EACCES`
    for a directory, a special file or one without execute permission;
  - then `EIO` for a loader that does not hold its header whole, and
    `ELIBBAD` for one that is not this machine's ELF.

  A shell's `execvp` fallback and a `posix_spawn` caller then see the
  refusal, rather than a child that dies. A loader may pass those
  checks and still not be the exclave's own file, being a host path or
  in a data directory. The handler leaves it to the child launcher,
  which refuses it by name (7.3), where the kernel would load it, an
  `ET_EXEC` included.

**A traced `vfork` child.** A debugger starts its program by `vfork`,
`ptrace(PTRACE_TRACEME)` and `execve`, as gdb's `fork_inferior` does.
A traced task's trapped `execve` stops for its tracer at the `SIGSYS`,
before the handler runs (`get_signal` calls `ptrace_signal` before any
handler). The tracer is the parent, and it waits in `vfork` for that
very exec. Both would wait for ever.

The handler therefore does not make a `vfork` child's request when it
traps (7.4.2). It answers 0, or `EPERM` for a second request, as the
kernel answers a task already traced. It keeps the request in the
trap's scratch chunk (7.5.4). It makes the request through the syscall
page right before it re-issues the exec, once it has answered what
`execve` would refuse without exec'ing. The exec may be of a wrapper,
of another launcher or of the launcher itself.

An exec that fails first, as when `execvp` tries each directory of
`PATH`, leaves the request waiting for the next. The kernel's `SIGTRAP`
after the exec that runs stops the new image for the tracer, as
natively. Nothing but an exec or an exit can follow the request in a
`vfork` child, natively too, since its parent is blocked until one of
them, so the deferral changes no program that runs natively.

A child that exits without exec'ing leaves its request for the next
search to drop (7.5.4). A child whose parent died meanwhile has no
request made for its new parent, since the parent's death would have
detached its tracee.

A `vfork` child is one whose memory is its parent's. `kcmp(KCMP_VM)`
compares the two address spaces. Where `kcmp` is refused (Docker's
default profile, without `CAP_SYS_PTRACE`), the launcher reads instead
the pid it started as, which lies on a page wiped at fork. A `vfork`
child reads its parent's pid there, and a `fork` child reads zero.

In any other process, a `fork` child or a thread, the handler re-issues
the request at once. Such a child may stop for its tracer before it
execs, and `raise(SIGSTOP)` after the request is the classic pattern
(13 item 54).

**The launcher's own protocol.** `EXCLAVE_EXEC`, `EXCLAVE_EXECFN` and
`EXCLAVE_COMM` are how one launcher tells the next what to run and
under what name. They are not an interface. A handler or the
positional entry sets `EXCLAVE_EXEC`. It is absolute, and only a
launcher run as a program reads it, never a wrapper (7.2).

The kernel spells the name a program is exec'd by as given. For a
descriptor it spells `/dev/fd/N`, and for a path relative to one
`/dev/fd/N/name` (`alloc_bprm` in `fs/exec.c`). From that name it sets
`AT_EXECFN`, a script's `$0`, and `comm` as the name's last component.
From 6.12, for a bare descriptor, `comm` is the name of the file the
kernel finally loads, a script's interpreter's.

The handler spells the name the same way. On every exec it makes, of a
wrapper or of the launcher, it carries the name in `EXCLAVE_EXECFN` and
the `comm` it computed in `EXCLAVE_COMM`. It drops any inherited copy
of the three, of `EXCLAVE_TRACED`, and of `EXCLAVE_WORLD`.
`EXCLAVE_TRACED` marks the exec that leaves a process newly traced
(7.6). The launcher the handler execs takes the variables for the
program's identity (7.6). A wrapper takes them only when a filter is
inherited, so that from the host they are as inert as `EXCLAVE_EXEC`.

`EXCLAVE_WORLD` tells the world of a run (8.1 rule 7). It begins with
the exclave's mark, the device and the inode of its tree's root in
decimal with a dot between them. Records follow, each a letter, the
length of a path in decimal, a colon and the path. The working
directory given to the host comes first, where there is one. Then come
the owned paths, the `data` records, the host paths, the identity files
the host lacks, and the place in the tree of each name of the exclave's
inside an identity directory (8.4). A full stop ends a whole world.

The handler adds the variable to every exec it makes. The positional
entry passes it on inside, to the launcher it re-execs and to a wrapper
it execs. The kernel bounds a string of the environment, and the
argument area holds it (13 item 61), so the variable is at most 8 KB. A
longer world is told as its working directory alone, with no full stop,
and each launcher of that run gathers the rest itself.

A launcher reads `EXCLAVE_WORLD` only under an inherited filter:

- A value that bears its own exclave's mark is its run's. The launcher
  builds its rule from it, and reads neither the manifest, nor the
  tree's top level, nor the host's identity files. It puts the working
  directory to its rule again and asks for none.
- Any other value, another exclave's or none, is the start of a run.
  The launcher gathers the world, as one at the border does.
- A value with its mark that no launcher writes is refused by name.

The filter version counts the variable (7.4.2), so that launchers that
tell a run's world differently do not meet in one.

Every launcher removes all five variables from the environment a
program is given. The kernel's copy in `/proc/<pid>/environ` keeps them
(13 item 46). A script's interpreter therefore receives the script's
path as the caller spelt it, for a wrapped script too. A script behind
a close-on-exec descriptor is `ENOENT` before anything runs, as the
kernel answers (`BINPRM_FLAGS_PATH_INACCESSIBLE`). One spelling that
the positional entry does not carry is 13 item 39.

**There is no other mode.** A program on a host path is an ordinary
file: it sees the exclave's tree and runs with the exclave's libraries.
A program the exclave's compiler just built runs inside the exclave
that built it, whether the exclave's libc is newer than the host's or
musl. A musl output in a glibc exclave fails with "program wants a
loader this exclave does not have", which is the truth, and so does a
program whose loader is a host file (7.3).

A tool in `~/bin` linked against host libraries runs inside an exclave
only if those libraries are in it, and fails visibly otherwise. A tool
not on the exclave's `PATH` is not found by name at all, which is the
hermeticity the design is for (13 item 7).

A program without a wrapper goes through the launcher rather than a
plain `execve`. Under a plain `execve`, the inherited filter would trap
the kernel-chosen loader's first `openat` before any handler existed,
and so kill it.

The handler copies argument vectors into scratch memory (7.5.4), or
into a mapping sized from their counts, never onto the program's stack.
It does not bound them.

The kernel's exec needs no descriptor, but the handler's does: it
opens the target to read its first bytes. A program at its soft
descriptor limit may still exec. The handler raises the soft limit to
the hard one for the open, and puts it back. A child launcher started
under a soft limit below 16 does the same for its own opens: the
manifest, the tree's top level, the program and its loader. It
restores the limit before the program runs.

The soft limit is raised to the hard one, rather than by the few
descriptors needed, because a program may have lowered the limit below
its open descriptors. The lowest free number may then lie anywhere
above the limit. From a soft limit of 16 up, the child needs a free
descriptor, as a dynamically linked program's loader does natively. At
the hard limit, the exec is `EMFILE` (13 item 12).

The launcher's variables go after the program's own in the environment
it is exec'd with. The kernel then lays the program's strings out
contiguously after its arguments, as a program that writes its title
over them expects. Where the variables end up is 13 item 50.

### 7.5 Signals, threads and memory

Each rule below comes from real software failing without it, not from
reasoning.

#### 7.5.1 `SIGSYS` must never be blocked

Seccomp delivers `SIGSYS` with `force_sig`. If the signal is blocked
or ignored at that moment, the kernel resets the handler to the
default and kills the process. The handler therefore scrubs `SIGSYS`
from every mask a program tries to set:

- the mask of `rt_sigprocmask`;
- the `sa_mask` of every `rt_sigaction` that installs an action;
- the mask of every wait that carries one (7.4.2);
- the mask a program's handler leaves in a frame the trampoline
  presented, before that mask reaches the trap's frame or the
  launcher's (7.5.7).

`rt_sigtimedwait` and `signalfd` name signals to receive, not to
block, and the handler leaves them alone.

The case is common. A program installs a handler with `sigfillset` on
`sa_mask`, a textbook idiom, and touches a path inside it.

The old action that an install replaces reports, for a handler, the
mask the program wrote, which the launcher keeps in the handler's slot
(7.5.7). Three reports show the mask without `SIGSYS` (13 item 20): a
query of an action, which passes to the kernel; the mask in force
while a handler runs; and a query of the thread's mask.

The handler checks `si_code == SYS_SECCOMP`. For a `SIGSYS` sent by
`kill` or `raise`, it restores the default disposition and re-raises
the signal, so the process dies as it would natively.

#### 7.5.2 Masks are edited in the signal frame

`rt_sigprocmask` cannot be honoured by re-issuing it alone, because
the kernel restores the mask from the frame at `sigreturn`. The
handler re-issues the call with `SIGSYS` scrubbed from the set. The
kernel then applies the block, unblock or set semantics and fills
`oldset` with the pre-trap mask. The handler then copies the resulting
mask into the frame's `uc_sigmask`, so that it survives the return.

The handler reads that mask by blocking every signal but `SIGSYS`,
and the block lasts until the trap's return installs the frame's mask.
No program handler's mask (7.5.7) can then land between the read and
the copy. A signal that arrives meanwhile is delivered after the call,
as natively.

The handler re-issues the mask-carrying waits through the page with a
scrubbed copy of their mask, and all six arguments. Each of these
calls answers in the kernel's order:

- `ppoll`, `pselect6` and `epoll_pwait2` read and check the timeout
  before the mask, as `poll_select_set_timeout` runs before
  `set_user_sigmask`;
- `io_pgetevents` reads its timeout before its mask pair;
- `rt_sigprocmask` writes the old mask after the new one is in force,
  so a bad `oldset` is `EFAULT` with the mask changed, as
  `sys_rt_sigprocmask` leaves it;
- the handler reads the action of an install for `SIGSYS` before it
  ignores the install, so a bad pointer is `EFAULT`.

`test/progs/sigcalls.c` holds the cases and the kernel's answers
(`test/kernel_answers.py`). The namespace oracle confirms them under
`bwrap`.

`rt_sigaction` on `SIGSYS` itself is accepted and ignored (13 item
23). Its `oldact` and every query of it report the truth, the
launcher's handler. Every other install puts a trampoline in the
handler's place. Its `oldact` reports the action it replaces as the
program wrote it. A query, which does not trap, reports what the
launcher installed (7.5.7).

The handler reads the frame at the architecture's offsets:

- on x86-64, `uc_sigmask` at 296, the registers at 40, and the
  pointer to the floating-point save area at 224;
- on aarch64, `uc_sigmask` at 40 and the registers at 184. There `x0`
  is both the first argument and the result, and the handler copies
  the arguments before it writes.

On both, a restorer of the launcher's own, in the syscall page
(7.4.2), returns through `rt_sigreturn`.

#### 7.5.3 The handler is interruptible, and nesting is legal

The handler is installed with `SA_SIGINFO`, `SA_ONSTACK`, `SA_NODEFER`
and an empty `sa_mask`. The program's own mask is in force during the
re-issued syscall, so a blocking `open` on a FIFO inside an exclave is
interrupted by Ctrl-C exactly as outside. A program's own signal
handler may also run inside the launcher's. That handler finds in its
frame not the launcher's registers but the trap site's, the call as it
stands. What it decides there is what the program does (7.5.7).

A signal may already be pending when the trap is taken, such as a
thread-directed one sent in the microsecond of the syscall's entry.
The kernel dequeues `SIGSYS` first, with the synchronous signals
(`SYNCHRONOUS_MASK` in `kernel/signal.c`), so it delivers the pending
signal on top of the launcher's frame. The program's handler runs
first, before the launcher's has run an instruction. It finds the call
about to be made, and returns into the launcher's handler, which finds
the trap's registers intact.

`test/progs/sigrain.c` rains signals from a timer, a child process and
a sibling thread on loops of trapped calls, with every disposition and
the restart rules. Every answer is the kernel's.

On aarch64, a Go program without cgo keeps its goroutine in `x28`, and
its signal handler reads the register as it finds it. Go's preemption
signal, landing in the launcher's handler, would read the launcher's
value and fault. The aarch64 launcher is therefore built with `x28`
reserved (`-ffixed-x28`). On x86-64 Go reloads the goroutine from
thread-local storage.

If the program's handler touches a path, its trap nests, and that is
legitimate. gcc's driver unlinks its temporary files from a `SIGTERM`
handler, crash reporters open files, and shells run `trap` cleanups.
The handler allows nesting to a depth of 64, as a stack-exhaustion
guard.

The case the design must catch is different and recognisable. A
nested trap whose `si_call_addr` lies inside the launcher's own text
can only mean a foreign filter or a bug in the launcher. The handler
then kills the process with a message.

`SA_ONSTACK` runs the handler on the program's alternate stack where
one exists, which keeps Go's small goroutine stacks and Rust's guard
pages safe. Where none exists, the flag is a no-op. A program's own
handler whose signal lands during a trap runs where the launcher's
handler is running, below its frames and the presented frame (7.5.7),
so on the alternate stack whether or not it asked for it (13 item 51).

#### 7.5.4 Scratch memory and the stack budget

The handler uses at most 3 KB of the program's stack beyond the
kernel's signal frame. A five-deep chain of host `#!` scripts takes
2 816 bytes on x86-64 and 2 736 on aarch64, the trap's record of 7.5.7
included. The chain's six nested exec frames keep their buffers in
scratch.

The kernel's frame is `AT_MINSIGSTKSZ` bytes, about 3 KB on AVX-512
hardware and up to 11 KB with AMX. A trap costs the two together,
multiplied under nesting (13 item 30). glibc's `posix_spawn` child
runs on a 36 KB stack with no guard page.

`test/stackcheck.py` asserts the budget on the call graph that gcc
writes with `-fcallgraph-info=su`. It takes the deepest chain from
`on_sigsys`, counts `exec_target`'s recursion six deep, and fails on
any other recursion. The launcher makes no call through a pointer,
which would have no edge in the graph. The one exception is the
trampoline's call of a program's handler, made in assembly, past which
the stack is the program's (7.5.7).

The trampoline's C part is a second root, with a budget of its own of
512 bytes. Its deepest chain takes 208 bytes on x86-64 and 320 on
aarch64, and the check fails on any call out of the trampoline's
section. The assembly of the handler's entry stub and of the
trampoline counts as constants, which the check reads from beside
their source.

Path buffers, argument vectors and per-thread state live in scratch
chunks mapped on demand, since a fixed pool, when tried, failed 40% of
`stat` calls under 64 threads. A chunk records its owner's
`(pid, tid)` and the frame that claimed it, and the handler releases
it when it returns. Every copy from or into program memory names the
pid recorded in the trap's own chunk, never a process-wide value. A
`vfork` child's handler shares the parent's memory, and could
overwrite such a value.

Each buffer of a chunk has one role and is named for it: the path as
the program gave it, the walk's working buffers, the real path of a
second name, and the `stat` that the kernel's order asks for. None is
cast to another use, so no site depends on which buffer another has
finished with. The rule is the handler's.

The start (7.2) runs before anything can trap. It holds one chunk from
its first path to the jump, and uses the buffers one step after
another, each use named beside the structure: the launcher's own path,
the search for the exclave, the manifest, the tree's listing, and each
file's head and headers. Its walks have the buffers in their roles,
and the chunk goes back before the program runs.

A `vfork` child's deferred `PTRACE_TRACEME` (7.4.5) keeps its trap's
chunk past the handler's return. The chunk is marked as holding the
request, and named for the parent the child had:

- the frame comparison below passes it by;
- the exec takes and releases it before its re-issue;
- a sweep, like any search for a request, releases it once its owner
  is gone.

A later child given the same pid then finds no request of its own
once any search has run (13 item 54).

Two ways of leaving a chunk busy are expected:

- A `vfork` child that replaces its image from inside the handler
  leaves its chunk busy in the parent until the child exits (13 item
  26).
- A program that `longjmp`s out of a nested handler leaves its chunk
  busy in a live thread. The thread's next trap releases it, since a
  chunk whose frame is at or below the current handler's frame cannot
  be a live ancestor on that stack. The textbook `alarm` plus
  `siglongjmp` timeout runs for ever.

A handler that switches stacks between traps could confuse the
comparison (13 item 27). The handler does not reclaim other threads'
chunks by stack position, which means nothing across alternate stacks
and coroutines.

When nothing is free, the handler sweeps chunks whose owner no longer
exists, which `tgkill(pid, tid, 0)` or `kill(pid, 0)` tells by
answering `ESRCH`. It then grows the pool: it reserves a slot by an
atomic add, maps and claims a chunk, then publishes it. Nothing takes
a lock, since a lock held by the interrupted frame, or by another
thread at a `fork`, would never be released.

The pool holds 4 096 chunks, and past that a trap answers `ENOMEM` (13
item 26). A recycled identifier only delays reclamation, which is the
safe direction. No chunk is released before `execve`, since a sibling
thread could reuse it while the kernel still reads the argument
vectors it holds.

**The sequence rule.** Every claim and every release advances a
chunk's sequence. A sweep releases a chunk only by advancing, in one
compare-and-swap, the sequence it read before judging the owner. A
sweep overtaken by another sweep's release and a new claim finds the
sequence moved, and leaves the new holder alone. Without the rule, two
handlers could share a chunk. `posix_spawn`'s `vfork` children leave
chunks with dead owners, which makes that likely on two CPUs (13 item
44). `test/scratch_test.c` forces the interleaving.

#### 7.5.5 Threads and `clone3`

`clone3` is refused with `ENOSYS` (7.4.2), so glibc, musl and Rust
create threads and spawn children with `clone`, which is not trapped.

glibc's `posix_spawn` fallback then resets the signal dispositions by
hand in the child. It queries every signal, which does not trap. It
installs only where the parent has a handler, and for its own two
internal signals, and an install traps (7.5.7). That is the cost of
refusing `clone3`: a handful of traps per `posix_spawn`, two
`rt_sigaction`s and one `rt_sigprocmask` for a parent with no
handlers. What a spawn costs in all is the child launcher's start and
the kernel's work behind it (16.4).

Honouring `clone3` would mean copying the handler's signal frame onto
the child's stack, and with it the FPU save area. The frame's pointer
to the save area names the parent's stack, and a copy that leaves the
pointer there starts every new thread with a corrupt `MXCSR`. The copy
can be made, since the frame records the save area's size. But it
would tie the handler to the kernel's frame layout on both
architectures, which grows with each new register set, to save a
handful of traps per spawn (14.3).

#### 7.5.6 `EFAULT`

Every read from program memory is a `process_vm_readv`, which returns
`EFAULT` for an invalid pointer instead of faulting in the handler.
Every write is a `process_vm_writev`, since another thread may have
unmapped a buffer that the kernel validated a moment earlier. Docker's
default profile allows both on kernels 4.8 and later.

Where they are refused, with `EPERM` under a profile that gates them
on a capability, the handler copies through a pipe made for the copy
alone. The pipe's `write` and `read` fault as the kernel's own copy
would.

Two facts shape the pipe copy. A pipe takes nothing of a `write` that
faults partway (`pipe_write`), where `process_vm_readv` gives what it
could read. The handler also reads a window, 256 bytes of a path and a
page of a vector, where the kernel reads to the string's end. The copy
steps by the 4 KB pages of its source, each step whole or not at all,
and the handler reads what ends where its mapping ends as the kernel
reads it.

A program's vectors lie within a page of their mapping's end in some
starts when its environment is small. The kernel places them a random
distance below the strings at the stack's end, up to 8 KB on x86-64.
They lay that close in 39 of 300 starts inside with an empty
environment, on the reference machine, and in 4 of 300 with the 628
bytes of an SSH session's environment, on kernel 4.15. The cost is 13
item 15.

The kernel checks a thread's access to memory against its protection
keys, x86-64's PKRU. A signal handler starts with the kernel's own
PKRU, which denies keys a program may have opened for itself. The
handler loads the program's PKRU from the XSAVE area of the frame the
kernel saved, with key 0, the launcher's memory, kept open. A syscall
it issues into the program's buffer is then checked as the program's
own would be.

While the program has set keys of its own, the handler copies through
the pipe, since `process_vm_readv` and `process_vm_writev` reach
memory whatever its key, where `write` and `read` are checked. Such a
program has a PKRU that denies some key and is not the one a process
starts with. The pipe's cost of 13 item 15 falls on that
program alone. A buffer under a key the program may write is written,
and one under a key it denied is `EFAULT`, as natively
(`protection_keys`). aarch64's keys are 13 item 52.

#### 7.5.7 A program's handlers and the trap site's frame

A trapped call runs in two places. The program's syscall instruction
raises `SIGSYS`. The launcher's handler then walks the path and makes
the call again from the syscall page, with the program's mask in force
(7.5.3). A signal that lands meanwhile is delivered on top of the
launcher's frame. The kernel's frame for it describes the launcher: a
counter in the page or the launcher's text, and the launcher's
registers.

A handler that reads its frame would be misled:

- musl's and glibc's cancellation act only when the counter lies in
  their cancellable syscall;
- Go's preemption asks whether the counter is at a safe point;
- a sampling profiler attributes the sample by the counter;
- an unwinder walks from the handler through the frame into the
  interrupted code.

The launcher therefore stands between the kernel and every handler a
program installs. It builds the frame the kernel would have built at
the trap site, as it already edits the mask in the trap's frame
(7.5.2). This is one more of the kernel's jobs, done by the same
handler.

**Trampolines.** At every `rt_sigaction` that installs a handler, the
launcher's handler first checks the signal as the kernel does, so that
an install answered `EINVAL` takes nothing. It then finds or takes a
*slot* for the program's handler and its `sa_mask`, as the kernel
stores it, without `SIGKILL` and `SIGSTOP`, with its restorer and
whether it has `SA_SIGINFO` and `SA_RESETHAND`. In the handler's place it
installs that slot's *stub*, with the program's flags, restorer and
mask, less `SIGSYS` (7.5.1), as given.

The launcher's data holds 256 slots. Each is filled once and never
rewritten:

- an install whose handler, mask, restorer and two flags a slot
  already holds, with the restorer the program's or the launcher's
  alike, reuses that slot;
- any other install claims the next slot by a compare-and-swap on the
  count, bounded at 256, writes the mask, and publishes the handler
  last, with release order;
- a reader acquires the handler, and takes a slot without one as
  empty.

When no slot is left, the handler is installed directly, and its
frames are the launcher's (13 item 58). An install of a stub's own
address, an old action that a program saved and puts back, maps back
to its slot.

A stub is two instructions, in a section of the launcher's text of its
own. They put the slot's number in a scratch register, `r11` (`x16`),
and jump to the *trampoline*. The kernel's action names the slot and
a slot never changes, so a delivery runs the handler the kernel
delivered for, whatever another thread installs meanwhile.

A `vfork` child's installs claim slots of their own in the memory it
shares with its parent. The kernel keeps the two processes' actions
apart, and the parent's slots stay as they were. `fork` copies the
slots with the memory. `execve` starts a launcher with none, as the
kernel resets every caught signal to the default and keeps the ignored
ones.

The kernel's action differs from the program's only in the handler's
address and in `SIGSYS` in its mask, so the kernel applies the
program's flags itself:

- `SA_RESTART` to the restart of an interrupted re-issue;
- `SA_NODEFER` and the mask to delivery;
- `SA_ONSTACK` to the stack;
- `SA_RESETHAND` by resetting the action at delivery, which a later
  query reports;
- `SA_SIGINFO` to whether it writes the `siginfo` and, on aarch64,
  passes the frame's address.

The trampoline finds the frame without that address. The frame lies
at the stack pointer plus 8 on x86-64, past the restorer's address,
and plus 128 on aarch64, past the `siginfo`. This is the layout of
`rt_sigframe`, which unwinders rely on.

The launcher carries no BTI property, by construction: it is built
with `-mbranch-protection=none`, whatever the compiler's default. Its
stubs need no landing instruction, and a branch through `x16` to a
program's handler is one that its `bti c` admits.

**Where the signal landed.** The trampoline reads the interrupted
counter from the frame:

- *Outside the launcher's text and the syscall page*, in the program's
  code, a library's or the vDSO: the trampoline restores the registers
  it used and jumps to the program's handler. On x86-64 it restores
  `r11` and `rcx` from the frame, and `rax` to the 0 the kernel leaves
  in it. On aarch64 it restores `x15` from its own stack and `x17`
  from the frame, and jumps through `x16`, the register the procedure
  call standard leaves to such veneers. Only the arithmetic flags are
  not as the kernel left them. The handler starts with the stack, the
  frame and the return address into the program's restorer that the
  kernel gave, and no frame of the launcher's lies between.
- *At a stub's first instruction*: a second signal was delivered
  before the first one's handler ran. The trampoline presents the
  frame with that handler's address as the counter, as natively. It
  presents the frame as it presents a trap site below, the frame the
  program resumes from being this one. If the handler leaves the
  counter as presented, the stub's address goes back.
- *In the trampoline itself*, including its stubs past their first
  instruction and its code in the page: the trampoline acts as
  outside, and the counter is the trampoline's (13 item 58).
- *Anywhere else in the launcher's text or the page*: the signal
  landed during a trapped call. The trampoline puts it back in the
  thread's queue until the trap ends, or presents the trap site.

**A signal that waits.** Natively, a signal that arrives during a call
that does not wait is delivered after it. Here the handler would run in
the middle of the launcher's work on the call, and one that leaves by
`siglongjmp` would leave the launcher's descriptors open: a timeout
that rains on `stat`s of deep host paths would use up the process's
descriptors. The trampoline therefore puts such a signal back. It
blocks the signal, sends it again to the thread itself, with the
`siginfo` the kernel wrote (`rt_tgsigqueueinfo`), or without one for a
handler that has no `SA_SIGINFO` (`tgkill`), adds it to the mask in the
kernel's frame for the delivery, and returns. The launcher goes on with
the signal blocked. The return through the trap's frame, whose mask is
the program's, delivers it, at the program's next instruction, with the
call's answer in place.

The launcher makes no syscall for this in a trap where no signal lands.
A `sa_mask` on the launcher's own `SIGSYS` action would block the
signals without the trampoline, but a signal sent to the process would
then go to another thread that has it open, where natively the kernel
gives it to this one.

These do not wait:

- a signal the program has no handler for, which never reaches the
  trampoline. A Ctrl-C ends a program stuck in a dead network mount as
  its default action does;
- a signal that lands in a call whose wait or mask is its own business:
  `rt_sigaction`, `rt_sigprocmask`, `rt_sigsuspend`, the waits that
  carry a mask, `ptrace`, `prctl`, `seccomp` and `ioctl`;
- `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE` and `SIGTRAP`, which a fault
  raises again at once;
- one whose handler was installed with `SA_RESETHAND`, since the kernel
  has already reset the action a second delivery would meet;
- a real-time signal behind which another of its number is queued, since
  it would then come second;
- one the kernel has no room to queue.

Before a call that can wait, which is an `open`, a `truncate`, a
`connect` or an `execve`, the launcher lets in the signals it put back,
by one `rt_sigprocmask` where there are any, and puts back no more in
that trap. Their handlers run there, the call about to be made, and one
that lands in the wait itself interrupts it as natively.

The record's fifth word says whether signals wait in this trap and
which do. A handler that runs meanwhile, for one of the signals above,
finds the program's mask in its frame without them.

**The trap's record.** Every trap has a record of five words on the
launcher's stack, which the handler's entry stub makes before anything
else:

- a magic word;
- the address of the trap's frame;
- the call's answer, a sentinel until there is one;
- a flag that a program's handler redirected the program;
- the signals that wait for the trap's end.

A register holds the record's address throughout the launcher's code:
`r15` on x86-64 and `x27` on aarch64, reserved by `-ffixed-`. No C
reads it. The entry stub passes the record to the handler as an
argument, and the trampoline reads it from the frame, so clang, which
`scripts/check` runs without the flag, needs none. A frame that
interrupts the launcher names its trap in that register, and the
trampoline asserts the magic word before it trusts it. The
program's value of the register is in the trap's frame.

Where the record does not exist, the trampoline finds the trap's frame
otherwise:

- In the entry stub's first instructions, the frame is the third
  argument the kernel passed the handler, still in its register.
- In the stub's last instructions, after the record is gone, and at
  the launcher's restorer, returning through the trap's frame, the
  trampoline finds the frame from the interrupted stack pointer. By
  then the call is made, and its answer is in the frame. On x86-64 the
  `ucontext` lies 8 bytes above the stack pointer before the stub's
  last `ret`, and at the stack pointer after it, at the restorer. On
  aarch64 it lies 128 bytes above the stack pointer at each.
- The page's `ret`, to which a redirect in the entry stub sends the
  thread (below), is such a place too, with the frame as the
  redirecting handler left it. A signal pending at that handler's
  return lands exactly there, the register still the program's.

A call of the launcher's own returns through the same `ret`. The
trampoline tells the two apart by where the `ret` returns: only on the
way out does it return to the launcher's restorer. The return address
is the word at the stack pointer on x86-64 and `x30` on aarch64.

**The re-issue slot.** The call the handler makes on the program's
behalf goes through the page's re-issue slot (7.4.2). That call is the
re-issued syscall in whatever form, or the exec. The slot reads the
record's redirect flag first, and when the flag is set, it makes no
call and answers `EINTR`. After the call, the slot stores the answer
in the record.

The launcher's own calls do not wait, with two exceptions: a lookup
that a network or user-space filesystem makes wait, and the log's
writes, which follow the answer.

The handler stores its answer in the record before it does anything
else with it. This includes an answer it made without a re-issue:
`EROFS`, `ENOENT` or a judge's refusal. On the way out, the entry stub
writes the answer into the trap's frame, unless the flag is set. A
redirect that lands between the stub's test and its write moves the
counter past the write.

**Where the call stands** is read in this order:

1. the redirect flag;
2. the counter of the re-issue slot: before its syscall instruction,
   the call is not made, which is also where the kernel leaves a
   re-issue it will restart; after it, the call is made, with the
   answer in the result register;
3. the record's answer: the call is made;
4. otherwise, the call is not made.

Only the call itself goes through the re-issue slot. The launcher's
auxiliary calls on the way go through the page's first slot, and leave
the call not made: a deferred `PTRACE_TRACEME` before its `execve`,
and the availability query before a filter's install.

**What the trampoline presents.** The trampoline builds a frame of its
own, laid out as the kernel's `rt_sigframe`, below the kernel's frame.
The kernel's frame stays as the kernel made it, and holds the
launcher's state.

The presented frame has a fixed size on each architecture, so that the
handler-call slot finds the block above it at a fixed offset from the
stack pointer. The size is at least the kernel's `rt_sigframe`. It
also leaves room above the `ucontext` for a whole `ucontext_t` of the
program's libc, which a handler may write back whole. glibc's is 968
bytes on x86-64, more than the kernel's `ucontext` and `siginfo`
together. No such write then reaches the block, which holds the
address by which the trampoline is re-entered.

The presented frame is 1 040 bytes on x86-64, and 4 688 on aarch64,
where it holds the records' 4 096 bytes whole. The block above it is
112 bytes.

That block is the trampoline's own. It holds a magic word, the
kernel's frame's address, the record's address, the slot and the
re-entry address, and on aarch64 the `x30` the kernel set and a frame
record. The handler's stack grows below the presented frame. On x86-64
the presented `ucontext` is 16-byte aligned, and the stack pointer at
the handler's entry is 8 modulo 16, as the kernel's is.

The presented frame holds:

- the `siginfo` of this delivery;
- the general registers of the frame the program resumes from. On
  x86-64 these are the eighteen, `r8` to `r15`, `rdi`, `rsi`, `rbp`,
  `rbx`, `rdx`, `rax`, `rcx`, `rsp`, `rip` and `eflags`. On aarch64
  they are the thirty-one, `sp`, `pc` and `pstate`. The counter and
  the result register are set as the call stands:
  - *Not made*: the counter at the program's syscall instruction, two
    bytes before the trap's on x86-64 and four on aarch64. The result
    register is as the kernel leaves it there, the syscall's number in
    `rax` or the first argument in `x0`. This is the kernel's frame
    for a signal that arrives just before a syscall instruction, and
    for one that interrupts a call the kernel will restart.
  - *Made*: the counter after the syscall instruction, and the answer
    in the result register, `-EINTR` where the kernel ended an
    interrupted re-issue with it.
  - *Redirected* by an earlier handler in the same trap: the trap's
    frame as that handler left it.

  This delivery's own fields stay as the kernel made them: `csgsfs`,
  `err`, `trapno`, `oldmask` and `cr2` on x86-64, and `fault_address`
  on aarch64;
- the floating-point state, the program's. On x86-64 the frame's
  pointer to its save area names the trap's frame's, so nothing is
  copied. On aarch64 the trampoline copies the trap's frame's records
  up to their terminator, by one parser with one checked bound, the
  4 096 bytes of `__reserved`. Each record is at least 16 bytes and
  16-aligned. An `extra_context` record still names the trap's frame's
  extra space. Where both frames carry an `esr_context`, the
  trampoline writes this delivery's own syndrome into the trap's.

  A program whose SVE state is live at a trapped call finds after it
  what a system call leaves: the low 128 bits of each register its
  own, and the rest zero. A handler that lands during the trap reads
  the program's vector registers in its frame, and what it writes
  there is in the register afterwards. Both are the kernel's own
  answers on the same machine (`test/progs/sve_frame.c`, run natively
  and inside). The launcher depends on no save area's layout either
  way;
- `uc_stack` as the trap's frame's, the alternate stack as it stood at
  the trap site;
- the mask of this delivery's frame. That is the mask in force at the
  re-issue, which is the program's (7.5.3), or, for a wait that
  carries a mask, the mask from before the wait, as natively.

The trampoline then loads registers for the handler:

- the trap site's callee-saved registers, and `x18` on aarch64, from
  the trap's frame;
- the signal's number and the addresses of the presented `siginfo`
  and `ucontext`, into the argument registers;
- `rax` 0 on x86-64, and on aarch64 `x29` naming a frame record of the
  trap site's `x29` and `x30`.

It calls the handler from the page's *handler-call slot*. The call is
followed by the restorer's own two instructions: on x86-64
`mov $15, %rax; syscall`, the bytes `48 c7 c0 0f 00 00 00 0f 05`, and
on aarch64 `mov x8, #139; svc #0`. On x86-64 the trampoline makes the
call with the stack pointer at the presented `ucontext`, so that the
return address lands where the kernel's frame keeps the restorer's
address. On aarch64 it makes the call with the stack pointer at the
presented frame and the return address in `x30`.

The handler thus starts as the kernel would start it: the stack
pointer at a frame of the kernel's layout, and the return address at a
restorer's code. An unwinder takes that return for the kernel's
restorer.

libgcc's fallback (`config/i386/linux-unwind.h`,
`config/aarch64/linux-unwind.h`) reads the frame at the handler's
caller's frame address. That address is the presented `ucontext` on
x86-64 and the presented frame on aarch64. gdb's signal-trampoline
recognition does the same, so a backtrace and an unwind walk from the
handler into the program's frames at the trap site.

Measured with libgcc 13 and gdb 15 on x86-64, a forced unwind from a
handler called so runs the trap site's caller's cleanup, as from a
handler the kernel called. gdb's backtrace shows
`<signal handler called>` above the trap site. On aarch64 libgcc's
fallback compares the same two words and reads the frame at the frame
address.

When the handler returns, its return runs the restorer's instructions
in the page. The filter answers an `rt_sigreturn` from that one
address with an error (7.4.2), so nothing is restored. The call
returns, and the page's next instructions jump back into the
trampoline, whose address the block above the presented frame holds.

**What the handler decides.** Back in the trampoline, before any of
its C runs, the trampoline reloads the record from the block. It does
not use the register, which holds what the handler left. It compares
the presented general registers with the frame the program resumes
from, its counter and result register as the call stands. It copies
into that frame the mask the handler left, with `SIGSYS` cleared
(7.5.1), and the handler's `uc_stack`.

On aarch64 the floating-point records go back too. The trampoline
copies back exactly the bytes it copied out, and never a length read
again from headers the handler may have edited, so a handler's edit
reaches the program, as on x86-64 it does through the pointer.

The same mask, with `SIGSYS` cleared, goes into the kernel's frame for
this delivery. The rest of the launcher's handler then runs with it,
as the program would after the handler's return. musl needs this: its
handler, finding a call that is not its cancellable one, blocks its
cancel signal in the frame and sends the signal again, and that signal
must stay blocked until the call is done.

If the registers are unchanged, the launcher's call goes on. The
kernel restarts the re-issue, or has ended it, as it decided before
the handler ran, or the walk continues to the call.

If they changed, the handler has redirected the program, as musl's
cancellation moves the counter to its cancel path, or as a
single-stepping handler sets the trap flag. The trampoline writes the
registers into the trap's frame and sets the redirect flag. If the
counter lies in the re-issue slot before its syscall instruction, the
trampoline moves it past and puts `-EINTR` in the result register, so
that no restart follows.

That edit is safe at any point. With a handler run, the kernel leaves
no `ERESTARTNOHAND` or `ERESTART_RESTARTBLOCK` in the frame, having
made them `EINTR`. `rt_sigreturn` marks the thread as in no syscall
(`orig_ax` -1 on x86-64, `forget_syscall` on aarch64), so no restart
rule applies to the frame again.

The flag stops any later call through the re-issue slot. The
launcher's handler ends the trap without writing its answer, so the
program continues where its handler sent it. A call that was made
goes on to its end all the same. The launcher finishes what it writes
to program memory, such as the `.real/` entries hidden from a listing,
`ST_RDONLY` or a link's text, while the result register stays as the
handler left it.

A handler may leave the counter at the syscall instruction and change
other registers. The program then issues its call again with them, a
fresh trap, as the kernel would make the call with the registers the
handler left.

The trampoline then returns through the kernel's frame for this
delivery, as the kernel expects. On x86-64 it returns by a `ret` with
the stack pointer at that frame's restorer address, into the program's
restorer. On aarch64 it returns by a `ret` to the `x30` the kernel
set. The entry that the kernel pushed at delivery on a shadow stack,
x86-64's or aarch64's GCS, is then the one the return pops.

A redirect in the entry stub, before the record exists, ends the trap
at once. The counter of this delivery's frame goes to a `ret` in the
page, two bytes into it on x86-64 and four on aarch64. On x86-64 the
stack pointer is at the trap's frame's restorer address. On aarch64
the stack pointer is at the trap's frame, and `x30` is the launcher's
restorer, which is what the shadow stack holds there. The trap's frame
then returns to the redirected program, and no call is made.

**Leaving otherwise.** A handler may `siglongjmp` out, or an unwind
from it may land in the program's frames, as glibc's cancellation
unwinds from its handler. Either leaves behind the presented frame,
the kernel's frame for its signal and the launcher's frame, with the
trap's chunk, as a `longjmp` out of a nested handler does. The
thread's next trap releases the chunk (7.5.4), or a sweep does once
the thread is gone.

What the launcher held at that point stays held:

- The descriptor of a directory through which a long path's `connect`
  is re-issued leaks, one per such leave, and so does the one a walk
  has open where the signal was one that does not wait. No check can
  prove that a number is still the launcher's once a program may have
  closed and reopened it.
- The cache's lock, where such a signal lands in an insert, stays
  taken, so the
  process makes no insert again, though a `fork` child starts with it
  free (7.4.4). A release could not tell a lock left so from one that
  a live insert holds.

A handler may issue an `rt_sigreturn` of its own on the presented
frame. That resumes the program at the presented state, with its
floating-point state, and leaves the launcher's frames as a `longjmp`
does. The kernel refuses it with `SIGSEGV` in two cases: under a
shadow stack, whose token the presented frame lacks, and on aarch64
with an `extra_context`, whose space the kernel requires right after
the frame.

**Queries and callable stubs.** An install traps. A query, an
`rt_sigaction` with no new action, passes to the kernel (7.4.2). The
kernel answers with what the launcher installed: the stub as the
handler, the program's flags, the restorer installed with the stub,
and the mask without `SIGSYS` (13 item 20).

The handler answers an install's `oldact`, re-issuing the install
with the launcher's own buffer. Where the kernel's handler is a stub,
the old action is the slot's handler and mask, with the kernel's flags
and restorer. Otherwise it is the kernel's answer as it stands: the
default, ignored, or the launcher's own handler for `SIGSYS` (13 item
23).

The handler writes the old action to the program's buffer last,
so a bad `oldact` is `EFAULT` with the new action in force, as
`sys_rt_sigaction` leaves it. An install of a stub, which a program
can only have from a query, installs that stub's handler.

A stub can be called as a function. Go's runtime queries
each action at its start and keeps a handler it finds. On a fault in C
code, it calls the kept handler with the signal, its `siginfo` and its
context. A handler that queries an action before replacing it calls
the old one the same way.

The slot keeps the restorer installed with the stub. That is the
program's restorer, or, on aarch64 where a program gives none and the
kernel would use the vDSO's, the launcher's own, the page's restorer.
For the launcher's restorer, the launcher sets `SA_RESTORER`, and
takes it out again of an `oldact`.

The trampoline's entry tells a delivery from a call by its return
address, the word at the stack pointer on x86-64 and `x30` on aarch64.
A delivery sets the return address to that restorer. If the two are
equal, the trampoline runs as above. If they differ, the entry jumps
to the program's handler with the arguments and the return address as
given, so the handler runs as if called directly.

A handler the kernel delivered to may end in a sibling call to a
stub, a jump with its return address still the restorer. The
trampoline takes that for the same delivery, as natively the sibling call
continues it. The trampoline reads the frame from the stack pointer,
as the kernel lays it out, never from the argument registers, which
the handler may have used. On x86-64 the stack holds the restorer's
address and then the `ucontext`, and on aarch64 the `siginfo` and then
the `ucontext`.

On x86-64 the handler so reached receives the delivery's `ucontext` as
its third argument, whatever the caller passed. In the usual chain,
which hands on what it was given, that is the same value. It differs
only where a caller passes a context it copied or edited. On aarch64
`x2` is left as given.

**What it costs.** Outside a trapped call, a signal costs a few
instructions, and no stack but, on aarch64, one 16-byte slot for a
register the trampoline saves. Inside one, it costs the presented
frame and the block above it, the copies and the comparison. Every
trap costs the record's five words, the re-issue slot's check, the
entry stub's write, and the filter's second stage for the
`rt_sigreturn` of the trap's own return, which the action cache no
longer proves allowed (16.2).

`test/progs/sigframe.c` reads the frame a handler finds for a signal
that lands:

- during a blocking trapped open, with and without `SA_RESTART`;
- outside any trap;
- in a rain on stats of a long path.

It also checks what a query and an install's `oldact` report, a
handler called by another through a stub that a query returned, and
that a listing from which a handler moved the program away leaves the
directory where it was. The kernel's answers are its expectation,
except for the query.

`test/stackcheck.py` walks the trampoline's C as a root of its own,
with a budget of its own. It fails on any call that code makes out of
the trampoline's section, since the code runs where the reserved
register may hold the program's value (7.5.4).

### 7.6 Identity

For a wrapped program, the kernel runs the launcher under the
program's own path, so `/proc/<pid>/exe`, `comm`, `cmdline`, audit
records and core-dump names are the program's for every observer.

For a program on the loader path, such as built outputs and host-path
programs, the kernel's `exe` and `maps` name the launcher and `.real/`
files. For observers outside the exclave, that is 13 item 10.
`cmdline` is the original `argv`. `comm` and `AT_EXECFN` are what the
kernel would have set, carried by the handler that exec'd the program
(7.4.5).

From inside, `readlink` of `/proc/self/exe`, or of the same link
under the process's own pid, answers the program's virtual path, while
`open` and `stat` of it reach the real file. Another exclave process's
`/proc/<pid>/exe`, whose link is the launcher, answers and resolves to
the program that process runs. The handler reads that program from the
`EXCLAVE_EXEC` the kernel keeps in the process's `environ` (13 item
46).

glibc's `$ORIGIN`, Go's `os.Executable`, Rust's `current_exe` and
self-reading programs get the right file. A built binary with
`RUNPATH=$ORIGIN/../lib` finds its libraries inside the exclave.

A program run from a descriptor that has no path is a host program
the kernel would run from the descriptor: `fexecve` of a `memfd`, or
of a file unlinked since it was opened. The handler dups the
descriptor without close-on-exec, and execs the launcher with
`EXCLAVE_EXEC=/proc/self/fd/<dup>`. The child launcher loads the
program through that link. It closes the dup once the segments are
mapped, so that the program's descriptor table is the kernel's. It
answers the link's text, `/memfd:name (deleted)`, for
`/proc/self/exe`, as the kernel does.

The program's `comm` is the file's own name, `memfd:name` or the
unlinked file's, and its `AT_EXECFN` is `/dev/fd/N`.

A script behind such a descriptor goes to its interpreter as
`/dev/fd/N`, the kernel's spelling. A close-on-exec script is
`ENOENT`, as the kernel answers, since the interpreter could not open
it (13 item 25).

For any program exec'd through a bare descriptor, `comm` is the name
of the file the kernel finally loads. That is an ELF's own name, and a
script's interpreter's, `dash` for `#!/bin/sh` (`comm_from_dentry` in
`fs/exec.c`, since 6.12). The handler answers so on every kernel. It
sets `comm` where it finds that file, and leaves it to the child
launcher for a wrapped script, whose interpreter the child resolves.

gdb sees the launcher, the executable of every wrapper, so the
launcher exports six names:

- the base, entry and real file of the program it mapped;
- the base and file of the loader;
- `exclave_debug_hook`, which it calls once before the jump.

It also carries a Python script, `src/gdb.py`, which gdb auto-loads
from `.debug_gdb_scripts` at launch and at every exec of a launcher.
The script adds the symbols of the program, the loader and every
library from the tree. Once the exclave is in gdb's auto-load
safe-path, a `break` in the program or the exclave's libc stops with
the right frames. 13.1 gives the script's mechanics and the recipe, 13
item 1 what gdb does not get, and 14.2 why gdb's JIT interface is not
used.

A tracer is the one reader of another process's `exe` that gets the
kernel's text. gdb learns what it debugs from `/proc/<pid>/exe` at
every exec event, loads that file and auto-loads its script. The
program's path, the answer every other reader gets, would hide the
launcher and its script from a gdb inside.

When the link is another process's `exe`, the handler asks that
process's `/proc/<pid>/status` whether its `TracerPid` is the
caller, the caller's process or one of its threads. If so, the handler
answers the link as the kernel gives it. For a program on the loader
path, that is the launcher. For a wrapper of this exclave, it is the
launcher's own path, the file the wrapper is, since an open of the
wrapper's path inside reaches its original (7.4.4). `open` and `stat`
of the link follow the same answer.

**The second exec.** `gdb PROGRAM` does three things:

- it starts the program by `vfork`, `PTRACE_TRACEME` and an exec of
  `SHELL -c "exec PROGRAM"` (`fork_inferior`);
- it counts the execs that start expects, the shell's and the
  program's, or the program's alone (`startup_inferior`), and takes
  the image they leave for the file it was given;
- it reads `/proc/<pid>/exe` only at an exec past that count
  (`follow_exec`).

Inside, that image is the launcher. gdb would place the program's
breakpoints in the launcher's image, and never load the script.

The exec that makes a `vfork` child's deferred request (7.4.5)
carries `EXCLAVE_TRACED=1`. The launcher it starts, of this
exclave or another, checks its `TracerPid`. When that is nonzero, the
launcher execs its own file once more, by its real path, with the same
arguments and the variable set to 2. gdb meets an exec past its count,
reads the launcher there, loads its symbols and auto-loads the script.
A `break main` given before `run` waits pending until the script adds
the program.

gdb counts the shell's exec among its start's execs. A second exec of
the shell would end the count early, with the shell's traps still to
come. A launcher whose arguments are `-c` and a command beginning
`exec `, the shape of gdb's, makes no second exec. Instead it marks
the next exec its process makes, and that exec's launcher makes the
second exec.

The rule reads the arguments, not the program, so it holds for any
shell, and for a shell of another exclave. It matches any traced
program run so. `gdb --args sh -c 'exec PROGRAM'` with
`startup-with-shell off` counts the shell's exec alone, and meets the
program's exec and its second exec after it. With `set exec-wrapper`,
gdb counts the wrapper's exec too, which the wrapper's second exec
then ends, so the wrapper's first trap stops gdb before the program's
exec loads the script (13 item 1).

At the second exec, the script reads the kernel's copy of the
process's environment. It holds `EXCLAVE_TRACED=2`, and
`EXCLAVE_EXECFN`, the name the program was exec'd by, as gdb spelt it.
When the process exits, the script gives gdb that name back as its
file (`exec-file`). The next `run` then starts the program as the
first did, and under the same name, a link unresolved, which a program
that reads its `argv[0]` needs.

A later exec of a launcher in the same run gives gdb that program's
name instead, as gdb's own following of an exec would.

The second exec costs no syscall when nothing is traced. The handler's
check is a search of its own scratch chunks, and the launcher's check
a search of its environment. Under a tracer that started its program
so, it costs one exec and one read of `/proc/self/status`. The tracer
meets one exec stop more than the kernel gives (13 item 54).

A `fork` child's request, as strace makes it, is made at once, and its
exec carries no mark. An attached process, or a fork child that gdb
follows, needs none: gdb reads the launcher at the attach or at the
child's exec.

### 7.7 CPU check

On x86-64 the launcher compares the manifest's `cpu` (6.2) with
`cpuid` leaves 1, 7 and `0x80000001`, for the `x86-64-v2`, `v3` and
`v4` feature sets. The vector levels also need the register state that
the kernel has enabled, which the launcher reads from XCR0 with
`xgetbv`. A kernel booted with that state off (`noxsave`,
`clearcpuid`) leaves the instructions faulting on a CPU that has them.
`v3` needs the SSE and AVX state, and `v4` the AVX-512 opmask and both
ZMM halves too, as glibc asks.

`test/isa_test.c` checks the decision
against made-up `cpuid` and XCR0 values, and against gcc's
`__builtin_cpu_supports` on the machine it runs on.

On aarch64 the launcher reads the levels from `AT_HWCAP`: `armv8.1-a`
(LSE atomics and CRC32) and `armv8.2-a` (with `DC CVAP`). `x86-64`,
and `aarch64` or `armv8-a`, are the baselines. Each launcher knows its
own machine's names only.

A mismatch, or a `cpu` string the launcher does not know, is a clear
error before anything runs. The launcher ships inside the exclave, so
an unknown string means a damaged exclave, and `exclave check` and
`wrap` refuse one that names it (10.3). An exclave built for two CPU
levels is two exclaves. Several roots chosen by this check would be
the one thing that made an exclave more than one tree.

### 7.8 `chroot`

`chroot` is refused with `EPERM` (7.4.3), and stays refused.
Re-rooting by translation would have one use, running maintainer
scripts in a scratch copy of a tree. That needs a writable root, which
is a second world (8.2). The tool synthesises what maintainer scripts
would have done instead (10.1).

### 7.9 Invariants

The launcher is correct when these hold. Each is stated where its
mechanism is described. The list says what holds each one, and what
finds a breach.

- **No call changes the tree.** Each handler of a call that could
  change a file answers for an exclave path itself, by the rules of
  8.2. A call on a path is re-issued in one place, `reissue` in
  `src/handler.c` (7.4.3). It ends the process where such a call would
  carry a path of the tree. `test/ro_test.c` enumerates the answers.
  The syscall probe compares them with a read-only bind mount's (17
  item 7).
- **A name has one owner, and a walk decides it in virtual space.**
  `src/vis.c` alone holds the rule (8.1), and `src/canon.c` alone
  follows links (7.4.4). `test/walk_test.c` compares both with a plain
  statement of the rule and of the walk, on filesystems it makes. The
  resolution oracle compares them with the kernel (17 item 2).
- **`SIGSYS` is never blocked** (7.5.1). The handler takes it out of
  every mask a program sets. A trap taken with it blocked ends the
  process.
- **The launcher's own calls never trap.** They go through the syscall
  page, which the filter allows (7.4.2). A trap from the launcher's own
  text ends the process with a message (7.5.3).
- **One handler holds a scratch chunk** (7.5.4). The sequence rule
  keeps a sweep from releasing another's. `test/scratch_test.c` forces
  the interleaving.
- **A handler takes at most 3 KB of the program's stack** (7.5.4).
  `test/stackcheck.py` computes the deepest chain from the call graph.
- **A program's signal handler sees the program's registers**, never
  the launcher's (7.5.7). The named regressions of 17 item 4 land
  signals in each part of a trap.
- **Every syscall is classified.** `test/syscalls.py` holds the
  filter's lists to the kernel's table, and a number the table lacks is
  answered `ENOSYS` (7.4.2).

## 8. Visibility rule

Every path a program names is one of two kinds. An **exclave path** is
one the tree answers for, read-only. A **host path** is one the host
answers for, as it would without the exclave. This section is the rule
that decides which, and what the exclave answers for its own paths.

### 8.1 Ownership

The rule has seven parts. Code and other sections cite rule N of this
list as 8.1.N. A path with a trailing slash names the directory without
it, and every part rules it as it rules that directory.

1. **An exclave owns every top-level entry of its tree that is not an
   empty directory.** An empty directory is a placeholder, which the
   exclave does not own. A directory that cannot be listed is not a
   placeholder.

   The launcher reads the set from `tree/`, so the tree is its only
   source. It lists the top level, where every entry but a directory is
   the exclave's, and reads each directory up to its first entry. A
   volatile directory (rule 3) is the host's whatever it holds, so the
   launcher does not read it, and it is no entry of the set. The set is
   read once in a run (rule 7).

   The tool ships empty placeholders for `/home`, `/root`, `/boot`,
   `/mnt`, `/media`, `/opt`, `/srv`, `/tmp`, `/proc`, `/dev`, `/sys`
   and `/run`, and for `/var/tmp`, so that `ls /` lists them and
   `cd /home` works. A file dropped into a placeholder makes the
   directory the exclave's in the next run, with nothing to refresh. The root
   directory itself is the tree's (8.3).

   The tables behind the rule are fixed: 256 top-level entries (a
   volatile one and a placeholder not counted), 256 `own` records,
   32 `host` records and 32 `data` records. The launcher refuses to
   start beyond them, and `exclave wrap` refuses to wrap, with the
   same numbers (13 item 33).
2. **The host owns everything else.** `/srv`, `/mnt`, `/opt`, `/home`,
   whatever the host has. Reading data anywhere needs no configuration.
3. **The kernel's volatile directories are always the host's:** `/proc`,
   `/dev`, `/sys`, `/tmp`, `/var/tmp` and `/run`, whatever the tree
   ships, and whatever an `own` record says.
4. **The working directory.** At the start of a run the launcher
   canonicalises the inherited working directory:

   - Under `<exclave>/tree/`, it becomes its virtual path and is given
     to no one, so a wrapper run from inside the tree does not hand
     `/usr/bin` to the host.
   - Host-owned, it needs nothing.
   - On an exclave path, it is given to the host as a subtree, so
     relative paths into its subdirectories, `-o build/x.o` and
     `-I include`, resolve on the host.

   The directories on the way to it are the host's too, as
   directories, so that `realpath`, `pwd -P` and a compiler locating
   itself by an absolute path can walk them. Their other entries are
   not, and `..` above the working directory otherwise stays in the
   exclave (13 item 14). The other rules, without this one, decide
   whether the working directory is an exclave path.

   The directory is the run's (rule 7). The host has the same subtree
   wherever a process of the run was started, so that a shell that has
   changed directory and the programs it then starts see one tree, as
   natively. A run that starts where there is nothing to give is given
   nothing later (13 item 63).
5. **Eleven host identity files and three identity directories are the
   host's by default.** The files are `/etc/passwd`, `/etc/group`,
   `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/resolv.conf`,
   `/etc/hosts`, `/etc/localtime`, the trust bundles
   `/etc/ssl/certs/ca-certificates.crt` and
   `/etc/pki/tls/certs/ca-bundle.crt`, and Java's trust stores
   `/etc/ssl/certs/java/cacerts` and `/etc/pki/java/cacerts`. Each pair
   is Debian's name and Red Hat's.

   The directories are:

   - `/etc/ssl/certs` and `/etc/pki/tls/certs`, the directories of the
     two bundles. A host's trust tool keeps its authorities there one
     to a name, by name and by subject hash, for a library that
     verifies through a directory: OpenSSL's `CApath`, which Debian's
     OpenSSL reaches through `/usr/lib/ssl/certs`, and the two
     directories Go's `crypto/x509` reads.
   - `/var/lib/sss`, SSSD's state, where SSSD's lookup module finds
     the daemon by its socket and its memory cache, as the host's other
     directory services keep theirs under `/run`.

   They describe who the user is, how names are looked up, DNS, the
   time zone and which authorities the machine trusts, all of which
   belong to the host. They are data, not code. libc, TLS libraries, a
   JDK or SSSD's lookup module read them, in formats those read
   whatever their version.

   `/etc/localtime` is a TZif file, on most hosts a symlink into the
   host's `/usr/share/zoneinfo`, which the kernel follows on the host
   (8.4), so the zone needs no `tzdata` in the tree. A
   certificate in the trust directory is a link into the host's
   `/usr/share/ca-certificates` or `/usr/local/share/ca-certificates`,
   followed there the same way. Seven of the files are on PRoot's
   default binding list.

   `own` on an identity file or directory removes it, and `own` on a
   path inside an identity directory makes that path the exclave's.

   An identity file or directory that the host lacks falls through to
   the exclave's. That includes an identity file inside an identity
   directory the host has. Red Hat's hosts have `/etc/ssl/certs` and no
   `ca-certificates.crt` in it, so a Debian tree reads its own bundle
   there. Fedora 44 keeps the hash links in `/etc/pki/tls/certs` and
   neither bundle, so any tree reads its own bundle there.

   The host's identity directory may be a link at its name, as
   Fedora's and Red Hat's `/etc/ssl/certs` are. The directory the
   kernel resolves it to is then an identity directory too, at its own
   name, so that the names the kernel gives a working directory or a
   descriptor there are the host's inside.

   The tool ships each of the eleven files as an empty placeholder
   when the tree lacks it. The path walk treats the directories on the
   way to an identity file or directory as directories, whether or not
   the exclave ships them (8.4).
6. **The exclave's own directory** is the host's, with the directories
   on the way to it, whatever prefix it lives under. A program that
   locates its files relative to its real executable path, as gcc does
   from `argv[0]`, must reach them. This does not make the tree itself
   the host's. In the walk, the real path of `tree/` is an alias of
   `/`, so a path spelt through it is the same virtual path, an
   exclave path and read-only like any other. The wrappers are
   reachable by the real paths the kernel reports for them, because
   those paths resolve to themselves.
7. **The rule is one for a run.** A run of an exclave starts where a
   process enters it, at the border or from another exclave's process.
   All that the rule is built from is the run's *world*: the manifest's
   records, the set of rule 1, the working directory of rule 4, and
   which identity files and directories the host has (rule 5, 8.4). The
   run's first launcher gathers it, before any program starts. Every
   launcher the run execs is told it by the one that execs it (7.4.5),
   and gathers nothing.

   Every process of a run therefore answers a path the same way. An
   edit of the exclave's manifest or of its top level, and an identity
   file the host gains, are seen by the next run (13 items 18 and 64).

`host <path>` adds a host path at its own name, and `own <path>` makes
one the exclave's. What a `host` record does depends on its host path:

- a directory: the record gives the host that subtree;
- a file or a symlink: the record is followed on the host like an
  identity file (8.4), and stands for that one name;
- a path that does not exist: the record is dropped, and the exclave
  answers.

When several parts apply, the launcher decides in this order:

1. `/` itself is the tree's.
2. An identity file, or a `host` record naming a file, is the host's.
3. The working directory given to the host (rule 4) and the exclave's
   own directory (rule 6), each with the directories on the way to it,
   are the host's.
4. A volatile directory (rule 3) is the host's.
5. Otherwise the longest matching prefix wins. The candidates are the
   `host` records and the identity directories, and the owned paths:
   rule 1's entries, the `own` records, and the identity files inside
   an identity directory that the host lacks. At equal length the
   `host` record wins.
6. A path no prefix matches is the host's (rule 2).

### 8.2 Read-only by refusal

Exclave paths cannot be written, and the handler alone enforces it.
The tree is not mounted read-only, and its modes are not changed. The
rule is small enough to state in full. The handler answers what the
kernel answers on a read-only bind mount in a user namespace. The
oracle of 17 item 1 measures those answers, and the syscall probe of
17 item 7 checks them syscall by syscall. `fs/namei.c`, `fs/open.c`
and `fs/utimes.c` are the references for the kernel's order.

The answers are functions of the target (7.4.3) and of what the call
asks, in `src/ro.c`, which makes no syscall. `test/ro_test.c` asks for
every case there is: each kind of file and lookup error, crossed with
each flag. It compares an open's with a plain statement of the kernel's
steps, and fails on any change of an exclave's file let through.

- These fail with `EROFS` on an exclave path, or on a descriptor that
  refers to one: write-mode opens, `O_TRUNC`, `O_TMPFILE`, creation,
  `mkdir`, `mknod`, `unlink`, `rmdir`, `rename`, `link`, `symlink`,
  `chmod`, `chown`, `utimensat`, `truncate`, attribute sets and
  removals, and the `chattr` ioctls.
- `bind` of a unix socket at an exclave path fails with `EROFS` too.
  The handler looks the name up first, as for any create, and an
  existing name answers `EADDRINUSE` where a create answers `EEXIST`.
- `connect` to an exclave path answers the lookup's error first. Then,
  as the kernel's `unix_find_bsd` does, it answers `EACCES` without
  write permission on what it found. Anything else that exists answers
  `ECONNREFUSED`, since nothing can bind there.
- Where the kernel checks something before its write check, so does
  the handler, in the kernel's order. Each case costs at most one
  `lstat` on the failing path.
  - The arguments the kernel checks before any lookup come first.
    Where an older kernel looked the path up first, the handler
    answers as the newer kernels do (12.1). The arguments are:
    - the flags of `unlinkat`, `renameat2`, `linkat`, `fchmodat2`,
      `fchownat`, `faccessat2`, `newfstatat` and `statx`;
    - the mode of `faccessat` and the mask of `statx`;
    - a negative `truncate` length;
    - the file type `mknod` is asked for;
    - the target of `symlink`;
    - an extended attribute's name, flags and size (`ERANGE` for an
      empty name);
    - an `inotify` watch's mask and descriptor;
    - a `chattr` ioctl's argument.
  - A create (`mkdir`, `mknod`, `symlink`, `link`, `open` with
    `O_CREAT`) looks the name up first. Only after these answers comes
    `EROFS`:
    - An existing name is `EEXIST`. `mkdir -p`, `install -d` and every
      configure script rely on it.
    - The name's own error, such as `ENAMETOOLONG`, `ENOTDIR` or a
      filesystem's `EILSEQ`, is reported as it is.
    - A trailing slash is `EISDIR` for `open` and `ENOENT` for a
      non-directory create. The slash may be spelt in the path, or end
      the text of a final symlink that is followed, since the kernel
      walks that text as the rest of the path. A symlink before the
      slash is the existing name itself, and is never followed
      (7.4.3).
    - A last name of `.` or `..`, with a slash or without, is the
      directory itself: `EEXIST` under `O_EXCL`, and `EISDIR`
      otherwise.

    `O_CREAT` without `O_EXCL` on an existing file opened read-only
    succeeds.
  - A write-open or `truncate` of a directory is `EISDIR`. `truncate`
    of a special file is `EINVAL`, and `O_TMPFILE` on anything but a
    directory is `ENOTDIR`. A non-creating write call on a missing
    path is `ENOENT`, or the lookup's own error.
  - A delete, `unlink` or `rmdir`, is `EROFS` whether or not the name
    exists, since the kernel's `mnt_want_write` precedes its final
    lookup. For the same reason, an overlong last component under an
    exclave directory is `EROFS` too. Before that come the answers for
    a last component of `.`, `..` or `/`, which the kernel never looks
    up: `EINVAL`, `ENOTEMPTY` and `EBUSY` for `rmdir`, and `EISDIR`
    for `unlink`.
  - `rename` answers a last component of `.`, `..` or `/` with `EBUSY`
    on either side, or with `EEXIST` for the new name under
    `RENAME_NOREPLACE`, when the exclave owns both names. `EXDEV` for
    one name of each domain comes before it. When the host owns both
    names, the answer is the kernel's own: a last `.` or `..` is kept
    after its resolved parent, as `filename_parentat` leaves it to
    `do_renameat2`. The host's mounts may differ among themselves,
    `/proc` or a tmpfs against the rest, and the kernel compares the
    parents' mounts before it refuses the name.
  - Two `UTIME_OMIT`s are a no-op before any lookup.
- `link` and `rename` between an exclave path and a host path fail with
  `EXDEV`, as they would across a mount boundary. Without this rule a
  hard link out of the tree would create a writable alias of an exclave
  file. The oracles confirm the kernel's order:
  - `rename` checks the mounts before it looks up the source, so a
    missing source across the border is `EXDEV`, not `ENOENT`.
  - `link` looks the source up first, so there it is `ENOENT`. It then
    looks up the new name in either domain, so an existing one is
    `EEXIST` before `EROFS` or `EXDEV`.
- `install -d` on an existing directory succeeds only when the mode
  already matches, since otherwise it `chmod`s. The tool therefore
  keeps the archive's directory modes.
- Where the kernel checks a permission before the mount, so does the
  handler, on the real file:
  - `access(W_OK)` answers the lookup's own error, then `EACCES` for a
    file its owner cannot write, then `EROFS` for a regular file, a
    directory or a symlink. It succeeds on a special file, which the
    mount does not protect (`do_faccessat`).
  - A write-open without `O_TRUNC`, and `truncate`, answer `EACCES`
    before `EROFS` on a regular file. An open with `O_TRUNC` checks the
    mount first. A socket or a FIFO in the tree is opened as the
    kernel opens it, with `ENXIO` for a socket. The kernel's references
    are `do_open`, `may_open`, `do_dentry_open` and `vfs_truncate`, and
    the order is measured on the reference kernel.

    Older kernels order two of these differently. On 6.1 and earlier,
    `truncate` checks the mount before the permission, where 6.14
    checks the permission first. Before 5.9, `utimensat` refuses
    `AT_EMPTY_PATH` and checks the nanoseconds before the lookup. The
    handler answers as the newer kernels do, and the syscall probe
    accepts the older orders on the matrix rows that run such kernels.
  - `utimensat` answers a flag it does not take with `EINVAL`, and a
    NULL path with `AT_FDCWD` with `EFAULT`, both before any lookup. It
    answers a nanosecond out of range after the lookup and before the
    mount. `utimes` answers a microsecond out of range before the
    lookup.
  - `readlink` answers a size of zero with `EINVAL` before it reads the
    path.
  - `fchmod`, `fchown`, `fsetxattr`, `fremovexattr` and `ioctl` on an
    `O_PATH` descriptor are `EBADF`, before the descriptor's path is
    considered.
- `statfs` and `fstatfs` on an exclave path report `ST_RDONLY`.
  `statvfs` follows on any glibc that trusts the kernel's `f_flags`
  (kernel 2.6.36 and later, measured on glibc 2.39). `/proc/mounts`
  shows the host's mounts (13 item 11).

A running program's file is the one case where the answer depends on
who writes. A process that loaded a program on the loader path gets
`ETXTBSY` for a write-open or `truncate` of the program's file, as the
kernel answers for the programs it executes (7.4.3). The answer comes
after the permission check and before any read-only answer. Another
process's write-open without `O_TRUNC` of a running exclave file
answers `EROFS`, where the kernel answers `ETXTBSY` (13 item 29). On a
host path it succeeds (13 item 40).

Section 13 states the two orders the handler does not follow: that
one, and `fanotify_mark`'s flag bits (13 item 41). Orderings differ
between kernels, so the oracles measure the rest on the kernel matrix.

There is no `chmod` of the tree. Modes are fragile across copies and
version control, a write-protected tree resists `rm -r`, and the owner
could put the bits back. An exclave stays deletable and copyable with
ordinary tools, and behaves the same on writable and read-only media.
Where software insists on writing state under an exclave path, a
symlink in the tree to a fixed host path gives it a host directory.
Per-user state has no target such a link could name (13 item 19).

### 8.3 What `ls` shows

The root directory is the tree's. No part of the visibility rule owns
`/` itself, so the launcher gives it to the tree. `ls /` inside an
exclave lists the tree's top-level entries, which with the
placeholders of rule 1 are the conventional names. `cd` into a
placeholder works whether or not the host has a directory of that
name. A host-owned file inside an exclave-owned directory appears when
opened, but not in a listing (13 item 6).

`.real/` appears in no listing of a directory of the tree, so that a
program inside sees upstream's tree. `getdents64` and `getdents` trap,
and the kernel writes its batch into the program's buffer as it would.
The handler reads the batch back. Where it holds the tree's `.real`,
the handler writes it again without the entry. It fills the room
`.real` took as the kernel fills a batch, and follows a batch of
nothing else with the next one.

Two refusals can come from `.real`'s record alone: a buffer too small
for it (`EINVAL`), or one the kernel cannot write it to (`EFAULT`).
Such a refusal answers as for the entry after `.real`. A listing of
the tree then names what upstream's tree names at every buffer size
(`listings_hide_real`). The exception is two threads listing one
descriptor at once. There the one entry after a refusal so caused may
come twice, since the kernel serialises one call and the handler's
answer takes three. A batch holds at most the scratch's 8 KB, as a
listing may return fewer entries than fit.

A `.real/` the host has is listed as the host has it, and the
directory still opens by name. On the gcc exclave, best of five,
November 2026, `find /usr` takes 13 ms and `ls -lR /usr` 65 ms with
the listings trapped, against 13 ms and 64 ms without.

A directory of the tree that holds `.real/` stats as upstream's too:

- Its link count is one fewer, where links count subdirectories. That
  excludes btrfs, which gives a directory one link.
- Its size is an entry smaller on the filesystems whose directory size
  counts entries. An entry is one on ZFS, twice the name on btrfs, and
  20 bytes on tmpfs. Another filesystem's size is 13 item 53.

Every stat corrects it, `fstat` among them, which the filter traps
(`directory_stats_hide_real`). A path that the canonicalisation cache
knows is no directory costs nothing more.
Whether a directory holds `.real/` is asked once a process and kept
there (7.4.4). On the gcc exclave, alternating the two launchers, best
of seven, November 2026, `find /usr` takes about 15.5 ms and
`ls -lR /usr` 71 ms with the stats corrected. With the listings alone
they take 14 ms and 69 ms. The difference is a stat of each directory
a process has not stat'd before.

### 8.4 Host identity files and directories

At startup the launcher records in the host table each identity file
the host has. The host may have it as a file, or as a symlink whose
chain the host resolves, such as `/etc/resolv.conf` to
`/run/systemd/resolve/stub-resolv.conf`.

The handler re-issues a call on an identity file on its host name. The
kernel then follows the host's link at the moment of the call and in
the host's space, as it does for the host's own programs. A running
program therefore sees the host retarget `/etc/resolv.conf`, as a VPN
client or a change of resolver does, or rename a file over the link.

Inside the exclave the identity file behaves as the host's link does:

- `readlink` answers the host's link text.
- `lstat` and an `O_PATH | O_NOFOLLOW` open see the host's symlink
  itself.
- An `O_NOFOLLOW` open fails with `ELOOP`.
- Every other call that does not follow the last component is the
  host's own call on the host's link. The handler re-issues it on the
  link's host name with the no-follow flag kept, so that the kernel
  answers for the link as it answers the host. These calls are:
  - `lchown`, and `fchownat`, `utimensat`, `faccessat2` and
    `fchmodat2` with `AT_SYMLINK_NOFOLLOW` (`EOPNOTSUPP` for a link's
    mode);
  - the `l*` and `*at` attribute calls (`EPERM` for a user attribute
    set or removed on a link, `ENODATA` for one read);
  - `inotify_add_watch` with `IN_DONT_FOLLOW` and `fanotify_mark` with
    `FAN_MARK_DONT_FOLLOW`, which watch the link;
  - `link` with the link as its old name, `rename` of either name, and
    `unlink`, which move or delete the link and leave its target;
  - `execveat` with `AT_SYMLINK_NOFOLLOW`, which fails with `ELOOP`.

The directories on the way to an identity file or directory are
traversable in the path walk, whether the exclave ships them or not
(8.1 rule 5). Which identity files and directories are the host's is
fixed for the run (13 item 18).

An identity directory is the host's directory at its name. Its links
are followed on the host at each call, as an identity file's chain is,
and `..` at its root climbs in the exclave. At a run's start the launcher
`lstat`s each identity directory:

- A directory is the host's.
- A link at the name is the host's too. The launcher opens it as a
  directory, following links, and reads back from `/proc/self/fd` the
  directory the kernel names for it. It records that directory as an
  identity directory at its own name.
- Anything else is the exclave's for the run (13 item 18):
  no entry, a file, or a link that leads to no directory, to `/`
  itself, or to a directory the kernel names outside the process's
  root. Its links
  resolve in virtual space like any of
  the tree's.

Nothing new is logged. An absent identity directory logs the same line
as an absent identity file.

The walk (7.4.4) passes an identity directory by its name, whether the
host has it as a directory or as a link. The kernel then follows a
host link at the name, or above it, at each call as it reaches the
names below. Where the host has a directory at the name, a `..` there
climbs to its parent in virtual space, as `..` at a bind mount's root
climbs to its mount point's parent.

Where the host's name is a link, a `..` at the name climbs from the
directory the link reaches, as the kernel climbs after following the
link. That holds however the path reaches the name again
(`certs/./..`, `certs/sub/../..`). The handler opens that directory on
the host and names it as the kernel names it. Fedora's
`/etc/ssl/certs/..` is `/etc/pki/tls`.

The walk asks the rule about every name below an identity directory
before it looks at the host's entry. The exclave's names there are
then the tree's. Such a name is an identity file the host lacks, or a
path an `own` record names. It lies at the directory the tree resolves
for it: the tree's links are followed in the tree, as a chroot would
follow them, and a component the tree lacks is taken as a directory.
That directory is where `wrap` places an identity file's copy.
Fedora's tree, for instance, has `/etc/ssl/certs -> /etc/pki/tls/certs`,
which the kernel would otherwise follow on the host.

Some components give such a name no place: a file, a loop, a link that
cannot be read, or a directory that resolves under a volatile one,
which is the host's. `wrap` then places no copy there and says so. The
launcher answers the name with an error, as a chroot would under a
file.

The directory holding such a name resolves through the tree's links as
a chroot would. Below it, the tree's links are followed in virtual
space, and `..` and relative text resolve by the virtual parent. A
working directory or a descriptor there is named by the tree's plain
name for it, where that name is the tree's. Where the plain name would
be the host's, it is named by the name the rule maps, and a name that
would outgrow `PATH_MAX` is refused with `ENAMETOOLONG`. This costs an
`lstat` at startup for each directory on the way to such a name.

A name below an identity directory that the rule gives the host is
`lstat`ed on the host. A link there is handled by its place in the
path:

- A link that is the last component is the kernel's to follow. The
  handler re-issues the call on the link's host name, with the call's
  own following of it. The kernel then follows the link, and every
  link after it, on the host at the moment of the call.
- A link with components after it is opened on the host as a
  directory, following links. Where the rule gives the host the name
  the kernel names for that directory, or that name is the tree's, the
  walk goes on from the directory by that name. Otherwise the walk
  passes the link by its name, as it passes the identity directory
  itself, and the kernel follows it at each call.

With this walk, `/etc/ssl/certs/<hash>.0 -> <name>.pem ->
/usr/share/ca-certificates/mozilla/<name>.crt` reads the host's
certificate whether or not the tree has `/usr/share/ca-certificates`.
An authority that the host's administrator added under
`/usr/local/share/ca-certificates` is trusted inside as outside. Where
a host's trust tool links elsewhere, as Fedora's links into
`/etc/pki/ca-trust/extracted`, the link is followed there.

A call on a path at or below an identity directory, where the rule
gives the path to the host, is the host's own call. The handler
re-issues it on the host path, as it does a call on an identity file.
A create, a write, a delete or a rename there answers as the host
answers the user: `EACCES` where root owns the directory, not `EROFS`.
`rename` and `link` between such a path and an exclave path are
`EXDEV` first (8.2).

Run as root inside, `update-ca-certificates` therefore rewrites the
host's directory from the tree's `/usr/share/ca-certificates`, as a
root `passwd` inside rewrites the host's `/etc/passwd`.

`readlink` answers the host's link text. `lstat` and the no-follow
calls see the host's link itself, at the directory's own name too
where the host has a link there. A listing of the directory is the
host's, unaltered (8.3), so an exclave name inside it that the host
lacks opens but is not listed. This is the converse of a host file in
an exclave directory (13 item 6). `getcwd` there answers the directory
as the kernel names it, which is an identity directory at that name. A
relative path from it is walked as from any directory.

Under any of these `openat2` resolve flags, the walk hands no link at
or below an identity directory to the kernel:

- `RESOLVE_NO_SYMLINKS`;
- `RESOLVE_NO_XDEV`;
- `RESOLVE_BENEATH`, whatever its scope;
- `RESOLVE_IN_ROOT` with a scope other than the root.

The kernel would apply the flags on the host's mounts, or not at all.
The walk follows the link itself instead, a host link at the
directory's name included. It follows it as the kernel would on a bind
mount of the host's directory, or at the host's link laid at its name:

- A link is `ELOOP` under `RESOLVE_NO_SYMLINKS`.
- Under `RESOLVE_BENEATH`, an absolute target is `EXDEV` whatever the
  scope, the root included (`nd_jump_root`).
- Under `RESOLVE_NO_XDEV`, an absolute target is `EXDEV` across the
  mount at the directory, which a `..` out of it crosses too.
- Under `RESOLVE_IN_ROOT`, an absolute target restarts at the scope
  (7.4.3).

A walk with `RESOLVE_NO_MAGICLINKS` alone, or `RESOLVE_IN_ROOT` at the
root, hands a final link to the kernel. Its re-issue keeps
`RESOLVE_NO_MAGICLINKS`, since what a host link reaches may be a magic
link. The handler opens a link with components after it on the host
itself, following magic links whatever the flag says. Identity
directories add no trap, no log line and no manifest key, so the
filter's version does not move and launchers nest as before (6.7).

The translator never follows an identity file's host link, or a link in
an identity directory, in virtual space, where `/usr` is the exclave's.
The kernel follows it on the host, so `/etc/localtime ->
/usr/share/zoneinfo/Europe/London` reads the host's zone file whether
or not the tree has a `zoneinfo` directory.

Host symlinks in general do not keep their host meaning, since such a
rule would let a host link into `/usr` reach the host's `/usr`. The
identity files and directories describe the host and hold data, so
the host decides what their links reach. It decides for no other name.
Every other symlink, on a host path or an exclave path, is resolved in
virtual space (7.4.4).

The host's `nsswitch.conf` names NSS modules, such as `systemd`,
`sss`, `ldap` and `mdns4_minimal`. A glibc exclave loads them from its
own tree, since a module is code bound to its libc. Each module is a
client of a daemon of the host's:

- `systemd`'s, `nslcd`'s, `winbindd`'s and `avahi`'s sockets are under
  `/run`, a volatile directory. They are reached as well through the
  `/var/run` link that Debian's and Alpine's trees ship.
- SSSD's socket and memory cache are under `/var/lib/sss`, the host's
  by default (8.1 rule 5).

The user records that systemd reads from `/etc/userdb` are the tree's,
since `/etc` is. An exclave that ships a module finds the host's users
through it, whatever version the host's daemon is, as long as the
protocol holds. `test/nss_test.py` looks up a user served in SSSD's
protocol, by name and by uid, through Ubuntu's `libnss_sss.so.2` (17).

glibc skips a module the tree lacks. That is right for `hosts`. It is
wrong for `passwd` on a host whose users come from LDAP, SSSD or
`systemd-homed`, where `getpwuid` then fails inside (13 item 17).
Given a log, `exclave check` warns of each module that the checking
host's `nsswitch.conf` names and the exclave lacks, and names the
package that ships the common ones (10.3). An exclave's maker who
checks on such a host learns of the gap before a user does.

musl loads no modules. For users and groups it reads `nscd`'s socket,
under `/var/run`, after the files. For host names it asks DNS alone.
On a musl tree, one with musl's loader and not glibc's, `exclave check`
says instead which of the host's modules nscd could stand in for.

## 9. Compilers specifically

- **Hermetic sysroot by default.** A gcc exclave carries its own glibc
  headers, startup objects and `libc.so`. Its outputs name
  `/lib64/ld-linux-x86-64.so.2`, the host's loader outside the exclave,
  and run on any host whose glibc is at least as new. Inside the
  exclave they run on the exclave's glibc regardless of the host
  (7.4.5), so `make check` works. Wider portability comes from giving
  a gcc exclave an older glibc or a musl sysroot as a data directory,
  or from linking `-static`.
- **Cross toolchains** are one exclave with one libc for the tools and a
  `data` sysroot for the target. Their outputs run inside only when the
  target libc is the exclave's. A musl development exclave, such as
  the Alpine exclave below, runs musl outputs.
- **An older glibc as a sysroot.** The rpm reader unpacks CentOS 7's
  `glibc`, `glibc-devel`, `glibc-headers`, `kernel-headers` and
  `libgcc` rpms. They are copied into the Ubuntu 24.04 gcc exclave at
  `/opt/sysroot-el7` and recorded as `data "/opt/sysroot-el7"`, so that
  nothing there is wrapped, checked or executed.

  The compile is
  `gcc --sysroot=/opt/sysroot-el7 -B/opt/sysroot-el7/usr/lib64/`. The
  sysroot gives the headers, and `-B` the start files and libc.
  Debian's gcc searches its own multiarch directory before the
  sysroot's, and without `-B` would link the exclave's libc. The
  sysroot's `libc.so` linker script names `/lib64/libc.so.6`, which
  `ld` prefixes with the sysroot because the script lies inside it.
  The output binds `GLIBC_2.2.5` alone. It runs inside the exclave on
  the exclave's loader, and natively on the reference machine.

  `test/sysroot.py` makes the exclave and the output with gcc. In the
  clang exclave it makes them with `clang-18` under the same two
  flags, since clang finds `crtbegin.o` in the exclave's own libgcc
  development files. The kernel matrix runs the output natively on
  each glibc row, CentOS 7 at glibc 2.17 included (12.1). Alpine's musl
  has no loader for a glibc program. A static link made the same way
  needs `glibc-static` in the sysroot.
- **A clang exclave**: Ubuntu 24.04's `clang-18` closure with
  `libc6-dev`, `libgcc-13-dev`, `libstdc++-13-dev` and `binutils`,
  wrapped with no error. A maker who wants `cc` adds
  `cc -> ../../bin/clang-18` and `c++ -> ../../bin/clang++-18` in the
  exclave's own `/usr/local/bin`, which is what puts a name on the
  exclave's `PATH` (6.2). The test inputs' clang exclave has none, and
  the test suite finds its compiler as `clang-18`. C and C++ compile
  and run inside. The sanitizer runtimes are in a package that set
  does not include. It is one of the four test exclaves (17).
- **An Alpine exclave**: `gcc musl-dev binutils make linux-headers`
  and the base from Alpine 3.21, fetched with `exclave-fetch apks`,
  then unpacked and wrapped. The static check reports no error, and
  the tree hash reproduces from the same files. Its gcc 14.2 compiles
  and runs C inside, dynamically linked on musl 1.2.5 and statically
  linked. The static output runs on a glibc host. The dynamic one does
  not, since such a host has no musl loader. A compile touches no host
  path, and it is one of the four test exclaves (17).
- **A Fedora exclave**: `gcc glibc-devel binutils make` and the base
  from Fedora 42, fetched with `exclave-fetch rpms` with
  `glibc-minimal-langpack` chosen for the langpack, then unpacked and
  wrapped. The static check reports no error, and the tree hash
  reproduces from the same files. Its gcc 15 compiles and runs C
  inside on glibc 2.41. A static link needs `glibc-static`, which the
  set does not include. A compile touches no host path, and it is one
  of the four test exclaves (17).
- **Targeting the host's own libraries** is not a manifest setting. A
  `host` record over the exclave's library directory takes the
  exclave's loader and libc with it. No dynamic program in the exclave
  then starts, which the static check reports (10.3). The host's
  headers over the exclave's libc would compile against one glibc and
  link against another. A program for an older host is built against
  an older glibc as a sysroot, as above.
- **Two CPU levels** matter. One is what the compiler binaries need,
  `cpu`, checked at launch (7.7). The other is what the compiler
  targets by default, `--with-arch` at configure time, overridable
  with `-march`, including generic levels like `x86-64-v2`.
- **Multi-process drivers** need nothing special. This is verified with
  gcc's `cc1`, `as`, `collect2` and `ld`, including under `perf`.
- **32-bit outputs cannot run inside a 64-bit exclave**, since
  foreign-ABI syscalls are killed (13 item 4). A multilib toolchain's
  `-m32` tests must run outside.
- **Compiler-identity caches** see every compiler in an exclave as the
  same small binary at the same mtime, so ccache's default
  `compiler_check = mtime` would share entries between two different
  exclaves. ccache needs `compiler_check = %compiler% -v`.

## 10. The `exclave` command

The `exclave` command makes an exclave of a directory, and checks,
prunes and relinks it. It is Go, in `tool/`. `scripts/build` builds it
with the pinned toolchain that `scripts/install-go` puts in `.go/`, as
one static file per architecture that carries its launcher (10.5).
From a checkout it runs as `build/exclave` or `scripts/exclave`. The
tests judge it only through its commands.

`unpack` (10.1), the step before the tool, is its subcommand
`exclave unpack`, in the package `unpack/`. The fetchers, the step
before that, are `exclave-fetch`, a program of their own built the
same way from `fetch/`, so that the command holds no network code.

The tests are Python, run by the pinned Python. The uv that
`scripts/install-uv` puts in `.uv/` installs the version that
`.python-version` names into the checkout. Every script runs
through it (`scripts/lib.sh`), so nothing the machine has installed
decides which Go or Python runs.

The tool's input is an unwrapped exclave, a directory holding `tree/`.
What made the tree is the step before the tool: `unpack` from package
files (10.1), a build's staging directory (10.2), `debootstrap`, a
container export or `tar`. No command of the tool opens a network
connection, and the command holds no code that could. The files the
commands are given are their inputs, whoever fetched them. Any record
of where the files came from is the fetcher's to keep, and
`exclave-fetch` is that fetcher, a program of its own.

Every command of the tool takes paths, and `format --check` is the only
flag. `exclave-fetch` takes the arguments a download needs, which its
`--help` lists:

```
exclave wrap EXCLAVE [LAUNCHER]     wrap an exclave (idempotent; a bare directory holding tree/ becomes an exclave)
exclave unwrap EXCLAVE              unwrap an exclave again
exclave caches EXCLAVE              Python bytecode, GSettings schemas, the MIME database and GIO's, gdk-pixbuf's, icon, desktop and font caches, graphviz's plugin configuration and TeX Live's indexes and formats, made by the tree's own generators inside the wrapped exclave (10.1)
exclave check EXCLAVE [LOG...]      wrappers, the tree against the hashes file, the static check, and with EXCLAVE_LOG files the dynamic check
exclave prune EXCLAVE LOG...        drop what no logged workload touched
exclave format [--check] FILE...    canonical form of a manifest or hashes file; --check only reports
exclave hash EXCLAVE|FILE           the tree hash of 6.4, or a file's hash as the hashes file writes it
exclave relink EXCLAVE [LAUNCHER]   replace the launcher, relink every wrapper and ship the placeholders the tree lacks
exclave version                     the build this command is from: the project's version and the commit
exclave help                        these lines
exclave unpack OUT PKG...           an unwrapped exclave from package files (10.1); exclave unpack ldconfig TREE writes ld.so.cache for a tree made by hand
exclave-fetch debs|apks|rpms ...    a package closure from a repository, verified and downloaded (10.1)
exclave-fetch version               the build it is from, as exclave version
```

`exclave` alone, or given a command it does not know, lists its
commands with their arguments. A command given the wrong arguments
prints its own line. Either is a usage error, status 2. Asked for by
`exclave help`, `--help` or `-h`, or by a command's `--help`, the same
lines are an answer, on standard output with status 0. `--version` is
`version`. `exclave-fetch` alone lists its three fetchers' lines. Each
fetcher's `--help` says what it requires, the suites and archive it
takes unasked, and every option with its default.

`wrap` and `relink` also write the exclave's `README` (6.1) where it
has none. Every command of the tool's own except `format` refuses a
directory without `tree/`, before reading or writing anything. Every
one except `wrap` refuses one without `.exclave/`.

### 10.1 From packages

```
exclave-fetch debs --out debs gcc-13 libc6-dev   # or apt, a mirror, a hand-made directory
exclave unpack gcc-13.exclave debs/*.deb
exclave wrap gcc-13.exclave
ln -s tree/usr/bin/gcc-13 gcc-13.exclave/gcc
```

Each part below opens with its name in bold. The parts come in this
order:

- **Unpack** and its five steps, of which the third, what stands in
  for the maintainer scripts, is the longest;
- a tree made **by hand**;
- **Wrap**, **Unwrap**, **Relink**, **Check** and **Hash**;
- what differs for **Alpine and rpm sets**;
- **the step before the tool**, the fetchers.

**Unpack** is the step before the tool, as fetching is the step before
it. It is the command's `unpack` subcommand,
`exclave unpack OUT PKG...` (`scripts/exclave unpack` from a
checkout), in the package `unpack/`. It shares with the tool's other
commands only the layout of 6.1 and the hashes file of 6.4. It writes
the hashes file through the one package of the format, `tool/format`,
which holds the grammar, a hash's text and the volatile directories.

`unpack` reads `.deb`, `.apk` and `.rpm` files, each through a reader
chosen by the file's suffix. The three readers share one interface,
and a set that mixes formats is refused. From `.deb` files, `unpack`
works in five steps:

1. **Read** every file's control archive: name, version, architecture,
   dependencies, maintainer scripts. Two files carrying one package
   name, or a set mixing architectures, are refused.

   Every `Depends` and `Pre-Depends` is checked within the set,
   honouring `Provides` and version constraints. Each one the set does
   not satisfy is reported by name:
   `tool needs absent-pkg, not in the set`. This is a report, not a
   refusal, because the set is its maker's choice. The static check
   (10.3) is the gate on correctness, and a missing data file shows up
   as a failed open in `EXCLAVE_LOG`. The Essential set, which every
   package assumes and none declares, is the fetcher's concern.
   `fetch debs` adds it unless given `--no-essential`.
2. **Extract** each `data.tar.*` into `tree/`, after creating the
   distribution's merged-`/usr` symlinks (`bin`, `sbin`, `lib`, `lib32`,
   `lib64`, `libx32` to their `usr/` counterparts). Directories and
   identical symlinks shipped by several packages are normal. A regular
   file shipped by two packages is an error unless one declares
   `Replaces` on the other. The merged-`/usr` spellings of a path count
   as one path.

   Diversions are answered by their kind:

   - A diversion a package makes for itself, with `--package` naming
     it and both paths literal, puts every other package's file at the
     path under the diverted name. That holds in any of the path's
     merged-`/usr` spellings, whichever package comes first. A hard
     link to the path links to that file under the diverted name. The
     package's own file stays at the path, which is where dpkg leaves
     them, and the log names each file moved. postgresql-common's
     diversion of libpq-dev's `/usr/bin/pg_config` to
     `pg_config.libpq-dev` is the case.
   - A diversion a package makes for itself of a path the rule cannot
     read, one built from shell variables, moves aside other packages'
     files at that path for the package's own. It is admitted with a
     note where no other package of the set ships a file the package
     ships, since then it has nothing to move. It is refused where one
     does. vim-runtime's, which diverts vim-tiny's copies of its help
     files, is the case: `vim` unpacks without `vim-tiny`.
   - Two packages that divert one path are refused.
   - Diversions with `--no-rename`, and the merged-`/usr` and `zutils`
     transitions that every Ubuntu 24.04 closure carries, leave a
     fresh tree unchanged and are ignored.
   - Any other renaming diversion is refused with a message. The tree
     would have to hold a file under a renamed name the rule cannot
     read, or hold the package's own file under it too (`--local`).

   Every path resolves with the tree as its root, as dpkg resolves it
   in the root it installs into. That covers a member's path, a hard
   link's target, and each path the next two steps read or write. An
   absolute symlink starts at the tree's root, and `..` stops there.
   A link that points out of the tree leads back into it, and nothing
   outside the tree is read, written or removed.

   `unpack/root` walks each path one directory descriptor at a time.
   It follows no component but by reading it, and follows at most 40
   links. A hard link to a file the tree does not hold is refused, and
   so are `..` in a member's name and a member under the reserved name
   `.real` (6.1).

   Payloads are read as they decompress, and never held whole. A set
   whose files' declared sizes would leave the output's filesystem
   with less than 256 MiB free is refused before a byte of it is
   written. The first read of every payload, for the sizes and for the
   links other packages' files land under, runs on up to eight
   goroutines, a package to each. Its results are then taken in the
   packages' order, so what it decides, and the first failure it
   names, are those of one package read after another. A package file
   that cannot be read is refused in one line, and a failed unpack
   leaves no output behind.

   An archive ends where its format says. Anything but NUL padding
   after a tar archive's last member, or after a cpio payload's
   trailer, is refused, since another reader could extract members
   hidden there. In a tar archive, the end is where a header the reader
   cannot read stops it, so anything but NUL padding from there on is
   refused. A cpio payload without its
   trailer, or with an entry running past its end, was cut short and
   is refused too.

   `unpack` reads `ar` and `cpio` itself. Go's standard library reads
   `tar`, gzip and bzip2, and the pure-Go decoders that `go.mod` pins
   read xz and zstd. Modes and modification times come from the
   archive. Setuid and setgid bits are dropped, since they mean nothing
   under `no_new_privs` (12), and every file is made readable by its
   owner. Special files are skipped with a note.
3. **Synthesise** the effects of maintainer scripts. The scripts are
   never run. The rules are a table in `unpack/rules.go`. Each rule is
   named, applied in order when the packages ask for it, and named in
   the log when it applied. The rules approximate dpkg's configure step
   for the case without privilege. A tree whose scripts must really
   run comes from `debootstrap`, a container export or a chroot, and
   `wrap` makes an exclave of it. The rules, in the table's order:

   - `alternatives` makes every `update-alternatives --install` line
     in a `postinst`, with its slaves. The highest priority wins unless
     a `--set` names one. This yields `awk`, `which`, `pager`, `cc` and
     the rest without a per-package list. A `for` loop over literal
     words is unrolled first, as ImageMagick installs `convert` and its
     other programs. A script whose loops would unroll past a megabyte
     or a thousand loops is refused, as nested loops multiply. Each
     link is written relative,
     `/usr/bin/awk -> ../../etc/alternatives/awk -> ../../usr/bin/mawk`,
     so that a name run from outside the exclave reaches the wrapper in
     the tree (13 item 37).
   - `java-jinfo` makes a Debian JDK's tool links from the
     `/usr/lib/jvm/.*.jinfo` file it ships for
     `update-java-alternatives`, since its `postinst` makes them in a
     loop. The highest priority wins, and the links are relative the
     same way.
   - `busybox-applets` makes Alpine's applet links from
     `/etc/busybox-paths.d`, relative as well.
   - `apk-database` writes apk's database of installed packages,
     `/lib/apk/db/installed`, as apk writes it. It holds a record of
     each package's `.PKGINFO`, keyed by its control section's
     checksum. Its licence by name and its origin are among the
     fields, and the files it owns are left out. `/etc/apk/world`
     lists every package. `apk info` inside then answers, and a
     scanner reads the packages.
   - `dpkg-database` writes dpkg's database of installed packages,
     `/var/lib/dpkg/status`. It holds each package's control file,
     with `Status: install ok installed` after its `Package` field, in
     the order of the packages' names. A control file that is not a
     single stanza, repeats a field (its name's case aside), or
     carries a `Status` of its own is refused, as dpkg refuses such a
     database. `dpkg-query` inside then answers, and so does a script
     that asks whether a package is configured before it acts (TeX's
     `update-language`). A scanner reads the packages.
   - `sbin-merge` makes Fedora's `/usr/sbin` a link to `bin`.
   - `dash-sh` makes `/usr/bin/sh` a link to `dash` where the set
     holds dash, as its `postinst` does.
   - `ca-certificates` writes `ca-certificates.crt`, concatenated as
     `update-ca-certificates` concatenates it from the certificates it
     enables. They are the ones `ca-certificates.conf` enables, in its
     order, or, where that file is absent, as on a first install, every
     `.crt` under `/usr/share/ca-certificates`, in the order of the
     paths' bytes. A first install's `postinst` writes the file from
     debconf's default of trusting them all. Those under
     `/usr/local/share/ca-certificates` follow. A newline is added to a
     file that lacks its last.
   - `java-cacerts` makes the Java keystore that ca-certificates-java's
     `postinst` makes, `/etc/ssl/certs/java/cacerts`. A Debian JDK's
     `lib/security/cacerts` links to it, and without it Java trusts no
     authority. It is a JKS keystore with the package's store
     password, `changeit`, of the same certificates as the bundle:
     - Each certificate is under the alias the package's own program
       gives it: `debian:` and the name of its link in
       `/etc/ssl/certs`, lowercased.
     - Each is dated at the epoch, so that the tree is the same on
       every run.
     - Each is the first certificate of its file: PEM or, with none,
       the file as DER, as Java reads one.
     - A file holding none, or whose name a keystore cannot hold, is
       passed over with a note, since one entry Java cannot read makes
       it refuse the whole keystore.
     - Of two files with one alias, the later wins, as
       `update-ca-certificates` leaves the link.

     No rule makes Alpine's `java-cacerts` keystore or Fedora's
     `/etc/pki/ca-trust/extracted/java/cacerts`. A JDK unpacked from
     those trusts no authority without a host's. The keystore holds
     the distribution's set, which answers where the host has none.
     `/etc/ssl/certs/java/cacerts` and `/etc/pki/java/cacerts` are
     identity files (8.1 rule 5), so a JDK inside reads the host's
     keystore where the host has one at the path the JDK reads.
   - `ca-trust` makes Fedora's bundle from the p11-kit trust source.
   - `ssl-paths` makes OpenSSL's compiled-in trust paths when a libssl
     is present, so that the host's bundle at the identity path (8.4)
     is consulted.
   - `base-passwd` makes `/etc/passwd` and `/etc/group` from its
     masters.
   - `shells` writes `/etc/shells` as debianutils' `update-shells`
     writes it, from its template and the `shells.d` files packages
     ship. Each shell is listed with its merged-`/usr` spelling too.
   - `ucf` installs each configuration file that a `postinst` installs
     with `ucf SOURCE DEST` from a template the package ships. R's
     `/etc/R/Renviron` and PHP's `php.ini` and module files are among
     them.
     - The script is read as far as literal words go. A loop over them
       is unrolled, and variables assigned them are substituted. Where
       the script fills a file from a template, by
       `cat TEMPLATE > FILE` or `cp TEMPLATE FILE`, and hands that file
       to `ucf`, the rule reads the template in its place. A trailing
       `|| true` or redirection to `/dev/null` is passed over.
     - A destination a package ships is left as it is. One whose
       source the rule cannot read is noted.
     - No condition is evaluated, so every branch is read. The first
       line naming a destination wins, and a second is noted.
     - A template the script edits after filling it, as R's
       papersize, is installed without the edit, with a note.
   - `php-modules` enables each module in
     `/etc/php/VERSION/mods-available` in every SAPI's `conf.d`, under
     its `; priority=` line, as `phpenmod` enables it for the
     packages' scripts. Without it PHP loads none of the modules it
     ships as shared objects.
   - `ldconfig` writes `ld.so.cache` as the exclave's own static
     `ldconfig` would write it, from the tree's files alone
     (`unpack/ldcache`, from glibc's `ldconfig` source):
     - It reads the directories `ld.so.conf` names, then the loader's
       trusted directories, read from the loader's own table (10.3).
     - In them it makes the soname links and removes the dangling
       `.so.` links, as `ldconfig` makes and removes them.
     - It writes the entries and the string table in `ldconfig`'s
       order, with the generator string its binary carries.
     - It runs before wrapping, so that the cache never indexes the
       launcher.
     - It writes no `aux-cache`, which records inodes and modification
       times.

     The suite holds the writer to the tree's own `ldconfig`, byte for
     byte, on copies altered to exercise each rule (17).

   A new effect is a new rule in the table, never an option.

   What no rule makes is noted at unpack time. `unpack` reads each
   package's trigger interests, dpkg's `triggers` file and apk's
   `triggers` field. They name the paths whose caches and indexes a
   maintainer script would have built. `unpack` names what the tree
   lacks of these:

   - Python bytecode (Python compiles each module on import where it
     cannot write);
   - GSettings schemas;
   - the MIME database;
   - font and icon caches;
   - the desktop database;
   - GIO and gdk-pixbuf module caches;
   - TeX's index and formats.

   It passes over an interest that a rule or the extraction makes, or
   that nothing needs, such as a manual-page index. The notes of the
   caches that `exclave caches` makes name that command. A `postinst`
   that calls `update-alternatives` in a form the rule cannot read,
   from shell variables other than a literal loop's, is noted too,
   since its alternatives are not made. Failed opens in an
   `EXCLAVE_LOG` then show what an exclave tried and could not find.

   A cache that only the tree's own binary can make is made after
   `wrap`, by `exclave caches EXCLAVE`. It runs the tree's own
   generators inside the exclave, under its launcher, and copies what
   they make into the tree. The maintainer script is still never run.
   It makes these, each where the tree holds its generator and
   something for it to index:

   - Python's bytecode, by each `python3.N` the tree holds, with
     `compileall` over its standard library and the distribution's
     package directory.
   - GSettings schemas, by `glib-compile-schemas` into
     `gschemas.compiled`.
   - The MIME database, by `update-mime-database`.
   - GIO's `giomodule.cache` in each module directory, by
     `gio-querymodules`. Without it GIO loads every module to ask what
     it implements.
   - gdk-pixbuf's `loaders.cache`, beside the loader directory that
     `gdk-pixbuf-query-loaders` names on its standard output. Without
     it gdk-pixbuf reads only the formats built into it.
   - `icon-theme.cache` for each theme under `/usr/share/icons` with an
     `index.theme`, by `gtk-update-icon-cache -q -t -f`. A theme whose
     index names no directory (`Directories=` empty or absent) gets
     none. The cursor theme `default` is one, and has no icons to
     index.
   - The desktop database, `mimeinfo.cache`, by
     `update-desktop-database`.
   - fontconfig's caches of the system's font directories, by
     `fc-cache -s -f`. They go into the first cache directory that the
     tree's `fonts.conf` names outside the home,
     `/var/cache/fontconfig`, so that `fc-list` inside finds them valid
     and writes none under the user's home.
   - graphviz's plugin configuration, `config6a` on Ubuntu 24.04 and
     `config6` on Alpine 3.21: the plugins and the formats each
     provides. Without it `dot` knows no output format. It is made by
     `dot -c` with `GVBINDIR` naming a mirror of the plugin directory
     (`/usr/lib/TRIPLET/graphviz` on Debian, `/usr/lib/graphviz` on
     Alpine), since `dot -c` writes into the directory it takes its
     plugins from. In place that directory is read-only, and `dot`
     finds it from `/proc/self/maps`, which names the tree's host path
     (13 item 10). The file names each plugin relative to its
     directory, so it is valid at the directory's virtual path.
   - TeX Live's configuration, `ls-R` indexes, font maps and formats.
     Without them `pdflatex` finds no format, and kpathsea, which
     searches the distribution's trees only through their `ls-R`,
     finds no file. They are made by the steps of tex-common's
     `postinst`, in its order, where the tree holds them and the
     directories they write: `update-texmf`, `update-updmap`,
     `update-fmtutil`, `update-language`, `mktexlsr` over
     `/var/lib/texmf` and the distribution's trees,
     `updmap-sys --nohash`, `mktexlsr /var/lib/texmf` and
     `fmtutil --sys --all`, then `mktexlsr /var/lib/texmf` once more.
     ConTeXt's `mtxrun --generate`, which the `postinst` runs when
     `context` is configured, is not run.

   Each generator runs by its virtual path from the exclave's shell,
   with a fixed environment. The shell itself is run by the name `sh`,
   since a multi-call shell such as Alpine's busybox chooses its applet
   by the name. A generator writes to a staging directory in
   `.exclave/`, which is the host's (8.1 rule 6):

   - `compileall` writes through `PYTHONPYCACHEPREFIX`, whose tree
     mirrors the sources' directories without the `__pycache__` level.
     The bytecode is given back under that level.
   - The schema compiler writes through `--targetdir`.
   - The MIME generator runs on a copy of `/usr/share/mime/packages`,
     beside which it writes.
   - GIO's, the icon, the desktop and graphviz's generators write
     beside what they read. Each runs on a mirror of its directory,
     made of links to its entries' virtual paths. The launcher's walk
     follows those links into the tree, so that nothing of the tree is
     copied.
   - `fc-cache` runs with a configuration that includes the tree's and
     names the staging directory after the tree's cache directories.
     Those are read-only inside, so the staging directory is the first
     writable one, where `fc-cache` writes. It is also the last one,
     whose cache answers `fc-cache`'s check of what it wrote, a check
     that a stale cache of the tree's would fail.
   - TeX Live's steps run in place, since they write at fixed paths,
     `/var/lib/texmf` and `/etc/texmf/web2c`, which the packages' links
     name (`texmf-dist/ls-R` is a link to
     `/var/lib/texmf/ls-R-TEXLIVEDIST`). For the run, each directory is
     moved aside into the staging directory, and its path in the tree
     is made a link to a copy of it there. Inside the exclave the path,
     and every link into it, then leads to the copy, which is the
     host's and writable.

   The directories are put back as the run ends: when it succeeds,
   when it fails, on `SIGINT`, `SIGTERM` or `SIGHUP`, which end the
   step running, and on an internal error. A run killed otherwise, by
   `SIGKILL` or a crash of the machine, leaves them aside, and `check`
   and `wrap` refuse the exclave meanwhile. The next run puts them back
   before anything else. It accepts only what a run leaves, the
   generator's own paths, and refuses anything else in its place by
   name. Two runs on one exclave never share the staging directory: a
   run holds `.exclave/` locked, and a second is refused.

   What the steps made, with the links `updmap-sys` makes among it,
   then joins the tree as the other caches do. A step that names a
   file by its real path sees the copy's host path. `fmtutil` names
   each format that way and adds it to no tree's `ls-R`, which is why
   `mktexlsr` runs last. A link that a step made to the copy's path is
   refused.

   The steps run with `SOURCE_DATE_EPOCH=0` and `FORCE_SOURCE_DATE=1`,
   so that the pdfTeX formats and their logs are the same on every run.
   LuaTeX's formats, the logs of the LaTeX ones and `updmap.log` are
   not, and a second run rewrites them. No file the steps make names
   the copy's host path (Ubuntu 24.04's `texlive-latex-base`,
   `texlive-latex-recommended` and `texlive-fonts-recommended`,
   measured November 2026).

   A font cache is named by its directory's virtual path, which is why
   `fc-cache` runs inside. The cache records the directory's
   modification time. GTK takes an icon cache older than its theme's
   directory for stale, so the directory is given the cache's time
   where its own is later, as `gtk-update-icon-cache` gives it. A copy
   that loses the times, such as `cp -r`, leaves the font caches stale.
   fontconfig then writes its own under the user's home, until
   `exclave caches` runs on the copy.

   `compileall` runs in one process, since its workers would need
   `concurrent.futures`, which a minimal Python lacks, and a forkserver
   socket, whose path under the staging directory can pass the 108
   bytes a socket's may have. Python's bytecode is checked
   against its source's hash rather than its time. A copy that loses
   the times, `cp -r` or a checkout, keeps it valid, and an edited
   source is compiled again. `PYTHONDONTWRITEBYTECODE` keeps the
   interpreter's own imports from first writing bytecode checked by
   time, which `compileall` would take as up to date. What a generator
   says is printed after its name, including a schema it passed over.

   The tree changes only once every generator has succeeded and every
   file it was to make is there, so a failure leaves the exclave as it
   was. Each file made replaces the tree's where they differ, through a
   new file renamed over it, since a tree's files may be hard links
   shared with a copy (6.1). The file goes at the path its directory
   resolves to in the tree, so that a link in the tree leads inside the
   tree. The tree hash is then recorded again.

   A second run changes nothing but what a generator makes differently
   on every run. A run after the tree changed remakes the caches,
   though a file a generator no longer makes, such as the bytecode of a
   source since removed, stays. A tree that differs from its recorded
   hash is refused, so that the recorded hash vouches for no edit that
   `exclave caches` has not seen. The generators run on the host's
   machine, so an exclave of another architecture is refused. Its
   caches are made on a machine of its own.

   On Ubuntu 24.04's `python3-minimal`, measured November 2026 with
   `test/bytecode.py`, ten standard modules import in 110 ms without
   the bytecode and 23 ms with it. `PYTHONPYCACHEPREFIX` on a host
   directory at run time, the alternative that needs no command, gives
   21 ms after its first run, but writes outside the exclave. GLib's
   own application lookup, `gio mime`, reads the desktop files rather
   than `mimeinfo.cache`, which is for the programs that still read it.

   Locales from `localedef`, which the notes name too, are made by hand
   the same way. Run the generator inside the exclave writing to a
   host directory, copy its output into the tree, and record the tree
   hash with `exclave unwrap` and `wrap` (13 item 48).
4. **Strip** the volatile directories (8.1). `wrap` adds their empty
   placeholders, those of the conventional host names and the eleven
   identity files (8.4) where the tree lacks them.
5. **Record** every input as a `pkg` record of `.exclave/hashes` (6.4).
   That is all `unpack` writes outside `tree/`. The launcher, the
   manifest and the `README` are `wrap`'s.

`unpack` and `wrap` run on any machine, for an exclave of either
architecture, since nothing of the tree runs. `unpack` writes the cache
the tree's `ldconfig` would write. `wrap EXCLAVE LAUNCHER` installs the
launcher given, and the static check reads the tree as that launcher's
machine. It takes the loader's directories from the loader file,
checks the objects of that machine and takes the others as foreign
(10.3).

An arm64 exclave is made on x86-64 in about three and a half seconds,
with the tree hash of one made inside the arm64 virtual machine
(measured November 2026). `scripts/inputs` makes the arm64 gcc exclave
on the reference machine, and the kernel matrix only runs it (17).

The result of `unpack` is an unwrapped exclave, which is a directory.
Anything may be done to it before it is wrapped, with the tools one uses
on directories: copy a built prefix in, add a manifest, delete
documentation, add shortcuts.

**By hand**, a tree needs no package reader. A `.deb`'s payload is a
tar archive (`data.tar.zst` on Ubuntu, `data.tar.xz` on Debian):

```
mkdir -p hello.exclave/tree
ar p hello.deb data.tar.xz | tar -xJ -C hello.exclave/tree
exclave wrap hello.exclave
```

That is enough for a package that needs nothing beyond itself. A
closure needs the rest of what `unpack` does:

- the merged-`/usr` links made before extraction
  (`ln -s usr/bin hello.exclave/tree/bin` and the rest);
- the links the maintainer scripts would make;
- the cache made by the tree's own `ldconfig -r`, whose absence the
  static check reports (10.3).

`rpm2cpio` and `cpio` extract an `.rpm`. An `.apk` is a gzipped tar
whose dot-files at the top are its control files. Such an exclave's
hashes file has no `pkg` records (6.4). The suite makes one this way
(17).

**Wrap** wraps an exclave, in an order that leaves a refused exclave
unwrapped:

1. Where no launcher is there, it installs the launcher given, or the
   one it carries. A launcher given where a different one is already
   installed is refused. `exclave relink` replaces it. `wrap` adds the
   placeholders and identity files the tree lacks (8.1, 8.4), and
   writes `exclave 1` as the manifest if there is none. It refuses a
   manifest that is not in canonical form, or that exceeds the
   launcher's tables (8.1).
2. It checks the tree as it stands. It refuses, wrapping nothing, on
   any of these:
   - a wrapper of another launcher, as in a copy whose launcher was
     replaced (`relink` is the cure);
   - a wrapper without an original;
   - an original without a wrapper;
   - an executable that its user could not execute, since its wrapper
     would run with the launcher's mode;
   - any error of the static check (10.3).
3. Only then does it wrap every executable file outside data
   directories (6.1), never over an existing original. It writes the
   launcher, manifest and tree hashes to the hashes file.

**Unwrap** moves every original back over its wrapper, which is how the
oracles get a plain tree (17). It refuses an original without a
wrapper, since that file is not the exclave's. It drops the launcher,
manifest and tree hashes from the hashes file, and keeps the inputs.

**Relink** replaces the launcher and relinks every wrapper to it. If
the exclave is wrapped, it updates the hashes file's launcher and tree
records. Wrappers are hard links to the launcher (6.1). Replacing
`.exclave/launcher` alone would leave the wrappers on the old inode,
and the redirect blind to them (7.4.4). An original without a wrapper
is left alone and reported.

**Check** reports every executable outside data directories that is
not wrapped, and every wrapper problem that `wrap` refuses on. It
reports a tree that differs from the tree hash recorded in the hashes
file. An exclave with a hashes file but no tree hash is reported as
unwrapped. One with wrappers but no hashes file is reported as a
`wrap` that never finished. Then `check` runs the static check and,
given logs, the dynamic check (10.3).

**Hash** prints the tree hash (6.4).

**Alpine and rpm sets** go through the same five steps. The apk reader
presents `.PKGINFO`, and the rpm reader its header, with the field
names of a `.deb`. The dependency report, extraction and the hashes
file are then the same code. The synthesis rules are Debian's, read
in each format's spelling.

Alpine keeps `/bin`, `/sbin` and `/lib` as directories of their own,
so no merged-`/usr` links are made. It adds one rule, busybox's applet
links (13 item 37). rpm adds a handful, among them cpio hard links,
`rpmvercmp` ordering, Fedora 42's merge of `sbin` into `bin` and
Fedora's p11-kit CA bundle. The package comments of `unpack/apk` and
`unpack/rpm` list each format's differences.

**The step before the tool** belongs to whoever makes the exclave, and
`exclave-fetch` is exclave's own. It holds three fetchers, one for each
format: `exclave-fetch debs`, `apks` and `rpms` (the package `fetch/`,
run from a checkout as `scripts/exclave-fetch`). It is a program of its
own, shipped beside the command in a release. It is the one program of
exclave that opens a network connection, and nothing the tool's
commands do depends on it.

Each fetcher resolves a closure from a repository's index, chooses
providers of virtual names by priority, verifies every download
against the index's checksum, and fills a directory. The fetchers know
about mirrors and snapshot services because those are locators. The
tool does not, because a hash is not a locator.

- `fetch debs` resolves `Depends` and `Pre-Depends` from an archive's
  `Packages` index, and adds the Essential set. It checks the suite's
  `InRelease` signature against the distribution's archive keyring,
  Ubuntu's or Debian's, which it carries, or against the keyrings it
  is given in their place (`--keyring`). It checks the index against
  the digests that the signed file lists.
- `fetch apks` takes the branch it is given (`--branch`). The option
  has no default, since a branch named here would age with the build.
  The fetcher resolves `D:` dependencies through the index's `p:`
  provides. It checks the `APKINDEX` signature against the public key
  its signature names. That is one of Alpine's keys for x86-64 or
  aarch64, which it carries, or one of the keys given in their place
  (`--key`, a file named as apk names it in `/etc/apk/keys`). It checks
  each package's checksums as apk does: the index's checksum against
  the control section, and `.PKGINFO`'s `datahash` against the data
  section.

  A package's sections are split once, for this check and for the
  checksum `unpack` records. There is at most one signature section,
  then the control section, whose tar names `.PKGINFO` among its first
  entries, then the data. A file of another shape is no apk to either.
- `fetch rpms` reads a yum or dnf repository's `repomd.xml` and
  `primary.xml`. It resolves `Requires` through `Provides` and the
  files the index lists. It checks `repomd.xml`'s signature where the
  repository serves one (`repomd.xml.asc`). CentOS serves one and
  Fedora does not, and the fetcher says which. It checks every rpm's
  own signatures against the keyrings given (`--keyring`, an
  `RPM-GPG-KEY` file) as rpm does. That is the header signature over
  the header, whose payload digest covers the payload, or a signature
  over header and payload together.

None follows a weak dependency:

- `fetch debs` resolves `Depends` and `Pre-Depends`. It never resolves
  `Recommends`, which apt installs by default, or `Suggests`.
- `fetch rpms` resolves `Requires`. It never resolves the weak
  `Recommends` and `Supplements` that dnf installs by default.
- `fetch apks` resolves `D:`. It never adds an `install_if` package,
  which apk adds when its conditions are installed.

A closure is therefore smaller than the package manager's. A program
that needs what it only recommends works in part. Ubuntu's `golang-go`
recommends `gcc`, without which Go builds with cgo off and refuses
`-race`. `libssl3t64` does not bring the `openssl` package's
`openssl.cnf`. The maker names such a package among those the fetch is
given.

Given a cache directory (`--cache DIR`), each fetcher keeps there
every file that a signed one names, by its digest, as `KIND/DIGEST`.
That holds whatever mirror, snapshot or URL served the file. The cache
holds the packages and the indexes, and an apk by the SHA-1 of its
control section.

Without a cache directory, a fetcher keeps nothing outside `--out`.
The run works in a directory of its own inside it. That directory is
removed when the run ends, with an `--out` the run made and left
empty, however the run ends but by `SIGKILL`. A signal stops the
downloads first, and ends the run once they have stopped. The next run
fetches everything again.

A download is streamed to a file of its own and hashed. It is renamed
into place only once it is the file named. It is checked again every
time it is used, and a damaged one is fetched again. Packages are
fetched four at a time, and the first failure is reported in the
order of their names. What changes at its URL, `InRelease`,
`APKINDEX` and `repomd.xml`, is fetched on every run, except from a
snapshot, which never changes. `fetch debs` reads the gzip `Packages`
index where the Release file lists one. It is the same index as the xz
one, larger to fetch and quicker to decompress.

The signatures are checked in the program (`fetch/verify.go`), with
nothing of the machine's. OpenPGP's packets, hashes and public-key
arithmetic are go-crypto's. The exception is the version 3 signatures
CentOS 7 made, which go-crypto does not read. Their hash is computed
in the program and checked with Go's RSA. Alpine's RSA is Go's. For a
file signed by several keys, as the archives' `InRelease` files are,
the rule is apt's: one good signature by a key of the keyring, and no
bad one.

The keys are the ones the program carries (`fetch/keys`):

- Ubuntu's and Debian's archive keyrings, the files their
  `ubuntu-keyring` and `debian-archive-keyring` packages ship;
- Alpine's keys for x86-64 and aarch64, from its `alpine-keys`
  package.

A fetch from a distribution's own archive then needs no key of the
machine it runs on. A `--keyring` or `--key` given takes their place
whole, for a repository that is not the distribution's. No rpm key is
carried, since one signs a single release of a single distribution
and the repository is the caller's to name. `fetch rpms` is always
given its keyring.

The fetchers never fetch a key. Every key in a keyring is taken as
valid, as `gpgv` takes it, with neither expiry nor revocation
consulted, so the keyring is the whole statement of trust. What
remains trusted is the keys' provenance, an unsigned `repomd.xml` for
which versions a repository offers, and SHA-1 in the signatures Alpine
makes (13 item 32).

### 10.2 Built software

Building software is the build system's job, not the tool's. A script
that wants an exclave of something it built runs the build inside a gcc
exclave, installs into a staging directory, and makes an exclave of the
result:

```
gcc-13.exclave/tree/usr/bin/sh -c './configure --prefix=/usr/local && make && make install DESTDIR=$PWD/stage'
exclave unpack tool.exclave runtime/*.deb          # libc6 and whatever else the result links against
cp -a stage/usr/local tool.exclave/tree/usr/
exclave wrap tool.exclave                          # the static check says whether it all links inside
```

There is no recipe format, no builder exclave and no closure copying.
Recipes and their parameters are the beginning of a distribution, which
exclave is not (3). The runtime the result needs is packages the script
already has. The static check verifies that every library resolves
inside the exclave.

The build chooses its own optimisation flags, and whoever makes the
exclave declares the manifest's `cpu` record (6.2). This is how to get
any CPU level, or `-march=native`, from a baseline distribution. It is
also how exclaves bootstrap exclaves: gcc 14 built inside the gcc 13
exclave and wrapped with gcc 13's runtime packages is a gcc 14 exclave.
The hashes file of such an exclave records the runtime packages and the
tree. It cannot re-derive the prefix, and does not claim to.

### 10.3 Checks

**Static.** The static check runs on every ELF file under `tree/`
outside data directories, reading originals in place of wrappers.

- The manifest's `cpu`, if it has one, names a level the exclave's
  launcher knows (7.7). Any other name would stop every program at its
  start, whether a misspelt level or another machine's.
- Every `PT_INTERP` resolves through the tree's symlinks, outside every
  data directory, to a path the exclave owns by 8.1 with its `host`
  records applied. All of them resolve to one file. This is the
  one-loader rule of 7.3, read from the files rather than declared.
- Every `DT_NEEDED` resolves under `tree/` by that loader's algorithm.
  The search goes through `DT_RPATH`, `DT_RUNPATH` with `$ORIGIN` and
  the other substitutions, the exclave's `ld.so.cache`, then the
  loader's own default directories. The check reads the defaults from
  the loader file in the tree:
  - glibc's build writes its trusted directories into the loader as a
    table. It is the table `ld.so --list-diagnostics` prints as
    `path.system_dirs`, and the suite checks the check's reading
    against that output (17).
  - musl's defaults are its fixed list.
  - A loader without the table gets Debian's and Fedora's defaults,
    with a warning.

  On x86-64 the `glibc-hwcaps` subdirectories are searched first. The
  loader satisfies its own soname without a search, as `ld.so` does.
  Executables are checked first, so that the check sees `RPATH`
  inheritance down a chain. A library that nothing reaches is a
  `dlopen` candidate, checked on its own.
- A `DT_NEEDED` that no search finds draws a warning naming where, when
  the tree has a library of that soname elsewhere. No host library can
  stand in for it, and it loads once a program has opened it by its
  path. The JVM, for one, opens `lib/server/libjvm.so` before the
  libraries that need `libjvm.so`.
- A `DT_NEEDED` the tree lacks altogether is an error, a package
  missing from the set. For a `dlopen` candidate it is a warning
  instead. A library nothing reaches is loaded only by a `dlopen`, as
  a plugin, an NSS or PAM module or a Python extension is. Ubuntu ships
  plugins whose package does not require what they need, such as
  iproute2's `tc` modules (`libatm1t64`) and libcaca's GL driver. The
  closures of `nginx` and `ffmpeg` hold one. Such a library fails to
  load on a host without that package, as it does inside. A missing
  package that such a library needs is thus a warning rather than a
  refusal, and its failed open shows in `EXCLAVE_LOG`.
- A search directory the exclave does not own, on an `RPATH` or among
  the defaults, is an error, since the host's library would load from
  it. A tree that does not own `/etc` is an error, since the loader
  would read the host's `ld.so.cache` and `ld.so.preload`. A library or
  loader that resolves into a data directory is an error.
- No `ld.so.cache` entry may name a file that is not a shared library,
  such as the launcher behind a wrapper.
- The libc that each resolved library depends on, transitively, is the
  loader's.
- A glibc older than 2.35 without `/usr/lib/locale/C.utf8` draws a
  warning. The locale inside an exclave is `C.UTF-8` (6.2), which older
  glibc does not build in, so programs would run in the plain C locale.
- A file the tree ships in a trust directory draws a warning naming the
  `own` record that keeps it, unless it is one of the identity files
  there. The trust directories are `/etc/ssl/certs` and
  `/etc/pki/tls/certs`, as the tree resolves them. The host's directory
  hides such a file wherever the host has one (8.1 rule 5). The links a
  trust tool made there draw no warning, since the host's links replace
  them. SSSD's directory draws none, since a tree that ships SSSD ships
  its empty state there.
- A dangling symlink is a warning, the first few by name and the rest
  as a count. Packages ship them by the dozen for files of packages a
  tree leaves out.
- A missing `ld.so.cache` on a glibc tree is a warning.
- A file with an ELF magic that is not a well-formed ELF file is an
  error, by name.
- A file the checking user cannot read is an error, with the advice to
  `chmod u+r` it. No copy of the exclave could carry it, and the tree
  hash needs it. Being an error keeps `wrap` from wrapping a tree it
  cannot then hash.

The check reports anything that would resolve on the host or mix
libcs, and the exclave is then not wrapped. The check also
lists static executables, which have no interpreter to verify. It warns
about objects that are not this exclave's to run: 32-bit or big-endian
ELF files, and files of another machine. Fedora's gcc, for one, ships
32-bit start files beside the 64-bit ones.

The check skips a program's separate debug file, in the
`/usr/lib/debug` of a `-dbg` package. Such a file keeps the headers but
not the bytes they map, so its `PT_INTERP` is empty in the file. The
kernel refuses to execute it (`ENOEXEC`, as for any interpreter path
under two bytes), and nothing loads it. A library's debug file has no
`PT_INTERP` and an empty dynamic section, and passes as a library with
nothing to resolve.

**Dynamic.** `exclave check EXCLAVE LOG...` reads `EXCLAVE_LOG` files
that a workload wrote and verifies that every library it opened
resolved inside the exclave.

- A library under a working directory the launcher gave to the host is
  noted as the workload's own output, not an error. A build that runs
  what it built is the ordinary case (10.2). The launcher gives the
  working directory to the host by 8.1 rule 4 and logs it as a `cwd
  given to the host` line. It never gives `/`. A working directory
  under a volatile prefix is the host's by rule 3, with nothing to
  give. The check treats it the same way when the plain `cwd` line
  names it (`/tmp/build`, say). Otherwise the plain `cwd` line is a
  diagnostic and gives nothing. This test comes before the ownership
  test, as giving the working directory to the host comes before
  ownership at run time.
- Any other library opened at a path the host owns is an error.
- The check warns about NSS modules that the checking host's
  `nsswitch.conf` names and the exclave lacks.

The static graph cannot see `dlopen` with computed names, such as gcc's
LTO plugin, `libcc1`, and NSS and gconv modules. The dynamic check
covers what a workload actually loaded. Choosing and running the
workload is the exclave maker's job.

### 10.4 Trace pruning

`exclave prune EXCLAVE LOG...` reduces an exclave to what logged
workloads used. It reads `EXCLAVE_LOG` files and keeps:

- every path a logged syscall touched successfully, except paths the
  host owns;
- the entries of any directory a program opened, because a `getdents`
  means any of them may be used later. Only the directory's own files
  and symlinks are kept. Its subdirectories' contents are kept only if
  those were opened too, since a listing shows names and nothing below
  them. Keeping whole subtrees would keep all of `/usr/share` for one
  `ls`;
- the symlink chains that reach kept files, and every symlink that
  reaches a directory;
- the loader and every library a kept ELF file needs, by the loader's
  own search (10.3);
- the identity files, and what the tree ships in the identity
  directories with what its links there lead to in the tree. These
  answer on a host that lacks them, however the checking host traced
  them (8.4);
- `ld.so.cache`;
- the packages' licence texts.

The licence texts are these files:

- Debian's `usr/share/doc/PKG/copyright`, and the
  `usr/share/common-licenses` those cite;
- `usr/share/licenses/`, where RPM's `%license` files put theirs, as do
  the few of Alpine's `-doc` packages that hold one;
- apk's database, `/lib/apk/db/installed`, where an Alpine tree records
  its packages' licences by name (10.1).

The first two are kept under every `usr/share/` of the tree, including
one inside a data directory. An exclave that is passed on carries its
packages' terms. A workload never reads them, so a trace alone would
drop them.

`prune` removes every other file and symlink. With them it removes a
shortcut (6.1) to a removed file, and names it, so that the pruned
exclave passes `check`. It never removes a directory, so ownership
(8.1) and what `ls` shows (8.3) do not change.

`prune` refuses a log that names no program in the exclave, since
obeying it would empty the exclave. Such a log is empty, belongs to
another exclave, or comes from a workload that died before its first
`exec`.

The log names canonical paths. That is why symlinks are kept by what
they reach rather than by what the log says: the `cc` that a program
ran appears in the log as the gcc it resolved to.

Afterwards `prune` rewrites the hashes file's tree hash and runs the
static check. On the gcc 13 exclave that `scripts/inputs` makes, a
hello-world compile keeps a few hundred of its files and symlinks,
originals and licence texts included. The pruned exclave compiles the
same program and passes the static check.

Failed opens in a later `EXCLAVE_LOG` show what pruning removed, by
name, including a missing intermediate directory. The cycle is: prune,
run the whole workload, add back from an unpruned copy.

### 10.5 The command as one file

The command is one statically linked executable for each
architecture: `build/exclave` for the machine's own, and
`build/exclave-aarch64` from the cross compiler. It needs nothing
beside it to run: no interpreter, no library, no file of the checkout,
and no network code. Beside it, `build/exclave-fetch` and
`build/exclave-fetch-aarch64` are the fetchers (10.1), built the same
way.

The command carries its architecture's launcher (`tool/blob_*.go`,
which embeds the copy `scripts/build` puts beside them) and the text
of every exclave's `README` (`tool/README.txt`, embedded by
`tool/main.go`) as data. `wrap` and `relink` install the
launcher it carries unless given another. The launcher's machine is
the exclave's. The checks read the tree as that machine's loader
would, so an exclave of either architecture is wrapped on either
(10.1).

The command is Go, built by the pinned toolchain with cgo off, its
paths trimmed and no version-control stamp (`scripts/lib.sh`). The
launcher is freestanding C instead, because it runs inside other
programs' processes (7.1), and the command never does.

The command's parsers answer a hostile file with a refusal and never a
crash. They are the ELF reader, the `ld.so.cache` reader, the log
reader and the grammar. The gate's unit step runs `check` on hand-made
trees whose ELF files, `ld.so.cache` and logs lie about themselves
(`test/readers_test.py`), and tests the grammar's properties
(`test/grammar_test.py`). The packages' own tests and fuzz targets
(`tool/*_test.go`, `tool/format/format_test.go`) hold each reader to
its answers (17).

The command's BLAKE3 is `lukechampine.com/blake3`'s. It hashes each
write of a large file on several goroutines, 16 KB apiece, so one file
is hashed on many cores. Go runs on eight threads at most, these
goroutines included, since the machine may be in use beside the
command.

The tree hash (6.4) lists the tree's directories on up to eight
goroutines, and takes the entries from that listing in the walk's
order. It then hashes the files' contents on as many goroutines, the
largest first, so that no large file starts last. Each goroutine
writes only its own entry, so the hash is the walk's whatever they do.
A file or directory the hash cannot read is named as the walk meets
it.

`check`, and `wrap` before it wraps, read the tree several times over
without changing it. They list it once and run every pass on that
listing, which answers as the disk would. The tree hash notes which
files begin with the ELF magic, so the static check opens only those.
A directory with no `.real/` needs no look for an original.

`unpack` (10.1) is a subcommand of the command, the package `unpack/`.
The command and `exclave-fetch` carry every step from the repository
to a wrapped exclave, and only `exclave-fetch` opens a connection.

**The launcher built inside an exclave.**
`scripts/reproduce EXCLAVE DIR` builds the launcher inside a gcc
exclave, from a copy of the sources under `DIR`. Only the exclave's
compiler, binutils and shell are on `PATH`. Nothing of the machine
takes part, so the file is the same bytes wherever the exclave runs.
The script then builds the command here, with the pinned Go, from
that launcher. The toolchain gives the same bytes from the same
sources anywhere, so the two files follow from the sources and that
exclave alone.

The launcher's build is free of its checkout's path and of time. The
one input the machine would supply is its gcc, and the exclave
supplies that instead. The CentOS 7 row of the kernel matrix builds
the launcher again inside its copy of the gate's gcc exclave, with no
Go in the VM, and compares it with the reference machine's (12.1).

The bytes are the same for whoever holds that exclave and for no one
else. The exclave is made from the archive as it stood, and the
archive moves on. A release neither ships the exclave nor records the
package files it held, so a release's launcher is built again only
from the exclave it was built in.

**A release.** `scripts/release DIR TOOLCHAIN [EXCLAVE...]` builds
the launcher inside `TOOLCHAIN`, a gcc exclave, and the command from
it, by `scripts/reproduce`. It puts two kinds of archive under `DIR`:

- `exclave-ARCH.tar.gz`, where `ARCH` is the machine's as `uname -m`
  names it. It is made on x86-64 while aarch64 is experimental (13
  item 66). The name carries no version, so that every release's names
  are the same. It is an archive of the directory `exclave-ARCH`, which
  holds:
  - the command and `exclave-fetch`, executable as they unpack, since
    an archive keeps the mode a download loses;
  - `VERSION`, the line `exclave version` prints, so that the version
    is the archive's own;
  - `LICENSE`, exclave's own;
  - `NOTICES`, the licence texts of Go, whose library and runtime the
    commands link, and of the Go modules they link. The build writes
    it from the pinned toolchain and module cache, since their BSD
    licences ask a binary distribution to carry them.

  The archive is gzip's, which every host's `tar` unpacks. It is the
  same bytes from the same files: names sorted, without owners and at
  the commit's time.
- each exclave named, as `NAME.exclave.tar.zst`. It is zstd's level
  19, the same bytes on any number of threads. On the Alpine exclave it
  is 6% larger than xz's and unpacks in a tenth of its time, 0.19 s
  against 1.98 s (November 2026). The archive keeps the hard links, and
  is sorted and without owners. It is made only after the exclave
  passes `check`, and only if the exclave is wrapped with that
  launcher.

With no exclave named, the release is the commands' archive. That is
all a person needs to make an exclave of their own (10.1).

A release is of a commit and of nothing else. `DIR` must be empty or
absent, since every file in it is released. A tree with changes its
commit does not hold is refused, since the build would name itself
`-dirty` (6.7). The release test and the matrix run the recipe on the
tree as it stands, and say so with `EXCLAVE_RELEASE_UNCOMMITTED=1`.

A consumer needs nothing of the checkout. The archives are unpacked,
and gzip's and zstd's own checks hold them whole. The release's own
`exclave check` compares the tree with the hashes file and runs the
static check.

A release carries no signature and no sums file of its own. An
archive's check tells a damaged file. Whether a file is the releaser's
is the channel's to say: a release page served over HTTPS that gives
each file's SHA-256.

`docs/RELEASE.md` gives the commands. `test/release_test.py`, a step of
`scripts/extra`, runs them on a release of the gcc exclave and on one
of the commands alone (17). It checks that a changed archive fails to
unpack, and that `NOTICES` names Go and every module `go.mod` requires.

Two scripts in turn make a release of the commands alone
(`docs/RELEASE.md`):

- `scripts/release-prepare N`, on the reference machine, commits
  `VERSION` set to `N`, runs every step of the gate, and makes and
  checks the files;
- `scripts/release-publish N` pushes, waits for the workflow with the
  kernel matrix to pass on that commit, then tags and publishes it,
  with no text of its own beside the files.


## 11. Layers

exclave has no layers. An exclave is one tree, and nothing is unioned
beneath it at run time.

A record that unioned another exclave's tree beneath this one at `/`,
or attached it at a prefix, would need:

- a second root in the translator (7.4);
- a rule that the two libcs be equal;
- relative paths that name another exclave's location;
- an answer to whether `getdents64` merges the two listings, which no
  choice gets right for every program.

Composition happens at build time instead, which the unwrapped exclave
of 10.1 makes easy. A maker unpacks two package sets as one, copies one
tree into another, or copies a sysroot into a data directory (9). The
cost is disk space.

## 12. Portability envelope

| Dimension | Requirement or behaviour |
|---|---|
| Kernel | A seccomp filter with `SECCOMP_RET_TRAP` (Linux 3.5), and `/proc` mounted. The list below the table gives what else the launcher uses, and what an older kernel's lack of it costs. Measured from 3.10 to 7.3 (12.1) |
| Ubuntu 23.10+ desktops, Docker and CI default profiles, RHEL 7, HPC, hardened kernels | Designed to work: no privilege, user namespace or mount is needed. Docker's default seccomp profile was checked syscall by syscall. A workload runs under it twice (17): as assembled for the running kernel, and as Docker installs it before Linux 4.8, where `process_vm_readv` is refused |
| Read-only media, NFS, FUSE homes | Work: nothing is written |
| `noexec` media, including a `noexec` `/tmp` in CI | Not supported: neither `execve` nor `mmap(PROT_EXEC)` of a file is allowed there |
| A policy against memory made executable: systemd's `MemoryDenyWriteExecute=`, SELinux's `deny_execmem` | Works: the syscall page is a page of the launcher's own file, never writable (7.4.2). Under the first, `prctl(PR_SET_MDWE)`, programs start as they do natively (`mem_policy`, 17). Under the second, on Fedora 42 with SELinux enforcing, a wrapper, a compile and its output ran, and that test passed (November 2026) |
| Snap-confined terminals, gVisor-based CI, WSL1 | Untested. snapd and gVisor install their own filters. WSL1 has no seccomp |
| `no_new_privs` | The filter requires it. It also disables file capabilities and AppArmor transitions on exec, so `sudo`, `su`, `pkexec`, `ping` and setcap binaries fail inside an exclave, including when run from build scripts |
| Media without symlinks or hard links (FAT) | `cp -rL` copies the launcher once per wrapper and replaces symlinks with copies. The copy works, since whether a file is a wrapper is read from the file (7.4.4) |
| Architectures | x86-64, and aarch64 as experimental (13 item 66), from one source as two launchers (7.1). An exclave runs programs of its launcher's machine only. aarch64 is tested natively on GitHub's aarch64 runner and in the emulated matrix rows (12.1), on kernels with 4 KB and with 64 KB pages (Ubuntu's 64k kernel). Kernels with 16 KB pages (Asahi's) are untested (13 item 43). Another 64-bit little-endian machine would need the list given below the table |
| Overhead | Within noise on a compute-bound compile; a tenth to two fifths more on small compiles; about twice native per `posix_spawn`; 6 to 11 times native on a tight `stat` loop (16) |

On the kernel:

- The launcher installs the filter with `seccomp(2)` or
  `prctl(PR_SET_SECCOMP)`.
- `SECCOMP_RET_KILL_PROCESS` (Linux 4.14) degrades to killing the
  thread on older kernels.
- `process_vm_readv` gives speed. Where it is refused, a pipe keeps
  `EFAULT` fidelity (7.5.6).
- `PR_SET_MM_MAP` (3.18, `CONFIG_CHECKPOINT_RESTORE`) and `getrandom`
  (3.17) put a program's image and break where the kernel's exec puts
  them. Without them, the image and break lie where `mmap` and the
  launcher's exec left them (7.3, 13 item 59).

Another 64-bit little-endian machine would need the same list as
aarch64: the syscall table, `_start`, the signal frame offsets, a
restorer, the relocation type and the CPU check.

What remains host-dependent is the same set that static linking leaves:
the kernel ABI, the CPU level (7.7), and the host's identity files
and directories (8.4).

### 12.1 The kernel matrix

`test/matrix.py` runs one gcc exclave, built on the reference machine,
in a virtual machine of each distribution's own cloud image. It runs
the suite's named regressions a kernel can change, and every oracle
the VM's kernel can run. Section 17 describes the procedure.

Each row stands for a host of its own, and no two stand for the same.
A row stands for an old kernel, a kernel either side of a version the
tests tell answers by, a distribution's backports, a musl host,
enforcing SELinux or the newest kernel.

The CentOS 7 row also builds the launcher inside its copy of the
exclave (`scripts/reproduce`, 10.5). It compares the bytes with the
reference machine's build, and its notes say "reproduced" when they
are the same. The bytes are the exclave's toolchain's, so one host
shows it.

The oracles' results are from the reference machine in October 2026,
and the 64 KB-page row's from November 2026. GitHub's hosted runner,
where the suite passes on every x86-64 row too, fetches Fedora's
newest image, release 44 with kernel 6.19:

| Distribution | Kernel | Oracles | Notes |
|---|---|---|---|
| CentOS 7 | 3.10 | none: no user namespaces | `seccomp(2)` absent, so the `prctl` form is used; `renameat`, not `renameat2` |
| Ubuntu 18.04 | 4.15 | namespace, probe and Docker profile pass; no `openat2` | bwrap 0.2 |
| Rocky Linux 8 | 4.18 | all pass | |
| Ubuntu 20.04 | 5.4 | namespace, probe and Docker profile pass; no `openat2` | |
| Alpine 3.20 | 6.6 | all pass | musl host, busybox userland; the exclave's outputs run inside it only (9) |
| Fedora 42 | 6.14 | all pass | SELinux enforcing. A btrfs root, where the one-step host check is off (7.4.4) and the walk goes from the root |
| Ubuntu 26.10 | 7.3 | all pass | glibc 2.44 |
| Ubuntu 24.04 arm64 | 6.8 | all pass | aarch64. Natively on GitHub's aarch64 runner, where the gate runs on a kernel with 4 KB pages (17). Under TCG on the reference machine, with `-cpu max`, 4 vCPUs and a translation cache of 256 MB, at about a tenth of native speed. The exclave is made on the reference machine and only run here (10.1) |
| Ubuntu 24.04 arm64, 64 KB pages | 6.8 (`generic-64k`) | all pass | aarch64 under TCG. The VM installs the 64 KB kernel and reboots into it. The row runs when asked (17) |
| reference machine | 7.0 | all pass | Ubuntu 24.04, AppArmor |

Every row passes the suite's groups a kernel can change, which are all
but the command's own (`test/run.py --kernel`, 17). Every oracle that
the row's kernel can run passes. The x86-64 rows pass the same way on
GitHub's hosted x86-64 runner (17). Three checks outside the suite run
natively on each row:

- **The release's recipe.** The reference machine makes a release of
  the commands by `scripts/release` (10.5). The VM takes it as
  `docs/RELEASE.md` gives it, with the host's own `tar`. It unpacks the
  commands' archive, finds the commands runnable as they unpack, runs
  the release's own `exclave version`, and runs its `exclave check` of
  the row's exclave. A program of that exclave then runs. The
  unpacking, the version, the check and the program pass on every row.

- **`noexec`.** A program built by the exclave's gcc, placed on a
  `noexec` tmpfs, is refused with status 126, permission denied. The
  VM's own shell, the launcher's positional entry and an exclave's
  shell all refuse it. The launcher asks the kernel for `X_OK` before
  it loads anything (7.2, 7.4.5).
- **A sysroot build.** The output of `test/sysroot.py`, a hello program
  linked inside the Ubuntu 24.04 gcc exclave against the CentOS 7
  sysroot (9), runs natively. Measured October 2026, it prints its line
  with status 0 on every glibc VM, from CentOS 7's glibc 2.17 to
  Ubuntu 26.10's 2.44. On Alpine's musl it has no loader, which the step
  records as the musl host's answer rather than a failure.

Hosts differ in ways the matrix exposes, and the rules account for
each:

- A host's libc may be unable to load the exclave's outputs, so only
  the run inside is meaningful there (9).
- A setgid home directory makes every extracted directory inherit the
  bit. `install -d` on an existing directory then asks for a `chmod`
  that the read-only rule refuses, exactly as a read-only mount would
  (8.2).
- `openat2` may answer `EAGAIN` for a `..` under `RESOLVE_IN_ROOT`,
  which openat2(2) defines as "retry". The resolution oracle retries.
- Ubuntu 24.04's image denies unprivileged user namespaces through
  AppArmor, as the reference machine's plain terminal does. The matrix
  lifts that restriction in its own VM before the oracles.

## 13. Limitations and risks

Each item states a limitation, what happens, why, and the workaround
where there is one. The source and tests cite the items by number, so
the numbers stay fixed and the items stand in the order they were
found. By what they concern:

| Concern | Items |
|---|---|
| Starting and exec, and what a debugger or the host sees of a program | 1, 10, 12, 16, 25, 28, 39, 46, 54, 62 |
| Syscalls, the filter and the syscall page | 2, 4, 5, 15, 21, 22, 24, 31, 41, 45 |
| Signals, stacks and threads | 20, 23, 26, 27, 30, 44, 49, 51, 52, 58 |
| Paths, listings and the working directory | 6, 7, 11, 13, 14, 19, 29, 37, 40, 53, 57, 63, 64 |
| Identity: users, trust, locale and time | 17, 18, 35, 55 |
| Memory and limits | 33, 50, 59, 60, 61 |
| Privilege and scope | 3, 8, 9 |
| The tool, packages, caches and the log | 32, 34, 36, 38, 47, 48, 56 |
| Kernels and filesystems, untested or raced | 42, 43 |

1. **gdb sees an exclave's libraries only through the launcher's
   script.** External debugging works once the exclave is in gdb's
   auto-load safe-path (7.6, 13.1). gdb's own `info sharedlibrary`
   stays empty, and gdb sees a `dlopen` between two traps at the next
   `r_brk` call.

   A program built inside an exclave is debugged with a gdb in the
   exclave, since the host's gdb runs in the host's world without the
   exclave's libraries. From inside, breakpoints hit whether gdb is
   given the program, `gdb PROGRAM`, or runs it through the positional
   entry by its host path, as 13.1 gives for the host:
   `gdb --args <exclave>/.exclave/launcher PROGRAM`. gdb reads the
   launcher at an exec past its start. For a program gdb was given,
   that exec is the launcher's second (7.6). The carried script then
   loads, and passes the translated calls' `SIGSYS`. gdb prints that
   exec as the process "executing new program", the launcher. The
   second exec needs gdb's own start, a `vfork` child's
   `PTRACE_TRACEME`.

   With `set exec-wrapper`, gdb counts one exec more, the wrapper's,
   which the second exec then ends. The script loads only after the
   wrapper's first `SIGSYS`. `handle SIGSYS nostop noprint pass`, on
   the command line or in `.gdbinit`, passes that stop. It also passes
   every stop of a run without the script, when the exclave is outside
   the auto-load safe-path. Item 54 covers strace and others that start
   a program by `fork`.

   From the host, a breakpoint in a musl program hits, and one in the
   exclave's libc does not.

2. **Translated syscalls cost more than native ones.** Every trapped
   syscall pays for a signal, the handler and its fixed syscalls. An
   untrapped one pays only for the filter. A compile makes several
   times the host's syscalls, so path-heavy work is slower than
   native, while compute-bound work is within noise of it. The
   speculation mitigation is not forced on the program (7.4.2).
   Section 16 has the figures and the analysis.

3. **Setuid programs cannot elevate.** A seccomp filter requires
   `no_new_privs`, under which the kernel ignores the setuid and
   setgid bits and file capabilities.

4. **Foreign-ABI programs are killed, not run.** A program for another
   architecture or ABI than the launcher's dies by the filter.

5. **`io_uring` and `clone3` are refused, and a program's own seccomp
   filter is honoured only in part.** `io_uring_setup` and `clone3`
   answer `ENOSYS` (libcs fall back to `clone`), since either would let
   a program act past the translator.

   The launcher's handler installs a program's own filter whose actions
   are among `ALLOW`, `LOG`, `ERRNO`, `KILL_PROCESS` and `KILL_THREAD`.
   That filter judges every call as the kernel would, the translated ones
   through the judge slot (7.4.2). Such filters include the sandboxes
   of `sshd`'s privilege separation, `qemu -sandbox on`, and
   libseccomp-built `ERRNO` and `KILL` filters generally. Measured on
   the reference machine with Ubuntu 24.04's packages:
   - `sshd` (OpenSSH 9.6), run as the user on a high port, attaches its
     pre-authentication sandbox. It logs a client of the tree's `ssh`
     in by key, as under `bwrap` on the unwrapped tree.
   - `qemu-system-x86_64` 8.2 with `-sandbox on` and every deny option
     installs its filter, which `/proc/<pid>/status` counts beside the
     launcher's. It runs, and quits over QMP.

   The differences:
   - **A program's own sandbox inside an exclave confines the program's
     own calls, not an attacker who has gained code execution in it.**
     The syscall page at a fixed address holds `syscall; ret`, and the
     program's filter lets every call from it through. Code that jumps
     there escapes the filter as it escapes the translation. An exclave
     is not a security boundary (3). Anyone who runs a sandboxed daemon
     in one gives up the containment that sandbox exists for.
   - The launcher's handler refuses these with `ENOSYS` at install,
     visibly:
     - strict mode;
     - the `TRAP` action, whose `SIGSYS` is the launcher's (item 23);
     - `TRACE` and `USER_NOTIF`, which need a supervisor, and the
       `NEW_LISTENER` and `WAIT_KILLABLE_RECV` flags;
     - a return of A;
     - an `ERRNO` of 4094, the judge's own answer;
     - `LOG` on a kernel before 4.14, which kills on it;
     - a read of the instruction pointer, which a judged call would see
       as the judge slot's;
     - a body longer than the room the filter built around it leaves,
       4 072 instructions less two per distinct action other than
       `ALLOW`.

     As a result, Chromium's and tor's sandboxes, container runtimes
     and bubblewrap still fail at install, or before it.
   - `LOG` writes no audit line for a translated call, whose final
     action is the launcher's trap. A judge call that the program's
     filter refuses under `SECCOMP_FILTER_FLAG_LOG` is logged as the
     original would be.
   - Each filter built around a program's takes 24 instructions and the
     stubs from the kernel's 32 768 a thread's chain may hold.
   - An install succeeds where natively it would be `EACCES`, without
     `no_new_privs` or `CAP_SYS_ADMIN`, since the launcher set
     `no_new_privs` at the border (item 3).
   - A `vfork` child's install marks its parent's memory too. The
     parent then makes a judge call per trap, whose answer is that no
     filter refuses the call. This is a cost, not a difference.
   - After an `execve` under the filter, the filter judges the new
     launcher's bootstrap, `mmap` and `mremap`, as it would a native
     program's first calls. A filter that kills `mmap` kills the new
     image at its start. One that refuses `mremap`, which a native
     program's start does not call, stops the launcher's start with its
     message. The version probe is the prologue's to allow.

   Programs that depend on the rest are out of scope: container
   runtimes, browsers' sandboxes and `rr`. `strace` inside an exclave
   works but shows a `SIGSYS` for every translated call. `valgrind`'s
   memcheck runs, its report the same as the kernel's (17).

6. **Listings differ from the host's.** A directory listing omits
   host-owned files inside exclave-owned directories (8.3). A `.real/`
   of the tree is listed nowhere inside, though it opens by name.

7. **Host tools are not found by name inside an exclave.** `PATH` is
   the exclave's, and a host program whose libraries are not in the
   exclave does not run. A symlink in the exclave's `/usr/local/bin`
   fixes the first. Copying the libraries into the tree fixes the
   second.

8. **One libc per exclave.** A tree that needs two is two exclaves, or
   one exclave with the second libc's world as a data directory, which
   is never executed.

9. **GPU and other host-driver software is out of scope.** It needs
   user-space drivers that match the host kernel, which no exclave can
   ship. Steam's runtime documents the problem and solves it with
   libcapsule.

10. **Loader-path programs look different from outside.** For built
    outputs and host-path programs, `/proc/<pid>/exe` and
    `/proc/<pid>/maps` read from outside the exclave name the launcher
    and `.real/` files. Read from inside, by the process itself or by
    another exclave process, `exe` is the program's (7.6). The
    exception is the process's tracer, which reads the launcher. `maps`
    names `.real/` files from inside too.

11. **`/proc/mounts` shows the host's mounts.** The exclave is not a
    mount. Its read-only answers (8.2) are the kernel's own for every
    trapped path syscall, as the syscall probe measures them (17
    item 7), except the two orders of checks in items 29 and 41.

12. **Executable but unreadable files cannot run.** The loader reads
    what the kernel would only map, and a `#!` line must be read to be
    followed. The `EACCES` is the kernel's own answer to the read.
    Executable stacks are honoured as the kernel honours them.

    An exec from a program that has lowered its hard descriptor limit
    to the number it holds answers `EMFILE`. The handler must open the
    file to read it, where the kernel's exec needs no descriptor. A
    lowered soft limit is raised to the hard one for the launcher's own
    opens (7.4.5). A child launcher under a full soft limit of 16 or
    more needs one free descriptor, as a dynamically linked program's
    loader does natively.

13. **A path too long to re-issue answers `ENAMETOOLONG`.** An exclave
    path whose real spelling, the tree's prefix followed by the virtual
    path, would not fit `PATH_MAX` answers `ENAMETOOLONG`, since the
    re-issued syscall could not name it. It is never cut to a shorter
    name, which would answer for a different file.

    A relative path from a working directory so deep that the two
    together pass `PATH_MAX` answers `ENAMETOOLONG` too, where the
    kernel, walking relatively, succeeds, because the handler resolves
    in virtual space and re-issues absolutely. An exec from inside of a
    path within 15 bytes of `PATH_MAX` answers `ENAMETOOLONG` as well.
    The child launcher reads that path from `EXCLAVE_EXECFN` and
    `EXCLAVE_EXEC` in its environment (7.4.5).

14. **A concurrent `chdir` can race a relative path.** If another
    thread changes directory during a relative-path syscall, the
    syscall can resolve against the older directory. A rename of an
    ancestor of the working directory meanwhile can make it fail, where
    the kernel, resolving from the directory itself, would not.

    Another thread may switch the working directory back and forth
    between a host directory and an exclave one. A create relative to
    it then answers as one or the other, success or `EROFS`, and never
    writes the tree (`test/progs/cwd_race.c`).

    Suppose a thread renames the working directory's parent back and
    forth without pause. Under the launcher, a share of four threads'
    million relative lookups then fails, and the share varies with the
    machine's load. Natively none fails. `scripts/exercise` with
    `test/progs/cwd_rename.c` measures it in both worlds.

    A path relative to a descriptor has neither problem: one whose walk
    never touched the exclave is re-issued as given (7.4.3). `..` above
    a working directory that was handed to the host stays in the
    exclave.

15. **Without `process_vm_readv`, copies go through a pipe.** It is
    refused, with `EPERM`, under a seccomp profile that gates it on a
    capability, as Docker's does before kernel 4.8. There every copy
    from or into program memory goes through a pipe: five syscalls for
    the first 4 KB page of the source, and two for each page after.
    `EFAULT` is still answered as the kernel would, at the page where
    the kernel's own copy would fault (7.5.6, `mem_edge`). The cost is
    the limitation.

16. **From the host, every executable in an exclave is the launcher.**
    `ldd`, `file`, `debsums`, IDE indexers, antivirus and gdb see the
    same small static binary at every executable path, and the
    originals in `.real/`. Endpoint security may flag the pattern.

    A program inside may copy an original to a host path, as
    `python3 -m venv --copies` copies `python3.12`. The copy is the
    original itself. Run from outside, it is a host program, which
    reads the tree's executable files as the launcher. The venv's
    `pip`, for one, dies on the standard library's executable
    `platform.py` with a syntax error. The copy runs inside through
    `.exclave/launcher` (7.2).

17. **Directory-service users are unknown inside without the
    module.** On a host whose users come from LDAP, SSSD or
    `systemd-homed`, `getpwuid` inside an exclave finds them only
    through the lookup module the host's `nsswitch.conf` names. A
    glibc exclave ships that module from its own distribution:
    `libnss-sss`, `libnss-systemd` or `libnss-ldapd` on Debian and
    Ubuntu. The daemons' sockets are the host's (8.4), and
    `exclave check` names the package a module lacks.

    Debian's `libnss-systemd` and `libnss-ldapd` depend on the daemons
    themselves. Their closures run to dozens of packages, as
    `exclave-fetch debs --no-essential` resolves them, and `prune`
    removes them again. `libnss-sss` needs only libc. A musl exclave
    loads no modules and finds the users only where the host runs
    `nscd`.

18. **Which identity files and directories are the host's is decided
    at a run's start.** One the host lacks then is the exclave's for
    the run, even once the host makes it, and a `host` record's path is
    too. A shell left open keeps its answer, and so do the programs it
    starts. One the host removes later is absent inside, rather than
    the exclave's again. Its contents and its links are the host's at
    each call (8.4). Check: `run_keeps_its_world`.

19. **Per-user state under an exclave path has no target.** The tree is
    read-only and the visibility rule has no per-user directory, so
    software that must write there needs a fixed host directory named
    by a symlink in the tree.

20. **`SIGSYS` is never blocked, whatever a mask says.** The handler
    removes `SIGSYS` from every mask a program sets, since a blocked
    `SIGSYS` would kill the process at its next trap (7.5.1). A handler
    runs with it unblocked whatever its `sa_mask`. A query of the
    thread's mask, `sigprocmask(SIG_BLOCK, NULL, &old)`, reports it
    unblocked.

    A query of an action, `sigaction(sig, NULL, &old)`, passes to the
    kernel and reports the launcher's installation (7.5.7):
    - the stub as the handler;
    - the restorer installed with it, which on aarch64, where the
      program gave none, is the launcher's, with `SA_RESTORER` set;
    - the mask without `SIGSYS`.

    The stub, called directly, runs the program's handler, so Go's
    forwarding and a chain of handlers that call the one a query
    returned work. A program that compares the handler a query returns
    with its own sees another.

    The old action an install replaces reports the handler and the mask
    as the program wrote them. There are two exceptions: the default or
    ignored action installed with a mask that held `SIGSYS`, and a
    handler past the 256 slots, which no slot keeps. An install of an
    address among the stubs that is no published slot's is refused with
    `EINVAL`, where the kernel would install it. A program reaches such
    an address only by computing it, since a query hands out published
    stubs alone.

    Take a handler whose signal lands outside any trap and that blocks
    `SIGSYS` in its own frame, as a `sigfillset` on `uc_sigmask` does.
    It returns through the program's restorer unseen, and the process
    is killed at its next trap. A handler whose signal lands during a
    trap has `SIGSYS` cleared from what it leaves.

21. **Kernels without seccomp filter support cannot run exclaves.**
    The translator is a seccomp filter. There is no fallback.

22. **`name_to_handle_at` and parts of `openat2` differ.**
    `name_to_handle_at` answers `ENOSYS` (7.4.3). An `openat2` walk
    that never touches the exclave is the kernel's own, with every
    `resolve` flag, on the host's real mounts.

    A walk that touches the exclave does so by starting in it, or by
    entering it or restarting at the root, the tree's, through an
    absolute path, a link target or `..`. Such a walk sees two mounts
    under `RESOLVE_NO_XDEV`, the exclave and the host, and not the
    host's own mount boundaries (7.4.3). `RESOLVE_CACHED` is dropped
    where the kernel would look the path up.

    A scoped `..` under `RESOLVE_IN_ROOT` or `RESOLVE_BENEATH` never
    answers `EAGAIN`. The kernel returns `EAGAIN` when a rename or a
    mount anywhere on the system raced its walk (`handle_dots` in
    `fs/namei.c`). The launcher walks in user space and sees no such
    race, so a program that retries gets the retry's answer at once.

23. **A program's own `SIGSYS` handler is never installed.** The
    install succeeds and does nothing, since the launcher's handler
    must receive every trap (7.5.2).

24. **The syscall page's address, `0x7fe00000`, must be free.** The
    launcher maps its syscall page there in every process. A program
    whose image covers it cannot run in an exclave, and the loader dies
    naming the segment it could not map. Images start low and grow
    upward, so only an image of almost 2 GB reaches it. That is a
    small-code-model program with nearly 2 GB of static data, or one
    linked there on purpose. A Go aarch64 program linked from `0x10000`
    runs, and the `low_image` test runs a C program laid out the same
    way on every exclave kind.

    A break that starts below the page grows only up to it. A program
    linked at a low address, as one built without `-pie` is at
    `0x400000`, has 2 016 MB of break, grown in 16 MB steps and
    untouched (November 2026, the reference machine). Natively it has
    the address space up to its libraries. The loader keeps such a
    break within 32 MB of its image, not the kernel's 1 GB, so that the
    room does not vary with the draw (7.3).

    At the page, `brk` answers `ENOMEM`. glibc's and musl's `malloc`
    then take memory from `mmap`, as they do natively when the break
    meets a mapping. A program that takes its memory from the break
    alone is out of memory. A position-independent program's break
    lies far above the page.

25. **A program run from a descriptor with no path cannot re-open
    itself.** `fexecve` of a `memfd` or of an unlinked file runs on the
    loader path through `/proc/self/fd` (7.6). The descriptor is closed
    once the segments are mapped and the link's text names no file, so
    the program cannot re-open its executable through `/proc/self/exe`.

26. **A `vfork` child's exec leaves its scratch chunk busy in the
    parent until the child exits** (7.5.4). A parent with 4 096 live
    spawned children has exhausted the pool and answers `ENOMEM` to
    every trapped syscall. A large argument vector built by such a
    child leaves an unused mapping of pointers in the parent, once per
    such exec.

27. **A signal handler that switches stacks between traps** may confuse
    the frame comparison that releases chunks left behind by `longjmp`
    (7.5.4). Coroutine libraries that trap from inside a signal handler
    are the only known shape, and none has been seen.

28. **`/proc/<pid>/exe` of a wrapped script names its interpreter**, as
    natively. The original's path in `.real/` never appears. Another
    process reading the link resolves a relative `#!` interpreter from
    its own working directory. The kernel's answer is the interpreter
    as the script's exec resolved it, and does not depend on the
    reader. A reader elsewhere may get a path that does not exist, or
    the script itself where the name does not resolve. A relative `#!`
    line is rare.

29. **A write-open without `O_TRUNC` of an exclave file another
    process is executing answers `EROFS`.** The kernel would answer
    `ETXTBSY` first. The handler refuses the write by its read-only
    rule (8.2) without opening the file, so it never learns that the
    file is running (17 items 1 and 7). With `O_TRUNC` the kernel
    answers `EROFS` as well.

    The loader-path program's own process gets `ETXTBSY` (7.4.3). That
    answer comes after the permission check, `EACCES` where the file's
    mode forbids the access, and ahead of any read-only answer. As a
    result, an `O_TRUNC` open or a `truncate` of the process's own file
    on an exclave path answers `ETXTBSY` where the kernel would answer
    `EROFS`. A `.real/` original run directly is one such file.

30. **Small alternate signal stacks overflow.** The handler runs on
    whatever stack the trap lands on. It needs room for the kernel's
    frame, which `AT_MINSIGSTKSZ` bounds (3 376 bytes on the reference
    machine), plus its own 3 KB budget (7.5.4). That machine's glibc
    2.39 reports 13 504 for `sysconf(_SC_MINSIGSTKSZ)`, the CPU's
    largest XSAVE area whether or not the kernel enables every part of
    it. Rust's 8 KB stack is enough. A stack of exactly
    `MINSIGSTKSZ` is not. `adversarial` runs the deepest paths on
    Rust's layout, a guard page below, on every row of the matrix. On
    the reference machine they pass on 5 KB and fail on 4.4 KB.

    The install of a handler is itself a trap (7.5.7), which lands on
    an alternate stack once one is armed. On x86-64 it takes 672 bytes
    beyond the kernel's frame. On the reference machine, where the
    frame the kernel writes is 2 952 bytes, that is 3 624 bytes of the
    stack. A handler that does nothing passes on a 4 KB stack there
    with 472 bytes to spare, and is killed where the kernel's frame is
    that much larger.
    `alternate_stacks` judges such a stack by the frame of the machine
    it runs on, `AT_MINSIGSTKSZ`.

    A handler on the alternate stack that traps adds the kernel's frame
    a second time, its own. A program's handler whose signal lands
    during a trap adds three things (7.5.7):
    - the kernel's frame;
    - the presented frame and its block, 1 152 bytes on x86-64 and
      4 800 on aarch64, whose presented frame holds the 4 KB of
      floating-point records whole;
    - the trampoline's C below them, 208 and 320 bytes.

    On the reference machine `test/progs/sigstack.c` passes on 8 KB and
    is killed on 6 KB, where the kernel alone passes on `MINSIGSTKSZ`.

    An overrun that lands in mapped memory below the alternate stack,
    rather than in a guard page, is no fault. A signal delivered there
    is placed at the stack's top again, over the frame in use, and the
    program can loop rather than die. `sigstack.c` did so on musl,
    whose `raise` traps around its `tkill`, on a stack of `MINSIGSTKSZ`
    at the top of a page.

    A `clone(CLONE_VM)` child's own stack is held to the same, since a
    thread has no alternate stack until it arms one. A child trapping
    on 8 KB passes, and on 4 KB is killed, where the kernel needs no
    user stack for a syscall (`test/progs/clones.c`). Before 5.16 that
    death takes the whole program. The kernel's core dump of a process
    killed every process sharing its memory, each ending with the
    child's signal (`fs/coredump.c`, `zap_threads`). On the matrix's
    5.15 and older rows, a `clone(CLONE_VM)` child's overflow therefore
    ends the program that made it. musl's least thread stack, its
    `PTHREAD_STACK_MIN` of 2 KB, is such a stack. A thread made with it
    that traps is killed, and its program with it. glibc's least,
    16 KB, passes.

31. **Some paths inside structures are not translated.** A datagram
    destination in `sendto`, `sendmsg` or `sendmmsg` reaches the kernel
    as written. The filter cannot see the address family, and trapping
    every datagram send would tax every UDP program for a case no
    program has been seen to use. The visibility rule makes the
    untranslated path right for `/tmp`, `/run` and `/var/run` and wrong
    for a socket under an exclave path.

    `bpf` object pins, `quotactl` and `swapon` are likewise
    untranslated (`test/syscalls.py` lists them). `fsconfig` is refused
    with the rest of the mount API.

    `bind` and `connect` translate their `sockaddr_un` (7.4.3), with
    three visible differences:
    - `getsockname` on a host socket whose real path passes
      `sun_path`'s 107 bytes answers `/proc/self/fd/N/NAME`.
    - `getsockname` on one bound by a name whose walk touched the
      exclave answers the resolved real path rather than the name as
      given, since that is what the handler bound. Such a name is a
      relative name from a working directory in the tree, or a path
      through a host symlink or through a magic link.
    - A socket file in the tree bound by a listener outside the exclave
      answers `ECONNREFUSED`.

32. **The tool trusts its input files, and the fetchers trust their
    keys.** The tool records its inputs' hashes and checks nothing
    about their origin, which it cannot know. `fetch debs`,
    `fetch apks` and `fetch rpms` verify every download against its
    index's digest, and the index against the archive's signature
    (10). That signature is the `InRelease` file's, the `APKINDEX`'s,
    or every rpm's own, with `repomd.xml`'s where the repository signs
    it.

    The keys are the ones the fetchers carry for Ubuntu, Debian and
    Alpine, the files those distributions' own keyring packages ship,
    or the ones given. The fetchers never fetch a key. A key given is
    trusted as given, so a wrong key file is trusted as a right one
    would be. `scripts/inputs` pins each rpm key it gives by its hash.
    The carried keys are as old as the build that carries them. The
    fetchers consult neither a key's expiry nor its revocation, as
    `gpgv` does not.

    A repository that does not sign `repomd.xml`, as Fedora's do not,
    leaves to the mirror which versions it offers, though every package
    is still verified. Alpine signs its indexes with RSA over SHA-1, so
    an Alpine index is held to a weaker digest than the others.

    Nothing of a package runs on the host. `unpack` writes the cache
    the tree's `ldconfig` would write (10.1), and the static check
    reads the loader's directories from its file (10.3). What a
    package's programs do, they do inside an exclave.

33. **The launcher's tables are fixed in size** (8.1). A manifest or a
    tree beyond them is refused, by `exclave wrap` before it is made
    and by the launcher at startup.

34. **`EXCLAVE_LOG` writes a path's bytes from `0x80` up as they
    are.** Control bytes are escaped (6.2), but a name that is not
    UTF-8 reads as the bytes it is. A terminal in an 8-bit mode may
    take some of them as controls.

    Both the tool's and the launcher's manifest parser refuse a
    trailing slash, or an empty, `.` or `..` component, in an `own`,
    `host` or `data` path. The visibility rule matches a path by its
    one spelling, and would silently match nothing else.

35. **The locale and the shell are the exclave's, and the time zone is
    the host's whatever `TZ` says outside.** They are `C.UTF-8` and
    `/bin/sh`, not the user's, and the zone of the host's
    `/etc/localtime` (6.2, 8.4). Messages are in English, and
    collation is by code point.

    A `TZ` set outside is dropped, since the zone it names needs data
    under `/usr/share/zoneinfo` that the exclave may lack. A program
    inside may set it for its children, with the data in the tree. An
    exclave that wants another locale or shell ships the data and a
    wrapper script. One that wants a fixed zone takes `/etc/localtime`
    back with `own` and ships the zone there.

36. **What still varies under a reproducible build.** The launcher does
    not touch:
    - the hostname and kernel identity from `uname` and `/proc`;
    - directory listing order, which the filesystem decides;
    - the build path in debug info, which `-ffile-prefix-map` handles;
    - user and group ids and names, which `tar` records;
    - the CPU's features, which `-march=native` embeds;
    - the time zone, which is the host's until an `own` record takes
      `/etc/localtime` back (6.2).

37. **A symlink in the tree with an absolute target resolves on the
    host when run from outside.** A tree from `debootstrap` or a
    container export holds `/usr/bin/awk -> /etc/alternatives/awk`, as
    dpkg writes it. Run from outside the exclave, that link resolves on
    the host, to the host's awk or to nothing. Run from inside, it
    resolves in the tree, because only inside does the translator see
    the path. A shortcut to such a link is refused as leaving the tree
    (6.1).

    From outside, run the wrapper the link points at, or make the link
    relative, which resolves the same inside. The links `unpack` makes
    are relative for this reason (10.1): the alternatives, a JDK's tool
    links, `/usr/bin/sh` and busybox's applets.

38. **A static link against a Red Hat tree needs `glibc-static`**,
    which no closure of `gcc` pulls in. Add it to the package list.

39. **A wrapped script run from outside the exclave gets a virtual
    path as `$0`**, whatever the spelling. The script may be spelt
    through the positional entry, by its real path, by a relative one,
    or through a host symlink such as a shortcut (6.1). The spelling
    names the file in the host's world, where a script's `"$0.bin"` or
    `$(dirname "$0")/sibling` is not. A wrapper exec'd from outside any
    filter takes no spelling from the environment (7.4.5).

    The launcher follows the spelling's chain of host links to the
    first name in the tree, resolving each name's directory on the
    host. Where that name leads to the script, the script gets the
    name's virtual path, its last component kept. A script that a link
    in the tree names gets the link's name. That is the last component
    the kernel would give it, and what a script that dispatches on its
    name needs (postgresql-common's `pg_wrapper`, behind
    `/usr/bin/psql` and the other client commands). Otherwise the
    script gets its own canonical virtual path.

    A script run from inside, wrapped or not, gets the path as the
    caller spelt it, which is in the exclave's own world.

40. **A running program on a host path is not protected from other
    processes' writes.** The kernel executes the launcher, not the
    file, so its `ETXTBSY` covers wrappers and not originals or built
    outputs. The launcher answers `ETXTBSY` only to the process that
    loaded the program (item 29, 7.4.3). Another process's write
    succeeds and may leave the running program to take `SIGBUS`.
    Natively, `cp new prog` over a running `prog` fails with "Text file
    busy"; in an exclave it succeeds. Linkers unlink their output
    first, so relinking is safe either way.

41. **`fanotify_mark`'s flag bits are checked after its path** (8.2,
    17 item 7). The handler checks the mask, the command and the
    descriptor before the path, in the kernel's order. It does not
    check the flag bits and mark types, which differ between kernels.
    The kernel refuses an unknown one after the handler's lookup, so
    the path's own error can come first.

42. **An ext4 race that the probe's own reset provokes.** On kernels
    5.10 to 6.1, natively too, ext4 refuses to clear the extent flag
    (`FS_IOC_SETFLAGS`) of a file recreated moments after its
    predecessor was deleted. The probe (17 item 7) keeps that case off
    host files for this reason.

43. **aarch64 kernels with 16 KB pages are untested; 64 KB pages are
    tested when asked.** The loader rounds segments to the kernel's
    `AT_PAGESZ`. As the kernel does, it refuses by name a segment whose
    address and offset differ within a page (7.3). Ubuntu's arm64
    packages are linked for 64 KB pages: all 379 ELF files of
    `coreutils`, `libc6` and `gcc-13` are congruent modulo 64 KB, and
    so modulo 16 KB. The launcher's own segments and the syscall page
    are 64 KB-aligned (7.4.2).

    The arm64 test row runs a 4 KB kernel. A second emulated row,
    `noble-arm64-64k`, installs `linux-image-generic-64k`, reboots into
    it and runs when asked (17). On it the suite, every oracle, the
    probe with no unexplained difference and both Docker profiles pass
    (12.1; November 2026, 6.8.0-149-generic-64k). What the row has
    found:
    - the tests' own 4 KB assumptions, since made the kernel's page:
      guard pages, faulting paths and crafted segments sized in 4 KB;
    - one rule of the loader, a bss segment's offset checked where the
      kernel reads none (7.3).

    No 16 KB kernel has run it. Ubuntu ships none, and the kernels that
    use that size are Asahi Linux's, for Apple silicon.

44. **Two handlers never share a scratch chunk**: a rule, not a
    limitation (7.5.4).

45. **Launchers of different filter versions do not nest.** A program
    inside one exclave may run a program of another, whose launcher is
    of another filter version (7.4.2). That program is refused at its
    start, by name, since the first exclave's filter cannot be removed
    and is not the second launcher's. The message says which exclave
    holds the older launcher. `exclave relink` of that exclave with the
    newer command gives both exclaves one filter version. From the host
    each exclave starts on its own and nothing is refused.

46. **The launcher's own variables stay in `/proc/<pid>/environ`.**
    The launcher removes its five variables, `EXCLAVE_EXEC`,
    `EXCLAVE_EXECFN`, `EXCLAVE_COMM`, `EXCLAVE_TRACED` and
    `EXCLAVE_WORLD`, from the environment it hands a program, wherever it
    finds them. `environ`, `getenv` and every child see none of them.

    The kernel's copy keeps them. The kernel filled that copy at exec,
    and `/proc/<pid>/environ` and `ps e` read it. The record the loader
    gives the kernel (7.3) could end the environment's area before
    them. It names the area as the kernel laid it, since the copy is
    where the launcher's facts about a process are read from outside
    it:
    - another process's handler reads `EXCLAVE_EXEC` there to answer
      that process's `exe` (7.6);
    - gdb's script reads there the name the program was exec'd by.

    A program that reads its own `/proc/self/environ` sees the name it
    was exec'd by and its `comm`, which are the kernel's own facts
    about it.

47. **An Alpine exclave carries its licences by name, as Alpine
    does.** Alpine records each package's licence as an SPDX
    expression in apk's database, which `unpack` writes (10.1). Alpine
    ships few licence texts: of the fourteen source packages of the
    gate's Alpine closure, only `mpfr4-doc` holds one. Whoever passes
    an Alpine exclave on supplies the texts the named licences require,
    as for an Alpine system.

48. **Some caches only a tree's own binary can make are made by
    hand.** `unpack` and `wrap` run nothing of the tree (10.1).
    `exclave caches` runs the tree's generators inside the exclave, and
    makes:
    - Python bytecode;
    - GSettings schemas;
    - the MIME database;
    - GIO's module cache;
    - gdk-pixbuf's loader cache;
    - icon caches and the desktop database;
    - fontconfig's caches;
    - graphviz's plugin configuration;
    - TeX Live's configuration, indexes and formats.

    Without it, Python compiles each module on import, nearly five
    times the import time of ten standard modules. A GLib program finds
    no schemas, and gdk-pixbuf reads only its built-in formats.
    fontconfig writes its caches under the user's home, `dot` knows no
    output format and `pdflatex` finds no format.

    The font and icon caches are valid while the tree keeps its
    directories' modification times. A copy that loses them, as
    `cp -r` does, leaves fontconfig writing its own under the home
    until `exclave caches` runs on the copy.

    Locales from `localedef` are not among these caches. `unpack` names
    them from the packages' trigger interests, and the maker runs
    `localedef` inside the exclave the same way (10.1). TeX Live's
    indexes and formats are made in place, by a run that changes the
    tree while it lasts (item 56). `exclave caches` runs only on a
    machine of the exclave's architecture.

49. **Shadow stacks are off, by glibc's choice.** The kernel offers
    user shadow stacks on the reference machine (`user_shstk`, kernel
    7.0 on a Zen 5). Ubuntu's and Fedora's programs and loaders are
    marked for them. But glibc 2.39 through 2.42 never mark `SHSTK`
    usable (`sysdeps/x86/cpu-features.c`, `#if CET_ENABLED && 0`).
    With `SHSTK` never usable, the loader asks the kernel for none,
    with `GLIBC_TUNABLES=glibc.cpu.x86_shstk=on` or without, natively
    or in an exclave. Measured in October 2026 with `strace`, no
    `ARCH_SHSTK_ENABLE` is issued.

    The border drops `GLIBC_TUNABLES` (6.2), but a program inside can
    set it for the programs it runs. The suite runs a CET-marked
    program inside with the tunable set, and reports whether a shadow
    stack was on (17). The program goes through:
    - a signal;
    - a thread making trapped calls;
    - a `longjmp` across one;
    - a handler whose signal lands during a trapped call, so that the
      trampoline's return through the kernel's frame and the handler's
      return from the handler-call slot run (7.5.7);
    - a `fork` and `exec`.

    The day a glibc turns shadow stacks on, the handler's paths run on
    one there. Until then the handler has not run on a shadow stack.

50. **A program's strings lie where the kernel laid them for the
    launcher.** The program's argument and environment strings are the
    ones the kernel copied at the launcher's exec. The program's
    environment lies contiguous after its arguments, and the launcher's
    variables after that (item 46). `AT_EXECFN` names a string of the
    launcher's own rather than the top of the stack, so the end of the
    environment area in `/proc/<pid>/stat` is not that name's place. At
    the border, the three fixed variables of 6.2 are the launcher's
    strings.

    The kernel fills other fields of `/proc/<pid>/stat` at exec: the
    bounds of the code and the data, and the starts of the break and
    the stack. They are the program's where the kernel takes the record
    of an image from the loader (7.3). On a kernel that does not, they
    describe the launcher, which the kernel exec'd (item 59).
    `arg_start`, `cmdline` and `comm` are the program's on every
    kernel. `exec_auxv` measures the record, the initial stack and the
    auxiliary vector against the kernel (17 item 4).

51. **A handler that did not ask for the alternate stack runs on it
    when its signal lands during a trap.** The launcher's handler runs
    on the alternate stack where one is armed (7.5.3). A program's
    handler whose signal lands while it runs is called below the
    launcher's frames and the presented frame (7.5.7). One installed
    without `SA_ONSTACK` then runs on the alternate stack, where
    natively it would run on the main stack, and
    `sigaltstack(NULL, &old)` in it reports `SS_ONSTACK`. One installed
    with it has the part of the stack below the launcher's frames,
    where natively it would have the whole.

    The presented frame and its block add 1 152 bytes on x86-64 and
    4 800 on aarch64 to the kernel's own. On aarch64 a 5 KB handler
    that lands during a trap runs beside an alternate stack of 24 KB,
    and reaches the guard page beside 20 KB (kernel 6.8, 4 KB pages, an
    emulated machine with SVE, November 2026). A 5 KB handler beside an
    8 KB alternate stack armed for `SIGSEGV`, Rust's shape, reaches the
    guard page under the launcher and runs natively
    (`test/progs/sigstack.c`). On aarch64, whose signal frame is
    larger, the `SIGSEGV` handler has no room either, and the program
    is killed.

    A handler that uses more than a few hundred bytes beside a small
    alternate stack is the shape to avoid. Running such handlers on the
    trap site's stack was considered and refused (14.3).

52. **aarch64's protection keys are not the program's in the handler.**
    The permission overlay of Arm's FEAT_S1POE, `POR_EL0`, is to
    aarch64 what PKRU is to x86-64 (7.5.6). The handler does not load
    the program's overlay from the frame's `poe_context`, since no
    machine here has the feature to test it on. A syscall the handler
    issues into a buffer under an overlay key other than 0 would be
    checked against the kernel's own `POR_EL0`. A copy into such a
    buffer would pass where the program denied it.

53. **A directory's size on XFS counts `.real/`'s entry.** The size
    of a directory that holds `.real/` is corrected on ZFS, btrfs and
    tmpfs, whose sizes count entries by a rule (8.3). XFS sizes a small
    directory by its entries' bytes in its own format. ext4 and others
    size it by blocks, which one entry rarely moves. Those sizes are
    left as the kernel gives them. Nothing reads a directory's size for
    its contents, and its link count is corrected everywhere.

54. **A traced `fork` child's exec stops its tracer with `SIGSYS`
    first.** A child that asks to be traced, `PTRACE_TRACEME`, and then
    execs stops for its tracer at its trapped `execve`'s `SIGSYS`,
    before the handler runs. The kernel's first stop is the `SIGTRAP`
    after the exec. A tracer that passes the signal on, as strace and
    gdb's start do, then meets the `SIGTRAP` and carries on. A tracer
    that takes any first stop for the exec is a stop early.

    A `vfork` child's request waits for its exec, and its tracer sees
    the kernel's stops (7.4.5). A `fork` child's request is made at
    once, since the child may stop for its tracer before it execs.
    Where `kcmp` is refused, the launcher cannot tell a `fork` child
    from a `vfork` child whose parent is a `fork` child that has not
    exec'd since its fork. It takes that `vfork` child for a `fork`
    child: its request is made at once, and it and its tracer, blocked
    in `vfork`, wait for each other for ever.

    A `vfork` child that exits without exec'ing after its request
    leaves the request in its parent's scratch until the next search
    for one. After the pid space has wrapped, a later child given the
    same pid could find that request first.

    A deferred request is answered 0 where the kernel would refuse it
    (Yama's `ptrace_scope` 2 or 3), and the exec then runs untraced.
    The exec that makes a deferred request is followed by a second, the
    launcher's own (7.6). Its tracer meets one exec stop more than the
    kernel gives: two `SIGTRAP`s or `PTRACE_EVENT_EXEC` stops where the
    kernel gives one. A tracer that detaches at the first is not met by
    a second.

55. **The trust directory is the host's, but a link's text read inside,
    and a name past a link, are the exclave's.** `/etc/ssl/certs` and
    `/etc/pki/tls/certs` are identity directories (8.1 rule 5, 8.4). A
    program that verifies through the directory alone trusts the host's
    set inside as outside. `openssl s_client -CApath /etc/ssl/certs
    -no-CAfile` is one, and so is a program that gives a `capath` to
    Python's `ssl` or to curl. Against a public server, the verify code
    is 0 inside, as natively, and 20 with `own "/etc/ssl/certs"`
    (Ubuntu 24.04's `openssl` and `ca-certificates`, measured November
    2026). An authority the host's administrator added under
    `/usr/local/share/ca-certificates` is trusted with the host's set. A
    JDK reads the host's keystore.

    What remains:
    - A program that reads a link's text there and resolves it itself
      reaches the tree's names. `realpath(3)` and `readlink -f` of
      `/etc/ssl/certs/<hash>.0` walk
      `/usr/share/ca-certificates/mozilla/<name>.crt` in virtual space,
      which the tree has only if it ships the certificates.
    - A descriptor or a working directory reached through a link there
      is named by the kernel's name for its target. `/proc/self/fd/N` of
      a certificate opened through the directory names the host's file
      by its host path, which inside is the tree's, as for an identity
      file (8.4).
    - A link to a directory there whose target the rule gives the
      exclave is passed by its name, so the kernel follows it on the
      host. A `..` after it climbs back into the trust directory, where
      the kernel would climb from the target. A descriptor on it lists
      the host's directory, and a path relative to it walks the host's
      names, though the rule gives that directory to the exclave.
    - After a final link in the directory, the kernel follows the rest
      on the host and counts its links afresh. The kernel on a bind
      mount would count the whole walk to 40.
    - Under `RESOLVE_NO_XDEV`, a host link at an identity directory's
      name with components after it is judged at the name. The kernel
      judges the crossing at the directory the link reaches. The two
      differ only where an `own` record names that directory.
    - The tree's own directory is hidden where the host has one. Hidden
      with it are the links the tree's trust tool made there, and any
      file the tree ships there but the identity files the host lacks.
      `exclave check` names such a file, which an `own` record keeps.
    - The host may reach an identity directory through a link above it
      rather than at its name. `getcwd` there answers the kernel's name
      for the directory, which the rule may give the tree, where a bind
      mount would answer the name it was entered by. None of the hosts
      surveyed has that shape.
    - A name outside the two directories and the four trust files is
      the tree's, unless its link leads into one, as Debian's
      `/usr/lib/ssl/certs` and `/usr/lib/ssl/cert.pem` do. Fedora's and
      Red Hat's `/etc/pki/tls/cert.pem` leads into the tree's
      `/etc/pki/ca-trust/extracted`.

56. **TeX Live's configuration, indexes and formats are made in place.**
    Debian's TeX scripts write `fmtutil.cnf`, `updmap.cfg`, the
    hyphenation files and the `ls-R` indexes under `/var/lib/texmf`.
    They write them at fixed paths the packages ship links to
    (`texmf-dist/ls-R` names `/var/lib/texmf/ls-R-TEXLIVEDIST`), and
    build the formats from them. In an unpacked tree, `pdflatex` finds
    no format and `mktexfmt` no entry to build one from.

    `exclave caches` runs these scripts (10.1). For the run, it moves
    `/var/lib/texmf` and `/etc/texmf/web2c` aside, and makes each one's
    path in the tree a link to a copy in `.exclave/`. While the run
    lasts, the tree is not what its hash records, and a program the
    exclave runs meanwhile sees the copies. A run killed by `SIGKILL`,
    or by the machine's crash, leaves the directories aside. `check`
    and `wrap` then refuse the exclave, and the next run of
    `exclave caches` puts them back before anything else.

    The steps are tex-common's, so only Debian's layout is made. It is
    made where the tree holds tex-common's scripts and both
    directories, and for the smallest set of packages that holds them
    too: `texlive-binaries`, `tex-common` and `texlive-plain-generic`,
    whose formats
    `fmtutil --strict` builds as well. A step that fails fails the
    command, and the other caches with it, as any generator's failure
    does.

    After the run, `pdflatex`, `bibtex` and `kpsewhich` inside give the
    kernel's answers on the same tree. Debian's `tlmgr` refuses in user
    mode as it does outside (Ubuntu 24.04's `texlive-latex-base`,
    `texlive-latex-recommended` and `texlive-fonts-recommended`,
    measured November 2026).

57. **A link a program inside makes at a host path names a virtual
    path.** A program inside sees the tree at `/`, so a symlink it
    writes at a host path holds the virtual path as its text.
    `python3 -m venv DIR` without `--copies` makes
    `DIR/bin/python3 -> /usr/bin/python3`, and the scripts `pip`
    installs there start `#!DIR/bin/python`. Inside the exclave, the
    link leads to the tree's interpreter and the venv works,
    `pip install` into it included. Run from outside, the kernel
    follows the link on the host, to the host's `/usr/bin/python3` or
    to nothing. The venv then runs the host's interpreter where the
    host has one, and fails where it has none (Ubuntu 24.04's
    `python3-venv`, measured November 2026).

    A link's text is data the launcher does not rewrite, since which
    world a link is meant for is the program's to know. The ways round
    it:
    - Run it from inside, by the exclave's shell or the positional
      entry, `EXCLAVE/.exclave/launcher DIR/bin/python3`, which follows
      the link in the exclave's world (7.2).
    - Point the link at the wrapper's host path,
      `ln -sfn EXCLAVE/tree/usr/bin/python3 DIR/bin/python3`. The venv
      then runs the exclave's interpreter from outside too, with
      `sys.prefix` the venv's.
    - Make it with `--copies`, which copies the original instead
      (item 16).

58. **A handler that runs during a trapped call meets the launcher at
    the edges.** A handler whose signal lands during a trapped call
    finds the trap site's frame and decides what the program does. An
    unwind passes through it into the program's frames (7.5.7). That
    lets a deferred `pthread_cancel` of a thread blocked in a trapped
    call end it on musl and on every glibc, with its cleanup handlers
    and destructors run, as natively (`test/progs/clones.c`).

    What is not the kernel's:
    - A signal that lands while the launcher walks the path of a call
      that can wait, or that does not wait for the trap's end for
      another of the reasons in 7.5.7, finds the call about to be made.
      The counter
      is at the program's syscall instruction, and the result register
      holds the number (x86-64) or the first argument (aarch64). That
      is the kernel's frame for a signal that arrives just before a
      syscall instruction. The handler runs first, and the call is made
      when it returns. On x86-64, `rcx` and `r11` in that frame hold what the
      syscall instruction left in them at the trap, not what they held
      before it, which nothing recovers.
    - A signal that lands after the re-issue, while the launcher
      finishes the call, finds it made. The result register holds the
      re-issue's answer, from before the launcher's adjustment of a
      listing's or a link's length.
    - A signal that lands in the trampoline itself, before or after the
      handler it is running, finds the trampoline's counter and
      registers. One that lands at the program's restorer, as the
      trampoline returns through the kernel's frame, counts as outside.
      It finds the launcher's registers about to be restored. One
      delivered onto a handler that has not yet run finds that
      handler's address, as natively.
    - A handler may end with an `rt_sigreturn` of its own on the frame
      it was given. That is refused with `SIGSEGV` under a shadow
      stack, and on aarch64 when the frame carries an `extra_context`.
      Elsewhere it resumes the program at the presented state, leaving
      the launcher's frames as a `longjmp` does (7.5.7).
    - An unwind through the presented frame under an x86-64 shadow
      stack would leave the shadow stack pointer short. libgcc
      (`config/i386/shadow-stack-unwind.h`) counts one shadow-stack
      entry per frame it unwinds, the kernel's restore token for a
      signal frame. The presented frame has the launcher's entries and
      two tokens of the kernel's beneath it, so the first return after
      the landing would fault. Such an unwind cannot be run while glibc
      enables no shadow stack (item 49).
    - LLVM's libunwind recognises the restorer's instructions on
      aarch64, as libgcc does. On x86-64 it has no such recognition
      (`_LIBUNWIND_CHECK_LINUX_SIGRETURN` is defined for aarch64,
      LoongArch, RISC-V and s390x). There it steps through a signal
      frame only by the unwind information of glibc's `__restore_rt`.
      Under the launcher its unwind ends at the handler-call slot, as
      natively it ends at musl's restorer, which carries none.
    - Stepping over a handler's return in gdb sets the resume breakpoint
      at the presented counter. Where the call was not made, that is
      the program's syscall instruction. The launcher's handler passes
      over it without executing it, and `next` runs on to the next
      stop.
    - What the launcher held when a handler leaves by `siglongjmp` or
      an unwind stays held, where the signal did not wait for the
      trap's end (7.5.7). The descriptor of a long path's `connect`
      leaks. A handler for `SIGSEGV`, or one with `SA_RESETHAND`, can
      leave a walk's descriptor open, or the cache's lock taken, after
      which the process caches nothing more.
    - Two real-time signals of one number sent to the thread itself
      arrive in the other order where the second is sent while the
      trampoline puts the first back.
    - On aarch64, a delivery's `esr_context`, a fault's syndrome, is
      presented only where the trap's frame carries one too, since the
      trampoline writes it into the trap's frame's record. ASan reads it
      to tell a write fault, which a signal landing during a trapped
      call is not.
    - Past 256 distinct pairs of handler and mask installed in one
      process, an install is made directly, and its handler finds the
      launcher's frame.
    - The handler runs on less of the alternate stack (item 51).

59. **A program's image and break lie where the launcher's own draw
    puts them, and where `mmap` and the launcher's exec left them on a
    kernel that takes no record.** The loader places a program and its
    break as the kernel's exec would, and gives the kernel the record
    of them (7.3). What differs from a native start:
    - The image lies where `mmap` puts it, and the break is the one the
      kernel gave the launcher, in these cases:
      - on a kernel without `PR_SET_MM_MAP`: before 3.18, or built
        without `CONFIG_CHECKPOINT_RESTORE`;
      - on a kernel without `getrandom`, before 3.17;
      - wherever a filter around the launcher refuses either;
      - where the kernel loaded the launcher itself two thirds up
        (7.3).

      `mmap` puts the image top-down below the stack in the default
      layout, and above its loader. On the reference kernel, 7.0, the
      launcher's break lies two thirds up the address space, far below
      such an image. What reads the break against the image, such as a
      memory report of `sbrk(0) - &end`, gets another number, and the
      record's bounds describe the launcher (item 50). The break grows
      there as natively, and `[heap]` names it.

      An older kernel also refuses a record whose break does not lie
      above its data, as a static PIE's does not, and that program's
      record stays the launcher's. `layout_without_the_record` runs a
      program with the record and with the draw refused.
    - The random offset is the launcher's draw at the kernels' default
      width: 28 bits of pages on x86-64 and 1 GB on aarch64, whatever
      `vm.mmap_rnd_bits` says. The reference machine's kernel is built
      with 32 bits, so a program there lies within 1 TB of the base,
      where natively it lies within 16 TB.

      With `kernel.randomize_va_space` at 1, the kernel randomizes the
      image and leaves the break at its end. The loader moves the break
      all the same. Where the kernel's random draw for the stack is zero
      pages, the stack ends at its unrandomized place, and the loader
      takes that start for one without randomization. That happens once
      in some millions of starts, and once in 2^14 on aarch64 with
      64 KB pages.
    - The loader aligns the image as its segments ask on every kernel,
      where an older kernel aligns it to a page.
    - A break below the syscall page grows only up to it (item 24).

    `mem_layout` measures the layout against the kernel, with and
    without randomization, and `exec_auxv` the record (17 item 4).

60. **The launcher's memory counts against `RLIMIT_DATA` and
    `RLIMIT_AS`.** The kernel charges a process's private writable
    memory to `RLIMIT_DATA` from its exec on, the launcher's image
    included. It kills the exec with `SIGSEGV` when the image does not
    fit (`load_elf_binary`). A kernel before 4.7 charges that limit
    with the break alone, and the launcher's memory counts against
    `RLIMIT_AS` only.

    The launcher keeps its large tables out of its image. The arena's
    rest, the cache's strings and its full table lie in a reserve
    opened as each fills (7.3, 7.4.4, 16.6 item 9). What the launcher
    charges is its image and what it uses: the image's tables, the
    scratch chunk its start holds (7.2) and the first step of the
    cache's strings. Glibc's `true` as a wrapper of the gcc exclave
    runs under a limit of 436 KB, where natively it runs under 120 KB
    (`prlimit --data`, tried in steps of 4 KB, November 2026, the
    reference machine).

    Below the image's own charge, the exec dies with `SIGSEGV`. Above
    it, the failure is whichever charge comes next:
    - the launcher's own message and status 127, where its reserve or a
      scratch chunk cannot be had, each mapped by itself where the
      start's one span is refused (16.6 item 12);
    - the loader's "cannot map" message and `SIGSEGV`, for a segment;
    - the dynamic loader's own error;
    - later, a cache that merely stops inserting.

    The reserve counts against `RLIMIT_AS`, as reservations do, and a
    program still runs inside under an `RLIMIT_AS` of 16 MB.

61. **The launcher's variables take room from the argument area.** The
    kernel refuses an exec with `E2BIG` when the arguments, the
    environment and their pointers pass a quarter of the stack limit
    (`bprm_stack_limits`). Every exec the handler makes adds variables
    (7.4.5):
    - `EXCLAVE_EXECFN`, `EXCLAVE_COMM` and `EXCLAVE_WORLD`, always;
    - `EXCLAVE_EXEC`, for a program without a wrapper;
    - `EXCLAVE_TRACED`, for the exec that leaves a process newly
      traced.

    They hold the name the program was exec'd by (twice for a program
    without a wrapper), its `comm`, and the run's world, some 600 bytes
    for the gcc exclave and at most 8 KB. With their pointers,
    they make an exec within that many bytes of the limit `E2BIG`
    inside, where it runs natively.

62. **The kernel's copy of the auxiliary vector is the launcher's.**
    The kernel keeps the vector it built at exec. It answers it in
    `/proc/<pid>/auxv`, in `prctl(PR_GET_AUXV)` (6.4) and in a core
    dump's note. The kernel built that vector for the launcher, so
    `AT_PHDR`, `AT_PHNUM`, `AT_ENTRY`, `AT_BASE` and `AT_EXECFN` there
    describe the launcher. The vector on the program's stack, which
    `getauxval` reads, describes the program (7.3). A program that
    reads its own headers through the file or the call finds the
    launcher's.

    The loader could give the kernel the program's vector in the call
    that gives it the rest of the record (7.3). It leaves the vector
    out for the debugger's sake. gdb takes the file of a process it
    attaches to from `exe`, the launcher (item 16). It places that
    file's symbols by the vector's `AT_ENTRY`, and first checks the
    program headers the vector names against the file's. Given the
    program's vector, gdb 15.1 attached to a program inside leaves the
    launcher's symbols at their addresses in the file. It then cannot
    insert the carried script's breakpoint there, in memory that is not
    mapped, and refuses to continue (measured November 2026). With the
    launcher's vector, the attached program runs on (`gdb_attach`).

    A run that gdb starts is the same either way, since gdb reads the
    vector at the exec, before the launcher has run. Answering the file
    from the launcher's copy instead would make it a file of another
    kind, a `memfd`, to `fstat` and to its link.

63. **Only the directory a run starts in is given to the host.** Rule
    4 of 8.1 gives the host the working directory on an exclave path.
    That directory is the one the run was started in at the border,
    with what lies under it, and it is the same in every process of the
    run. A shell started in `/opt/proj` of an exclave that owns `/opt`
    sees `/opt/proj`, and so do the programs it starts after `cd /`
    (`cwd_given_for_the_run`).

    No process gets another host directory under a prefix the exclave
    owns by moving there. From `/opt/proj`, `cd ../other` is the tree's
    `/opt/other`: `ENOENT` where the tree has none, and natively the
    host's (item 14). A `host` record gives such a directory to every
    run (8.1).

    A run that starts where there is nothing to give, at `/` or in a
    directory the host owns, is given nothing later. Its shell can
    still enter a directory on the way to the exclave's own (8.1 rule
    6) and start programs there.

    The run is one exclave's. A program of another exclave started
    inside starts a run of that exclave, with the directory that
    program starts in.

64. **An edit of an exclave reaches no run under way.** A run keeps the
    manifest's records and the tree's top level as they were at its
    start (8.1 rule 7). A `host` record added, a placeholder filled or
    a top-level directory added is not seen by a shell left open
    inside, nor by the programs it starts. The next run has it. A file
    changed below a directory the exclave already owns is read as it
    is, but for what a process has remembered of its path (7.4.4).
    Check: `run_keeps_its_world`.

65. **The home directory and the environment are the user's.** A
    program in an exclave reads the host's home directory, a host path
    like any the tree does not own (8.1). It inherits every variable
    the border neither drops nor sets (6.2). What a user keeps in
    either for the host's programs reaches the tree's too.

    A tree's Python reads the user site,
    `~/.local/lib/pythonX.Y/site-packages`, wherever the host's Python
    is of the same minor version. A `usercustomize` there runs. The
    packages `pip install --user` put there, built against the host's
    libraries, are on its search path. `python3 -s` or
    `PYTHONNOUSERSITE=1` leaves the site out.

    `PYTHONPATH`, `PERL5LIB` and what local::lib sets beside it,
    `JAVA_HOME`, `CLASSPATH`, `CPATH` and `PKG_CONFIG_PATH` pass as
    set. A path in one resolves as any path inside does: to the tree
    where the tree owns its top-level directory, and to the host
    otherwise. Of such variables the border drops `PYTHONHOME` alone,
    which would leave the tree's Python without its own library.

    A run that must not depend on them is started with them unset, by
    `env -u` or a wrapper script outside the exclave. No manifest key
    fixes an exclave's environment.

66. **aarch64 is experimental.** Its launcher is built from the same
    source, and the gate passes natively on GitHub's aarch64 runner on
    a 4 KB-page kernel (17). But aarch64 has less of the testing x86-64
    has. Its matrix rows are emulated at about a tenth of native speed
    and run rarely (18 item 4). The other exclave kinds, the examples
    and the kernels of the matrix run on x86-64 alone. aarch64 is
    therefore not fully supported, and a release carries x86-64's
    commands alone (10.5).

67. **A tree's link where the walk was given a directory.** Three rules
    make a name a directory to the walk whatever the tree holds there:
    the way to an identity file or directory (8.4), to the working
    directory given to the host, and to the exclave's own directory
    (8.1). The other names below it stay the exclave's. Where the tree
    has a link at that name, the kernel follows it as it reaches them.
    A relative link that stays in the tree leads where it leads
    natively: with `/lib -> usr/lib` in the tree and the working
    directory below a host's own `/lib`, `/lib/ld-musl-x86_64.so.1` is
    the tree's. An absolute link, or one that climbs out of the tree,
    is followed on the host, and the name then reads what the host has
    there. Nothing is written, since the name is an exclave path (8.2).
    It takes a tree with such a link at one of those few names, `/usr
    -> /other` with the exclave kept below `/usr`, for instance.

68. **An open of a missing exclave file is `ENOENT` with no descriptor
    left.** The kernel takes the descriptor before it looks the name
    up, and answers `EMFILE`. The handler has looked the name up and
    answers for it (16.6 item 13), as it answers a refused write
    `EROFS` (8.2). An open of a file that exists is the kernel's, and
    `EMFILE` there.

### 13.1 Debugging and profiling recipe

Yama's `ptrace_scope` forbids attaching to a non-descendant on most
distributions, so gdb launches the program itself. The launcher carries
a gdb script (7.6) that adds the program's and its libraries' symbols.
gdb must be allowed to load it. Put `add-auto-load-safe-path
/path/to/exclaves` in `~/.gdbinit` once, or use `set auto-load
safe-path /` for a session:

```
gdb -iex 'set auto-load safe-path /' --args <exclave>/gcc -O2 -c file.c          # a wrapped program
gdb -iex 'set auto-load safe-path /' --args <exclave>/.exclave/launcher ./prog    # a built output, through the positional entry (7.2)
gdb -iex 'set auto-load safe-path /' ./prog                                    # with the exclave's gdb, inside: the program itself
(gdb) break main                   # pending until the script adds the program
(gdb) set follow-fork-mode child   # to stop inside cc1 rather than the driver
(gdb) run
```

`break` works in the program and in the exclave's libc, and `bt` walks
through both. `info files` lists what the script added, and `info
sharedlibrary` is empty (7.6, item 1). Every translated syscall is a
`SIGSYS` stop that gdb passes through, so a run under gdb slows in
proportion to its traps.

A gdb inside an exclave takes the same commands. It also takes the
program itself, as well as the launcher by its host path: `gdb ./prog`
or `gdb /usr/bin/gcc`. gdb then prints the launcher's second exec as
the process "executing new program" (7.6), and runs the program again
at the next `run` (item 1).

How the script works. The launcher exports six names:
- the base, entry and real file of the program;
- the base and file of its loader;
- `exclave_debug_hook`, a function it calls once before jumping into
  the program.

`src/gdb.py`, carried in `.debug_gdb_scripts`, is auto-loaded at launch
and at every exec of a launcher. It makes gdb pass `SIGSYS` without
stopping, and breaks on the hook. There it adds the program's symbol
file at its base and the loader's at its own. At the program's entry
it walks the loader's link map (`_r_debug` on glibc, `_dl_debug_addr`
on musl). It adds each library at its load address, resolving names in
the tree as the translator does and taking a wrapper's original. A
breakpoint on `r_brk` repeats the walk after every `dlopen`. `info
sharedlibrary` is empty because the launcher carries no `DT_DEBUG`.
With `set follow-fork-mode child` the same happens in `cc1`.

Where gdb was given the program, the script reads the name the program
was exec'd by at the launcher's second exec, from the kernel's copy of
its environment. When the process exits, the script makes that name
gdb's file again, since following that exec made the launcher its file
(7.6).

`perf record` needs nothing special and symbolises `cc1` down to
functions. perf cannot read the maps of a process under a different
AppArmor label, so run it under the same label as the program.


## 14. Alternatives considered

Each alternative below was weighed and rejected, most after being built
or measured. The reasons are kept so that a choice can be reopened when
the balance moves. This section is the home of every "why not", and
16.7 and 19 point here.

### 14.1 How the tree is projected

**User and mount namespaces.** A read-only bind mount of the tree at
`/` is the obvious projection, and its answers are what the launcher
imitates. It is unavailable where exclave is most needed: from an
ordinary terminal on Ubuntu 23.10 and 24.04, inside Docker's default
profile, and on many HPC hosts and hardened kernels (4.3, 15.7). A
second backend where namespaces are allowed would make an exclave
behave differently by machine and double the code. It would gain
nothing measurable on a compute-bound compile (16.8). Namespaces are
the test oracle (17 item 1), not a mechanism.

**A ptrace supervisor**, as PRoot and CARE use (15.1). Every
intercepted syscall stops the tracee twice and switches to another
process. The supervisor holds the ptrace slot, so nothing inside can
be debugged or traced. exclave services the syscall in the process
that made it.

**seccomp user notification** (`SECCOMP_RET_USER_NOTIF`). A supervisor
again, with a context switch per trap, slower than a signal. It cannot
change the target's registers, so `chdir` and `execve` would be
emulated rather than re-issued. seccomp_unotify(2) warns that calls
such as `open` "are vulnerable to ToCToU attacks".
`SECCOMP_IOCTL_NOTIF_ADDFD` (5.9, atomic with `SECCOMP_ADDFD_FLAG_SEND`
from 5.14) installs a descriptor the supervisor opened. That covers
`open` and nothing like `chdir`.

**Syscall User Dispatch** (`PR_SET_SYSCALL_USER_DISPATCH`, 5.11) is the
kernel's in-process `SIGSYS` mechanism, built for Wine. It dispatches
every syscall outside an exempt code range rather than a chosen set,
and costs the same signal as a seccomp trap. It is reset by "any fork
or exec of the existing process", so a child would run untranslated
between the two. Its documentation calls it "not a mechanism for
sandboxing system calls". It does show that in-process `SIGSYS`
emulation is a supported use of the kernel.

**libc interposition** through `LD_PRELOAD`, as fakechroot does
(15.1), sees only libc's exported functions. libc's internal opens, raw
syscalls, and static and Go programs escape it, and the loader works
before any constructor runs. A preload is visible to the program, and
keeping `EFAULT` needs the copy the handler makes anyway. Interposing
inside the exclave's own glibc would avoid the signal for
libc-mediated calls, with the same holes.

**Rewriting syscall sites** (zpoline, lazypoline, rr, 15.1) patches the
`syscall` instruction into a call to the handler after the first trap
at an address. The two-byte `syscall` on x86-64 has room only for
`call *%rax`. That needs a mapping at address 0, which is refused
without privilege (`vm.mmap_min_addr`). Patching longer sequences
changes the program's text under other threads, a debugger, a JIT and
any checksum. Rewriting would remove at most the signal, half of the
1.3 µs floor of a trap (16.2), and the trap stays for every site not
rewritten. A load-time rewriter such as SaBRe is the compatible shape,
since the launcher already loads the program. It is the lever if a
syscall-bound workload ever matters.

**FUSE or a union filesystem.** It needs the host's `fusermount`, and
cannot make the tree appear at `/usr`.

**`openat2` with `RESOLVE_IN_ROOT` as the resolver.** It cannot express
host-owned prefixes inside the root (8.1), and needs kernel 5.6. It is
the oracle for canonicalisation instead (17 item 2).

**Kernel-side loader substitution through BPF `binfmt_misc`** (15.3).
Registration needs root. Where a user may register it, it could
accelerate dispatch. It cannot be the mechanism, for the same
uniformity reason as namespaces.

### 14.2 How a program finds its loader and keeps its identity

**Relocating paths inside binaries**, as Spack and conda do with padded
prefixes (15.2). It works only for software that cooperates, since an
address can be computed arbitrarily. It must be redone on every move.

**Patching the interpreter string** (`PT_INTERP`) to an absolute path,
as udocker, uninative and Linuxbrew do (15.2), ties the tree to one
location. The location-independent string `/proc/self/fd/999`, with the
launcher held open on that descriptor, gives patched programs the
identity of a kernel exec. But the string has faults:
- it is per-process state that a program can close or reuse;
- it rests on an undocumented ordering inside the kernel's exec;
- a stray file on the descriptor runs the program on the host's
  loader, untranslated;
- a patched file run alone fails cryptically;
- scanners flag the string;
- it does not reach programs built inside the exclave.

Wrappers give shipped programs the same identity with none of this. A
wrapper is a hard link to the launcher at each executable's path, with
the original in `.real/` (6.1). The loader path (7.6) covers the rest.

**Copies with patched headers in a cache.** They need a cache
directory, which 6.1 forbids, for a benefit wrappers provide without
one.

**Mixed libcs with a per-file interpreter table.** No case needs it, and
`dlopen` with computed names makes the library-search hazard
unverifiable. An exclave has one libc, with data directories for others
(9, 13 item 8).

**A host world for programs on host paths.** Running a program the
exclave did not ship on the host's own libraries breaks `make check`
whenever the exclave's libc differs from the host's. It is also a
second mode to maintain. Inside an exclave there is one world.

**gdb's JIT interface, or a `DT_DEBUG` mirror.** gdb reads a JIT
symbol file at the addresses its sections carry, so a
position-independent program's DWARF would need relocating. A mirror
would make gdb look libraries up on the host's `/` and read the
launcher for a wrapper. The script the launcher carries (7.6) adds
every file at its base, originals included.

### 14.3 Inside the launcher

| Alternative | Why not |
|---|---|
| `chmod -R a-w` for read-only | The tree resists `rm -r`, loses its modes to version control and careless copies, and its owner can restore the bits. Refusal in the handler depends on nothing. Its price is 8.2's error precedence. |
| Resolving host symlinks in the host's domain | A host link into `/usr` would reach the host's `/usr`. Links resolve in the exclave's view. The kernel follows the identity files' host links, and the links in the identity directories, on the host (8.4). |
| A union of the host's trust directory and the tree's | Answers no one's directory. The tree's hash links would stand beside the host's, so an authority the host removed would still verify inside. A listing would merge two sets in an order neither has. The host's directory at its name, with the identity files the host lacks in it the exclave's, answers as the host's own directory does (8.4). |
| Binding the host's trust directory with its links resolved in virtual space, a `host` record | Its links are absolute paths into `/usr/share/ca-certificates`, which inside are the tree's. The directory would trust nothing the tree does not ship. A `host` record per target directory still misses `/usr/local/share/ca-certificates` and whatever another host's trust tool links to (8.4). |
| Honouring `clone3` by copying the signal frame onto the child's stack | The FPU save area must move with the frame, its pointer updated, or every new thread starts with a corrupt `MXCSR`. That ties the handler to the kernel's signal-frame layout on both architectures, which grows with each new register set, against the few traps per `posix_spawn` that `ENOSYS` costs (7.5.5). |
| Returning a program's handler straight to the trap site, the launcher's frames abandoned | Where the signal lands, the launcher may hold its walk's descriptors or the cache's lock. The frame the handler would return through carries the launcher's shadow-stack token (x86-64's, aarch64's GCS) where the program's is needed. The handler returns instead through the restorer's instructions in the handler-call slot, which the filter answers with an error, into the trampoline, and the launcher ends its call as the handler decided (7.5.7). |
| Calling a program's handler with a return into the trampoline's own code | Simpler, with no filter rule, but an unwinder finds no unwind information at the return address and stops there. glibc's cancellation would jump to its innermost cleanup buffer, past the cleanup handlers (C built with `-fexceptions`, Fedora's default) and C++ destructors in the frames between, an unlock among them, and a C++ exception from the handler would end in `std::terminate`. A return at the restorer's instructions is one libgcc and gdb take for the kernel's (7.5.7). |
| Editing the kernel's frame for the delivery in place | Needs the launcher's registers kept elsewhere while the handler runs, on every trap's stack. A frame of the trampoline's own, of the kernel's layout, leaves the kernel's frame holding the launcher's state (7.5.7). |
| Running a handler that did not ask for the alternate stack on the trap site's stack | As natively, but the launcher's frames stay live on the alternate stack meanwhile. A signal for an `SA_ONSTACK` handler, as Go installs every one, would be delivered at its top, over them. Narrowing the alternate stack instead has faults of its own, listed below the table (13 item 51). |
| One table of actions, an entry per signal | A `vfork` child's install would rewrite its parent's entry in the memory they share. Two threads installing at once could leave the kernel's action and the entry disagreeing. A slot per distinct handler and mask, never rewritten and named by the kernel's action through its stub, keeps each delivery's handler the one the kernel delivered for (7.5.7). |
| Keeping every signal that lands in a trap until its end | The signal would stay blocked through a call that waits: a Ctrl-C would not interrupt the open of a FIFO. `SA_RESETHAND` has also already reset the action the queued signal would meet. A signal waits only through the launcher's own work, and is let in before a call that can wait (7.5.7). |
| Blocking the program's handled signals by the `sa_mask` of the launcher's `SIGSYS` action | The kernel would do the blocking for nothing. But it gives a signal sent to the process to a thread that has it open, so a program's handler would run on a thread it does not natively run on, and a `siglongjmp` out of it would land on another thread's stack (7.5.7). |
| Copying the trap's floating-point state by a layout of the launcher's own | Ties the launcher to the save area's layout, as honouring `clone3` would. On x86-64 the presented frame's pointer names the trap's frame's save area. On aarch64 the trap's records are copied as they lie, by the length their own headers give, and copied back (7.5.7). |
| Reclaiming scratch by comparing stack pointers across threads | Meaningless across alternate stacks and coroutines. Liveness sweeps reclaim scratch instead (7.5.4). |
| Synthesising host entries into `getdents64` | Invents results. A listing would name what no directory holds, merged in an order no choice gets right for every program. Empty placeholders in the tree give `ls /` the same answer for free (8.3). |
| A canonicalisation cache shared across processes | Would save a few hundred `lstat`s per compile. But an inherited descriptor is visible to the program (descriptor counts, `close_range`, leak checks), and a file outside the exclave is state an edited tree makes wrong (14.5). |
| Caching host paths | A host directory can be replaced at any time. The one-step host check (7.4.4) gets most of the benefit without remembering anything. |
| Telling an empty top-level directory without reading it | The placeholders are how `ls /` lists the host's directories (8.3). Only a read says a directory is empty: its link count or size says so on some filesystems and nothing on others. A run reads each once (8.1 rule 7, 16.6 item 11), and the volatile ones never (8.1 rule 3). |
| Reading a top-level directory when a path first reaches it | Saves a start the reads it has no path into. But each process then has reads of its own, a read can fail in the middle of a call, for want of a descriptor, and the rule's table changes under its readers. Read once in a run, the directories cost a run's later starts nothing (8.1 rule 7). |
| Mapping a position-independent program just below the break the kernel left the launcher | The break would lie above the image with no call at all. But the image's place would be the break's draw, 1 GB wide, where the kernel's is `mmap`'s 28 bits. A kernel that puts a static PIE's break after its image leaves no room below it. The kernel's record of the image moves the break instead (7.3). |
| Giving the kernel the program's auxiliary vector with the rest of its record | One more field of the same call, and `/proc/<pid>/auxv` would describe the program. But `exe` stays the launcher's file, which only a capability changes, and a debugger reads the two together. gdb attached to a wrapped program then no longer places the launcher's symbols, and refuses to continue (13 item 62). |
| Dropping `getpid` and `gettid` per trap | About 100 ns a trap. But a process-wide value is wrong in a `vfork` child while a parent's thread is in its handler (7.5.4), and the launcher has no thread-local storage. |

Narrowing the alternate stack for the handler's run, rather than
running the handler on the trap site's stack, has faults of its own. It
leaves:
- windows on either side of the switch;
- a narrowed stack for good after a `siglongjmp` out of the handler;
- the handler's own `sigaltstack` calls overwritten;
- under `SS_AUTODISARM`, a nested trap's frame on another stack than
  its parent's, where the comparison of 7.5.4 could release a live
  chunk.

### 14.4 The environment

| Alternative | Why not |
|---|---|
| An environment allowlist | Users could not pass `CC`, `CPATH`, `MAKEFLAGS` or a CA bundle. Applied at every exec, it would break `ldd`, libtool and `fakeroot`. Path-valued variables resolve inside the exclave, so passing them is safe (6.2). |
| The user's locale, and `TZ` | Locale data is bound to its glibc's version. `LANG` would work only where the exclave ships the locale, and fall silently to `C` elsewhere. A zone name in `TZ` needs the exclave's `tzdata`, which few package closures pull in. Without it, glibc keeps the name with no offset. Three fixed values at the border (6.2) need no data, and the zone comes from the host's `/etc/localtime`, a TZif file any libc reads (8.4). |
| UTC inside, `TZ=UTC0` at the border | Needs no data either. But every timestamp a program prints or embeds is then in a zone that is nobody's on a host elsewhere, the difference a user meets first. The host's zone is a host fact like its users. A build that wants a fixed one takes `/etc/localtime` back with `own`. |
| Recording the maker's locale in the exclave | A manifest record for what a rule says. An exclave that wants another locale sets it in a wrapper script. |

### 14.5 The format and the tool

| Alternative | Why not |
|---|---|
| A generated index beside the manifest | Every record the launcher uses is readable from the tree in microseconds, and a tree edited without re-indexing would be silently wrong (6.3). |
| Layers at run time | A second root in the translator, a libc rule, a record naming another exclave's location and an unanswered listing question, to save disk. Composition is a copy at build time (11). |
| The tool fetching from archives | Acquisition has its own trust argument and failure surface. It is the step before the tool, `fetch` (10). |
| `from-source` with build recipes | The beginning of a distribution. A build script builds inside an exclave, and an exclave is made of the staging directory plus the runtime packages (10.2). |
| `env` and `entry` records | Both duplicate a file: a symlink in `/usr/local/bin`, a wrapper script, a symlink at the top of the exclave (6.2). |
| Several roots per CPU level, `chroot` re-rooting, maintainer scripts run in a scratch exclave | Two exclaves are two exclaves. A writable root would be a second world. A tree that needs its scripts run comes from outside (7.7, 7.8, 10.1). |
| A single-file form | A cache directory, which 6.1 forbids. `tar` makes a directory one file (6.6). |

## 15. Related work

The problem of 4.1 is a program bound to its host by its interpreter,
libraries, compiled-in data paths and environment. Other systems attack
it from two directions: projecting a tree onto the paths the program
expects, and relocating the program to expect others. This survey,
made in September 2026, gives what each system needs from the host and
how exclave differs. 15.5 compares them in one table, and 14 says why
exclave does not take their mechanisms.

### 15.1 Systems that project a tree

**PRoot, CARE and CDE.** PRoot is a user-space `chroot`, `mount
--bind` and `binfmt_misc` on ptrace. A supervisor rewrites the path
arguments of every syscall and, for `execve`, substitutes the pack's
loader. CARE runs a program once under PRoot, records every file it
touches and ships the archive with PRoot inside. CDE (Guo, 2011), the
first automatic packager, did the same. Its paper is the reference for
the completeness problems of trace capture that `exclave prune`
inherits (10.4). All three pay a ptrace round trip per intercepted
syscall. PRoot's seccomp acceleration "may exhibit problems in Linux
kernels above 4.0", in udocker's words, and udocker leaves it off.

PRoot is maintained (5.5.0, October 2026, adds `fchmodat2`).
**proot-next** reimplements it in Rust, with seccomp user notification
in place of most ptrace stops. A pool of supervisor threads performs
the real syscall. `execve`, `chdir`, `chroot` and unix-socket `bind`
and `connect` still take a ptrace stop. proot-next confines "paths, not
privileges", as exclave does, and stays a supervisor outside the
process (14.1).

**fakechroot, and the fakechroot engine of `guix pack -RR`.** An
`LD_PRELOAD` library interposes libc's path functions. For `execve`, it
runs the chroot's `ld.so` directly. Guix adds a wrapper that finds the
loader relative to itself, and an `la_objsearch` audit hook for
`ld.so`'s own search. Guix reports "very little overhead, and only on
file system function calls", against PRoot's "prohibitive" cost for
MPI and multi-threaded work. A preload sees only libc's exported calls
(14.1).

**udocker** runs container images without root through PRoot,
fakechroot, runc, crun or Singularity. Its fakechroot modes rewrite
each executable's interpreter with PatchELF to an absolute path, so
such containers "cannot be moved across hosts". exclave patches
nothing.

**`guix pack -RR`, nix-user-chroot, nix-portable, conty, junest** prefer
user namespaces and fall back to PRoot or fakechroot where they are
denied, so their behaviour varies by host. exclave's single mechanism
avoids that (4.3, 14.1).

**gVisor systrap** is gVisor's default platform from 2023. A seccomp
filter returns `SECCOMP_RET_TRAP` for every syscall, a stub `SIGSYS`
handler writes the request to shared memory, and the sentry in another
process services it. It replaced ptrace because "this alone proved to
be faster than using PTRACE_SYSEMU". exclave has the same trap shape,
but services the syscall in the process and traps only path-taking
syscalls.

**burrow and chroot-ng** have exclave's shape exactly, on aarch64
alone. A seccomp filter traps the path syscalls with `SIGSYS`, and a
handler in the process emulates them. A freestanding binary with its
own ELF loader maps the program and its interpreter, "without root,
user namespaces or ptrace". Both were written for Android without user
namespaces, to run a distribution's rootfs there. Both say they are not
a security boundary.

burrow measures one trap at about 1.1 µs on a tablet, 0.4 µs of it the
kernel's signal delivery. Against that it measures 40 to 64 µs for a
ptrace stop and 9.5 µs for a user notification served on the same
core. This is the ranking 14.1 gives.

Where they differ from exclave:

- they emulate a root user and parts of `/proc`;
- chroot-ng emulates `ptrace` for a guest's `strace` and `gdb`, and
  runs programs from `noexec` media through its loader;
- neither has the hard-link wrapper for identity (7.6), the read-only
  rule in the kernel's order (8.2), one source for two architectures,
  or a kernel oracle for its answers (17).

The in-process trap is not exclave's alone. The combination around it
is.

**Binary rewriting: zpoline, SaBRe, syscall_intercept, lazypoline,
rr.** zpoline's trampoline at address 0 needs a lowered
`vm.mmap_min_addr`. SaBRe rewrites at load time, and syscall_intercept
patches glibc under `LD_PRELOAD`. lazypoline (2024) keeps Syscall User
Dispatch as the exhaustive slow path and rewrites each site on its
first trap. That is the shape any acceleration of exclave would take
(14.1). rr allows a syscall only from a page holding an untraced
`syscall`. The launcher's syscall page (7.4.2) is that idea at a fixed
address, so that filters inherited across `execve` agree.

**Reverie and hermit**, Meta's interception framework and the
deterministic sandbox on it, are the state of the art for a ptrace
supervisor with seccomp assistance.

**MBOX** (Kim and Zeldovich, 2013) layers a private filesystem over the
host on seccomp and ptrace, and lets the user commit changes back. It
is the alternative to a tree read-only by refusal (8.2).

**Systrace, Janus, Ostia and "Traps and Pitfalls"** (Garfinkel, 2003)
are the security-interposition lineage. The paper's pitfalls are
exclave's test checklist (17 item 6). Its first, incorrect replication
of OS semantics, is the one no design escapes, and the reason for the
kernel oracles of 17.

### 15.2 Systems that relocate binaries

**exodus** bundles a binary and its libraries with "a small statically
linked launcher binary that invokes the relocated linker directly". It
addresses the interpreter and the libraries only, so gcc's `cc1` and
headers would not be found.

**sharun** is a modern exodus. Its `userland-execve-rust` maps the
bundled interpreter, builds the stack and jumps to the entry, as the
launcher's loader does (7.3). Its `--hard-links` option links the
launcher under each program's name "for correct /proc/self/exe".

**Ermine and Statifier** pack one program, its loader and libraries
(Ermine also its data files) into one executable. Each takes a single
program, and they are commercial or unmaintained.

**Spack and conda** relocate binary caches by rewriting `RPATH` and by
string replacement of the install prefix. Padding install paths to a
fixed length makes the replacement safe. Rewriting hard-coded strings
"is impossible to do generally since addresses could be computed
arbitrarily" (14.2).

**Yocto's uninative** is the largest production precedent for patching
interpreter strings. Every native tool restored from Yocto's
shared-state cache has its interpreter rewritten to a bundled glibc's
loader, "a way of allowing a single set of cross/native sstate to work
over multiple distros". The path is absolute, so the cache is tied to
the build directory, as **Linuxbrew**'s bottles are tied to the prefix
`/home/linuxbrew/.linuxbrew`.

**Cosmopolitan's Actually Portable Executables** carry a loader that
maps the program's segments "the same way the kernel does, based on ELF
phdrs", with raw syscalls and no libc. The launcher's loader is the
same idea applied to someone else's binaries. APE requires building
with Cosmopolitan.

**Zig** ships its libc as headers and sources, locates everything
relative to its own executable, and builds startup objects on demand.
It owns its compiler's source, which exclave does not (4.2).

**Plash** (Seaborn, 2005) ran unmodified programs on a modified glibc
that sent file operations to a server holding the authority. It
accepted early that owning the libc inside the environment is the price
of running unmodified programs. That is exclave's one-libc rule seen
from the other side (13 item 8).

### 15.3 The interpreter trick

**A custom `PT_INTERP` that loads the real loader.** tmp.0ut issue 2
documents the technique in an offensive context: `PT_INTERP` points at
one's own interpreter, which "maps the legitimate RTLD into memory and
updates the auxiliary vector accordingly" before handing over. This is
the launcher's loader (7.3), including the `AT_BASE` rewrite. It is
also evidence that glibc's loader tolerates being mapped by someone
else.

**nix-ld** is the closest existing implementation of the launcher's
loader. It is installed at `/lib64/ld-linux-x86-64.so.2` on NixOS so
that unpatched binaries run. It is `#![no_std]` and applies its own
relocations at startup. Started as an interpreter, it maps the real
loader, sets `AT_BASE` to its load bias and jumps with the original
stack pointer. Run directly, it `execve`s the real loader.

**BPF `binfmt_misc`.** Christian Brauner called a proposal to let
`PT_INTERP` be relative to the executable "ripe for malicious loader
injection attacks". He proposed instead a BPF `struct_ops` for
`binfmt_misc` (LWN, 2026), now in the kernel's documentation. A handler
has a `match` and a `load` program, and is registered in a user
namespace and usable only there. Its `L` flag loads a binary that asks
for a loader as a native executable. Its `T` flag hands the binary to
an interpreter through `AT_EXECFD`. Its documentation says the `L` flag
"is therefore not an enforcement mechanism".

This accepts that hermetic binaries need a substituted loader, through
a mechanism that needs a user namespace of one's own. That is the
constraint of 4.3 again. The launcher's wrappers and loader are the
analogue that needs none. The objection applies to exclave as to
`LD_PRELOAD`: an exclave is not a security boundary (3).

Each piece of the launcher exists separately: a no-libc loader that
maps the real `ld.so`, interpreter substitution at scale, and
hard-linked launchers for identity. They are found in nix-ld,
uninative, sharun and the tmp.0ut technique. burrow and chroot-ng
(15.1) also install a syscall translator before the real loader runs,
on aarch64. exclave claims no novelty. It is the combination its author
wanted and could not find, with the tests of 17.

### 15.4 Shadow wrappers

exclave puts a hard link to the launcher at every executable's path
and keeps the original in a `.real/` directory beside it (6.1). The
pattern is old. busybox and toybox are one binary under hundreds of
names. The kernel's `/proc/<pid>/exe` names the link that was executed,
the fact the wrapper design rests on. Other instances:

- Nix's `makeWrapper` moves a program to `.foo-wrapped`;
- ccache and distcc put a link under each compiler's name;
- `dpkg-divert` moves a file aside to `foo.distrib`;
- libtool's uninstalled wrappers keep the real binary in `.libs/`, so
  that `make check` runs programs before installation.

What exclave adds:

- The wrapper is the launcher itself rather than a script, so the
  kernel executes it with the program's identity and no interpreter is
  involved.
- The handler redirects every syscall but exec on a wrapper's path to
  the original, so tools inside the exclave never see the wrapper.
- `wrap` wraps scripts as well as ELF files, so a script cannot escape
  to the host's interpreter.

### 15.5 Comparison

The four bindings are those of 4.1.

| System | Interpreter | Libraries | Data paths | Environment | Privilege | Supervisor | Moves with a copy |
|---|---|---|---|---|---|---|---|
| Static linking | n/a | yes | no | no | none | no | yes |
| exodus | `ld.so` trampoline | yes | no | no | none | no | yes |
| Ermine, Statifier | embedded loader | yes | own VFS | no | none | no | yes |
| Spack, conda padding | patched path | patched | patched strings | no | none | no | needs re-patching |
| fakechroot, Guix engine | `ld.so` run directly | interposed | libc calls only | wrapper | none | no | yes |
| udocker F modes | patched to an absolute path | yes | fakechroot | wrapper | none | no | "cannot be moved across hosts" |
| PRoot, CARE, CDE | rewritten `execve` | yes | yes | wrapper | none | ptrace | yes |
| proot-next | rewritten `execve` | yes | yes | wrapper | none | notification threads, ptrace for exec | yes |
| burrow, chroot-ng (aarch64) | own loader, exec of itself | translated | translated | wrapper | none | no | yes |
| gVisor systrap | sentry | sentry | sentry | sentry | none, but a runtime | yes | image |
| bwrap, Guix userns, conty, junest | bind mounts | yes | yes | yes | user namespaces | no | yes |
| Docker, Podman | image | yes | yes | yes | daemon or user namespaces | yes | image |
| BPF `binfmt_misc` | kernel substitution | through the loader | no | no | a user namespace to register in | no | yes |
| **exclave** | launcher at every executable's path, originals in `.real/` | translated | translated | passed through minus loader and libc variables and `TZ`; `PATH`, `LANG`, `SHELL` fixed | none | no | yes, `cp -a` |

exclave, burrow and chroot-ng are the rows that are unprivileged, have
no supervisor, cover all four bindings and move with a copy. exclave is
the one of them on x86-64, and the one whose answers are checked
against the kernel's (17). Its nearest relatives are burrow and
chroot-ng for the trap, gVisor systrap before them, CARE for pruning,
and the wrappers of 15.4 for identity.

### 15.6 Kernel and library behaviour the design relies on

Read from source:

- **`fs/binfmt_elf.c`.** `load_elf_binary` reads the `PT_INTERP`
  string and calls `bprm_open_interpreter()` before
  `begin_new_exec()`. `begin_new_exec()` drops the old memory map and
  closes close-on-exec descriptors. The interpreter must be `ET_EXEC`
  or `ET_DYN`. The string must satisfy `p_filesz >= 2 && p_filesz <=
  PATH_MAX` and end in a NUL at `p_filesz - 1`. The kernel then uses it
  as a C string, so NUL padding after a shorter path is valid. The
  interpreter's own `PT_INTERP` is ignored. `AT_BASE` is the
  interpreter's load address, and `AT_EXECFN` is the filename passed to
  `execve` (7.3).

  The kernel loads an `ET_DYN` with an interpreter at
  `ELF_ET_DYN_BASE` plus `arch_mmap_rnd()` under `PF_RANDOMIZE`,
  aligned down to the largest `p_align` (`maximum_alignment`). It loads
  one without an interpreter at `mmap`'s base. It sets the break to the
  page-aligned end of the image, or to `ELF_ET_DYN_BASE` for an
  `ET_DYN` without an interpreter. With `randomize_va_space` above 1,
  `arch_randomize_brk` moves the break up by a random distance under
  1 GB on x86-64 and aarch64. `randomize_stack_top` (`mm/util.c`)
  lowers the stack's end by a random number of pages under
  `PF_RANDOMIZE`, and leaves it at `STACK_TOP` otherwise. `bprm_mm_init`
  (`fs/exec.c`) puts the exec'd name a pointer's size below it (7.3).
- **`kernel/sys.c`.** `prctl_set_mm_map` asks for a capability only
  when `exe_fd` is given. It checks the addresses against
  `mmap_min_addr` and `TASK_SIZE`, and the break against `RLIMIT_DATA`.
  It replaces the record's fields, keeping `saved_auxv` when
  `auxv_size` is 0. The single-field forms of `PR_SET_MM` need
  `CAP_SYS_RESOURCE` (7.3).
- **`kernel/signal.c`.** `force_sig_info_to_task()` resets the handler
  to `SIG_DFL` and unblocks the signal when it is blocked or ignored.
  `force_sig_seccomp()` uses `HANDLER_CURRENT` for `SECCOMP_RET_TRAP`,
  and keeps `HANDLER_EXIT` and `SA_IMMUTABLE` for the kill actions. As
  a result, a blocked `SIGSYS` is fatal and an installed handler is
  kept (7.5.1).
- **glibc `elf/rtld.c`.** The loader computes its own address
  PC-relative (`elf_machine_load_address()`) and never trusts
  `AT_BASE` for itself. `dl_main` recognises an interpreter-mode start
  when the program's entry is in `AT_ENTRY`. The loader takes its name
  from the executable's `PT_INTERP` string. When the soname differs, it
  chains a second name, so `DT_NEEDED ld-linux-x86-64.so.2` still
  resolves to the loaded interpreter when the string names another path
  (7.3).
- **musl `ldso/dlstart.c`.** The loader's base is `aux[AT_BASE]`,
  recomputed from `PT_DYNAMIC` only when that is zero. The launcher's
  `AT_BASE` rewrite is therefore required for musl (7.3).
- **`binfmt_misc`.** The `F` flag opens the interpreter when it is
  registered and spawns from the opened image. `O` passes the target's
  descriptor as `AT_EXECFD`. The kernel has held pre-opened
  interpreters since 2011.

### 15.7 Environment facts checked

**Ubuntu's user-namespace restriction.** Ubuntu 23.10 and 24.04 set
`kernel.apparmor_restrict_unprivileged_userns=1`: "applications
requiring unprivileged namespaces require explicit allowance by their
AppArmor profile". Only root can turn it off, and a reboot loses the
change. This matches the measurement of 4.3. The bypasses published on
oss-security in 2025 are bugs, not a mechanism to build on.

**HPC container tools.** Apptainer, Charliecloud and Enroot all need
unprivileged user namespaces, or in Apptainer's older mode a setuid
helper. None covers the host that denies user namespaces.

**Docker's default seccomp profile** is `seccomp/default.json` in
`moby/profiles` at commit `3c28324` (Apache-2.0). `scripts/inputs`
fetches it pinned by hash, and `test/docker_profile.py` runs an exclave
under it (17 item 5). For the syscalls the launcher needs:

| Syscall | Verdict |
|---|---|
| `seccomp`, `prctl`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `mmap` | allowed |
| `close_range`, `openat2`, `faccessat2`, `execveat`, `statx` | allowed |
| `process_vm_readv`, `process_vm_writev`, `ptrace` | allowed on kernels 4.8 and later, whatever the capabilities |
| `clone3` | refused without `CAP_SYS_ADMIN`; glibc falls back to `clone` |
| `unshare`, `mount`, `chroot`, `pidfd_getfd`, `bpf` | need capabilities |

The trap, the handling of `openat2` and the `process_vm_readv` copy
that keeps `EFAULT` (7.5.6) all work under the default profile. gdb
inside a container works too. The launcher's own filter refuses
`clone3` everywhere (7.4.2, 7.5.5). The profile blocks nothing the
design needs (12).

**Steam's runtime** documents the one case in which a closed
environment must import host libraries. Graphics drivers "come from
the host system", since the user-space driver must match the kernel's.
Steam loads them in an isolated namespace with libcapsule. GPU software
would need such an import, and is outside exclave's scope (13 item 9).

### 15.8 Sources

- [PRoot manual](https://github.com/proot-me/proot/blob/master/doc/proot/manual.rst); [CARE](https://proot-me.github.io/care/); [CARE paper, TRUST 2014](https://dl.acm.org/doi/10.1145/2618137.2618138)
- [CDE: Using System Call Interposition to Automatically Create Portable Software Packages, USENIX ATC 2011](https://pg.ucsd.edu/publications/CDE-create-portable-Linux-packages-short-paper_USENIX-2011.pdf); [CDE, LISA 2011](https://pg.ucsd.edu/publications/CDE-create-portable-Linux-packages_LISA-2011.pdf)
- [fakechroot(1)](https://manpages.debian.org/testing/fakechroot/fakechroot.1.en.html); [Faster relocatable packs with Fakechroot, Guix-HPC 2020](https://hpc.guix.info/blog/2020/05/faster-relocatable-packs-with-fakechroot/); [Invoking guix pack](https://guix.gnu.org/manual/1.5.0/en/html_node/Invoking-guix-pack.html)
- [udocker on PyPI](https://pypi.org/project/udocker/); [Enabling rootless Linux Containers in multi-user environments: the udocker tool](https://www.sciencedirect.com/science/article/pii/S0010465518302042)
- [Releasing Systrap, gVisor 2023](https://gvisor.dev/blog/2023/04/28/systrap-release/); [systrap README](https://github.com/google/gvisor/blob/master/pkg/sentry/platform/systrap/README.md)
- [zpoline, USENIX ATC 2023](https://www.usenix.org/conference/atc23/presentation/yasukata); [zpoline documentation](https://github.com/yasukata/zpoline/blob/master/Documentation/README.md); [SaBRe](https://github.com/srg-imperial/SaBRe); [syscall_intercept](https://github.com/pmem/syscall_intercept)
- [lazypoline: System Call Interposition Without Compromise, 2024](https://gulmezmerve.github.io/files/2024-lazypoline.pdf); [Engineering Record and Replay for Deployability (rr)](https://nimrodpar.github.io/assets/publications/rr.pdf)
- [Reverie](https://github.com/facebookexperimental/reverie/blob/main/README.md); [hermit](https://github.com/facebookexperimental/hermit)
- [seccomp_unotify(2)](https://www.man7.org/linux/man-pages/man2/seccomp_unotify.2.html); [Add seccomp notifier ioctl that enables adding fds, LWN](https://lwn.net/Articles/821351/)
- [Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html); [Emulating Windows system calls in Linux, LWN](https://lwn.net/Articles/824380/)
- [MBOX: Practical and Effective Sandboxing for Non-root Users, USENIX ATC 2013](https://www.usenix.org/system/files/conference/atc13/atc13-kim.pdf); [Traps and Pitfalls: Practical Problems in System Call Interposition Based Security Tools, 2003](https://cs155.stanford.edu/papers/traps.pdf); [Ostia, NDSS 2004](https://www.ndss-symposium.org/ndss2004/ostia-delegating-architecture-secure-system-call-interposition/)
- [exodus](https://github.com/intoli/exodus); [sharun](https://github.com/VHSgunzo/sharun); [Ermine: Statifier, static linking and Ermine](https://www.magicermine.com/sesl.html); [ELF statifier](http://statifier.sourceforge.net/)
- [Spack build caches](https://spack.readthedocs.io/en/v0.23.1/binary_caches.html); [spack.relocate](https://spack.readthedocs.io/en/latest/_modules/spack/relocate.html); [Strategies for Binary Relocation, Lobsters discussion](https://lobste.rs/s/2lnncd/strategies_for_binary_relocation)
- [uninative: Add uninative, OpenEmbedded commit](https://git.openembedded.org/openembedded-core/commit/?id=e66c96ae9c7ba21ebd04a4807390f0031238a85a); [Linuxbrew bottles](https://github.com/Linuxbrew/brew/wiki/Bottles); [Plash](http://plash.beasts.org/environment.html)
- [Cosmopolitan APE specification](https://github.com/jart/cosmopolitan/blob/master/ape/specification.md); [APE loader](https://justine.lol/apeloader/)
- [Preloading the linker for fun and profit, tmp.0ut 2](https://tmpout.sh/2/6.html); [nix-ld](https://github.com/nix-community/nix-ld); [nix-ld: a clean solution for issues with pre-compiled executables on NixOS](https://blog.thalheim.io/2022/12/31/nix-ld-a-clean-solution-for-issues-with-pre-compiled-executables-on-nixos/)
- [Bringing BPF to binfmt_misc, LWN 2026](https://lwn.net/Articles/1086947/); [binfmt-misc.rst](https://github.com/torvalds/linux/blob/master/Documentation/admin-guide/binfmt-misc.rst)
- [burrow](https://github.com/RickyTr99/burrow); [chroot-ng](https://github.com/sylirre/fake-chroot-ng); [proot-next](https://github.com/selkies-project/proot-next); [PRoot releases](https://github.com/proot-me/proot/releases)
- [fs/binfmt_elf.c](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c); [kernel/signal.c](https://github.com/torvalds/linux/blob/master/kernel/signal.c); [glibc elf/rtld.c](https://github.com/bminor/glibc/blob/master/elf/rtld.c); [musl ldso/dlstart.c](https://git.musl-libc.org/cgit/musl/tree/ldso/dlstart.c); [binfmt_misc admin guide](https://www.kernel.org/doc/html/latest/admin-guide/binfmt-misc.html)
- [Understanding AppArmor User Namespace Restriction, Ubuntu](https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007); [Ubuntu 24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/); [Three bypasses of Ubuntu's unprivileged user namespace restrictions, oss-security 2025](https://seclists.org/oss-sec/2025/q1/253)
- Docker's default seccomp profile: [`seccomp/default.json` in moby/profiles at 3c28324](https://github.com/moby/profiles/blob/3c28324314729dbade8287e868eef6338c42807a/seccomp/default.json)
- [Steam Runtime possible designs](https://github.com/ValveSoftware/steam-runtime/blob/master/doc/possible-designs.md); [Apptainer user namespaces](https://apptainer.org/docs/admin/main/user_namespace.html); [Charliecloud](https://charliecloud.io/latest/); [enroot requirements](https://github.com/NVIDIA/enroot/blob/main/doc/requirements.md)

## 16. Performance

This section gives what an exclave costs a program, where the cost
goes, and what the launcher does about it. The figures come from the
reference machine (2), with the tree on ZFS, and the gcc exclave of
`scripts/inputs`. They were measured in October 2026 unless stated. The
older kernels are the x86-64 rows of the matrix (12.1), run under KVM
on the same machine. 13 item 2 states the limitation, and 16.9 says how
to reproduce the figures.

### 16.1 The cost model

An exclave costs a program in four places:

1. **Every trapped syscall**, the path-taking ones (7.4.3). Each pays a
   `SIGSYS` delivery and return, the handler's fixed work, its own
   lookups while canonicalising, and the re-issued syscall (16.2).
2. **Every untrapped syscall.** The seccomp filter runs on it, unless
   the kernel's action cache (5.11 and later) has proved the answer
   constant for that syscall number (16.3).
3. **Every process start.** It pays the launcher's startup (7.2), its
   loader (7.3) and a cold canonicalisation cache. At the border it
   also pays the filter install (16.4).
4. **Everything else**, which costs nothing. The exception is a kernel
   that forces a speculation mitigation on a process that installs a
   seccomp filter. The launcher prevents that (16.5).

In summary (16.8):

- a trapped `stat` costs 2.1 to 3.9 µs, where the host's costs 0.3 to
  0.4;
- an untrapped syscall costs about 10 ns more than natively;
- a `posix_spawn` costs about twice the native time;
- small compiles cost a tenth to two fifths more;
- a compute-bound compile costs the same as natively.

### 16.2 What a trap costs

**The floor.** Two programs settle what a trap costs however well the
handler is written. In the first, a filter traps `getppid` and a
handler only writes the result. It costs 0.60 µs a round trip, against
45 ns for the plain syscall. In the second, the handler also makes the
launcher's three fixed calls, `getpid`, `gettid` and a
`process_vm_readv` of the path, and re-issues a `stat` on a fixed real
path. It costs 1.3 µs, against 0.41 µs for that `stat` natively. The
signal is half of the floor, and nothing a handler does removes it.

**Above the floor** is the handler's own computation. The trapped rows
of 16.8 give it by kind of path. A warm seven-component exclave-path
`stat` costs 2.46 µs, about 1.2 µs above the floor. It makes four
syscalls besides the trapped one: `getpid`, `gettid`,
`process_vm_readv` and the re-issue. The launcher compiles the
visibility rule (8.1) into one table at startup, and asks it once per
candidate component (16.6 item 3).

**Host paths** are not cached (7.4.4), since a host directory can
change at any time. A walk through them makes one `lstat` per
component, except where one `openat2` can stand in for the directories
ahead (16.6 item 4).

**Relative paths** first make `getcwd` and the search check of 7.4.3.
The walk then starts in the working directory as the kernel names it,
since that name has no symlink in it (16.6 item 5).

**A program's own filter** adds the judge call to every trap (7.4.2).
A warm exclave-path `stat` costs 2.13 µs in a process with no filter
of its own. Under a 152-instruction filter the program installed, it
costs 2.27 µs, 0.14 µs more. The extra is the kernel running the
program's filter and the launcher's once more, and a syscall that does
not execute. A process that installs no filter makes no judge call.

An untrapped `getppid` costs 53 to 54 ns with the program's filter and
without, since the action cache still proves it allowed. Natively that
filter takes it from 46 to 50 ns to 54 to 57, the seccomp entry any
first filter costs.

**What a small compile traps.** `gcc -O0 hello.c` through an exclave
makes about 900 traps, counted by `EXCLAVE_LOG`, from a working
directory nine deep (as in 16.8) with `TMPDIR` the checkout's
`build/tmp`. 335 of the traps are `readlink`, almost all answered
`EINVAL` on a directory. glibc's `realpath` reads every component of a
path as a link, so a path *n* deep costs *n* traps, and each trap walks
the path again. This is why `realpath` is the most expensive row of 16.8.

**Queries of an action** do not trap, and cost what they cost natively.
A query returns the launcher's stub (7.5.7, 13 item 20).

The trampoline's path outside a trap is the stub, the test of its
return address, the classification of the counter and the jump. It
adds 33 user instructions to a delivery, over a handler installed
directly as the launcher installed it before the trampolines: 67.6
against 34.6 per signal in user space. The count is `perf stat` over
100 000 `tgkill`s of a process to itself with a handler, on x86-64.
The test of the return address is seven of those instructions on
x86-64 and six on aarch64. In cycles the whole is within the kernel's
own variation from run to run.

**A signal during a trap** costs 160 ns beside its own delivery. The
160 ns are the trampoline's presented frame, its copies and comparison,
and the handler's return through the handler-call slot's refused
`rt_sigreturn`. A signal delivered inside a trapped `rt_sigsuspend`,
pending and unblocked by the call, costs 1.93 to 1.96 µs a round. It
cost 1.77 to 1.82 before the trampolines, and 0.70 natively.

Outside a trap, a signal pays the trampoline's few instructions and the
second stage for its `rt_sigreturn`, 15 to 20 ns. A `tgkill` to itself
with a handler costs 0.70 to 0.71 µs, against 0.68 to 0.70 before and
0.67 natively.

Every trap pays 50 ns for four things: the record's words, the
re-issue slot's check, the entry stub's write, and the second stage of
the filter for the `rt_sigreturn` of its own return. The action cache
no longer proves that `rt_sigreturn` allowed (7.4.2). A warm
four-component exclave-path `stat` costs 2.42 to 2.46 µs, 9.4 k
cycles, against 2.37 to 2.40 before.

The figures in microseconds here are the best of five runs of 100 000,
in three rounds. The rounds alternate native, the launcher before the
trampolines and this one, all at the machine's faster pace (16.9).

### 16.3 Untrapped syscalls and the filter

Every syscall runs the filter unless the kernel's action cache (5.11)
has proved the answer for its number constant. The cache can prove
that only where the answer depends on neither the instruction pointer
nor an argument. The filter's first stage is a binary decision tree on
the syscall number. Its leaf for every number the rule does not single
out is `ALLOW` (7.4.2 gives the program's size and how many numbers
that is). The action cache proves those numbers allowed and skips the
filter for them. Where the cache is absent, an allowed syscall runs
11.9 instructions on average and 27 at most.

An untrapped `getppid` costs 53 to 55 ns against 43 to 45 natively,
and `read(-1)` 54 against 46. What is left is the kernel's seccomp
entry, which any filter costs. The install takes 75 to 100 µs, most of
it the kernel compiling and checking the program.

`test/filter_test.c`, in the gate's unit step, runs the program in an
interpreter against the rule written out separately. It does so for
every number and the arguments each check reads, and asks of every
number what the action cache asks.

Why a tree: a filter that tests the instruction pointer first makes no
number constant for the action cache. An untrapped `getppid` then costs
78 ns against 43, and 1.5 µs against 84 ns on CentOS 7's 3.10, which
interprets the filter. A linear allow-list ahead of the page check
brings `getppid` to 56 ns, but doubles the install, to about 200 µs,
because the kernel builds its action cache by emulating the filter once
per number.

### 16.4 Process start

A `posix_spawn` of `/usr/bin/true` from inside an exclave costs twice
the native time, 256 to 264 µs against 131 to 135. Each process it
starts takes two thirds more page faults (`getrusage` of the children).
The figures are from seven rounds of 2 000 spawns pinned to one CPU,
November 2026. The rounds alternate native, this launcher, and one
that maps a program where `mmap` puts it and leaves the break (7.3).
That third launcher takes 256 to 267 µs. Placing the program as the
kernel does costs half a percent of a spawn's instructions, and no time
that these rounds tell. At the border the filter install adds 75 to
100 µs (16.3).

Stamps of the cycle counter in a scratch build show where the time
goes. The stamps are at the call, in the parent's exec handler, around
each syscall of the launcher's start and at the wait's return. The
figures are medians of 400 spawns pinned to one CPU, in a round where a
spawn took 277 µs against 134 natively:

- 21 µs from the call to the trapped `execve`. `clone3` is refused
  (7.5.5), and glibc's fallback resets each signal's disposition by
  hand: 64 `rt_sigaction` calls, two of them trapped.
- 6 µs for the exec handler (7.4.5).
- 36 µs for the kernel's exec of the launcher.
- 90 µs for the launcher's start (7.2).
- Then 114 µs for the loader `ld.so`, the program and its end. Here
  `ld.so`'s three path calls and two `fstat`s trap.

The start is 77 syscalls. It spends 50 µs in them and 42 µs between
them, its page faults included, so its syscalls are most of its time.
One syscall costs 0.2 to 1 µs in a process that has just started, and
a first read of a directory or a first mapping several times that. A
warm loop measures a fraction of these costs.

Of the start, the ownership set (8.1 rule 1) takes 11 µs. The read of
the tree's top level takes 9 µs. The read of the one directory the
start has a path into, the one the program lies under, takes 2 µs. The
one above the working directory is not read, since a start inside is
told the run's working directory and asks for none (8.1 rule 4).

The identity files' and directories' `lstat`s (8.4) and the rule's
table take 16 µs. That is twenty syscalls:

- one per file and per directory;
- one more for the target of each of the two files that are host
  symlinks on this machine;
- one for each directory on the way, in the tree, to the copy of Java's
  keystore, which this machine lacks.

If this machine had the keystore, the start would make sixteen.

The rest of the start:

- the search for the manifest and its read, 8 µs;
- the read of `/proc/self/exe`, 5 µs;
- the start's one mapping, its opening and the advice for the lock's
  page (16.6 item 12), 5 µs;
- the loading of the program and its loader, 41 µs. This includes the
  draw and the record that place the program (7.3), and the loader's
  name walked through the tree in a cache that is empty in a new
  process.

The start reads what it needs of the tree once:

- A volatile top-level directory is not read at all, since the host
  owns it whatever it holds (8.1 rule 3). Another is read by the run's
  first launcher alone, with the manifest and the identity files (16.6
  item 11).
- The manifest is opened where the search finds it, and read whole when
  it fits a page.
- The program's original is opened once. Its header, program headers,
  notes and `PT_INTERP` come from one read of its first page, as do the
  loader's.
- A classification makes its wrapper check from its own `lstat`
  (7.4.4).

The tables a start touches are sized to it (16.6 item 9). Its large
ones are parts of a reserve opened as they fill. The start maps that
reserve in one span with the cache's lock page and its first chunk
(16.6 item 12), and the arena's first block is the image's (13 item
60). Its buffers are one scratch chunk's, and the paths it keeps are
the arena's (7.2, 16.6 item 10). A wrapper of `true` run from outside,
from a host working directory, makes 151 syscalls, where the native
`true` makes 29 (`strace -f -c`, November 2026, the reference
machine).

In the parent, the exec handler reads the head of every environment
variable to drop the launcher's own. It reads the heads with one
`process_vm_readv` for up to 256 variables, rather than one call per
variable, which in a desktop session's environment of about a hundred
variables would be about a hundred calls. It reads a variable on its
own when the batch cannot read it whole, at the end of a mapping.

A spawn traps little. glibc's `posix_spawn` makes two trapping
`rt_sigaction` installs and one trapping `rt_sigprocmask`, and its
child's queries of the actions pass to the kernel (7.5.5, 7.5.7).
1 000 spawns take 1.90 G instructions, kernel and user, against 0.90 G
natively. With the program mapped where `mmap` puts it, they take
1.89 G. These counts are `perf stat`, three runs of each, alternated,
with the border's three variables as the environment.

100 000 spawns from one process leave its RSS flat: +232 to +280 kB,
against +200 to +236 kB natively, in two runs of `test/bench.py`. The
regression of 17 item 4 fails when 300 in a row grow the address space
by more than 256 kB, and measures no growth at all.

**The kernel's side** needs kernel symbols, which the reference machine
withholds from an unprivileged user. It was profiled on the
ubuntu-26.10 row of the matrix (12.1), kernel 7.3, the nearest of the
rows to the reference machine's. The VM ran under QEMU 8.2 with KVM,
the host's CPU passed through with its counters, two vCPUs and 2 GB.
The workload was `test/bench.py`'s spawn loop: five rounds of 2 000
spawns alternating native and the launcher, sampled every 200 003
cycles with call chains (16.9). Natively the loop spawns the original
of the exclave's own `true`, on the guest's loader and libc, since the
guest's `/usr/bin/true` is another program.

In the VM a spawn costs 1.6 times native, 562 to 611 µs against 356
to 383. It makes 89 page faults against 58, 247 syscalls against 39
and 12 signals against none. The kernel's instructions are 2.1 times
native, 1.74 M against 0.83 M a spawn (`perf stat`). Its cycles are
1.66 times, 2.06 M against 1.25 M. The user's cycles are 0.39 M against
0.21 M, the difference being the launcher's start and its handler.

The sampled runs cost more than the counted ones. The profile's kernel
time is 2 349 thousand cycles a spawn against 1 286. By the inclusive
time of the kernel's functions, the 1 063 more go as follows:

| Where | thousand cycles a spawn, native | launcher | share of the difference |
|---|---|---|---|
| the start's file syscalls: `readlinkat`, `newfstatat`, `getdents64`, `openat`, `process_vm_readv`, `close`, `read` | 54 | 494 | 41% |
| `mmap`, `mprotect` and `munmap`: the program and its loader mapped by the launcher | 296 | 473 | 17% |
| page faults | 305 | 473 | 16% |
| `execve` | 410 | 481 | 7% |
| the filter, run on each syscall the action cache does not settle | 0 | 71 | 7% |
| the signal of each trap, delivered and returned | 0 | 76 | 7% |

The counts are exact. The cycles are one run's, on a host in use. A
second run that day put each row within a quarter of these, in much the
same proportions. Process creation, exit and `wait4`, which the table
leaves out, cost the same on the two sides within that.

The start's file syscalls a spawn are these:

- Four `readlinkat`s. One reads `/proc/self/exe`, whose lookup builds
  the new process's entries in `/proc` and whose answer composes a
  path. The others read the tree's links on the way to the loader:
  `lib64`, the loader's own link and `lib`.
- The identity files' and the walk's `lstat`s (40 `newfstatat`).
- The reads of the tree's top level and of the two directories a
  spawn's paths reach (4 `getdents64`). Nearly all of their time is
  ext4's hashed directory order, which sorts a block of names to give
  the first.
- The opens of those directories, the manifest, the program and its
  loader (14 `openat`).
- Each trap's `process_vm_readv` (12).

The launcher makes 21 `mmap`s a spawn where `ld.so` natively makes 9,
at about 14 thousand cycles each. Its page faults, 31 more than native,
cost 169 thousand cycles more, the start's buffers being a scratch
chunk's (16.6 item 10). The filter's install is not in a spawn's cost,
since a process inside inherits its parent's filter.

The exec has no interpreter to load and a cheaper vDSO setup. Its
largest pieces land in different functions on the two sides, and from
one boot of the VM to the next. Natively they land in
`begin_new_exec`, about 150 thousand cycles against 40. Under the
launcher they land in the new address space's allocation
(`alloc_bprm`, most of it `mm_init` with its per-CPU counters) and the
stack's setup (`setup_arg_pages`): 135 to 169 and 82 to 102 against
next to none. An earlier boot had the native side's in
`setup_arg_pages`. The profile gives the two execs' totals, not the
reason their pieces lie as they do.

The same VM does not show what the reference machine's rounds show for
the top-level directories' reads (16.6 item 11). A launcher that read
all ten at its start made 27 more syscalls a spawn there, and 6% more
kernel instructions. Its kernel cycles and its time were the same
within the spread of the runs, about 2%. On ext4 an empty directory's
read costs little. What the reads of the others cost is the hashed
order, which is paid as before.

### 16.5 Speculative Store Bypass

Some kernels default to `spec_store_bypass_disable=seccomp`: from 4.17
up to 5.15 unless the distribution changed it, and on backports
before. On them, a process that installs a seccomp filter without
`SECCOMP_FILTER_FLAG_SPEC_ALLOW` is forced into Speculative Store
Bypass Disable, with every descendant. An exclave is not a security
boundary (3) and its programs did not ask for the mitigation, so the
launcher passes the flag. Where the kernel answers `EINVAL`, the
launcher installs without it (before 4.17; CentOS 7's 3.10 accepts it,
a backport).

A static probe on each x86-64 row of the matrix read
`Speculation_Store_Bypass` in `/proc/self/status`. It ran natively and
in an exclave whose filter is installed without the flag:

| Kernel | native | without the flag |
|---|---|---|
| CentOS 7, 3.10 | thread vulnerable | thread force mitigated |
| Ubuntu 18.04, 4.15 | thread vulnerable | thread force mitigated |
| Rocky 8, 4.18 | thread vulnerable | thread vulnerable |
| Ubuntu 20.04, 5.4 | thread vulnerable | thread force mitigated |
| Debian 11, 5.10 | thread vulnerable | thread force mitigated |
| Ubuntu 22.04, 5.15 | thread vulnerable | thread force mitigated |
| Debian 12, 6.1 | thread vulnerable | thread vulnerable |
| reference, 7.0 | thread vulnerable | thread vulnerable |

What forcing it costs: three small static compute loops, best of two,
on each of the five affected kernels.

| | `qsort` of 3 M ints | an LZ hash-chain matcher | a stack-machine loop |
|---|---|---|---|
| native | 0.28 to 0.30 s | 0.08 to 0.11 s | 0.06 s |
| in an exclave, without the flag | 0.29 to 0.31 s | 0.15 to 0.17 s | 0.34 to 0.35 s |
| in an exclave, with the flag | 0.28 to 0.30 s | 0.08 to 0.10 s | 0.06 s |

Without the flag the matcher runs 1.7 times slower and the interpreter
loop 5.8 times. Sorting, whose loads rarely follow its stores, does not
care. With the mitigation forced by `prctl`, a context-mixing
compressor on a 1 MB trace takes about 40% more on the reference
machine (1.73 to 1.78 s against 1.22 to 1.38 s). With the flag,
programs in an exclave run at native speed on these kernels.

### 16.6 Optimisations

These are the mechanisms the launcher has for speed, by payoff. Each
comes with what it buys and the check that holds it. 16.8 has the
figures of the launcher as a whole.

1. **`SECCOMP_FILTER_FLAG_SPEC_ALLOW` on the install** (16.5). Code
   whose loads follow its stores runs at native speed on the five
   kernels that would force the mitigation, rather than up to 5.8 times
   slower. Check: `speculation_unchanged`, on every matrix row.
2. **The filter as a decision tree on the syscall number** (16.3). The
   action cache skips the filter for every number allowed by number
   alone, and an untrapped syscall costs about 10 ns over native.
   Check: `test/filter_test.c`.
3. **The visibility rule compiled once.** The rule matches a path
   against the `own` and `host` records, identity files and
   directories, volatile directories, the exclave's own directory and
   the working directory given to the host. Each of these is an entry
   of one table, built at startup and only read afterwards. A path's owner is its longest matching prefix,
   looked up at its `/` boundaries in one pass. The walk asks once per
   candidate, and builds a real path only for a component it has not
   yet remembered (8.1, 7.4.4). The same rule as linear scans would be
   about forty comparisons, asked five to eight times per component.
   It would make a seven-component exclave-path `stat` 4.9 µs rather
   than 2.4. Check: the resolution oracle and the syscall probe (17
   items 2 and 7).
4. **Host directories checked in one step** (specified in 7.4.4).
   Where the directories ahead of a walk are all plainly the host's,
   one `openat2` with `RESOLVE_NO_SYMLINKS` stands in for their
   `lstat`s, and where the last component is the walk's to look up, for
   its `lstat` too. A `stat` is asked of the descriptor. The walk
   handles anything the `openat2` cannot vouch for. Kernels before 5.6
   keep the walk.

   Taking in the last component makes a `stat` of a file eleven
   directories deep 3.2 µs rather than 3.9, and an `open` of it 3.7
   rather than 4.2, the least of nine alternated rounds of 40 000. A
   missing name there costs the same as before within 3%. Checks:
   `host_walk_one_step`, which fails where the launcher could use the
   check and does not, `host_name_looked_up_once`, and
   `casefold_alias`.
5. **Relative paths start from the working directory as the kernel
   names it.** `getcwd` and `/proc/self/fd/N` return a path without
   symlinks, so the walk starts with that directory resolved, unless
   the name could mislead (7.4.3). The walk does not walk the
   directory's ancestors again from the root, which the kernel never
   does. Check: `bind_mount_alias`, from a working directory inside a
   bind mount of the tree. A launcher ignoring the mount condition
   writes through that mount.
6. **Exec and startup trimmed** (16.4).
   - The environment's heads are read in batches.
   - The exec's wrapper check is the walk's remembered answer.
   - The loader reads the program's notes through the descriptor it
     maps from, out of one read of its first page.
   - An identity file is `lstat`ed once.
   - A volatile top-level directory is never read.
   - The manifest is opened once, and read without a stat or a
     mapping.

   Checks: `exec_vectors` places a variable at the end of a mapping.
   `start_reads_once` fails on a start that reads a volatile
   directory, opens an original twice, stats the manifest or `lstat`s
   a real path twice.
7. **Paths through the tree's real root start at the root.** A program
   that finds its files from its `argv[0]`, as gcc does, spells them
   through `<exclave>/tree/` when run by that path from outside. The
   launcher knows that name from `/proc/self/exe`, so such a path
   starts at the root after one `faccessat` of the exclave's directory.
   The `faccessat` keeps the walk's answer where a directory above the
   tree is not searchable, or the exclave was moved while it runs
   (7.4.4). An `openat2` with `resolve` flags still walks. A small
   compile makes about 1 000 `lstat`s rather than 4 339. Check:
   `real_root_is_the_tree`, with that spelling and its relative and
   doubled-slash forms.

8. **`readlink` of an exclave path answered from the cache.** The walk
   has classified the path's last component (item 3). A directory, a
   file or a wrapper then answers `EINVAL`, and a symlink its
   remembered text, without the re-issue. glibc's
   `realpath` reads every component of a path with `readlink`: 335 of
   a small compile's about 900 traps (16.2). Each is now one trap and
   no syscall. Check: the probe's `readlink` groups, and `realpath` in
   16.8.

9. **The tables a start touches are sized to it.** The rule table
   (item 3) uses the first slots of its array: at least twice what the
   start can place, a power of two. In the gcc exclave that is 128
   slots and one page, rather than 2 048 and twelve pages. Each page is
   faulted in twice, as a lookup reads it and then an entry writes it.

   The canonicalisation cache (7.4.4) starts in a table of 256 slots,
   one page, where `true` puts a few dozen entries. The insert that
   would fill it past seven eighths copies its entries into the full
   table of 16 384 slots, and publishes that. A compile, about a
   thousand entries, pays for the copy once.

   The cache's strings and its full table are parts of one reserve
   mapped without access. The strings are opened 64 KB at a time as
   they fill, and the full table when the first fills, so that a start
   charges `RLIMIT_DATA` with what it uses (13 item 60). A reader uses
   the table it loaded, and a table replaced is never written again.
   Checks: the copy in `test/cache_test.c`, every entry answering after
   it, and the page faults of a start (16.4).

10. **The start's buffers are one scratch chunk's** (specified in 7.2).
    A buffer for a path is a page. A page first touched is a fault,
    about 0.4 µs on the reference machine with its release at exit.
    Were the start's own buffers statics of the image, and the
    exclave's paths each a buffer, every start would take two dozen
    faults for them. Instead the start:
    - claims the chunk the program's first trapped call would map, and
      uses its buffers in turn;
    - keeps the exclave's paths as strings in the arena, on the page
      the manifest's strings are on;
    - puts the state's tables after its fields, so that the fields and
      the entries an exclave has share a page;
    - inside, closes the environment's vector up in place rather than
      map a copy.

    A process `posix_spawn` starts then takes 26 page faults fewer, and
    a spawn 6% less time, in five rounds of 2 000 alternated. The
    image's `.bss` is 181 KB rather than 366 KB, and `RLIMIT_DATA` is
    charged with it (13 item 60). Check: `start_page_faults`, which
    fails past 50 faults more than native. On a kernel before 3.15 the
    bound is 80, since each page of the launcher's file is a fault of
    its own there.

11. **A run's world is gathered once** (specified in 8.1 rule 7). To
    build the rule, a launcher needs the manifest, a read of each
    top-level directory that is not volatile, and an `lstat` or more
    for each identity file and directory. The run's first launcher makes
    those calls and tells every other in one variable (7.4.5), which a
    start reads in place of all of them.

    A spawn of `true` inside makes 26 syscalls fewer than where each
    launcher gathers the world but for the directories it has no path
    into, 182 against 208. It takes 8.6% fewer instructions, and 329 to
    333 µs against 368 to 382, in seven alternated rounds of 2 000 on
    one CPU. A start at the border reads every directory and makes 27
    syscalls more, some 20 µs. Checks: `world_gathered_once`, which
    counts what a run of five programs reads under `strace`, and
    `start_reads_once`.

12. **The start makes one mapping for the lock page, its first chunk
    and the reserve.** The cache's lock page (7.4.4), the scratch chunk
    the start holds (7.2) and the reserve (7.3) were three mappings,
    and an opening for the cache's first strings. They are one span.
    One call maps it without access and without a reservation.
    A second opens it from its start: the lock page, the chunk and the
    first 64 KB of the strings, which begin the reserve. That is two
    calls where there were four, and three mappings in the process
    where there were four. Under a limit on the address space or on
    data, the span or its opening may not be had. Each of the three
    then maps its own when it is needed, as a later chunk does, so the
    limits a start runs under are as they were (13 item 60). The three
    calls are 5 µs of a start (16.4). Check: `start_maps_once`.

13. **A missing name is looked up once.** The walk finds the
    name missing and remembers it (7.4.4). A `stat`, an `access`, a
    read-only `open` and the other calls that only read then answer the
    walk's error without a re-issue. That holds for a call whose handler
    has made every check the kernel makes before its lookup. The
    `*xattrat` calls, `file_getattr`, an `inotify` or `fanotify` watch
    and `AT_EXECVE_CHECK` have checks that are the kernel's by its
    version, and are re-issued. The `stat` of a missing header costs
    about a quarter less: 1.5 µs rather than 2.0, the least of seven
    alternated rounds of 40 000. Such an `open` with no descriptor left
    is 13 item 68. Check: `missing_looked_up_once`.

    A host name the walk looked up and found missing is not looked up
    again either, but for an `open`, whose `EMFILE` stays the kernel's,
    and a path the kernel is to walk from a descriptor. Check:
    `host_name_looked_up_once`.

Items 4 and 7 are shortcuts past the walk. A shortcut drops every
question the walk asked, the ones nobody wrote down included. Each
therefore asks the kernel what it actually reached. Item 4 reads back
the kernel's name for what it opened, about 0.7 µs per host chain, and
item 7 makes its `faccessat`. That costs a small compile about a
millisecond of CPU.

### 16.7 What is left alone

Each of these would cut a cost of 16.1 and is not done, for the reason
the pointer gives.

- Rewriting syscall sites: at most the 0.6 µs signal (14.1).
- A seccomp user-notification supervisor, or Syscall User Dispatch
  (14.1).
- libc interposition through the exclave's own glibc (14.1).
- A canonicalisation cache shared across processes (14.3).
- Caching host paths (14.3).
- Telling an empty top-level directory without reading it (14.3).
- Dropping `getpid` and `gettid` per trap (14.3).
- The one-step host check before 5.6, through an `O_PATH` open read
  back from `/proc/self/fd`: possible, and not built (16.6 item 4).
- Deciding which identity files and directories are the host's at
  each call rather than at a run's start (13 item 18). The
  directories on the way to one the host has are directories to the
  walk whether or not the tree ships them (8.4). To decide at each
  call, the walk would have to ask the host about the name at every
  such directory, or else treat them as directories for an absent one
  too, which changes answers in a tree made by hand.
- The handler's `.real/` question after a trapped `fstat` (8.3): one
  `newfstatat` per `fstat` of a file, two per start of a dynamic
  program. Telling a directory from a file first needs the program's
  buffer read back, which is as many syscalls.

A profile of thirty `gcc -O0 hello.c` through the gcc exclave,
November 2026, finds no hot spot in the launcher's own code. That code
is 7% of the samples: the walk, the rule table, the cache and string
copies, with no function above 1.5%. Against native, the user's cycles
rise 14% and the kernel's 85%. The kernel's rise is most of the
overhead: the signal, the fixed calls of each trap, the walk's
`lstat`s and process start. Of a compile's extra syscalls, 591 are the
one-question check of the directories above the tree (16.6 item 7).
That is one for each path spelt through the tree's real root, as gcc
spells its own files.

A profile of the spawn's kernel side with kernel symbols (16.4) finds
the same. What an exclave adds to a spawn in the kernel is:

- the start's own syscalls, two fifths of it;
- the launcher's mapping of the program and its loader, and its page
  faults, about a sixth each;
- the exec, the filter and the signals of the start's traps, about a
  fifteenth each.

If overhead matters again, the next steps are these:

- fewer of the start's syscalls, the items above included, and the
  `readlinkat` of `/proc/self/exe`, whose lookup builds a new process's
  entries in `/proc`;
- fewer of the start's mappings, about 14 thousand cycles each;
- the exec's allocation of its new address space, which the profile
  charges the launcher's exec and not the native one, once the reason
  is understood;
- then glibc's `realpath`, which costs *n* traps for a path *n* deep.

### 16.8 Measured results

The figures are from November 2026, with the machine otherwise idle.
The rows are from two runs of `test/bench.py --launcher`, each the
best of three, and the better of the two is taken (the `sqlite3.c` row
from the second, with `--sqlite`). The runs work from a working
directory nine components deep, with the compilers' temporary files in
`/tmp`. Each per-call row runs native and then the exclave in the same
run, and the compile rows alternate native and exclave runs. Both
arrangements let the two columns of a row see the same pace.

| Workload | native | exclave |
|---|---|---|
| `stat()`, three-component exclave path | 315 ns | 2.07 µs |
| `stat()`, seven-component exclave path | 352 ns | 2.62 µs |
| `stat()`, ten-component host path | 406 ns | 3.92 µs |
| `stat()`, relative name, working directory nine deep on the host | 278 ns | 3.08 µs |
| `realpath()` of that working directory | 1.69 µs | 23.3 µs |
| `getppid()`, untrapped | 45 ns | 54 ns |
| `posix_spawn` of `/usr/bin/true`, alternated runs pinned to one CPU (16.4) | 131 to 135 µs | 256 to 264 µs |
| 100 000 `posix_spawn`s from one process, RSS | +200 to +236 kB | +232 to +280 kB |
| thirty `gcc -O0 hello.c` | 0.74 s | 0.80 s |
| a 61-file project, `-O1 -c` each then link | 0.61 s | 0.86 s |
| `gcc -O2 -c sqlite3.c` | 14.09 s | 13.41 s, identical object |
| syscalls for one `gcc -O0 hello.c`, all processes (`strace -f -c`) | 2 651 | 13 130 |

Thirty small compiles, each a compile and a link, cost 8% more than
natively, and 16% in the other run. The 61-file project, a compile to
an object for each file, costs 41% more. Either way that is 2 to 4 ms
for each run of the compiler. The compute-bound compile runs within
noise of native and produces an identical object, also on the kernels
that would force the speculation mitigation (16.5).

A `posix_spawn` costs twice native. That figure is from seven rounds of
2 000 spawns pinned to one CPU, alternating native, the launcher and
one that places nothing (16.4). The row is not `test/bench.py`'s, and
the syscall counts come from the command the row names, run by hand.
The syscall count moves with the depth of the compiler's temporary
directory, not with the working directory's, since its temporary files
are walked on the host.

What is left of a small compile's overhead, by `strace` and
`EXCLAVE_LOG`:

- about 900 traps at the 1.3 µs floor from a working directory nine
  deep, under the conditions of 16.2, 335 of them glibc's `readlink`s
  of `realpath` (16.6 item 8);
- five process starts, each more the kernel's exec, page faults and
  process creation than the launcher's code (16.4);
- the launcher's own walk (16.7).

**Real software.** `test/realsoft.py` builds zlib, Lua, SQLite (with
autoconf and libtool) and re2c (with autotools and C++). It builds each
from its source twice: by the host's toolchain, and by a gcc exclave's
through the exclave's own shell. It then runs the project's own test or
its result, which pass in both. Configure scripts, which spawn a
process for each test, are where the exclave's builds cost most.
Everything a build touched, `/tmp`, the source directory and the
working directory, resolved without a manifest record being added.

**The command.** These figures are for the gate's gcc exclave (159 MB,
709 ELF files), best of five, November 2026, on this machine's 16
threads. `wrap` of the unwrapped tree takes 0.18 s, `check` 0.11 s and
`hash` 0.05 s. The listing and the hashing run on eight threads (10.5).

A second tree has 105 204 files and links: the gcc exclave with
100 000 small files added in 100 directories. On it `hash` takes
0.30 s and `check` 0.40 s. `prune` to a log naming half of the added
files takes 1.8 s, the kernel's unlinks and stats most of it. On that
tree the kernel's opens, reads and stats are most of the hash too.

### 16.9 Reproducing

- The reference machine's CPU, under the `powersave` governor, swings
  about threefold in pace between runs. For that reason no figure
  compares one run's wall clock with another's. A figure is taken in
  cycles or instructions (`perf stat`), or from runs alternated so that
  both sides see the same pace. A loop of spawns is also pinned to one
  CPU (`taskset`). Unpinned, one launcher's spawn took 502 to 514 µs on
  one day and 634 to 738 on the next, against a native 226 to 250 on
  both, the machine idle each time.
- `test/bench.py --exclave EXCLAVE [--sqlite PATH] [--launcher
  LAUNCHER]` prints the per-call and compile rows of 16.8, best of
  three. It measures native against a copy of the exclave relinked with
  the given launcher (by default `build/launcher`). The exclave must
  contain gcc-13. The host's `gcc-13`, else its `gcc`, gives the native
  column. `--sqlite` names the `sqlite3.c` amalgamation
  `scripts/inputs` extracts. To compare two launchers, run it once with
  each.
- `test/realsoft.py --exclave EXCLAVE --src INPUTS/src`, where `INPUTS`
  is the directory `scripts/inputs` filled, builds the projects of
  16.8.
- `test/vm_run.py --script SH FILE...` runs a script beside the given
  files on every x86-64 kernel of the matrix. The first table of 16.5
  comes from a static program that prints the
  `Speculation_Store_Bypass` line of `/proc/self/status`, run natively
  and through `EXCLAVE/.exclave/launcher`.
- `EXCLAVE_LOG` (6.2) lists every trap of a workload with its path,
  which is how the traps of 16.2 are counted. `strace -f -c` counts the
  syscalls.
- `perf record` names the launcher's functions only when the exclave
  carries an unstripped launcher. With the stripped `build/launcher`,
  `perf` folds the launcher's code into the few symbols it exports,
  `_start` and `exclave_debug_hook` among them.
  Make the copy with
  `tree.fresh_exclave(SRC, DST, launcher="build/launcher.debug")`.
- `scripts/profile-spawn --exclave EXCLAVE` gives the kernel's side of
  16.4. It boots the ubuntu-26.10 row (`--row` names another), installs
  the guest kernel's `perf`, and lifts `kernel.kptr_restrict` and
  `kernel.perf_event_paranoid` there. It then runs `test/bench.py`'s
  spawn loop natively and through the launcher in alternated rounds:
  plain, under `perf stat` and under `perf record -g`.
  `build/profile/profile.md` holds the conditions, the counts, and each
  side's kernel functions with their difference a spawn. `--local` runs
  the same on the host, without kernel symbols where it withholds them.

## 17. Testing

The launcher reimplements part of the kernel's path walk, so the tests
take their expected answers from the kernel wherever possible, not from
the person who wrote the test. The kernel gives the expected answer on
a read-only bind mount of the same tree, or through `openat2`
resolving with chroot semantics. Where the kernel cannot be the
oracle (signals, threads, nesting, the border), a named regression
states the expected answer and gives the reason.

The seven items below are the strategy. Source comments cite them as
"17.4" and "17.7", meaning items 4 and 7. After them come these parts,
each opening with its name in bold:

- what implements each item;
- the requirements, and running it;
- the gate, and what lies beyond the gate;
- the suite and its fixture;
- the probe and the exerciser;
- the kernel matrix and its emulated rows;
- the hosted runners;
- the example runs;
- the rules that hold the suite together.

1. **Namespaces as the oracle.** Where user namespaces are available
   (on the reference machine and in most of the matrix VMs), a workload
   runs twice: once under `bwrap` with the unwrapped tree bound
   read-only at `/`, and once under the launcher. The driver compares
   the exit status and the output. The read-only bind is the oracle for
   8.2's error matrix. It runs on every kernel of the matrix that has
   user namespaces, because the order in which the kernel checks for
   errors differs between kernels.
2. **The kernel as the oracle for canonicalisation.** `openat2` with
   `RESOLVE_IN_ROOT` resolves a path with chroot semantics. Random trees
   full of symlink mazes, `..` and trailing slashes are resolved both
   ways. The results are compared for the subset that stays inside the
   exclave.
3. **Grammar property tests** as stated in 6.2, plus mutated manifests
   for both parsers. The launcher's manifest parser is the one place
   where a malformed byte meets freestanding C on every exec.
4. **Named regressions.** Most are programs that compute, not just
   spawn. The rest exercise the tool. Each asserts the kernel's answer
   or the rule's. They fall into groups, in `test/regress_*.py`:
   - *signals and threads*:
     - `SA_ONSTACK` handlers that trap;
     - a FIFO `open` interrupted by `SIGINT` or left by `siglongjmp`;
     - the trapped signal syscalls answered in the kernel's order;
     - a timer, a child process and a sibling thread raining signals
       on loops of trapped calls, with every disposition and the
       restart rules;
     - the alternate stack at each size, with `SS_AUTODISARM` and a
       handler landing on it (13 items 30 and 51);
     - `vfork` and `clone` children trapping on stacks down to 2 KB,
       and a thread on the least stack its libc allows (13 item 30);
     - `pthread_cancel` and `pthread_exit` unwinding through a
       blocking trap;
     - a deferred `pthread_cancel` of a thread blocked in a trapped
       open, which musl and glibc judge by the counter in the frame;
     - the frame a handler finds for a signal that lands in a blocking
       trapped open, with and without `SA_RESTART`, outside any trap,
       and in a rain on stats of a long path (7.5.7, 13 item 58);
     - a handler that redirects a blocked call, and one that redirects
       at a listing's call, which is then not made (7.5.7, 13 item 58);
     - a second signal landing as a handler returns;
     - signals raining on `stat`s of a deep host path, whose handlers
       `siglongjmp` out, look for the lowest free descriptor, read their
       `siginfo` or are installed for one delivery, and the order of
       real-time signals (7.5.7);
     - a handler that changes its mask in the frame, one that
       `siglongjmp`s out, and one that unwinds;
     - installs from a `vfork` child and from two threads at once, an
       install's old action as written, and a query's the launcher's;
     - a handler called by another through the stub a query returned;
     - Go forwarding a fault in C code to the handler C installed
       (`test/progs/go_fwd.go`);
     - an ignored signal across `execve` and `SA_RESETHAND`;
     - an unwind from a handler for a signal that lands during a trap,
       which runs the trap site's cleanup handlers and destructors,
       the regression built from the measurement of that layout
       (`test/progs/unwind_frame.c`);
     - a handler that blocks `SIGSYS` in its frame (13 item 20);
     - Go's goroutines beside a collector;
     - 64 threads trapping at once, and threads trapping while another
       spawns;
     - a descriptor-relative path looked up while its directory's
       parent is renamed, in both forms of the walk (16.6 item 5). The
       walk from the root, under a second mount of the tree's
       filesystem, failed on the matrix's btrfs row until the failed
       walk was re-issued as given;
     - the scratch pool under contention (`test/scratch_test.c`);
     - the path walk and the visibility rule on a few hundred small
       filesystems made in memory, each a host and a tree full of
       links, with identity files and directories present, absent or
       linked. Every path is resolved by the launcher's own sources and
       by a plain statement of 7.4.4 and 8.1 that has no cache, no
       table and no shortcut. A difference is printed in the smallest
       filesystem that still shows it (`test/walk_test.c`);
     - the cache's growth from its first table, and its lock across
       `fork` (`test/cache_test.c`).

     Only the rain reaches the rare places a signal can land: the
     entry stub before its record, its tail between the test and the
     write, the launcher's restorer, and a stub before its handler.
   - *spawning and exec*:
     - 300 `posix_spawn`s in a row, which must leave the address space
       as it was (16);
     - the page faults of a process started inside, against the same
       program's natively (`start_page_faults`, 16.6 item 10);
     - `fexecve`, `memfd` and unlinked files;
     - scripts with and without `#!`, and with `#!` lines the kernel's
       buffer cuts;
     - a program, a loader or an interpreter under a data directory;
     - `PATH` search, faulty argument vectors and unusual images;
     - the identity a program exec'd from inside gets;
     - another process's `exe` link, among them that of a process
       running a wrapped script whose relative interpreter the reader
       cannot resolve;
     - a program's memory against the kernel's layout (`mem_layout`,
       `exec_auxv`, `layout_without_the_record`, 7.3, 13 items 59 to
       62): the image at the kernel's own address without
       randomization, and the break above it; the kernel's record of
       the image; a start under lowered `RLIMIT_AS` and `RLIMIT_DATA`;
       and a start with the record or the random draw refused by a
       filter around the launcher;
     - gdb attached to a program inside, which reads the launcher and
       lets the program run on (`gdb_attach`, 13 item 62);
     - a path, a vector and a variable that end where their mapping
       does, read with `process_vm_readv` and through the pipe
       (`mem_edge`, 7.5.6);
     - descriptors and processes around trapped calls (`fd_procs`):
       the lowest free number at a soft limit's edge and after
       `close_range`, other processes' links, `clone`, thread and
       `posix_spawn` working directories, descriptors passed and
       taken, and wait statuses;
     - the run's working directory (`cwd_given_for_the_run`, 8.1 rule
       4). Programs started after a `chdir` elsewhere see it alike
       through a shell, the positional entry and a wrapper it execs. A
       run that started with none is given none, and another
       exclave's run has its own.
   - *the launcher and its filter*:
     - a CET-marked program inside with the shadow-stack tunable set,
       reporting whether glibc enabled one (13 item 49);
     - a blocked or sent `SIGSYS`;
     - a start under a policy against memory made executable
       (`mem_policy`, 7.4.2);
     - launchers of two filter versions refusing to nest, and running
       side by side (13 item 45);
     - a child that asks to be traced and execs, by `vfork` and by
       `fork` (7.4.5, 13 item 54);
     - a tracer's reading of its tracee's `exe`, and gdb's breakpoints
       inside, given the launcher or the program itself, run after run
       (7.6);
     - a program installing its own filter;
     - the speculation state;
     - `x28` as a signal landing mid-trap finds it on aarch64 (7.5.3);
     - the vector state across a trapped call, and in a handler's
       frame during one, on aarch64 with SVE (7.5.7);
     - an adversarial program (`adversarial`), which also runs the
       handler's deepest paths on Rust's alternate stack;
     - a start that reads what it needs of the tree once (16.4);
     - the positional entry given a wrapper by every spelling the
       kernel would exec: relative, absolute and through host links
       (7.2).
   - *paths and the border*: working directories on either side, host
     symlinks, the read-only matrix of 8.2, the open flags the kernel
     judges before the walk, unix sockets, `PATH_MAX`, `openat2`'s
     `resolve` flags, `/proc` magic links, among them those to objects
     with no path, a link's text read as stored, and the `*xattrat`
     calls.
   - *programs that matter*: the loader, `dlopen`, locales and gconv,
     Rust and Go, built outputs run inside, a byte-for-byte comparison
     with a host compile, gdb, and a `noexec` mount.
   - *ownership, identity files and the log*:
     - ownership read from the tree and failing closed;
     - a run's world gathered by its first launcher alone, kept while
       the host and the exclave change, and gathered by each launcher
       where it is too long to tell (`world_gathered_once`,
       `run_keeps_its_world`, `world_too_long_to_tell`);
     - a path into a top-level directory with no descriptor to be had
       (`top_level_known_without_descriptor`);
     - the table's 256th entry beside placeholders;
     - `host` and `own` records in the order 8.1 decides them;
     - the root and the exclave's own directory as the walk sees them;
     - identity files;
     - the no-follow calls on an identity link, against the native run
       of the same program;
     - an identity link retargeted, and replaced by a file, under a
       running shell;
     - SSSD's directory the host's, through a host link to a directory
       and from a tree without `/var/lib`, and `own` giving it back;
     - the trust directory against the native run, its links followed
       on the host, `..` out of it into the tree, and
       `RESOLVE_BENEATH` from the root;
     - in a user namespace, for the trust directory: a hash link to an
       authority under `/usr/local`, a link to a directory, a create
       there, the bundle and Java's keystore the exclave's where the
       host lacks them, `own` on the directory and on a name in it,
       and a host link at its name;
     - the log's names and escapes, and the log's path refused when
       relative or inside the exclave.
   - *the tool's unpack and wrap*:
     - the three package readers, and a tree made by hand;
     - `wrap`'s refusals;
     - `ld.so.cache` written as the tree's own `ldconfig` writes it,
       byte for byte, on copies altered to exercise each rule;
     - the loader's table of directories against what it prints;
     - a wrap with the other machine's launcher, which `exclave caches`
       refuses, as it refuses an exclave not wrapped or unwrapped
       again;
     - the exclave's README and version.
   - *the tool's check and prune*: the static check's model of the
     loader, a tree naming two loaders, an unreadable file, a `cpu`
     the launcher does not know, and pruning with logs.

   The tests say what each asserts, in their docstrings and their
   failure messages. `test/run.py` runs them on the fixtures
   `test/suite.py` makes, through the runner of `test/harness.py`,
   which the unpack tests share.
5. **Kernel matrix.** Docker's default seccomp profile stands for the
   environment where user namespaces are blocked. VMs run the kernels
   of 12.1, from 3.10 up. An emulated aarch64 row runs 6.8, and a
   second emulated row the 64 KB-page build of 6.8 (13 item 43). The
   results are in 12.1. Beside the handler code that follows a rule, a
   comment cites the kernel source the rule follows, so a breakage can
   be diagnosed. The path-syscall list is checked against the kernel's
   own syscall table.
6. **The "Traps and Pitfalls" checklist.** These are the classic
   failure modes of syscall interposition, each covered by a named
   test above:

   | Pitfall | Where it is tested |
   |---|---|
   | incorrect replication of OS semantics | items 1, 2 and 7 |
   | indirect resource paths | unix sockets, `/proc` magic links, identity files |
   | races | threads trapping while another spawns; the scratch pool's sweep |
   | symbolic links | item 2's mazes; the probe's link forms |
   | relative paths and the working directory | the working-directory launches; `PATH_MAX` past the working directory |
   | signals | the `SA_ONSTACK`, FIFO, `SIGINT` and `siglongjmp` cases; the frame a handler finds during a trap (`sigframe`) |
   | threads | 64 threads; Go's goroutines |
   | descriptor manipulation | `fexecve`, `memfd`, `openat2` from descriptors |
   | argument copying | unbounded and faulty vectors; bad pointers |

7. **The kernel as the oracle for every trapped path syscall.** A
   probe issues every trapped path syscall and every descriptor syscall,
   plus the `chattr` ioctls, with every path form and with the invalid
   arguments the kernel checks before the lookup, under `bwrap` and
   under the launcher. It compares the answers case by case.

   A difference is either fixed in the handler, following the kernel's
   order of checks, or listed with the rule that makes it right. It is
   never accepted silently. The rule names the syscalls and the answers
   it covers, so that it cannot absorb a new difference. A syscall the
   kernel lacks, for instance, is accepted only for the syscalls added
   after the matrix's oldest kernel, each with its release.

   The tree's files the probe names are copies of their own in the
   kernel's world, not hard links to the given exclave's, which another
   gate step may be running. The probe's maze is fixed, so that no run
   can lose a form. The resolution oracle's mazes are random. In the
   gate their seed is the commit's. Under `--full` and in
   `scripts/extra` it is one of the moment. A run prints the seed with
   any difference. A limitation is measured the same way before it is
   fixed, by an exerciser run in both worlds.

**What implements each item.**

| Item | Implementation |
|---|---|
| 1 | `test/oracle_ns.py`. It compares shell workloads under `bwrap` and under the launcher. It first checks that those meant to succeed show under `bwrap` what they are meant to, so that one failing alike in both worlds, on a tool or a file the tree lacks, is no pass. It also runs programs of the suite under `bwrap` against the suite's own expectations. Those programs are every exerciser `test/kernel_answers.py` registers (a program that prints one line per case), run by its record there. That record, in `EXERCISERS`, holds the exerciser's arguments and the judge of its lines, written once for the suite and the oracle alike. They also include the programs whose command under `bwrap` is the oracle's own: the read-only matrix (`test/progs/ro_matrix.c`), `openat2`, `slash_links`, `unix_socket`, `magic_links`, `rename_dots`, `top_reach` and `memfd_exec` |
| 2 | `test/oracle_resolve.py`: 30 000 paths over ten random mazes, resolved by `openat2(RESOLVE_IN_ROOT)` on the tree and by the launcher from inside |
| 3 | `test/manifest_test.c` and `test/grammar_test.py`. They ask two properties of the command's `format` on random byte strings: a value in canonical form is canonical, and one with every byte escaped is rewritten to it. The launcher's parser decodes both spellings to the bytes they were made from. The command's parser and the launcher's are compared on manifests, their mutations and the line an error names. `test/filter_test.c` runs the filter against the rule of 7.4.2. It also runs a program's filter as the handler builds it from the program's, the page's and the judge slot's addresses. `tool/*_test.go` test the command's grammar, readers and tree hash against their statements here |
| 4 | `test/run.py` with `test/regress_*.py` and `test/progs/`: the named tests |
| 5 | `test/syscalls.py`, `test/docker_profile.py`, `test/matrix.py` |
| 6 | the tests of item 4 |
| 7 | `test/progs/probe.c` and `test/oracle_syscalls.py`; `test/exercise.py` for new cases |

`test/syscalls.py` classifies every syscall in the kernel's table for
this machine (x86-64's `unistd_64.h`, or the generic table aarch64
uses) up to the filter's ceiling. It fails on one it does not know. It
names any syscall above the ceiling as a note, since the filter traps it
and the handler answers `ENOSYS` until it is classified (7.4.2). It
requires:

- the trap list in `src/filter.c` to equal its own, and the filter's
  ceiling to be the one it classifies up to;
- every syscall number in `src/sys.h` to be the kernel's: this
  machine's and, from the generic table an x86-64 machine's headers
  carry, aarch64's;
- the trap set and the syscall page to be those the filter's version
  shipped with (7.4.2);
- every path and descriptor syscall the filter traps to have a case in
  the probe of item 7.

`test/docker_profile.py` assembles Docker's default profile into BPF
and installs it with `bwrap` around a workload in the exclave, the way
a CI container would. The launcher stacks its own filter on top. The
profile runs twice: as assembled for the running kernel, and as Docker
installs it before kernel 4.8, where `process_vm_readv` is refused and
the launcher copies program memory through a pipe (7.5.6). The workload
includes a bad pointer that must be `EFAULT` either way.

`test/stackcheck.py` is not one of the seven items, but the gate runs
it. It walks gcc's call graph from `on_sigsys` in both launchers' builds
and enforces the handler's stack budget of 7.5.4.

**Requirements.** The build needs gcc, and `scripts/install-go` and
`scripts/install-uv` need curl or wget. The pinned Go in `.go/` builds
the command, its modules pinned by `go.sum`. Every driver runs on the
pinned Python that uv installs into the checkout. The code checks'
ruff, ty, shellcheck, shfmt, taplo, clang-format and clang-tidy come
from `uv.lock` the same way. None is taken from the machine.

The namespace oracle, the syscall probe, the Docker profile run and
the exerciser need `bwrap` (bubblewrap) and unprivileged user
namespaces. The resolution oracle needs `openat2` (Linux 5.6). The
suite uses `strace`, `gdb`, Go and `rustc`. A test whose tool is
missing skips and names it. The Rust test does the same where
rustup's `rustc` has no toolchain installed. The test tells rustup not
to fetch one (`RUSTUP_AUTO_INSTALL=0`), since a test touches no
network. The plain-label run of `scripts/extra` needs AppArmor's
`aa-exec`, and is left out without it. Optionally,
`aarch64-linux-gnu-gcc` builds the aarch64 launcher and command. The
matrix needs QEMU with KVM and `cloud-image-utils`, and
`qemu-system-arm` and the AAVMF firmware for the emulated row.

Where `bwrap` cannot create a user namespace (Ubuntu 23.10 and later
from a plain terminal, most containers), an oracle or the probe says
it cannot run and exits 77. That is the status of every driver and
step that cannot run where it is, for want of a tool, a kernel feature
or an input. The gate prints such a step as SKIP rather than ok, and
counts it.

**Running it.** From a clean checkout, these commands reach a passing
gate:

```sh
scripts/install-go
scripts/install-uv
scripts/build
scripts/inputs build/inputs
D=build/inputs
EXCLAVE_TEST_INPUTS=$D scripts/gate $D/gcc13.exclave
```

`scripts/inputs DIR` makes the test inputs:

- the four exclaves: Ubuntu 24.04's gcc-13 closure, which is the
  gate's, and Alpine 3.21's gcc, Fedora 42's gcc and Ubuntu 24.04's
  clang-18 closure, which `scripts/extra` takes beside it;
- the arm64 gcc-13 exclave;
- three exclaves made for the machine's own architecture, since their
  programs run there: `sss.exclave`, Ubuntu 24.04's Essential set with
  `libnss-sss`, for `test/nss_test.py`; `caches.exclave`, with
  `python3-minimal`, GLib's tools, `shared-mime-info` and GNOME's
  schemas, for `test/caches_test.py`; and `gdb.exclave`, the gcc-13
  closure with `gdb`, for the suite's gdb tests, which the gate's gcc
  exclave cannot run;
- on x86-64, `alpine-caches.exclave`, Alpine 3.21's `python3`, `glib`,
  `shared-mime-info` and GNOME's schemas, for the same test as
  `caches.exclave`;
- Docker's default seccomp profile.

These come from the distributions' package archives and GitHub alone,
which is all a continuous-integration run fetches. `scripts/inputs DIR
NAME...` makes only those named, as each job of the workflow makes
only what it uses. `scripts/inputs DIR examples` also makes what the
example runs take: the packages `test/realsoft.py` builds with, CentOS
7's glibc for the sysroot of 9, the workloads' exclaves, and the
source tarballs of `test/realsoft.py`, `test/bench.py` and
`test/workloads.py`, some from their authors' own sites.

Packages come through the fetchers of `fetch/`. They verify each
download against the repository index's checksum and keep it in
`DIR/packages`, their cache, and nothing is kept outside `DIR`. Every
other third-party file is pinned by its BLAKE3-256 in the script, and
`exclave hash` checks it. An item `DIR` already has is skipped, and
whatever is missing is fetched again. Once the rpm repositories' keys
are fetched, the items run three at a time. Each is a fetch, an unpack
and a wrap of a few hundred megabytes on mostly one core. Every run
fetches each suite's signed index again: an `InRelease` for each of a
deb fetch's three suites. The repository holds no third-party input
but the archive keys the fetchers carry (10.1).

**The gate** (`scripts/gate [--full] [--since REV] [--jobs N] EXCLAVE`)
is the one check run before a commit. It is fast: every step is a
test, which fails on a case with the answer expected, in seconds. What
is broader or slower, a budget or an integrated run rather than a
test, belongs to `scripts/extra` and the matrix, run when the
maintainer asks. A bug one of them finds gets a fast reproduction as a
test in the gate. The run that found it stays where it is, since a
long integrated run fails slowly and names a stage, not a cause.

The gate runs the steps below that the change can affect. The change
is the uncommitted paths or, in a clean tree, the last commit's. With
`--since REV` it takes in the commits after `REV` as well, so that a
series is gated once before it is pushed. `--full` runs every step
whatever changed.

`test/affected.py` derives the steps from what each step runs: its
drivers and the sources it builds. It follows each Python driver
through the sibling modules it imports and the repository paths it
names. Of those paths, `build/exclave` is the command, so `tool/` and
`unpack/`; `build/exclave-fetch` the fetchers, so `fetch/`;
`build/launcher` the launcher, so `src/`; and `test/progs/probe.c` the
probe's program. In this way the command reaches every step whose
driver runs it, unpack's tests among them. The fetchers reach theirs,
and their packages reach the Go step. A program reaches the suite, or
the one oracle that compiles it. A helper reaches whatever imports it.

Some paths run every step: those in `test/affected.py`'s `EVERY`, such
as a launcher source, `scripts/build`, `scripts/lib.sh`, `go.mod` and
the derivation itself. The matrix is due for the paths in its
`MATRIX`, which adds the command's packages, `scripts/reproduce` and
the matrix's own code, since the VMs run them. Documents, scripts and
settings run the code checks alone. A path nothing names runs
everything.

The steps run two at a time, or N with `--jobs N`, so that the machine
stays usable. Each has its own log under `build/gate/` and prints one
line with its time and ok, SKIP or FAIL:

- the code checks, `scripts/check`:
  - over the Python, the shell scripts and the TOML: ruff with every
    rule, its preview's among them, ty with every rule an error,
    shellcheck with its optional default-case and quoting checks,
    shfmt and taplo;
  - over the Go: gofmt, go fix, go vet, staticcheck with every check,
    deadcode, nilness and shadow;
  - over the C: clang-format (`.clang-format`), gcc's strict warnings
    as errors, gcc's analyser (`-fanalyzer`) on the same sources
    compiled at -O0, and clang-tidy with its static analyser on the
    launcher, on the unit tests and on the test programs
    (`.clang-tidy`). The warnings take
    the flags `scripts/lib.sh` gives every C build: the launcher for
    each architecture, and the unit tests. At -O0 gcc's analyser
    follows the paths of the code as written: null and uninitialised
    uses, memory freed twice or never, writes past a bound. The
    syscalls are opaque calls to it, since it cannot see what the
    kernel writes. The warnings are asked
    for every source on each architecture, whose headers' types and
    numbers differ. The two analysers' paths are asked on the second
    architecture only for a source that holds an architecture's own
    code;
  - the figures the documents quote that the tree itself can produce,
    compared with the documents by `test/figures.py`, which
    `scripts/figures` prints.

  Given the changed paths, as the gate gives them, the C's and the
  Go's checks run only where a path reaches them, so a document's
  change runs no compiler. A C check that passed is recorded under
  `build/check/` by a key of all it reads: the file, every header, the
  flags, the tools' settings and versions, and its own command. It is
  not run again on the same inputs, so a change reanalyses the files
  it touches, or all of them for a header;
- the unit step:
  - the manifest parser, the grammar comparison, the filter test,
    `test/syscalls.py`, the scratch-pool test, the cache's growth and
    its lock across `fork` (`test/cache_test.c`), the test of the `#!`
    line, of the launcher's own variables told from a string's head
    and of a status file's `TracerPid` (`test/str_test.c`), the CPU
    level test, the read-only answers (`test/ro_test.c`), and the path
    walk with the visibility rule (`test/walk_test.c`). Each is built from the current sources for the host
    under AddressSanitizer and UndefinedBehaviorSanitizer, where a
    finding exits 99, which no test answers;
  - the command's ELF, `ld.so.cache` and log readers on hostile files,
    and its grammar, through `build/exclave` (`test/readers_test.py`,
    `test/grammar_test.py`);
  - `test/tables_test.py`, which reads from each source the tables
    more than one part carries, and the values one part restates from
    another, and fails when they differ. The tables are the identity
    files (8.4), the volatile directories (8.1), the identity
    directories (8.1 rule 5), the cases of the handler's dispatch,
    which are the syscalls the filter traps, and the names the
    launcher logs for them. The values are the syscall page's address,
    the cache's kinds, `PATH_MAX` and the syscall ceiling in the unit
    tests, the log format's version in the command, and the CPU levels
    a manifest may name;
  - `test/affected_test.py`, which holds the derivation above to
    changes whose steps are known: a fetcher's source, a launcher's, a
    document, a path nothing names;
- the stack budget of both launchers (the aarch64 one when it is
  built);
- the Go step, `go test` and then `go mod verify`. `go test` runs the
  command's unit tests:
  - the grammar's positions and canonical form;
  - the ELF, cache and log readers on files that lie;
  - the tree hash against its statement, and the tree's resolution;
  - the version orders, the dependency parsers and the header fields;
  - the root walk's escapes and loops;
  - the ld.so.cache writer on a shared object made in the test;
  - the signature checks on keys made in the test;
  - each fetcher's resolver on an index filled in the test, rule by
    rule and refusal by refusal;
  - the seeds of their fuzz targets;
  - each reader on a package made in the test, and on cut and corrupt
    ones;
  - the OpenPGP packet reader;
  - the laws of each order.

  `go mod verify` checks the modules in the cache as `go.sum` records
  them;
- unpack's tests (`test/unpack_test.py`), which need no exclave: each
  reader's own, and hostile package files in each format, built by
  `test/packages.py`:
  - `..` and `.real` refused;
  - symlinks that climb out or are absolute, and synthesis and the
    volatile step through links to the host, kept inside the tree;
  - hard links to what the tree does not hold;
  - modes and special files;
  - conflicts and `Replaces`;
  - payloads cut short, flipped, empty or not compressed, and declared
    sizes the disk cannot hold;
  - tar's long names and base-256 numbers, and data after an archive's
    end.

  A refusal must be one line with nothing left behind. No case may
  change a directory beside the output that the packages aim at;
- the fetchers' tests (`test/fetch_test.py`). They need gpg and
  openssl to make the keys and signatures, and say so without them.
  Each fetcher runs through a `file://` URL on a repository of one
  package, made and signed there with keys made there. The signed
  repository yields its package. A repository signed by another key,
  altered after signing, with its package altered, or unsigned is
  refused in one line with nothing fetched. The same refusal meets one
  whose signature holds but whose index or package does not match a
  digest or a size the chain from the signature records;
- on the exclave given: the suite, the resolution oracle, the
  namespace oracle and the syscall probe;
- when `EXCLAVE_TEST_INPUTS` names the directory `scripts/inputs`
  filled, the steps that take its inputs:
  - the Docker profile run, with the profile that directory holds;
  - `test/nss_test.py` on its `sss.exclave`, Ubuntu's Essential set
    with `libnss-sss`. In a user namespace, a stand-in for SSSD answers
    one user on a tmpfs at `/var/lib`. `getent` inside finds the user
    by name and by uid through the tree's module. `exclave check` warns
    of the modules the exclave lacks, and not of the one it ships. On
    the Alpine exclave, the test shows that musl finds the users only
    through `nscd`;
  - `test/caches_test.py` on its `caches.exclave` and, on x86-64, its
    `alpine-caches.exclave`. The first holds Ubuntu's
    `python3-minimal`, GLib's tools, `shared-mime-info`, GNOME's
    schemas, and the generators of the other caches with something for
    each to index. The second holds Alpine's, and its shell is
    busybox;
  - the suite's gdb tests (`-k gdb`) on its `gdb.exclave`, since the
    gate's gcc exclave carries no gdb.

  `test/caches_test.py` checks, before `exclave caches` and after it:
  - a module imports from its source, and then from bytecode checked
    by the source's hash;
  - `gsettings` finds no schemas, and then a key's default;
  - GIO takes an HTML file for plain text, and then for HTML.

  It checks these too, each where the tree holds its generator, and
  skips each with the reason where it does not:
  - GIO opens its modules, and then only `giomodule.cache`;
  - `gdk-pixbuf-pixdata` cannot read a BMP image, and then reads it;
  - each icon theme's cache is missing, and then validates, names
    every icon and is no older than its directory;
  - a cursor theme whose index names no directory gets none;
  - the desktop database maps each MIME type to the desktop files that
    name it;
  - `fc-list` writes font caches under the home, and then lists the
    same fonts and writes none.

  Then `exclave check` passes on the tree hash recorded.

  Some checks run on the first exclave, `caches.exclave`, alone, since
  they are `exclave caches`' own and the same on every distribution:
  - a second run changes no file and records the same hash;
  - a tree changed since is refused;
  - the given exclave, whose files the copy shares by hard links, is
    left as it was;
  - a generator that fails, on a MIME package that is a directory,
    leaves the tree, its hash and `.exclave/` as they were.

  On a copy of the first exclave without the other generators,
  stand-ins for TeX Live's sit at their names and write in place
  (10.1). On that copy:
  - what they write, through a link into a directory among it, is in
    the tree, and the directories are the tree's again;
  - a second run changes nothing;
  - a run at the same time is refused;
  - a run killed before a directory moved, after it moved and after
    its link was made is undone by the next, while `check` and `wrap`
    refuse the exclave;
  - a `keep/` with a directory both aside and in the tree, an unknown
    entry, a path that is not the generator's or a file for a
    directory is refused with nothing moved;
  - a generator that fails, one that writes into the read-only tree,
    one that makes a link to the copy, and a run ended by `SIGTERM`
    leave the tree, its hash and `.exclave/` as they were.

Every driver runs `build/launcher` on a copy of its own, so the gate
never runs the exclave it is given as it is, nor writes it. The suite
wraps a copy from the given exclave's tree. The other drivers take
`tree.fresh_exclave`, a copy relinked with `build/launcher`, because
an exclave carries the launcher it was wrapped with.

The three oracles keep their copies between runs (`tree.kept_worlds`,
under `build/kept/`), with the unwrapped tree `bwrap` binds. The
copies are keyed by the input's hashes file and relinked whenever the
build has changed, and the oracles make anew only what they add. The
copies are kept between runs, so a run does not copy the tree again.

Each test has a budget of 30 s, well above what any test takes on
the fixture, so a test that crawls fails instead of stalling the
gate. Every program a test runs starts in a session of its own, and
its timeout is cut to what is left of the budget. When the budget runs
out, the harness kills the program's whole process group, a
launcher's children with it. The test then fails by name, with the
last lines the killed program had written, where a tool that waits has
usually said what for. `test/harness_test.py`, in the unit step, holds
the harness to that. The gate's exit status is the number of failed
steps.

**Beyond the gate** (`scripts/extra [--jobs N] EXCLAVE...`) runs what
is broader than the gate or slower, or a budget or an integration run
rather than a test. It uses the gate's step runner (`scripts/steps.sh`)
and runs when the maintainer asks. On every exclave given, it runs:

- the suite;
- the suite once more on `build/launcher-debug`, the launcher with
  gcc's undefined-behaviour checks, each a trap instruction, since the
  launcher links no runtime to report one;
- the resolution oracle, the namespace oracle, the syscall probe and
  the Docker profile run.

On the first exclave, it runs the suite under the plain terminal's
AppArmor label (`aa-exec -p unconfined`), where user namespaces are
denied (12), and four more steps:

- the fuzz step (`test/fuzz.py`). It runs the launcher's parsers, the
  manifest parser and the `#!` line, under mutation of the exclave's
  own files. The harness `test/fuzz.c` with `test/launcher_fuzz.c` is
  built under the sanitisers of the unit step and runs for ten
  seconds. The seeds are the manifest, the hashes file, and a log and
  `#!` lines the step writes. Each seed runs as it is and then
  mutated: in bits and bytes, by runs inserted, deleted and copied, by
  integers set to boundaries, and by cuts and splices. The input sits
  in a block of exactly its size, so that a read past it is the
  sanitiser's to report. A parser answers every input: a refusal is an
  answer, and a sanitiser's finding, a signal or an exit is not. An
  input that draws one of those is kept with the number that remakes
  it;
- the walk step: `test/walk_test.c` for ten seconds, from a seed of
  the moment;
- the Go fuzz step (`gofuzz`): the command's parsers under Go's own
  fuzzer, ten seconds a target, from the seeds their tests hold
  (`tool/*_test.go`, `unpack/*/fuzz_test.go`, `fetch/fuzz_test.go`).
  The grammar, the ELF reader, the ld.so.cache reader and the log
  reader are among them. An input that panics is kept under the
  package's `testdata/fuzz`, which the gate's Go step then runs as a
  case;
- the release test (`test/release_test.py`). `scripts/release` makes a
  release of the exclave, with the launcher built inside it and the
  command built from that by `scripts/reproduce`. The test takes the
  release as a consumer takes it, following the recipe of
  `docs/RELEASE.md` step by step. A changed archive fails to unpack,
  and `NOTICES` names Go and the modules the command links (10.5).

**The suite** (`scripts/test --exclave EXCLAVE`, or `--tree DIR` for an
unwrapped tree) makes an exclave under its work directory. It compiles
`test/progs/` with the tree's own C compiler, four programs at a time,
and runs the named tests. On the reference machine the gcc fixture's
exclave is made and its programs compiled in 0.7 s. Its options:

- `-k NAME` runs one test, or every test whose name contains a
  substring;
- `--budget` sets the per-test limit;
- `--keep` keeps the work directory;
- `--launcher` tests another build in place of `build/launcher`,
  `build/launcher-debug` in `scripts/extra`.

The exit status is the number of failures. A test prints one line:
PASS, FAIL or SKIP. SKIP, with its reason, is for a test that cannot
run here at all, for a missing tool or a tree or kernel that cannot
answer. A test that ran part of what it states passes, with a note
naming the rest. The summary line counts the skips apart (`N tests, F
failures, S skipped`), so a matrix row that lost a tool shows it.

Given an exclave, the suite first hashes its tree. It refuses to run
unless the hash is the hashes file's `tree` record. The suite's copies
hard-link the input's files, so a write that escaped one would change
the input itself, and every later run would test a tree no exclave
has.

The Go regression is built static with cgo off: by the pinned Go, by
the host's `go` where a checkout has none, or on the reference machine
for a matrix VM's machine. It runs as a host program, its goroutines
trapping beside one that collects garbage, so that Go's preemption
signal lands in the handler mid-trap (7.5.3). The image from `0x10000`
that Go's aarch64 linker lays out is `low_image`'s (13 item 24). The
test skips where no build exists.

**The fixture.** The suite runs on the exclave pruned to what the suite
itself touches. The first run on an exclave logs every invocation it
makes inside it (`EXCLAVE_LOG`). If that run has no failure, it prunes
a copy to those logs with `exclave prune`. It keeps the copy under
`build/fixtures/` only if the copy passes the static check, so a
partial log never makes a partial fixture.

There is one fixture per exclave, named by its hashes file. Its stamp
is a hash of the sources that decide what the tests touch: the
suite's own files, `test/tree.py`, `test/packages.py`, `test/progs/`,
the command's and the launcher's. The stamp also names the tests that
skipped when the fixture was made. A run with no fixture uses the full
exclave and makes one. It removes that exclave's older fixtures, and
any a run left half made when it was interrupted.

A fixture with another stamp is still used, since a change to the
sources rarely changes what the tests touch. When every test passes,
the suite renews the stamp. The whole exclave decides for a test the
fixture may have misled: the test runs again there, printed `RECHECK`
with the reason. Two kinds of test are rechecked:

- one that fails on a fixture made with other sources;
- one that skips on any fixture though it did not when the fixture
  was made, since a test can skip for a file the prune left out.

A recheck that passes says so in a line of its own, since the fixture
lacked what the test needs or the test is flaky. The summary line
counts the rechecks, and the fixture then goes for the next run to
remake. The suite runs faster on the fixture than on the whole
exclave.

**The probe** (`test/progs/probe.c`, `test/oracle_syscalls.py`) puts the
whole trapped-syscall surface in front of the kernel. It crosses every
trapped path syscall and descriptor-addressed one with every flag that
changes resolution, the path forms over a fixed maze, and the `*at`
descriptors. The forms include:

- the identity files, with a trailing slash, as a directory on the
  way, and one the host lacks;
- the trust directory, a subject-hash link and its `.pem` link in it,
  a `..` out of it, a name the host lacks there, and a descriptor on
  it. The hash and `.pem` names are chosen from the host's directory,
  and left out where it has none;
- 40 links in one walk and 41, in the tree, across the border at every
  link and through links walked as directories, since the kernel
  counts links over the whole walk.

One program issues each case through `syscall(2)` under `bwrap`, with
8.1's visibility rule spelt in `bwrap`'s terms, and under the
launcher. The driver compares the answers line by line. In `bwrap`'s
terms an identity directory is the host's directory bound writable at
its name. Where the host's name is a link, the link is laid in the
kernel's root as an identity file's is, and the directory it reaches
is bound at its own name. The directories its links lead into are
bound at their names too, which no form names
(`tree.identity_dir_binds`).

An answer says which object a path reached, not only that it reached
one. A successful open answers the path its descriptor names. Every
file of the maze and the host area has a size and a `user.probe` value
of its own. The process keeps one inotify descriptor, so two paths to
one inode answer one watch descriptor.

What the calls leave behind is compared too. After each group, the
host area, the probe's `/tmp` directory and the launcher's maze must
be the same in both worlds, entry by entry with its type, permissions,
size, link count, link text, `user.probe` and mtime. The maze must be
as the kernel's read-only root keeps it. This fails, even when its
answer is right, a call that answers 0 and does nothing, a symlink
that stores the translated text, or a write that escaped the
read-only refusal.

Where the host is the truth, a third run answers the cases that name
such a path: the probe on the host itself, through the tree's own
loader. The launcher must answer as it does. The host is the truth:

- on a host entry bound into `bwrap`'s read-only root;
- on a rename or a link from the trust directory to another host path.
  The binds make it a crossing of mounts (`EXDEV`), where the host's
  one mount answers the permission;
- for a `chown` to root.

An identity file the host lacks in an identity directory it has, the
bundle on Fedora 44, is the exclave's copy inside (8.1 rule 5). It is
no name in the directory `bwrap` binds, so there the launcher must
answer as the kernel answers the same call on a file of the tree.

The third run answers the trust directory's renames and links, but
none of the area's own renames. For that reason those renames and
links run first in their groups, while the host area is as it was
made.

The host is only looked at. A bound host entry or a name in an
identity directory may be one this user could change: a file or a
directory it owns or can write, or a name in a directory it can
write. Only the calls that look name such an entry, by every form
that reaches it. The run fails if one is not as it was at the end. A
host whose `/usr/share` anyone can write, as GitHub's runners are,
would otherwise have the certificates behind its trust directory's
links emptied by the first `truncate`.

Each group's run must also exit 0 with nothing on stderr in every
world, as must the resolution oracle's run and the read-only matrix
under `bwrap`. A diagnostic or a crash after the last answer then fails
too. A run of the oracles that goes past 60 s, far beyond what any
run takes, is killed with its process group and fails by its group's
name.

A difference fails unless the list `EXPECTED` names its reason:

- the oracle's own construction;
- a stated limitation (13 items 29 and 41);
- what an older kernel lacks or decided differently, such as
  `truncate` checking the mount before the permission on 6.1 and
  earlier (6.14 checks the permission first).

The handler answers as the newest kernel does. What a kernel is and
has is asked of the kernel itself, outside any exclave
(`test/kernel.py`). Whether it has a call is asked by making the call,
since a distribution's kernel carries backports its version does not
show. It is never judged by the answer of the program under test,
whose refusal might be the launcher's own. The kernel's version
serves only for a change of behaviour that no call can be asked
about. The suite's tables of the kernel's answers
(`test/kernel_answers.py`) take an older kernel's answers the same
way.

A difference that is a launcher defect, found and not yet fixed, is
listed apart by its two exact answers, and every run prints it. It
fails once the answers agree, until its entry goes, on a host whose
files can show it (an entry says which hosts can, such as one whose
`/etc/resolv.conf` is a symlink). On the reference machine no case of
the four exclaves `scripts/extra` runs differs unexplained, and no
defect is open. `test/oracle_syscalls.py`'s module docstring holds the
argument kinds, the path forms, `openat2`'s `EAGAIN` retry and the
accepted differences.

The probe does not cover signals, threads, `vfork`, nesting, the
border, or the host's own mount boundaries, which `bwrap` rebuilds.
Those stay with the named regressions.

**The exerciser** (`scripts/exercise --exclave EXCLAVE PROG.c ARGS`)
measures a limitation before it is fixed. A small C program prints one
line per case as `<case>: <answer>`. The driver compiles it with the
exclave's compiler and runs it under `bwrap` with the unwrapped tree
read-only at `/`, and under the launcher. It prints the two outputs side
by side and marks the lines that differ. The kernel's column is the
expectation, and the marked lines are the work. `HOSTDIR` in the
arguments becomes a fresh writable host directory. The two worlds are
the ones the oracles keep, under `build/kept/exercise/`. One run at a
time holds them, and the copy there is relinked whenever the build has
changed. The program then becomes a named test asserting the kernel's
answers, and a trapped syscall's cases join the probe. For the host's
own mounts, which `bwrap` rebuilds, a test replays its host-only cases
natively from the harness, as `openat2_xdev` does.

**The kernel matrix** (`scripts/matrix --exclave EXCLAVE
[--docker-profile FILE]`) runs one gcc exclave, built on the reference
machine, in virtual machines. They run one at a time with 1 GB each
(`--jobs N` for more). The matrix is due when the gate says a change
reaches the VMs: a launcher source, the command, the pinned Python, or
the matrix's own code. Other changes leave the kernels' answers as
they were. Being the costliest check, the matrix runs when the
maintainer approves it, usually once before a series of commits is
pushed rather than before each commit.

Each VM boots its distribution's cloud image under QEMU with KVM,
behind a copy-on-write overlay. cloud-init installs strace and, where
the distribution has it, bubblewrap. A row named by `--prepare` is
kept once it passes, with its packages installed and the run's files
removed, as `NAME-ready.qcow2` beside the images. Later runs boot it
as a new instance that installs nothing. The workflow does this for
Rocky's and CentOS 7's rows, whose mirrors made their boots the
slowest, and the kept images are renewed every week.

`scripts/build` first builds the checkout's launcher, command and
`unpack` for the VM's machine, which takes no time when they are up to
date. Into the VM go the exclave, the suite's pruned fixture of it
where the reference machine has one, the test tree, those builds and
the pinned Python. The command relinks the exclave there. It runs as
it is on every kernel of the matrix, CentOS 7's 3.10 included. For the
rows of the reference machine's architecture, a release of the
commands goes in too, made on the reference machine by
`scripts/release`. The row takes it as a consumer does, before
anything else runs (12.1).

The Python is built for the VM's machine and libc, and installed by
the repository's uv. The glibc builds need only glibc 2.17, so CentOS
7 runs the same Python as the Fedora and Ubuntu rows, and Alpine takes
the musl build.
A VM's own `python3`, if it has one, is never used.

Each row runs the suite's groups a kernel can change (`test/run.py
--kernel`), leaving out the command's own, which are the same on every
kernel. It runs them on the fixture carried in (`--fixture`), with a
budget scaled to the VM. A run without a fixture makes one only for
the runs after it, and a VM's run is its only one. Where `bwrap`
works, the row then runs the two oracles, the probe and, given the
profile, the Docker profile run. It first lifts the AppArmor sysctl
that denies unprivileged user namespaces on Ubuntu 24.04's image.

Three checks run outside the suite:

- the release's recipe: the commands of `docs/RELEASE.md` for taking a
  release, run in the VM with the host's own `tar`;
- a program built by the exclave's gcc on a `noexec` tmpfs the VM
  mounts as root, run by the VM's shell, the positional entry and the
  exclave's shell;
- the output of `test/sysroot.py`, run natively.

The results go to `build/matrix-results.md` and are tabulated in 12.1.

**The emulated arm64 rows** (`scripts/matrix --exclave EXCLAVE
--exclave ARM64_EXCLAVE --only noble-arm64 [--docker-profile FILE]`,
or `--only noble-arm64-64k` for the 64 KB-page row) boot Ubuntu
24.04's arm64 cloud image under `qemu-system-aarch64 -M virt -cpu max`
with TCG and the AAVMF firmware. User-mode emulation has no seccomp,
and the reference machine has no KVM for another architecture. The
64 KB-page row's VM installs `linux-image-generic-64k` and reboots
into it before the suite.

The matrix takes one gcc exclave per machine its rows need, each told
by the launcher it carries. The arm64 one is `scripts/inputs`'s
`gcc13-arm64.exclave`, made on the reference machine from the arm64
packages. It carries the aarch64 launcher that `scripts/build` builds
when `aarch64-linux-gnu-gcc` is installed (10.1). The VM only relinks
and runs it, with the aarch64 launchers and command. A fresh VM has
no fixture, so the suite runs on the full exclave with logging, which
makes the row long (12.1). The row runs when asked, not in the gate,
and making it shorter is in 18.

**On GitHub's hosted runners** (`.github/workflows/ci.yml`), the gate
and the matrix run when a maintainer dispatches the workflow, never at
a push. The dispatch is from the Actions tab, or `gh workflow run
ci.yml -f matrix=true` (`false` for the gate alone) on the pushed
`main`. `gh run list --workflow ci.yml` names the run, `gh run watch
ID --exit-status` waits for it, and `gh run view ID --log-failed`
shows what failed.

The workflow calls:

- `scripts/install-uv`, with `.uv/` restored from the last run with
  the same pins, so that uv, its Python and its packages are
  downloaded once;
- `scripts/inputs`, for the gate's inputs alone, from the package
  archives and GitHub, cached between runs and keyed on the inputs
  script and the fetchers;
- `scripts/gate --full` and `scripts/matrix`.

It adds only what a runner lacks and the reference machine has:
packages, the KVM device opened to the runner, the AppArmor sysctl,
and one compile by the runner's `rustc` before the gate, where no
budget runs. The Rust test's compile on a runner has outlasted the
test's budget while its `rustc --version` answered at once.

Every download, uv's and Go's, a package file's, a source's or an
image's, tries a failed or stalled connection again over about a
minute (`fetch/net.go`; curl's own retries in the scripts). A runner
has been refused by GitHub for two minutes at a time. A server's own
answer, a 404, is final.

The gate runs on an x86-64 runner on the gcc exclave. It also runs
natively on an aarch64 runner, on the arm64 gcc exclave made there,
on a kernel with 4 KB pages. The emulated `noble-arm64` row's kernel
has 4 KB pages too, so that row has no job there. The aarch64 runner
also gives the aarch64 build the unit tests and the stack budget,
which the emulated row never ran. Its code checks go without
shellcheck and taplo, which have no aarch64 wheel. The shell and the
TOML are text, and are checked on x86-64.

The x86-64 rows run under KVM, two VMs at a time, and only when they
are due. `scripts/matrix-due` finds the newest commit on which the
workflow's matrix ran and passed. When the changes since reach no VM,
as `test/affected.py` tells them, the matrix job boots none, says so
and passes.

The 64 KB-page row has no job. No hosted runner boots such a kernel
or offers KVM on aarch64, and the row would be emulated there too. It
runs from the reference machine when asked, like the other emulated
row. The results are the jobs' logs and the matrix job's results
table, kept as the run's artifacts. The figures the documents quote
stay those measured on the reference machine.

`test/vm_run.py --script SH FILE...` boots the same x86-64 rows and
runs a script beside the files it is given, for exclaves made to ship,
where the suite does not apply. The two VM drivers are the one
exception to the rule that only `scripts/inputs` downloads. They fetch
each cloud image once into `build/images`, and the VMs install their
packages through cloud-init.

**The example runs** (`scripts/examples EXCLAVE`) need inputs and time
the gate cannot afford. Each runs when its input variable is set:

- `EXCLAVE_TEST_SRC`: `test/realsoft.py` builds zlib, Lua, SQLite and
  re2c inside the exclave and on the host, and compares the results and
  the times.
- `EXCLAVE_TEST_SQLITE`: `test/bench.py` produces the performance table
  of 16.
- `EXCLAVE_TEST_RPMS`: `test/sysroot.py` builds against a CentOS 7
  glibc held as a data directory (9), with every compiler the exclave
  has, gcc and clang.
- python3 in the exclave: `test/bytecode.py` makes Python's bytecode
  with `exclave caches` (10.1) and times the imports before and after.
- `EXCLAVE_TEST_INPUTS`: `test/workloads.py` runs real workloads in
  exclaves of their own. Each runs in the same work directory under
  `bwrap`, with the tree read-only at `/`, and under the launcher. The
  driver compares the outputs byte for byte, the hashes of what the
  builds make included. The workloads are:
  - valgrind's memcheck over a faulty program;
  - `pdftotext`, `pdffonts` and `pdftoppm` of a PDF with embedded
    fonts and a substituted one;
  - a cargo build;
  - zlib built by CMake and ninja with four jobs;
  - a Java program run as source and compiled by `javac`, and the
    trusted entries of its keystore counted;
  - a Python process with threads, subprocesses and sqlite;
  - an article with a citation through `pdflatex` and `bibtex` in TeX
    Live's exclave, once `exclave caches` made its formats;
  - a Hutter Prize entry's unmodified `build.sh` (cmix-neif 1.0:
    clang-18 and lld-18 under `env -i`, `make -j` unbounded, a
    profile-guided second build). It runs in an exclave of the
    packages its `install.sh` names at the Ubuntu snapshot it pins,
    the judging image a contest rebuilds it in.

  All agree. All but the entry take under two seconds in either world.
  The entry builds in about two minutes, to the byte its author
  published: its `comp9`'s SHA-256 is the one in the entry's
  `SHA256SUMS`.
- `EXCLAVE_TEST_ARM64`: the emulated aarch64 row on the arm64 gcc
  exclave named, with `EXCLAVE_TEST_DOCKER` adding the Docker profile
  run.

They exist because real builds and other hosts expose behaviour no
synthetic test anticipates (12.1). `scripts/example DIR` at the
repository's root is the README's first run as a script, from a clean
checkout to a program that runs on any glibc since 2.17.

**The rules that hold the suite together.** Section 19 indexes these.
They are stated here.

- *A test asserts what the tree says, never what one distribution
  says.* `test/tree.py` and the suite's `tree_facts` answer for the
  tests: the compiler, the shell, where a tool lives, the multiarch
  directory, the libc, the machine, the loader the originals name and
  the syscall numbers a trace shows. The C, Rust and Go programs read
  these from the environment. This is how one suite passes on Debian,
  Alpine and Fedora exclaves. An exclave kind that cannot answer a
  test skips it with the reason, as musl does for 10.3's hand-made
  glibc layouts.
- *Tests are independent and pass in any order.* Setup makes the
  exclave, the compiled programs and the environment. Every test makes
  what it needs beyond those. After every test the harness compares
  the shared state with what setup made, and fails a test that changed
  it. That state is the shared exclave's manifest, hashes file and
  launcher (its inode, size and mtime), the environment, and every
  tree entry's path, size, mode and mtime, directories' included. A
  file made and removed again moves its directory's mtime. The tree's
  files are hard links to the fixture or the given exclave, so a write
  that escaped the read-only refusal would outlast the run.

  A test that puts files in a tree does so in a copy of its own
  (`copy_exclave`). One that relinks an exclave or rewrites its
  manifest copies a small exclave that setup also makes: the shared
  one pruned to what a shell, `cat`, `grep` and a test program touch.
  `-k NAME` passes like the whole run. Suites run side by side in
  `scripts/extra`, so a name in a shared namespace (an abstract
  socket, a file in `/tmp`) carries the pid.
- *Nothing downloads during a test.* A test, an oracle and the gate
  take their inputs as paths. The VM drivers are the exception above.
- *The checkout's path has no limit of its own.* The gate passes from a
  checkout 250 characters deep. Sockets the tests bind are named
  relatively or under a short directory in `/tmp`, and `adversarial`
  keeps its interpreter chains there, since a `#!` line holds 255
  bytes.

## 18. Roadmap

The format, the launcher and the tool are complete for what section 3
asks of them. What comes next is use, releases and a few open
questions.

1. **Exclaves of real packaged software.** Beyond the compilers, the
   example runs make exclaves of valgrind, poppler, Rust, CMake, a Java
   JDK, Python, TeX Live and a contest's judging image, and run them
   against the kernel (17). The judging image rebuilds an entry to the
   byte. The JDK closed three gaps:
   - its alternatives (`java-jinfo`);
   - its keystore (`java-cacerts`);
   - the static check's refusal of a soname that only a prior `dlopen`
     by path provides (10.3).

   TeX Live closed one, its indexes and formats, which `exclave caches`
   makes in place (10.1).

   Further real software decides which of the tool's synthesis gaps
   close next (10.1). `unpack` does not generate locales, nor the
   caches `exclave caches` does not make (10.1 lists those it makes). A
   gap closes when a real exclave needs it, as a rule in the synthesis
   table rather than an option. `unpack`'s notes name the caches a tree
   lacks, from the packages' trigger interests. Failed opens in an
   `EXCLAVE_LOG` show where an exclave misses one (10.1).
2. **Releases.** A release has its shape, `scripts/release` (10.5),
   and its launcher is built inside a gcc exclave. Every build is named
   by the project's version and its commit (7, 10). A release carries
   x86-64's commands alone (13 item 66). An aarch64 release would be
   made on an aarch64 machine, as its exclaves are (10.1).

   The commit gate (17) and the kernel matrix (12.1) run on the
   reference machine. They also run on GitHub's hosted runners when a
   maintainer dispatches the workflow, and `scripts/release-publish`
   waits for it to pass on a release's commit before it tags the
   release (10.5). Nothing runs at a push. No
   version promises to read what another wrote until a point declared
   later (6.7).
3. **aarch64 kernels with 16 KB or 64 KB pages.** The loader rounds to
   the kernel's page size, and the launcher's own segments are 64 KB
   aligned (13 item 43). The matrix's `noble-arm64-64k` row, on
   Ubuntu's `linux-image-generic-64k`, passes the suite and every
   oracle (12.1). No 16 KB kernel has run it (13 item 43).
4. **The emulated arm64 rows' speed.** The arm64 rows run under QEMU's
   TCG emulation at about a tenth of native speed (12.1), so they run
   when asked rather than at every commit. The exclave they run is made
   on the reference machine (10.1).

   On GitHub's aarch64 runner the gate runs natively, on a kernel with
   4 KB pages like the one the `noble-arm64` row boots (17). The
   64 KB-page row would be emulated there too, since no hosted runner
   boots such a kernel, and so it has no job. A lighter fixture is what
   would shorten it.
5. **Hosts the matrix has not covered.** The portability envelope (12)
   lists snap-confined terminals, gVisor-based CI and WSL1 as untested.
   Each is a matrix row to add, or a limitation to state.
6. **The command's hashing.** The tree is listed once and hashed with
   BLAKE3, the largest file first and each large file on many cores
   (10.5), so on a tree of many small files what is left of the tree
   hash is the kernel's opens, reads and stats (16.8).
   `lukechampine.com/blake3` has assembly for x86-64 alone, so an
   aarch64 machine hashes in Go. It uses as many cores and is slower
   per core. How much slower is unmeasured.

## 19. Design decisions

These decisions are settled. Each was weighed against alternatives,
most of them tried or measured (14), and its reason still holds.
Reopening one wants a measurement or a case the reason does not cover.
Each line gives the decision, the reason in brief and where it is
specified.

### 19.1 Format

- **An exclave is a directory at every stage**: `cp`, `ln` and an
  editor between `unpack` and `wrap` need not be features of the tool
  (6, 10).
- **The launcher reads the manifest and the tree, nothing generated**:
  an index beside the tree goes silently wrong when the tree is edited
  (6.3).
- **They are read once in a run, and every process of the run has that
  one view**: a run's processes agree on whose a path is, and a program
  started inside reads neither again. An edit waits for the next run
  (8.1 rule 7, 13 item 64).
- **Ownership is the tree's non-empty top-level entries**: the tree is
  the rule's only source, with nothing to refresh (8.1).
- **The exclave's own directory and the path to it are the host's**: a
  program locating itself by its real path must find its files
  (8.1 rule 6).
- **Each program's loader is its own `PT_INTERP`, the exclave's own
  file**: nothing names the loader twice (7.3, 10.3).
- **One libc per exclave, and a second enters only as a data
  directory**: `dlopen` with computed names would make a mixed tree
  unverifiable (9, 13 item 8).
- **Shortcuts are symlinks, and there are no `entry` or `env`
  records**: a symlink or a wrapper script does both jobs (6.1).
- **A strict manifest grammar with one canonical spelling**, the output
  of `exclave format`: both parsers refuse anything else (6.2).
- **What one build reads that another wrote is versioned, each part by
  its own number. A reader refuses a version it does not know, and
  anything an earlier reader would misread moves the version**: a
  build never reads another's files as its own. Versions are
  ordinals, and none promises to read what another wrote until a
  point declared later (6.7).
- **Hashes are BLAKE3-256, and the hashes file records and never
  locates**: BLAKE3 hashes one file on many cores, and `b3sum` checks
  a hash without the tool. Locating belongs to the step before the
  tool (6.4).
- **No layers, no single-file form, no several roots per CPU level**:
  composition is a copy at build time, `tar` makes one file, and an
  exclave per CPU level is two exclaves (11, 6.6).
- **Every exclave carries a `README`**, for whoever finds it; nothing
  reads it (6.1).
- **MIT licence, its text in the launcher's `.exclave.license`
  section**: every exclave holds a copy of the launcher, and the licence
  goes with every copy (7).

### 19.2 Launcher

- **One mechanism, a seccomp filter and a `SIGSYS` handler in the
  process**: no namespaces, no ptrace supervisor, no second backend
  (4.3, 14).
- **Freestanding, `ET_DYN`, one source for every architecture**: the
  handler runs inside programs whose libc is not its own (7.1).
- **A wrapper for every executable file, and the loader path for
  programs without one**: process identity is the kernel's, and
  originals stay byte-identical (7.4.5, 7.6).
- **A program inside sees upstream's tree, and no listing of the tree
  shows `.real/`**: the cost is a trap per listing call, which measures
  as nothing beside a listing's `stat`s (8.3).
- **One world inside an exclave**: a host world for programs on host
  paths would break `make check` whenever the two libcs differ (7.4.5).
- **Read-only by refusal, in the kernel's order of checks, not by
  `chmod`**: careless copies lose modes, and refusal depends on nothing
  (8.2).
- **Symlinks resolve in virtual space. The kernel follows identity
  files' host links, and the links in identity directories, on the
  host at each call**: a host link into `/usr` must never reach the
  host's `/usr` through the exclave's. The names that describe the
  host, the trust directory's certificates among them, reach what the
  host's links say (8.4).
- **An identity directory is the host's directory at its name. The
  kernel follows its links on the host at each call, as it follows an
  identity file's chain, and `..` at its root climbs in the exclave.
  The identity files the host lacks in it are the exclave's**: the
  trust set is the host's through the bundle and the directory alike.
  A union of the host's entries and the tree's would answer no one's
  directory (8.1 rule 5, 8.4).
- **The environment passes through, minus `TZ`, `PYTHONHOME` and the
  loader and libc variables that name host files, with three constants
  set at the border**: locale data is bound to its libc. A zone name
  needs data the exclave may lack, while the host's `/etc/localtime` is
  data any libc reads. An allowlist would stop a user passing `CC`
  (6.2, 8.4).
- **One run-time knob, `EXCLAVE_LOG`, an absolute host path outside the
  exclave.** `EXCLAVE_EXEC`, `EXCLAVE_EXECFN`, `EXCLAVE_COMM`,
  `EXCLAVE_TRACED` and `EXCLAVE_WORLD` are the launcher's own protocol.
  A wrapper honours them only under an inherited filter (6.2, 7.4.5).
- **What the launcher derives from the tree fails closed and loud**:
  the launcher refuses by name a tree it cannot read correctly (6.3).
- **A fixed syscall page at `0x7fe00000` identifies the launcher's own
  syscalls**: the page is the same in every process, above every
  linker's program images. A bare syscall instruction appears in the
  launcher's text only in the bootstrap and the version probe, and the
  restorer lies in the page (7.4.2).
- **The filter's trap set is versioned, and a launcher runs under an
  inherited filter of its own version alone**: it refuses another
  version's by name, so no call a launcher needs translated goes
  untrapped and no trap reaches a handler that does not know it. A
  syscall the kernel adds later is `ENOSYS`, never re-issued (7.4.2,
  13 item 45).
- **The filter answers by number first and is installed with
  `SECCOMP_FILTER_FLAG_SPEC_ALLOW`**: the kernel's action cache allows
  most syscalls without running it, and an exclave is not a security
  boundary (7.4.2).
- **`clone3` is refused with `ENOSYS`**: honouring it means copying the
  signal frame and its FPU save area for the child. That is a
  dependence on the kernel's frame layout on both architectures, to
  save a handful of traps per spawn (7.5.5). What would reopen it is a
  flag only `clone3` offers, which a library came to need and so
  dropped its fallback to `clone`.
- **A program's own seccomp filter is honoured by the kernel, through a
  judge slot in the syscall page, for the actions `ALLOW`, `LOG`,
  `ERRNO` and `KILL`, and refused with `ENOSYS` otherwise**: the
  handler installs the program's filter with a prologue and an
  epilogue that exempt the page but for that slot. It re-issues each
  trapped call from the slot. The launcher's filter answers a call
  from the slot with a mark that any refusal of the program's
  outranks. The kernel then applies the program's filters as natively,
  per thread and across `fork`, `exec` and `TSYNC`, and no handler
  interprets them.

  A sandbox is never silently weaker than natively for the program's
  own calls, and what cannot be honoured fails visibly at install. The
  program's sandbox does not contain code that jumps through the page
  (7.4.2, 13 item 5).
- **A program's handlers are installed behind the launcher's
  trampolines, and only installs trap**: a handler whose signal lands
  during a trapped call finds the trap site's frame. What it decides
  there, a redirect or a mask, is what the program does. A query
  passes to the kernel and returns the stub, which, called directly,
  runs the program's handler. A query costs nothing that way, and a
  spawn's child, which queries every signal, traps no more than before
  (13 item 20).

  This is the launcher's handler doing one more of the kernel's jobs,
  building the frame a handler sees, not a second mechanism. The
  trampoline calls the program's handler from the syscall page, with
  its return address at the restorer's own instructions and a frame of
  the kernel's layout above it. That lets unwinders and gdb walk from
  it into the program's frames. The filter answers that one
  `rt_sigreturn` with an error, so that the return comes back to the
  trampoline. The
  trampoline ends the launcher's call as the kernel and the handler
  decided, and returns through the kernel's frame as the shadow stack
  expects.

  The floating-point state is the program's, by pointer on x86-64 and
  by the records' own lengths on aarch64, so nothing ties the launcher
  to a save area's layout (7.5.7, 14.3, 13 item 58).
- **A program lies where the kernel's exec would put it, with its break
  above it. The loader gives the kernel the program's record of the
  image by `PR_SET_MM_MAP`, without the auxiliary vector**: the
  break is the record's to place, not `brk`'s. The vector stays the
  launcher's, beside the launcher's file in `exe`, and a debugger reads
  the two together (7.3, 13 items 59 and 62).
- **Handler memory comes from scratch chunks reclaimed by liveness,
  with no lock and a stack budget**: the handler runs on whatever
  alternate stack a program set up (7.5.4).
- **A path the re-issue could not name is refused, never cut, and a
  `rename` or `link` across the border is `EXDEV` first** (8.2).
- **gdb is served by exported facts and a carried script**, not the JIT
  interface, which cannot relocate a position-independent program's
  debug information (7.6).
- **Overhead is reduced inside the mechanism, not by adding one**:
  syscall-site rewriting, a supervisor, libc interposition and shared
  caches were considered and left alone (16).

### 19.3 Tool

- **The commands that make, check and ship an exclave never fetch**:
  `wrap`, `check`, `prune`, `hash`, `format`, `relink` and `unwrap`
  read the directory they are given and open no network connection, so
  what they say of an exclave rests on its files alone. `unpack` reads
  only the package files it is given. Getting those files is the step
  before them, with a trust argument of its own, the archive's keys
  and sums. `exclave-fetch` is that step. It is a program of its own
  beside the command, so that the command holds no network code at
  all, and it is a defined part of a release (10, 10.1).
- **The tool's input is a directory holding `tree/`, and `unpack` is
  the step before it**: what made the tree, whether package files,
  `tar` or a build, is not the tool's concern, so `unpack` is a
  subcommand apart from `wrap`. The two share only the layout and the
  hashes file (10, 10.1).
- **The command is Go, one static file per architecture carrying its
  launcher, with `unpack` as its subcommand, and `exclave-fetch` a
  second such file**: each runs with nothing beside it. They are the
  programs that read what comes from outside (package files, indexes
  and the trees they make), so their parsers are a memory-safe
  language's. The delicate ones, tar, gzip, bzip2, XML, HTTP, TLS and
  RSA, are Go's own standard library's. The pure-Go modules `go.mod`
  pins supply xz, zstd and OpenPGP, and no C is compiled in.

  A static file is what portability asks of every step from the
  repository to a wrapped exclave. `wrap` takes the other
  architecture's launcher, since the checks read the tree as the
  launcher's machine (10, 10.1, 10.5).
- **exclave publishes two programs, and a new function is a subcommand
  of one of them**: `exclave` works on the files it is given.
  `exclave-fetch` is the one program that trusts a repository and
  opens a connection. The second name marks that property, not a verb,
  so a script that runs only `exclave` touches no network, by its name
  alone.

  A third program would want a property of its own to mark. The
  subcommands prevent a name for each verb. One name in front of the
  two, whether a script or the command running the fetchers beside it,
  would cost that reading. One program would put the network code in
  the command (10, 10.1).
- **Building software is the build system's job**: an exclave of built
  software is a staging directory plus runtime packages, with no
  recipes (10.2).
- **Maintainer scripts are never run, and their effects are synthesised
  from one table every reader shares**: a tree whose scripts must run
  comes from outside and is wrapped (10.1).
- **Package readers share one interface and are chosen by the file**
  (10.1).
- **One pinned Python, never the machine's**, for the tests: uv, pinned
  with a checksum per architecture in `scripts/install-uv`, installs
  the version `.python-version` names into the checkout. Every script
  and the matrix VMs run that one (10, 17).
- **One pinned Go, never the machine's**, for the command:
  `scripts/install-go` installs the toolchain `go.mod` names into the
  checkout, checked the same way. It also installs the modules
  `go.sum` pins, the one time anything fetches them. Every build is
  static, with its paths trimmed and its version-control stamp off, so
  the same sources give the same bytes in a checkout or a copy (10,
  17).
- **The Python is ruff- and ty-clean**: `scripts/check` runs ruff, ty,
  shellcheck, shfmt and taplo from `uv.lock`, and an ignored rule or a
  suppression carries its reason (17).
- **The Go is gofmt-, go vet-, staticcheck-, deadcode-, nilness- and
  shadow-clean**, with `go fix`'s modernisations applied and no line
  over 120 columns. `scripts/check` checks this through the pinned
  toolchain, with the four analysers at the versions `go.mod`'s tool
  directives pin. `go test` is a gate step with `go mod verify`, and
  every parser the command has of its own has a fuzz target that
  `scripts/extra` runs (17).
- **The C is clang-formatted and clean under gcc's strict warnings,
  gcc's analyser and clang-tidy**: the launcher for both
  architectures, and the unit tests and test programs. clang-format
  and clang-tidy come from `uv.lock`, and the gcc that checks is the
  one that builds the launchers. The build itself does not stop on a
  warning, since a newer gcc may find something new. A check
  `.clang-tidy` turns off carries its reason (17).
- **`wrap` checks before it touches the tree**: a refused exclave is
  left unwrapped (10.1, 10.3).
- **Nothing of the tree runs during `unpack` or `wrap`**: the tool
  writes the cache as the tree's `ldconfig` would and reads the
  loader's directories from the loader file, so an exclave of either
  architecture is made on either. A package's programs run only inside
  an exclave (10.1, 10.3, 13 item 32).
- **The caches only a tree's own programs can make are made by
  `exclave caches`, after `wrap`, inside the exclave**: these caches
  have no writer but their generators. They are Python's bytecode,
  GSettings schemas, the MIME database, the GIO, gdk-pixbuf, icon,
  desktop and font caches, graphviz's plugin configuration, and TeX
  Live's indexes and formats. Running the generators under the
  exclave's launcher keeps a package's programs inside an exclave. A
  command of its own keeps `unpack` and `wrap` the same on every
  machine (10.1, 13 item 48).
- **The tool applies `host` records as the launcher does**, by longest
  prefix (10.3).
- **A foreign ELF object is a warning, and a tree stays readable by its
  owner**: a tree no one can read can be neither hashed nor copied
  (10.1, 10.3).
- **The dynamic check and pruning read `EXCLAVE_LOG` files**: what a
  traced run touched is the evidence (10.3, 10.4).
- **`prune` keeps the packages' licence texts**: a pruned exclave passed
  on carries the packages' terms (10.4, 13 item 47).
- **Few options, as a preference for the least complexity rather than
  a law**: the commands that make an exclave take paths, and flags only
  where a rule cannot do without one, as `format --check`. The fetchers take the arguments a
  download needs. A flag, a mode or a manifest key is weighed against
  the rule that would make it unnecessary and against a stated
  limitation. It is added where it is the simpler answer (10).

### 19.4 Tests

- **The kernel is the oracle**: the handler answers what the newest
  kernel answers on a read-only bind mount, and a difference is
  accepted only under a named reason (17 items 1, 2 and 7).
- **A test asserts what the tree says, not what one distribution
  says**: the suite runs on every exclave kind, and a kind that cannot
  answer skips with its reason (17 item 4).
- **The suite runs on its fixture, the exclave pruned to what it
  touches** (17).
- **The commit gate is one script, and `scripts/build` only builds.**
  The gate reports a step that could not run as SKIP (17).
- **Every driver runs the build's launcher on a relinked copy of its
  own**: an exclave carries the launcher it was wrapped with (17).
- **Tests take their inputs as paths**: only `scripts/inputs` and the
  VM drivers fetch. `scripts/inputs` pins each third-party input by its
  hash, and the VM drivers download cloud images. The repository holds
  no third-party file but the archive keys the fetchers carry (10.1,
  17).
- **Tests are independent**: any order, any single test, several suites
  at once (17).
- **The emulated arm64 rows run when asked**, not at every commit (18).
  The hosted workflow is dispatched, by a maintainer or by
  `scripts/release-publish`, never by a push (17).

### 19.5 Scope

- **Not a security sandbox**: the translation is bypassable by a
  program that wants to bypass it (3).
- **Namespaces are not part of the design.** They are the test oracle
  where available (4.3).
- **Little-endian 64-bit Linux only**: x86-64, and aarch64 as
  experimental. There is no cross-architecture emulation, and no
  support for 32-bit programs (3, 12, 13 item 66).
- **No host drivers**: GPU and other host-driver software are out of
  scope (13).
- **`noexec` media are not supported**: the kernel allows neither
  `execve` nor an executable mapping of a file there (12).

