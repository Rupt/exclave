**Turn Linux software into one directory you can copy to any x86-64 Linux machine and run without root.**

# exclave

exclave turns Linux packages into one directory that holds a program and
everything it needs: a compiler, a TeX system, or any other program. Copy
the directory to another x86-64 Linux machine and run a program in it by
its path.

Your software should not depend on what a machine's administrator
installed or allows. An exclave needs no root, no daemon, no container
runtime and no installation. Its programs never use the host's
libraries, headers or dynamic loader, and need none of its programs.

Of the host's configuration, programs read only four things: who the
users are, how names resolve, which certificate authorities the host
trusts, and its time zone. These come from eleven host files and three
directories. Every file the exclave ships comes from the exclave.
Outputs go to host paths.

exclave is not a sandbox. It keeps software away from the host's files.
It does not protect the host from the software.

exclave is experimental. Versions are whole numbers counted from 1. No
version promises to read an exclave that another version made. A build
may refuse such an exclave, and then names the version it does not know.
Make the exclave again from its packages.

Download
[`exclave-x86_64.tar.gz`](https://github.com/Rupt/exclave/releases/latest/download/exclave-x86_64.tar.gz)
from the latest release. The [release page](https://github.com/Rupt/exclave/releases)
shows its SHA-256. The archive holds the two commands, `exclave` and
`exclave-fetch`, which need nothing else installed. Beside them are
`LICENSE`, `NOTICES` and `VERSION`, the line `exclave version` prints.
This makes
an exclave of `pdflatex` from Ubuntu's packages:

```bash
tar -xzf exclave-x86_64.tar.gz
PATH=$PWD/exclave-x86_64:$PATH
exclave-fetch debs --out debs texlive-latex-base   # download the package and its dependencies, each checked against the signed index
exclave unpack tex.exclave debs/*.deb              # unpack them into a directory
exclave wrap tex.exclave                           # replace every program with a link to the launcher, check the tree, record its hash
exclave caches tex.exclave                         # build TeX's formats and indexes with the tree's own programs
tex.exclave/tree/usr/bin/pdflatex paper.tex        # run it by path, from this directory or any copy
```

`exclave help` lists the commands.

<details>
<summary>What works</summary>

- **Packages in, a directory out.** The `exclave` command builds
  exclaves from Debian and Ubuntu `.deb`, Alpine `.apk`, and Fedora,
  Rocky or CentOS `.rpm` files, or from any filesystem tree. It contains
  no network code. A separate program, `exclave-fetch`, downloads a
  package and its dependencies and checks every file against the
  repository's signatures.
- **Compilers.** A gcc exclave builds zlib, Lua, SQLite and re2c from
  source with their configure scripts. A clang exclave compiles C and
  C++. Alpine and Fedora exclaves compile and run C. With CentOS 7's
  glibc inside as a sysroot, a gcc exclave builds programs that run on
  every glibc since 2.17.
- **Platforms.** x86-64 Linux, tested from kernel 3.10, with glibc or
  musl software inside. aarch64 is experimental. One source builds both
  launchers. The aarch64 launcher passes the gate on GitHub's aarch64
  runner, and the suite on emulated machines with 4 KB and 64 KB pages.
- **Debugging.** gdb debugs a program in an exclave. The launcher
  carries the script gdb needs.
- **Testing.** Named tests pass on gcc, clang, Alpine and Fedora
  exclaves. So do oracles that compare the launcher's answers with the
  kernel's under a read-only bind mount, and a probe that compares the
  launcher's answer to every trapped syscall with the kernel's.
  Exclaves run under Docker's default seccomp profile. The gcc exclave
  passes the suite in virtual machines from CentOS 7 at kernel 3.10 to
  a current Ubuntu; `docs/DESIGN.md` 12.1 lists them.

Figures here and in `docs/DESIGN.md` come from the reference machine: an
AMD Ryzen AI 7 350 (8 cores, 16 threads), Ubuntu 24.04, kernel 7.0,
glibc 2.39.

</details>

<details>
<summary>How it works</summary>

An exclave is a directory. `tree/` holds the packages' files,
unmodified. `.exclave/launcher` is one static binary that uses no libc.
Every executable in the tree becomes a hard link to it. The original
moves to `.real/` in the same directory.

When you run a program, the kernel starts the launcher. The launcher
installs a seccomp filter and a `SIGSYS` handler, loads the program and
the exclave's own `ld.so`, and jumps to the program. From then on, every
syscall that takes a path traps into the handler, which points it at the
tree. The program sees the tree as `/`.

The launcher reads one environment variable, `EXCLAVE_LOG`, which turns
on a log. It has no other setting.

`exclave version` names a build by its number and commit. The launcher
and the hashes file carry the same name. The format (`exclave 1`,
`hashes 1`), the log and the launcher's filter each carry a version. A
build refuses, by name, a version it does not know, instead of
misreading it. Where the versions have not moved, `exclave relink` with
the newer command is enough (`docs/DESIGN.md` 6.7).

</details>

<details>
<summary>Build from a checkout and run the example</summary>

You need an x86-64 Linux host with `gcc`, `curl` or `wget`, and the
network. Nothing needs root, a container runtime or user namespaces.
Nothing is installed outside the checkout.

```bash
scripts/install-go
scripts/install-uv
scripts/build
scripts/example build/example
```

`scripts/install-go` fetches a pinned, checksummed
[Go](https://go.dev/dl/) into `.go/`, which builds the commands.
`scripts/install-uv` fetches a pinned, checksummed
[uv](https://docs.astral.sh/uv/) into `.uv/`, which provides the Python
the tests and checks run on. `scripts/build` builds the launcher,
`build/exclave` and `build/exclave-fetch`.

`scripts/example` downloads Ubuntu's gcc packages and CentOS 7's glibc,
and puts everything under the directory you name. It prints each
command. For a long command it prints one summary line and keeps the
command and its output in `log/`.
You can run every command by hand:

1. `scripts/build` builds `build/launcher`, the binary that every
   executable in an exclave is a hard link to.
2. `exclave-fetch debs` downloads Ubuntu 24.04's `gcc-13` and its
   dependencies. `exclave unpack` makes an unwrapped exclave from them,
   with the files under `gcc.exclave/tree/`. It also writes what the
   packages' maintainer scripts would have written, and records every
   input by hash in `gcc.exclave/.exclave/hashes`.
3. `exclave-fetch rpms` downloads CentOS 7's glibc, headers and
   `libgcc`. The example unpacks them into a tree of their own and
   copies that tree into the gcc exclave at `/opt/sysroot-el7`. A two-line manifest marks that
   directory as data, `data "/opt/sysroot-el7"`, so nothing there is
   wrapped, checked or run. `exclave wrap` wraps the exclave, and a
   symlink, `gcc.exclave/gcc`, names its compiler.
4. The example compiles `hello.c` inside the exclave twice with
   `EXCLAVE_LOG` on: once plainly, and once with
   `--sysroot=/opt/sysroot-el7 -B/opt/sysroot-el7/usr/lib64/`.
   `objdump` shows which glibc versions each output binds. The plain one
   binds `GLIBC_2.34`, so it needs a glibc at least that new. The
   sysroot one binds only `GLIBC_2.2.5`, so it runs on any glibc from
   2.17 on. That is the oldest glibc in the kernel matrix, where CentOS 7
   runs the same build natively. The program runs on the host. It also
   runs inside the exclave, through `.exclave/launcher`, on the
   exclave's loader.
5. `exclave prune` makes a copy that keeps only the files the compile
   touched and the packages' licence texts: a few hundred files and
   links. The copy compiles the program again, and `exclave check` reads
   the new log. Ship that copy for this workload, and run that check on
   it.

The output on the reference machine, abridged (`exclave` here is
`scripts/example`'s shorthand for `scripts/exclave`):

```
== 3. CentOS 7's glibc as a sysroot inside it
+ mkdir -p gcc.exclave/tree/opt
+ cp -a sysroot.exclave/tree gcc.exclave/tree/opt/sysroot-el7
  gcc.exclave is wrapped (5 warnings; log/wrap.log)
== 4. a program built inside, run on this host and inside the exclave
+ env EXCLAVE_LOG=/home/me/exclave/build/example/log/hello.log gcc.exclave/gcc --sysroot=/opt/sysroot-el7 -B/opt/sysroot-el7/usr/lib64/ -o hello hello.c
  log/hello.log: 1508 lines, one per trapped syscall; the first:
    launcher 2 host path absent, using the exclave's /etc/pki/tls/certs/ca-bundle.crt
    launcher 2 cwd /home/me/exclave/build/example
    launcher 2 border /usr/bin/x86_64-linux-gnu-gcc-13
    load 0 /usr/bin/x86_64-linux-gnu-gcc-13
    access -2 /etc/ld.so.preload
    open 4 /etc/ld.so.cache
  glibc symbol versions bound: hello-plain: GLIBC_2.2.5 GLIBC_2.34  hello: GLIBC_2.2.5
+ ./hello
hello from an exclave
+ gcc.exclave/.exclave/launcher /home/me/exclave/build/example/hello
hello from an exclave
== 5. the exclave pruned to what the compile touched, and the checks on it
+ exclave prune hello.exclave log/hello.log
pruned hello.exclave: kept 226 files, removed 9340, 359535525 bytes freed
static check: 24 ELF files, 2 static executables, 0 warnings, 0 errors
+ exclave check hello.exclave log/pruned.log
0 wrapper problems
static check: 24 ELF files, 2 static executables, 0 warnings, 0 errors
warning: this host's nsswitch.conf names sss; the exclave has no libnss_sss.so.2, so what it looks up is unknown inside: add libnss-sss on Debian and Ubuntu, sssd-client on Fedora (docs/DESIGN.md 8.4)
dynamic check: 1508 log lines, 0 errors
```

The warnings from `wrap` are dangling symlinks. `wrap` names the first
few and counts the rest. Most are `coreutils`' locale links, which point
at translations that Ubuntu moves into language packs. One is a man-page
link to a page that no package in the set ships. Each warning is true
and harmless. An error would have stopped `wrap`.

Afterwards the directory holds:
- `gcc.exclave`, a compiler that loads nothing from the host, with its
  sysroot inside;
- `hello`, and `hello.exclave`, the pruned copy;
- the downloaded packages and the indexes that resolve them, which a
  second run reuses;
- `log/`, one file per step.

</details>

<details>
<summary>Limits you meet first</summary>

Section 13 of `docs/DESIGN.md` lists every limitation. A new user meets
these first.

**Host tools are not found by name.** `PATH` inside an exclave is the
exclave's: `/usr/local/bin:/usr/bin:/bin`. A host program runs inside
only by its path or through `.exclave/launcher`, and only if the
exclave holds the libraries it needs. A symlink in the exclave's own
`/usr/local/bin` puts a name on `PATH`.

**The tree is read-only.** A write to an exclave path fails with
`EROFS`, as on a read-only mount. A build that installs into `/usr` or
`/usr/local` inside the exclave fails. Install with `DESTDIR` or a
prefix on the host instead. Outputs go to host paths: the working
directory and its subdirectories, `/tmp`, `/home`, and any path the
tree does not ship. When the working directory lies under an exclave
path, the launcher treats that subtree as a host path, so `-o
build/x.o` works from anywhere.

**One libc per exclave.** `wrap` refuses a tree that mixes two libcs,
or that would load a host library, and names the file. A second libc's
files can come along as a `data` directory, which nothing executes.
That is what a sysroot is.

**Eleven host files and three directories are the host's.** The files:
- `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/etc/host.conf`,
  `/etc/resolv.conf`, `/etc/hosts` and `/etc/localtime`;
- the trust bundles `/etc/ssl/certs/ca-certificates.crt` and
  `/etc/pki/tls/certs/ca-bundle.crt`;
- Java's trust stores `/etc/ssl/certs/java/cacerts` and
  `/etc/pki/java/cacerts`.

The directories:
- `/etc/ssl/certs` and `/etc/pki/tls/certs`, where the host keeps its
  trusted authorities one to a file;
- `/var/lib/sss`, SSSD's directory.

Programs read each of these from the host where it exists, following
its links on the host. A program that verifies certificates through the
certificate directory therefore trusts what the host trusts. Where the
host lacks one, programs read the exclave's copy. `own` in the manifest takes
one back for the exclave. Everything else under `/etc` is the
exclave's.

**The locale and the shell are the exclave's; the time zone is the
host's.** When a program starts from outside, the launcher replaces the
user's locale and shell with `LANG=C.UTF-8` and `SHELL=/bin/sh`. It
drops `TZ`, `LANGUAGE`, every `LC_*`, and the variables that point a
loader or libc at host files: `LD_*`, `GCONV_PATH`, `LOCPATH` and their
like. Every other variable passes through. Inside the exclave the
launcher changes nothing but its own variables.

Messages are therefore in English. `date` prints the host's local time
from `/etc/localtime`, one of the eleven files above. A `TZ` zone name
would need `tzdata` in the exclave. For another locale or shell, ship
the data and a wrapper script that sets the variable. For a fixed time
zone, take `/etc/localtime` back with `own`.

**The home directory and most of the environment are the user's.** The
home directory is a host path. A tree's Python reads
`~/.local/lib/pythonX.Y/site-packages` whenever the host's Python has
the same minor version, including whatever `pip install --user` put
there for the host. `python3 -s` or `PYTHONNOUSERSITE=1` leaves it out.
`PYTHONPATH`, `PERL5LIB`, `JAVA_HOME` and their like pass as set; `env
-u NAME` starts a run without one. Of these, the launcher drops only
`PYTHONHOME` (`docs/DESIGN.md` 13 item 65).

**From the host, every executable in an exclave is the launcher.**
`ldd`, `file` and `debsums` see the same small static binary at every
wrapper path. The originals sit beside them in `.real/`, byte for byte
as upstream built them. A copy that breaks hard links (`cp -r`, `git`,
`zip`) still works, with each wrapper a copy of the launcher, larger by
the launcher's size per wrapper.

From outside, `/proc/<pid>/exe` names `.exclave/launcher` for a built
output or a host program run inside, and its own path for a wrapped
program. From inside, it names the program's own path in both cases.
When a program inside copies an original to a host path, as `python3 -m
venv --copies` does, the copy is a plain host program from outside. It
sees the tree's executables as copies of the launcher, and runs inside
only through `.exclave/launcher`
(`docs/DESIGN.md` 13 item 16).

**Nothing gains privileges.** seccomp needs `no_new_privs`, which also
disables setuid, file capabilities and AppArmor transitions on exec.
`sudo`, `su`, `ping` and binaries with file capabilities fail inside an
exclave, build scripts included.

**Programs that need their own kernel features fail.** The launcher
refuses `io_uring`, the extensions of `clone3`, and a program's own
seccomp filter that traps, traces or asks a supervisor. Container
runtimes, browsers and `rr` therefore do not run inside an exclave. A
filter that allows, logs, fails or kills, as `sshd`'s and `qemu
-sandbox`'s do, is installed and applied by the kernel as it would be
natively. `strace` works, but shows a `SIGSYS` for every translated
call.

**A `noexec` filesystem cannot hold an exclave.** The kernel refuses to
execute or map anything there. A `noexec` `/tmp` in CI is the common
case.

**Compiler caches see one compiler.** Caches that identify a compiler
by its binary see every compiler in an exclave as the same file with
the same mtime. ccache needs `compiler_check = %compiler% -v`.

**Each trapped syscall costs time.** A tight `stat` loop runs 6 to 11
times slower than natively. Small compiles, which spend most of their
time starting processes, take a tenth to two fifths longer. A
compute-bound compile shows no difference beyond noise. Section 16 of
`docs/DESIGN.md` has the measurements.

**Another process can overwrite a running program on a host path.**
The kernel executes the launcher, not the program's file, so it does
not lock the file. Natively, `cp new prog` over a running `prog` fails
with "Text file busy". In an exclave it succeeds, and the running
program may take `SIGBUS`. Linkers unlink their output first, so
relinking is safe either way.

**It is not a sandbox.** A program that wants to can bypass the
translation. An exclave isolates software from the host's files, not
the host from the software. A program's own seccomp sandbox inside an
exclave confines the program's own calls. It does not confine an
attacker who runs code in the program: the syscall page at a fixed
address is a gadget that the program's filter lets through.

</details>

<details>
<summary>Make your own exclave</summary>

The `exclave` command is `build/exclave` in a checkout, or `exclave` in
the release: one static file that carries its launcher and needs
nothing beside it. `scripts/exclave` and `scripts/exclave-fetch` run
the two built programs from a checkout. `exclave wrap` takes a
directory holding `tree/` and never downloads anything.

For package files, `exclave unpack` makes the tree:
- it reads each package's control archive and reports dependencies the
  set does not satisfy;
- it extracts every file, resolving each path inside the tree;
- it synthesises what the maintainer scripts would have done:
  alternatives, `ld.so.cache` as the exclave's own `ldconfig` would
  write it, the CA bundle, `/etc/passwd`;
- it records every input by hash in the hashes file.

`exclave-fetch` downloads the packages with one of three fetchers:
`debs`, `apks` and `rpms`. It carries Ubuntu's, Debian's and Alpine's
archive keys and checks every index against them. `--keyring` (`--key`
for `apks`) gives the key of any other repository, and of every rpm
repository. Without `--cache DIR` it keeps nothing between runs. For
`debs`, `--snapshot DATE` is the only way to fetch the same files again
later; for the others, a kept `--cache` is. `exclave-fetch debs
--help` lists a fetcher's options and defaults.

The fetchers follow hard dependencies only: `Depends` and
`Pre-Depends`, `Requires`, and `D:`. They skip the `Recommends` that apt
and dnf install by default. Name a recommended package if the program
needs it: `gcc` for Go's cgo and `-race`, `openssl` for its
`openssl.cnf`.

Any other tool that makes a directory works too: `ar` and `tar`,
`debootstrap`, or a container export (`docs/DESIGN.md` 10.1).

`exclave wrap` adds the launcher and the placeholders, wraps every
executable, runs the static check, and records the manifest and the
tree's hash. `exclave unwrap` moves the originals back. Every exclave
has a `README` at its top for whoever finds it without this repository:
what it is, how to run its programs, what it touches and how to check
it. The tool writes one only where the exclave has none, so a maker's
own stays.

```
scripts/exclave-fetch debs --out debs gcc-13 libc6-dev make   # Ubuntu or Debian: the named packages and their dependencies; InRelease checked against the carried keyring (--keyring FILE for another), every file against the index
scripts/exclave-fetch apks --branch v3.21 --out apks gcc musl-dev binutils  # Alpine, the named branch: the index checked against the carried key its signature names (--key FILE for another)
scripts/exclave-fetch rpms --keyring RPM-GPG-KEY-fedora-42-primary --repo URL --out rpms gcc glibc-devel   # Fedora, Rocky, CentOS: any repository with repodata/; every rpm checked against the key, repomd.xml where signed
scripts/exclave unpack gcc.exclave debs/*.deb             # package files to an unwrapped exclave, a directory you may edit; .apk and .rpm files likewise
scripts/exclave wrap gcc.exclave                          # wrap every executable, run the static check, record the hashes in .exclave/hashes
scripts/exclave caches py.exclave                         # caches made by the tree's own programs: Python bytecode, GSettings schemas, the MIME database, the GIO, gdk-pixbuf, icon, desktop and font caches, graphviz's plugin configuration, TeX Live's indexes and formats
ln -s tree/usr/bin/gcc-13 gcc.exclave/gcc                 # a shortcut, if you want one
gcc.exclave/gcc -O2 hello.c -o hello                      # run any executable in tree/ by its path
gcc.exclave/tree/usr/bin/sh -c 'as --version'             # the exclave's own shell, with the exclave's PATH
gcc.exclave/.exclave/launcher /path/to/host/program args...  # run a program without a wrapper, a host tool or a built output, inside the exclave
gdb -iex 'set auto-load safe-path /' --args gcc.exclave/gcc -c x.c   # gdb, with the script the launcher carries: break, bt, source lines
EXCLAVE_LOG=/tmp/exclave.log gcc.exclave/gcc -c x.c       # the one setting: one log line per trapped syscall
scripts/exclave check gcc.exclave /tmp/exclave.log        # the static check of every ELF file, and the dynamic check of the logged run
scripts/exclave prune gcc.exclave /tmp/exclave.log        # keep only what the logged runs touched
scripts/exclave unwrap gcc.exclave                        # put the originals back over their wrappers, to edit; wrap again after
scripts/exclave relink gcc.exclave build/launcher         # swap in a rebuilt launcher and relink the wrappers
scripts/exclave hash gcc.exclave                          # print the tree hash the hashes file records
scripts/exclave version                                   # print the build this command is from; the launcher and the hashes file name it too
scripts/exclave format gcc.exclave/.exclave/manifest      # print the canonical spelling of a manifest or hashes file; --check only reports
```

Between `unpack` and `wrap` the unwrapped exclave is yours to edit.
Copy a built prefix in, delete what you do not want, add a data
directory, write the manifest.

The manifest is `.exclave/manifest`. It reads `exclave 1` when nothing
is overridden. Four other keys each take a string:
- `cpu` names the level the binaries need (`"x86-64-v3"`); without it,
  plain x86-64;
- `data` names a directory that nothing executes or loads, and that
  `wrap` neither wraps nor checks: a sysroot, or a second libc;
- `host` puts a host path at its own name inside the exclave: `host
  "/usr/local/share/fonts"`;
- `own` makes a path the exclave's: one of the host files or
  directories above, a path inside one, or any other path the rules
  would give the host.

That is the whole manifest. It cannot make the tree writable, remap a
path, set a variable or add a directory to `PATH`. A wrapper script
inside the exclave sets variables. A symlink in the tree remaps a path.
A symlink in the exclave's own `/usr/local/bin` puts a program on
`PATH`.

An exclave of software you built takes four lines, with the build
system's own installer doing the work:

```
gcc.exclave/tree/usr/bin/sh -c './configure --prefix=/usr/local && make && make install DESTDIR=$PWD/stage'
scripts/exclave unpack tool.exclave runtime/*.deb         # libc6 and anything else the result links against
cp -a stage/usr/local tool.exclave/tree/usr/
scripts/exclave wrap tool.exclave                         # the static check says whether every library it names resolves inside
```

There is no recipe format, and you do not copy libraries in by hand.
The runtime the result needs comes from packages you already have. The
static check confirms that every library the ELF files name resolves
inside the exclave; the dynamic check covers what a run opens.

</details>

<details>
<summary>Read the log and run the checks</summary>

`EXCLAVE_LOG=FILE` turns on the launcher's log. `FILE` is a host path,
absolute and outside the exclave. The launcher refuses a relative path
or a log inside its exclave.

The launcher appends one line per trapped syscall: `<syscall> <result>
<virtual path>`. The result is the return value or the negative errno.
`open 3 /etc/ld.so.cache` returned descriptor 3. `access -2
/etc/ld.so.preload` returned `ENOENT`: a search, not a fault.

Lines that begin `launcher` record the launcher's own decisions:
- the working directory it started in, and the subtree it gave the host
  when that directory lies under an exclave path;
- the program a run entered the exclave through;
- each host file or directory the host lacks, answered from the
  exclave's copy.

Every process a workload starts appends to the same file, so one `make`
writes one log. A newline in a path is written `\n` and a backslash
`\\`. Nothing else is escaped.

`exclave check EXCLAVE [LOG...]` first checks the wrappers and their
originals, and compares the tree with the hash in the hashes file. Then
it runs the static check on every ELF file outside data directories.
Every loader and every `DT_NEEDED` must resolve inside the tree by the
loader's own search, to one libc, and nothing may resolve on the host.

An error names the file and stops `wrap`. A warning does not: a
dangling symlink, or a 32-bit or foreign-machine object that a package
ships beside the real ones. Static executables are counted, since they
have no loader to check.

With logs, `exclave check` adds the dynamic check. Every library the
workload opened must have resolved inside the exclave. Every NSS module
that the host's `nsswitch.conf` names and the exclave lacks is a
warning, naming the package that ships it. glibc skips a missing
module. That is right for `hosts`, and wrong for `passwd` on a host
whose users come from LDAP, SSSD or `systemd-homed`. With the module in
the tree, `libnss-sss` for SSSD, the exclave finds those users through
the host's daemon, whose socket is the host's.

`exclave prune EXCLAVE LOG...` keeps:
- every path a logged syscall touched;
- the entries of every directory a program listed;
- the symlink chains that reach kept files;
- the libraries that kept programs need;
- the placeholders and the host files.

It removes every other file and symlink. Directories stay, so `ls` and
ownership do not change. It refuses a log that names no program in the
exclave.

After a prune, a failed open in a new log names what pruning removed.
The cycle is: prune, run the whole workload, add back from an unpruned
copy. The suite runs on exclaves pruned this way.

</details>

<details>
<summary>Ship an exclave</summary>

Nothing outside an exclave refers to it, so `tar` makes it one file.
`tar` keeps the hard links, so the wrappers stay links to the launcher.
On the other side, `exclave check` compares the tree with its hashes
file:

```bash
tar -cf - app.exclave | zstd > app.exclave.tar.zst   # on one machine
zstd -dc app.exclave.tar.zst | tar -xf -             # on another
./exclave check app.exclave                          # the tree against its hashes file, the wrappers, the static check
```

</details>

<details>
<summary>Develop exclave</summary>

Every command is a POSIX shell script in `scripts/` that runs from any
directory. All but the wrappers of the two built programs source
`scripts/lib.sh`, which sets where everything is kept.

The commands are Go, built by the pinned toolchain in `.go/`
(`scripts/install-go`), with their modules pinned by `go.sum`. Python
runs only through the pinned uv in `.uv/` (`scripts/install-uv`). uv
installs the Python that `.python-version` names, and the tools that
`uv.lock` pins, ruff and ty among them, inside the checkout. A run
depends on neither the caller's shell nor the machine's Go or Python.

Development needs more than the first run:
- `bubblewrap` and unprivileged user namespaces, for the kernel oracles
  and the syscall probe. Where `bwrap` cannot create a user namespace,
  as from a plain terminal on Ubuntu 23.10 and later, the gate marks
  those steps SKIP rather than ok.
- `strace`, `gdb` and `rustc`, for the suite's regressions. The pinned
  Go builds the Go one.
- `gpg` and `openssl`, for the fetchers' tests, which make keys and
  signatures with them.
- Optionally, `aarch64-linux-gnu-gcc` for the aarch64 launcher, and
  QEMU with KVM and `cloud-image-utils` for the kernel matrix
  (`qemu-system-arm` and `qemu-efi-aarch64` for its arm64 row).

`scripts/inputs DIR` downloads every development input, pinned or
verified, and keeps it all in `DIR`, the fetchers' cache included.

Nothing the scripts make goes in the home directory. The pinned uv and
Go keep themselves and their caches in `.uv/` and `.go/`. uv keeps the
tools' environment in `.venv/`. Everything else goes under `build/` or
the `DIR` given.

The tests take their inputs as paths. Nothing else touches the network
except the kernel matrix, which downloads cloud images and whose VMs
install packages.

`docs/DESIGN.md` is the design and specification, and stands alone:
- 6 is the format;
- 7 the launcher;
- 8 the visibility rule;
- 10 the `exclave` command;
- 12 where it runs;
- 13 the limitations;
- 16 performance;
- 17 what each test establishes;
- 19 the decisions a change is expected to respect.

`docs/RELEASE.md` says how a release is made. `CLAUDE.md` holds working
notes for contributors and coding agents.

```
scripts/check                            # ruff, ty, shellcheck, shfmt, taplo, clang-format, clang-tidy, gcc's strict warnings and analyser, gofmt, go vet, staticcheck, deadcode, nilness and shadow; --fix lets the formatters correct
scripts/inputs build/inputs              # the test inputs: the four exclaves, the arm64 gcc exclave, the lookup, caches and gdb tests' exclaves and Docker's seccomp profile, from the package archives and GitHub; skips what is present
scripts/inputs build/inputs examples     # the examples' inputs too, some from their authors' sites
D=build/inputs; EXCLAVE_TEST_INPUTS=$D scripts/gate $D/gcc13.exclave   # the commit gate: the steps (docs/DESIGN.md 17) the change can affect, two at a time (--jobs N); --full runs all of them; a step whose input $D lacks is a SKIP
D=build/inputs; EXCLAVE_TEST_INPUTS=$D scripts/extra $D/gcc13.exclave $D/alpine.exclave $D/f42.exclave $D/clang.exclave   # beyond the gate, when asked: the suite, the debug launcher, the oracles and the probe on every exclave given; the plain-label suite, the fuzz budget and the release test on the first
scripts/test --exclave gcc.exclave       # the suite alone; -k NAME runs one test
scripts/matrix --exclave gcc.exclave --docker-profile build/inputs/src/docker-seccomp.json   # the kernel matrix: cloud images under QEMU and KVM, one at a time (--jobs N); due when the gate says a change reaches the VMs
gh workflow run ci.yml -f matrix=true    # the gate on GitHub's x86-64 and aarch64 runners, then the x86-64 rows under KVM, for the pushed main; -f matrix=false runs the gate alone. gh run list --workflow ci.yml, gh run watch ID --exit-status, gh run view ID --log-failed
scripts/exercise --exclave gcc.exclave test/progs/fexec.c HOSTDIR   # one program under bwrap, where the kernel answers, and under the launcher, side by side
scripts/clean-tmp                        # empty build/tmp, the scripts' TMPDIR, which a reboot does not; run it when nothing else runs
scripts/examples build/inputs/realsoft.exclave   # the example runs, each when its input is set: EXCLAVE_TEST_INPUTS (the workloads), EXCLAVE_TEST_SRC (realsoft), EXCLAVE_TEST_SQLITE (bench), EXCLAVE_TEST_RPMS (sysroot), EXCLAVE_TEST_ARM64 (the emulated aarch64 row), EXCLAVE_TEST_DOCKER (its Docker profile run)
```

The repository's layout, by directory. Each file says what it is at its
head, and `test/run.py` says what each kind of file in `test/` is.

```
src/        the launcher, freestanding C: one source for x86-64 and aarch64, and the script gdb reads from it
tool/       the exclave command, Go: its commands, and tool/format, the format's package
unpack/     exclave unpack, the step before: a reader for each package format, the rules, the tree, ld.so.cache
fetch/      exclave-fetch, the step before that: a fetcher for each kind of repository, and the signature checks
test/       the suite, the oracles and the other drivers, the unit tests, and progs/, the programs they compile
scripts/    every command: install-go, install-uv, build, check, gate, extra, matrix, inputs, test, exercise,
            example, examples, sysroot, figures, profile-spawn, release, reproduce, exclave, exclave-fetch,
            clean-tmp; lib.sh and steps.sh are sourced
docs/       DESIGN.md, the design and specification; RELEASE.md, how a release is made; PLAN.md, the working plan
.github/    the workflow that runs the gate and the matrix on GitHub's runners, when dispatched by hand
build/      everything a script makes, with .uv/, .go/ and .venv/, the pinned tools; none of it is tracked
```

</details>

<details>
<summary>Report a problem or contribute</summary>

A useful problem report holds:
- the failing lines of a run with `EXCLAVE_LOG=/tmp/x.log`;
- `uname -r` and the distribution;
- the exclave's `.exclave/hashes` file;
- the output of `exclave check` on the exclave.

A change must pass the gate on the gcc exclave. `scripts/extra` on the
four exclaves and the kernel matrix are the broader runs, made when a
maintainer asks. The gate says when a change reaches the matrix's VMs.
The gate and the matrix also run on GitHub's hosted runners when the
workflow is dispatched.

The design decisions in section 19 of `docs/DESIGN.md` stand unless the
change argues otherwise.

</details>

<details>
<summary>Licence</summary>

exclave is under the MIT licence, in `LICENSE`.

Every exclave holds the launcher, so the launcher carries the licence's
text, which the MIT licence asks to go with every copy. `readelf -p
.exclave.license .exclave/launcher` prints it, and the README the tool
writes says so.

The software in an exclave's tree keeps its packages' own licences, and
an exclave passed on passes their terms on with it. `exclave prune`
keeps their texts. An Alpine exclave, as Alpine does, names its
packages' licences in apk's database, `/lib/apk/db/installed`, and
holds few texts.

The Go modules that `go.mod` pins carry their own licences, BSD and
MIT. `scripts/build` writes their texts to `build/NOTICES`, which goes
beside the commands wherever they are passed on.

</details>
