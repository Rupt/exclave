# Making a release

A release is one archive, `exclave-x86_64.tar.gz`. It holds the
`exclave` command and `exclave-fetch` for x86-64, with their version and
licences. It is attached to a GitHub release of the tag `vN`, whose page
gives its SHA-256.

The names carry no version. Every release's names are therefore the
same, and the latest is at `releases/latest/download/NAME`
(`docs/DESIGN.md` 6.7 and 10.5). aarch64 is experimental and is not
released (`docs/DESIGN.md` 13 item 66).

`N` is the next ordinal, 1 for the first release. `VERSION` holds the
last release's ordinal, 0 before the first.

Two scripts make a release. Run them in turn on the reference machine,
from `main`, with the inputs `scripts/inputs build/inputs` makes
(`EXCLAVE_TEST_INPUTS` names another directory):

```bash
scripts/release-prepare N
```

```bash
scripts/release-publish N
```

## `scripts/release-prepare N`: on this machine

1. Refuses unless the tree is `main` with no uncommitted change to a
   tracked file, `HEAD` holds origin's `main`, origin has no tag `vN`,
   and the machine is x86-64.
2. Commits `VERSION` set to `N`, "Set the version to N", and does not
   push it. Where `VERSION` is `N` already, from an earlier run, the
   script keeps it.
3. Runs every step of the gate on the gcc exclave. The gate must end
   with nothing failed and nothing skipped. It does not run
   `scripts/extra`. A release waits on nothing the gate would not, and
   what `scripts/extra` finds becomes a test in the gate.
4. Makes the files with `scripts/release build/release-vN
   build/inputs/gcc13.exclave`, which builds the launcher and commands
   inside the gcc exclave. Then it checks them:
   - that `build/release-vN` holds the archive alone;
   - the archive unpacking whole;
   - the command it holds naming itself `exclave N+COMMIT`, where
     `COMMIT` is the commit at `HEAD`;
   - the archive's `VERSION` file naming the same `exclave N+COMMIT`.

Logs go under `build/release-prepare/`. After a failure, fix it in a
commit of its own and run the script again, which keeps `VERSION`.

## `scripts/release-publish N`: on GitHub

1. Refuses unless `VERSION` is `N` and `build/release-vN` holds the
   files of `HEAD`, checked as above.
2. Pushes `main`.
3. Takes the newest workflow run on `HEAD`, or dispatches one with the
   kernel matrix (`gh workflow run ci.yml -f matrix=true`). It waits for
   the run, and stops unless every job passed, the matrix's among them.
   The matrix job runs the rows, or finds them not due since a commit
   they passed on (`scripts/matrix-due`).
4. Makes the annotated tag `vN` on `HEAD` and pushes it.
5. Creates the GitHub release of `vN` with the files, no title and no
   text, so the page names the version once, by its tag. The README
   says what the commands do.

Run again, the script passes over what is done. It dispatches a failed
run again, which retries a run that failed by chance. Fix a defect in
a commit of its own and start again from `scripts/release-prepare N`,
whose files are then those of the new `HEAD`.

## Taking a release

The release's archive unpacks to `exclave-x86_64/`. Its commands are
executable as they unpack, since an archive keeps the mode that a
download would lose. Beside them is `VERSION`, the line
`exclave version` prints:

```bash
tar -xzf exclave-x86_64.tar.gz
exclave-x86_64/exclave version
```

`test/release_test.py` and the kernel matrix take a release this way,
the matrix with each host's own `tar`. The archive's own check, gzip's
or zstd's, fails the unpacking of a damaged file. A release carries no
signature and no sums file. So only the release page, which gives each
file's SHA-256, says that a file is the releaser's.

## An exclave in a release

`scripts/release` also takes exclaves after the toolchain. Each must
already be wrapped with the launcher built inside the toolchain, the one
the command built there carries. The script puts each in the release as
`NAME.exclave.tar.zst`.

The two scripts make a release of the commands alone. Make a release
with an exclave by hand, with the same steps:

```bash
scripts/reproduce build/inputs/gcc13.exclave build/reproduce && build/reproduce/build/exclave relink APP.exclave
```

```bash
scripts/release build/release-vN build/inputs/gcc13.exclave APP.exclave
```

Take an exclave as `test/release_test.py` takes one:

```bash
tar --zstd -xf APP.exclave.tar.zst     # or, where tar has no --zstd: zstd -dc APP.exclave.tar.zst | tar -xf -
exclave-x86_64/exclave check APP.exclave
```
