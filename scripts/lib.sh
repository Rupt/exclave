# Shared setup for the project's shell scripts. Source it; do not run it.
#
# Every script runs Python through the pinned uv in .uv/, never the python3 on
# PATH. A run then depends neither on the caller's shell nor on what the
# machine has installed. uv provides the Python .python-version names and the
# tools pyproject.toml locks.
#
# A script elsewhere in the tree sources this with ROOT set to the repository
# root; scripts/ sets it from its own location.

if [ -z "${ROOT-}" ]; then
    ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
fi
UV_HOME="$ROOT/.uv"
UV="$UV_HOME/bin/uv"

# Everything uv downloads, its cache and its Pythons, stays inside the
# repository. uv uses only a Python it installed, never the machine's.
# pyproject.toml says the same for the project.
export UV_CACHE_DIR="$UV_HOME/cache"
export UV_PYTHON_INSTALL_DIR="$UV_HOME/python"
export UV_MANAGED_PYTHON=1

# Temporary files stay inside the repository too. What mktemp, Python's
# tempfile, Go's tests and the compilers make goes under build/tmp, not /tmp.
# A test that means the host's /tmp (DESIGN.md 8.1) names it. build/tmp
# outlives a reboot, and scripts/clean-tmp empties it.
export TMPDIR="$ROOT/build/tmp"
mkdir -p "$TMPDIR"

# need_uv: succeeds if the pinned uv is there, or prints how to get it. It is called where Python runs (py, py_exec)
# and by a script that runs uv itself, not when this file is sourced, so the build, the install scripts and a build
# inside an exclave (scripts/reproduce) need no uv there.
need_uv() {
    [ -x "$UV" ] || {
        echo "no uv at $UV; run scripts/install-uv" >&2
        return 1
    }
}

# The Go: the pinned toolchain that scripts/install-go puts in .go/ builds the
# exclave command (DESIGN.md 10.5), never the go on PATH. Its module and build
# caches stay inside the repository too.
#
# A build is static, with every path in it relative and no version-control
# stamp, so the same sources give the same bytes anywhere, in a checkout or a
# copy.
#
# Only scripts/install-go fetches the modules go.sum pins, so no build, check
# or test touches the network. To add or move a module, run
#   GOPROXY=https://proxy.golang.org,direct .go/go/bin/go get MODULE@VERSION
# then scripts/install-go. scripts/build and scripts/check say when the
# toolchain is missing. Nothing else needs it.
GO_HOME="$ROOT/.go"
# shellcheck disable=SC2034  # run by scripts/build, scripts/check and scripts/install-go
GO="$GO_HOME/go/bin/go"
export GOTOOLCHAIN=local
export GOMODCACHE="$GO_HOME/mod"
export GOCACHE="$GO_HOME/cache"
export GOPATH="$GO_HOME/path"
# Nothing the scripts run writes under the home directory, where staticcheck's cache and the go command's telemetry
# counters (under XDG_CONFIG_HOME) would otherwise go.
export STATICCHECK_CACHE="$GO_HOME/staticcheck"
# gh keeps its login in the caller's configuration, which the line after would hide from it
export GH_CONFIG_DIR="${GH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/gh}"
export XDG_CONFIG_HOME="$GO_HOME/config"
export GOFLAGS="-trimpath -buildvcs=false"
export GOPROXY=off
export CGO_ENABLED=0
# shellcheck disable=SC2034  # read by scripts/check, scripts/gate and scripts/extra
GO_PKGS="./tool/... ./fetch/... ./unpack/..."

# build_commit [DIR]: the commit a build of the checkout DIR names itself by (7, 10), with -dirty for uncommitted
# changes. A copy of the sources without the checkout, as scripts/reproduce makes, names its commit in the file COMMIT.
build_commit() {
    git -C "${1:-$ROOT}" describe --always --dirty --exclude='*' 2>/dev/null || cat "${1:-$ROOT}/COMMIT" 2>/dev/null ||
        echo unknown
}

# build_version [DIR]: the version a build of DIR names itself by, the project's version and the commit.
build_version() { echo "$(cat "${1:-$ROOT}/VERSION")+$(build_commit "${1:-$ROOT}")"; }

# The sources a build is made of, which scripts/reproduce copies and scripts/release holds to the commit. They are
# the launcher's, the command's packages and module, the licence the launcher carries, the version, and the two
# scripts that build them.
# shellcheck disable=SC2034  # read by scripts/reproduce and scripts/release
REPRODUCED="src tool unpack fetch go.mod go.sum LICENSE VERSION scripts/build scripts/lib.sh"

# The workflow (.github/workflows/ci.yml), and the names by which scripts/matrix-due and scripts/release-publish find
# its kernel matrix. The job's name begins with CI_MATRIX_JOB, and its step that runs the rows is CI_MATRIX_STEP.
# shellcheck disable=SC2034  # read by scripts/matrix-due and scripts/release-publish
CI_WORKFLOW=ci.yml CI_MATRIX_JOB="kernel matrix" CI_MATRIX_STEP="the matrix"

# CentOS 7's archive and its signing key, pinned by its BLAKE3-256. scripts/inputs and scripts/example fetch the
# sysroot's glibc (9) from it.
# shellcheck disable=SC2034  # read by scripts/inputs and scripts/example
CENTOS7_REPO=https://vault.centos.org/7.9.2009/os/x86_64 CENTOS7_KEY=RPM-GPG-KEY-CentOS-7
# shellcheck disable=SC2034  # read by scripts/inputs and scripts/example
CENTOS7_KEY_B3=0f486068ef5f812ec4780aa667408c34cc2a66e7ac15e66d29cc9c534dfe79ca

# The archive of a release's commands for this machine (DESIGN.md 10.5), as scripts/release names it
release_pkg="exclave-$(uname -m)"

# go_build ARCH OUT PKG VERSION: builds the Go command PKG, a package path from the current directory, for ARCH. The
# file is static (cgo off and the paths trimmed, above) and stripped, with VERSION in it as `exclave version` prints
# it. scripts/build and scripts/reproduce call it.
go_build() {
    arch=$1 out=$2 pkg=$3 ver=$4
    case $arch in x86_64) goarch=amd64 ;; aarch64) goarch=arm64 ;; *) goarch=$arch ;; esac
    GOOS=linux GOARCH=$goarch "$GO" build -ldflags="-s -w -X main.version=$ver" -o "$out" "$pkg" || return 1
    # a static file, as the command is: no interpreter, so nothing of the machine's is loaded
    if readelf -l "$out" | grep -q 'interpreter'; then
        echo "build: $out asks for an interpreter: not static" >&2
        return 1
    fi
    echo "built $out ($(stat -c %s "$out") bytes, $arch)"
}

# go_commands ARCH VERSION LAUNCHER: builds, from the current directory, the exclave command carrying LAUNCHER and
# exclave-fetch for ARCH, as build/exclave and build/exclave-fetch. For another machine, each name ends in -ARCH. For
# this machine, build/NOTICES is written too. scripts/build and scripts/reproduce call it.
go_commands() {
    sfx=
    [ "$1" = "$(uname -m)" ] || sfx=-$1
    cp "$3" "tool/launcher-$1" && go_build "$1" "build/exclave$sfx" ./tool "$2" &&
        go_build "$1" "build/exclave-fetch$sfx" ./fetch/exclave-fetch "$2" &&
        { [ -n "$sfx" ] || go_notices build/NOTICES ./tool ./fetch/exclave-fetch; }
}

# go_notices OUT PKG...: writes the licence texts of Go itself, whose library and runtime every Go program links,
# and of every module linked into the PKGs. A release ships them beside the commands (DESIGN.md 10.5), since their
# BSD licences ask a binary distribution to carry their notices.
#
# Go's text comes first, from the pinned toolchain. The modules follow in the order of their paths, each with the
# licence files at its root in the pinned cache. The file is then the same from the same go.sum and toolchain
# anywhere. A module without a licence file fails the build, loudly.
go_notices() {
    out=$1
    shift
    mods=$("$GO" list -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}' \
        "$@") || return 1
    [ -n "$mods" ] || {
        echo "build: $* link no module: no notices to write" >&2
        return 1
    }
    {
        echo "The exclave command and exclave-fetch link Go's standard library and runtime and these Go modules,"
        echo "the versions go.mod pins, each under the licence that follows its name. exclave itself is under the"
        echo "MIT licence (LICENSE)."
        printf '\n\n== Go %s, the standard library and runtime, LICENSE\n\n' "$(sed -n '1s/^go//p' "$GO_HOME/go/VERSION")"
        cat "$GO_HOME/go/LICENSE"
        printf '%s\n' "$mods" | LC_ALL=C sort -u | while read -r path ver dir; do
            found=false
            for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
                [ -f "$f" ] || continue
                found=true
                printf '\n\n== %s %s, %s\n\n' "$path" "$ver" "$(basename -- "$f")"
                cat "$f"
            done
            $found || {
                echo "build: $path $ver has no licence file in $dir" >&2
                exit 1
            }
        done
    } >"$out" || return 1
    echo "built $out ($(stat -c %s "$out") bytes)"
}

# py script.py args: the pinned Python, the project's environment brought up
# to date first. Quiet, so a script's output is its own.
py() {
    need_uv || return 1
    "$UV" run --quiet --project "$ROOT" python "$@"
}

# py_exec script.py args: the same in this shell's place, a wrapper's last line.
# shellcheck disable=SC2329  # called by the wrappers
py_exec() {
    need_uv || exit 1
    exec "$UV" run --quiet --project "$ROOT" python "$@"
}

# verified_download URL FILE SHA256: downloads, and keeps the file only if its SHA-256 is the one given.
# shellcheck disable=SC2329  # called by the install scripts
verified_download() {
    download "$1" "$2" || return 1
    if command -v sha256sum >/dev/null 2>&1; then
        got=$(sha256sum "$2" | cut -d' ' -f1)
    else
        got=$(shasum -a 256 "$2" | cut -d' ' -f1)
    fi
    [ "$got" = "$3" ] || {
        rm -f "$2"
        echo "checksum mismatch for $1: $got; refusing it" >&2
        return 1
    }
}

# download URL FILE: fetches through curl or wget. A connection that fails or stalls is tried again, five times over
# about a minute, since GitHub has refused a runner's connection for two minutes at a time. scripts/inputs, the
# install scripts (through verified_download) and scripts/example are the scripts that download.
download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -A exclave --connect-timeout 30 --retry 5 --retry-delay 5 --retry-all-errors --retry-connrefused \
            -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U exclave --timeout=30 --tries=5 --waitretry=5 -O "$2" "$1"
    else
        echo "neither curl nor wget is installed" >&2
        return 1
    fi
}

# The C: the flags every build of it shares, scripts/build's, scripts/check's
# and scripts/gate's. Each function below runs a compiler with them, then its
# own arguments.

# The architectures the launcher can be built for here: the machine's own, and
# aarch64 too where an x86-64 machine has the cross compiler (7.1, 12).
c_arches() {
    uname -m
    if [ "$(uname -m)" = x86_64 ] && command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        echo aarch64
    fi
}

# c_compile COMPILER ARGS...: COMPILER as C11 with GNU extensions and the
# strict warnings, then ARGS. The code is clean of every warning, and
# scripts/check makes them errors. A build does not stop on one, since a gcc
# newer than the one the code was checked with may warn of something new.
c_compile() {
    compiler=$1
    shift
    "$compiler" -std=gnu11 -Wall -Wextra -Wshadow -Wconversion -Wcast-qual -Wwrite-strings -Wstrict-prototypes \
        -Wmissing-prototypes -Wmissing-declarations -Wredundant-decls -Wnested-externs -Wold-style-definition \
        -Wundef -Wformat=2 -Wnull-dereference -Wduplicated-cond -Wduplicated-branches -Wlogical-op \
        -Wjump-misses-init -Wvla -Wimplicit-fallthrough -Wunused-macros -Wswitch-default -Wswitch-enum -Wpointer-arith \
        -Wshift-overflow=2 -Warray-bounds=2 -Wstringop-overflow=4 -Wformat-overflow=2 -Wformat-truncation=2 \
        -Wtrampolines -Wdouble-promotion -Wfloat-equal -Wcast-function-type -Wunused-const-variable=2 -Wmissing-noreturn \
        -Wbad-function-cast -Wformat-signedness -Warith-conversion "$@"
}

# launcher_cc ARCH ARGS...: the launcher's compiler for ARCH, freestanding:
# no libc, no builtins, nothing gcc would call outside the launcher's own code.
# The handler reads its scratch buffers as whatever the syscall at hand
# fills (a stat, an iovec array, a vector), so type-based aliasing is off.
launcher_cc() {
    arch=$1
    shift
    compiler=${CC:-gcc}
    [ "$arch" = "$(uname -m)" ] || compiler=$arch-linux-gnu-gcc
    case $arch in
    # No vector or floating-point register, so that the state a program's
    # handler finds is the program's (7.5.7). r15 holds the trap's record
    # throughout the launcher's code (7.5.7).
    x86_64) set -- -fcf-protection=none -mno-red-zone -mgeneral-regs-only -ffixed-r15 "$@" ;;
    # aarch64:
    # - atomics inline, with no libgcc to call;
    # - x28 never touched: a Go program without cgo keeps its g there, and its
    #   signal handler reads it as it finds it, in the middle of the launcher's
    #   handler too (7.5.3);
    # - x18 never touched, where a shadow call stack keeps its pointer;
    # - x27 holds the trap's record (7.5.7);
    # - no BTI property, whatever the compiler's default, since the
    #   trampolines' stubs carry no landing instruction.
    aarch64) set -- -mgeneral-regs-only -mno-outline-atomics -ffixed-x28 -ffixed-x18 -ffixed-x27 -mbranch-protection=none "$@" ;;
    *)
        echo "launcher_cc: no launcher for $arch" >&2
        return 2
        ;;
    esac
    c_compile "$compiler" -O2 -g -nostdlib -nostartfiles -ffreestanding -fno-stack-protector -fno-builtin -fno-strict-aliasing \
        -fPIC -fvisibility=hidden -fno-plt -fno-asynchronous-unwind-tables -fno-tree-loop-distribute-patterns "$@"
}

# host_cc ARGS...: the unit tests' compiler, for the host on its libc, whose
# string.h declares again what sys.h declares.
host_cc() {
    c_compile "${CC:-gcc}" -O1 -g -fno-builtin -fno-tree-loop-distribute-patterns "$@"
}

# unit_tests: the launcher's unit tests, one per line, each the test's name and then the launcher's sources it is
# built with. test/NAME.c and those sources are compiled for the host with -DHOST_TEST, which turns on a source's
# test hooks. walk_test includes the sources it tests, to empty their tables. scripts/gate's unit step builds and runs each under the sanitisers. scripts/check compiles the same
# files the same way and holds them to the warnings and the analyser.
unit_tests() {
    cat <<'EOF'
manifest_test src/manifest.c src/str.c
filter_test src/filter.c src/str.c
scratch_test src/scratch.c
cache_test src/cache.c src/str.c
isa_test src/isa.c src/str.c
ro_test src/ro.c
str_test src/str.c
walk_test src/str.c
EOF
}

# release_head N: the checks scripts/release-prepare and scripts/release-publish share (docs/RELEASE.md):
# - N is a whole number above 0;
# - the machine is x86-64, the architecture a release carries (DESIGN.md 13 item 66);
# - the tree is main, with no uncommitted change to a tracked file.
# Sets release_dir, where the release's files go.
release_head() {
    case $1 in '' | *[!0-9]* | 0*)
        echo "release: N is the release's number, a whole number above 0, not '$1'" >&2
        return 2
        ;;
    *) ;;
    esac
    [ "$(uname -m)" = x86_64 ] || {
        echo "release: a release is made on x86-64, and this machine is $(uname -m)" >&2
        return 2
    }
    [ "$(git -C "$ROOT" symbolic-ref -q --short HEAD)" = main ] || {
        echo "release: a release is made on main" >&2
        return 1
    }
    git -C "$ROOT" diff-index --quiet HEAD -- || {
        echo "release: the tree has changes its commit does not hold" >&2
        return 1
    }
    release_dir=$ROOT/build/release-v$1
}

# release_files N: checks that release_dir holds release N's one file, built from HEAD, and prints its name. The file
# is the commands' archive, which unpacks whole (gzip's check). The command in it and its VERSION name it
# exclave N+COMMIT, COMMIT as scripts/build names HEAD.
release_files() {
    pkg=$release_pkg
    [ "$(find "$release_dir" -mindepth 1 -maxdepth 1 -printf "%f\n" 2>/dev/null | LC_ALL=C sort | tr "\n" " ")" = \
        "$pkg.tar.gz " ] || {
        echo "release: $release_dir does not hold release $1's files: run scripts/release-prepare $1" >&2
        return 1
    }
    name="exclave $(build_version)"
    unpacked=$(mktemp -d)
    tar -C "$unpacked" -xzf "$release_dir/$pkg.tar.gz" || {
        rm -rf "$unpacked"
        echo "release: $release_dir/$pkg.tar.gz does not unpack: run scripts/release-prepare $1" >&2
        return 1
    }
    got=$("$unpacked/$pkg/exclave" version 2>&1) || got="no command that runs"
    [ "$(cat "$unpacked/$pkg/VERSION" 2>/dev/null)" = "$got" ] || got="$got, its VERSION another"
    rm -rf "$unpacked"
    [ "$got" = "$name" ] || {
        echo "release: $release_dir is not of $name but $got: run scripts/release-prepare $1" >&2
        return 1
    }
    echo "$name"
}
