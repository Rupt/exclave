"""The tables the launcher, the command, unpack and the tests each carry agree (DESIGN.md 17).

    test/tables_test.py

The tables held to one another:
- the host identity files (8.4), in src/world.c, tool/layout.go and test/tree.py;
- the volatile directories (8.1), in src/world.c, tool/format/format.go (the one copy the command
  and unpack share) and test/tree.py (the one the tests share);
- the identity directories (8.1 rule 5), in src/world.c, tool/paths.go and test/tree.py;
- the syscalls src/filter.c traps, which are exactly the ones `dispatch` in src/handler.c has a
  case for, since a trapped call without one is answered ENOSYS (7.4.3);
- the same syscalls and the ones `sysname` there names for the log, but for the three it leaves to
  its default.

The values others restate are held to their sources too:
- the syscall page's address, the cache's kinds and PATH_MAX, in the unit tests that cannot
  include src/common.h beside libc's headers, and PATH_MAX in tool/paths.go;
- the syscall ceiling, in test/filter_test.c;
- the log format's version, in tool/log.go;
- the CPU levels a manifest may name, in tool/search.go and src/isa.c.

Each is read from its source here, so a table changed in one place fails the gate's unit step.
The driver prints one line per table, and its exit status is the number that differ.
"""

import os
import re
import sys

import syscalls
import tree

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(path: str) -> str:
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        return f.read()


def c_block(path: str, name: str) -> str:
    """The initialiser of the C array `name` in the file, between its braces."""
    m = re.search(re.escape(name) + r"\[[^=]*= \{(.*?)\};", read(path), re.DOTALL)
    if m is None:
        msg = f"{path} has no array {name}"
        raise ValueError(msg)
    return str(m.group(1))


def c_strings(path: str, name: str) -> tuple[str, ...]:
    return tuple(str(x) for x in re.findall(r'"([^"]*)"', c_block(path, name)))


def go_strings(path: str, name: str) -> tuple[str, ...]:
    """The strings of the Go slice `name` in the file, between its braces."""
    m = re.search(r"var " + re.escape(name) + r" = \[\]string\{(.*?)\}", read(path), re.DOTALL)
    if m is None:
        msg = f"{path} has no slice {name}"
        raise ValueError(msg)
    return tuple(str(x) for x in re.findall(r'"([^"]*)"', m.group(1)))


def c_define(path: str, name: str) -> str:
    """The value of the C `#define name` in the file, as written."""
    m = re.search(r"^#define " + re.escape(name) + r" +(\S+)", read(path), re.MULTILINE)
    if m is None:
        msg = f"{path} has no #define {name}"
        raise ValueError(msg)
    return str(m.group(1))


def c_syscalls(path: str, name: str) -> set[str]:
    return set(re.findall(r"NR_(\w+)", c_block(path, name)))


def handler_cases(function: str) -> set[str]:
    """The syscalls a switch on the number in src/handler.c has cases for, up to its default."""
    src = read("src/handler.c")
    body = src[src.index(function) :]
    body = body[: body.index("default: return")]
    return set(re.findall(r"case NR_(\w+):", body))


def main() -> int:
    fails = tables = 0

    def same(what: str, values: dict[str, object]) -> None:
        nonlocal fails, tables
        tables += 1
        distinct = {repr(v) for v in values.values()}
        if len(distinct) == 1:
            print(f"ok   {what}: {len(values)} tables agree")
            return
        fails += 1
        print(f"FAIL {what}:")
        for where, v in values.items():
            print(f"     {where}: {v}")

    same(
        "identity files",
        {
            "src/world.c": c_strings("src/world.c", "identity_files"),
            "tool/layout.go": go_strings("tool/layout.go", "identityFiles"),
            "test/tree.py": tree.IDENTITY_FILES,
        },
    )
    same(
        "volatile directories",
        {
            "src/world.c": c_strings("src/world.c", "volatile_dirs"),
            "tool/format/format.go": go_strings("tool/format/format.go", "VolatileDirs"),
            "test/tree.py": tree.VOLATILE,
        },
    )
    same(
        "identity directories",
        {
            "src/world.c": c_strings("src/world.c", "identity_dirs"),
            "tool/paths.go": go_strings("tool/paths.go", "identityDirs"),
            "test/tree.py": tree.IDENTITY_DIRS,
        },
    )
    # singled out by their arguments (7.4.2, 7.4.3): chattr's requests, an install of a filter
    trapped: set[str] = {"ioctl", "seccomp", "prctl"}
    for array in syscalls.TRAP_TABLES:
        trapped |= c_syscalls("src/filter.c", array)
    same(
        "syscalls handled",
        {
            "src/filter.c traps": sorted(trapped),
            "src/handler.c dispatch": sorted(handler_cases("static long dispatch(")),
        },
    )
    unnamed = {"ptrace", "seccomp", "prctl"}  # no path to name: the log's `trap`, sysname's default
    same(
        "syscall names",
        {
            "src/filter.c traps": sorted(trapped - unnamed),
            "src/handler.c sysname": sorted(handler_cases("static const char *sysname(int nr)")),
        },
    )
    same(
        "the syscall page's address",
        {
            p: c_define(p, "SC_PAGE")
            for p in ("src/sys.h", "test/cache_test.c", "test/scratch_test.c")
        },
    )
    kinds = re.search(r"enum \{ CK_NONE = 1, CK_DIR, CK_LINK", read("src/common.h"))
    same(
        "the cache's kinds",
        {
            "src/common.h": ("2", "3") if kinds else (),
            "test/cache_test.c": (
                c_define("test/cache_test.c", "CK_DIR"),
                c_define("test/cache_test.c", "CK_LINK"),
            ),
        },
    )
    go_path = re.search(r"\bpathMax += (\d+)", read("tool/paths.go"))
    same(
        "PATH_MAX",
        {
            "src/common.h": c_define("src/common.h", "PATH_MAX"),
            "test/cache_test.c": c_define("test/cache_test.c", "PATH_MAX_TEST"),
            "tool/paths.go": go_path.group(1) if go_path else "",
        },
    )
    same(
        "the syscall ceiling",
        {
            "src/filter.c": c_define("src/filter.c", "HIGHEST_KNOWN_SYSCALL"),
            "test/filter_test.c": c_define("test/filter_test.c", "HIGHEST"),
        },
    )
    go_log = re.search(r"^const logVersion = (\d+)$", read("tool/log.go"), re.MULTILINE)
    same(
        "the log format's version",
        {
            "src/common.h": c_define("src/common.h", "LOG_VERSION").strip('"'),
            "tool/log.go": go_log.group(1) if go_log else "",
        },
    )
    # The levels each launcher knows, by the names src/isa.c compares (aarch64's block, then
    # x86-64's), and the command's lists in its machines' order, x86-64 first.
    isa = read("src/isa.c")
    a64, x86 = isa[isa.index("#if defined(__aarch64__)") :].split("#else", 1)
    go_cpus = re.findall(r'\[\]string\{("[^}]*")\}\},', read("tool/search.go"))
    same(
        "CPU levels",
        {
            "src/isa.c": [
                sorted(set(re.findall(r'xstrcmp\(isa, "([^"]+)"\)', b))) for b in (x86, a64)
            ],
            "tool/search.go": [sorted(re.findall(r'"([^"]+)"', c)) for c in go_cpus],
        },
    )
    print(f"{tables - fails} tables agree, {fails} differ")
    return fails


if __name__ == "__main__":
    sys.exit(main())
