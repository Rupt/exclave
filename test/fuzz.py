"""Fuzz the launcher's parsers from an exclave's files: scripts/extra's fuzz step (DESIGN.md 17).

    fuzz.py --exclave EXCLAVE --work DIR --launcher BIN [--seconds N]

The seeds are the exclave's manifest and hashes file, and an EXCLAVE_LOG file, #! lines, a run's
world and a seccomp filter written here. The harness, test/fuzz.c built with test/launcher_fuzz.c
under ASan and UBSan, runs for N seconds (10 by default) on every seed. A finding's input is at
DIR/launcher/crash, and the exit status is the number of harnesses with one. The command's parsers
are Go's, fuzzed by Go's own fuzzer (scripts/extra's gofuzz step).
"""

import argparse
import os
import struct
import subprocess
import sys

LOG = b"""openat 3 /usr/lib/x86_64-linux-gnu/libc.so.6
execve 0 /usr/bin/true
openat -2 /etc/ld.so.preload
stat 0 /usr/share/zoneinfo/Europe/London
readlink -22 /proc/self/exe
openat 4 /tmp/a\\x20b\\n
"""
SHEBANGS = [b"#!/bin/sh -e\nexit 0\n", b"#! /usr/bin/env  python3  \n", b"#!" + b"x" * 300 + b"\n"]

# what a launcher tells of its run (src/world.c, 8.1.7), after the mark the harness puts before it
WORLD = (
    b"w9:/work/diro4:/usro4:/etcd9:/usr/datah8:/usr/docf10:/etc/hosts"
    b"i14:/etc/ssl/certsl8:/etc/pkii8:/etc/pki"
    b"a27:/etc/ssl/certs/java/cacertsm27:/etc/ssl/certs/java/cacerts"
    b"p27:/etc/ssl/certs/java/cacertsm10:/etc/pki/x."
)

# a program's seccomp filter for filter_wrap (7.4.2): an sshd-shaped allow-list, its actions ALLOW,
# ERRNO, LOG and KILL_PROCESS, eight-byte instructions as the kernel takes them
BPF = [
    (0x20, 0, 0, 0),
    (0x15, 2, 0, 257),
    (0x15, 2, 0, 39),
    (0x06, 0, 0, 0x80000000),
    (0x06, 0, 0, 0x7FFF0000),
    (0x15, 0, 1, 110),
    (0x06, 0, 0, 0x50001),
    (0x20, 0, 0, 16),
    (0x54, 0, 0, 0xFF),
    (0x06, 0, 0, 0x7FFC0000),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exclave", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--launcher", required=True, help="test/fuzz.c with test/launcher_fuzz.c")
    ap.add_argument("--seconds", type=float, default=10)
    args = ap.parse_args()

    ex, work = args.exclave, args.work
    seeds = os.path.join(work, "seeds")
    os.makedirs(seeds, exist_ok=True)
    with open(os.path.join(seeds, "log"), "wb") as f:
        f.write(LOG)
    shebangs = []
    for i, text in enumerate(SHEBANGS):
        shebangs.append(os.path.join(seeds, f"shebang{i}"))
        with open(shebangs[-1], "wb") as f:
            f.write(text)
    with open(os.path.join(seeds, "bpf"), "wb") as f:
        f.write(b"".join(struct.pack("<HBBI", *i) for i in BPF))
    with open(os.path.join(seeds, "world"), "wb") as f:
        f.write(WORLD)
    files = [os.path.join(ex, ".exclave", name) for name in ("manifest", "hashes")]
    written = [os.path.join(seeds, name) for name in ("log", "world", "bpf")]
    launcher_seeds = [*files, *shebangs, *written]

    runs = []
    harnesses = (("launcher", args.launcher, launcher_seeds),)
    for name, binary, inputs in harnesses:
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        cmd = [binary, d, str(args.seconds), *inputs]
        runs.append((name, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)))
    failures = 0
    for name, p in runs:
        out, _ = p.communicate()
        sys.stdout.write(out.decode("utf-8", "replace"))
        if p.returncode:
            failures += 1
            print(f"fuzz: the {name} harness exited {p.returncode}")
    print(f"fuzz: {len(runs)} harnesses, {failures} with a finding")
    return failures


if __name__ == "__main__":
    sys.exit(main())
