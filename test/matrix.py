"""Run an exclave built here in virtual machines, one per kernel (DESIGN.md 12, 17 item 5).

    scripts/matrix --exclave EXCLAVE... [--only NAME,...] [--work DIR] [--images DIR] [--memory MB]
                   [--jobs N] [--arm64] [--docker-profile FILE] [--prepare NAME,...]

Each row of VMS names a distribution cloud image. The image is downloaded once and booted under
QEMU with KVM, behind a copy-on-write overlay and a cloud-init seed that installs strace (and
bubblewrap where it exists). These are copied in over SSH:

- the exclave of the row's machine, one --exclave per machine the rows need, each told by its
  launcher (scripts/inputs makes gcc13.exclave and gcc13-arm64.exclave);
- the suite's pruned fixture of it, where one was made here;
- the pinned Python built for the VM's machine and libc;
- this repository's test tree and launcher.

The regression suite's groups a kernel can change run there (test/run.py --kernel). For this
machine's rows, a release of the commands, made here by scripts/release, goes in too. The VM first
takes it as docs/RELEASE.md has a consumer take it (RECIPE). One row, the oldest, builds the
launcher again inside its copy of the exclave (REPRODUCE_ROW). The oracles, the syscall probe and,
given the profile, the Docker-profile run follow where bubblewrap works.

One VM runs at a time, or --jobs N, with 1 GB each and 2 GB for the emulated row, so that the
machine stays usable. Results go to build/matrix-results.md. The exit status is 1 when any row
failed: its image could not be fetched, its VM did not boot, or its suite, the release's recipe,
its sysroot check or one of its oracles failed.
"""

import argparse
import concurrent.futures
import contextlib
import dataclasses
import io
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request

import machines
import tree
from harness import CANNOT_RUN
from suite import fixture_of
from tree import REPO

MACHINE = platform.machine()


def built(name: str, arch: str) -> str:
    """scripts/build's output NAME for arch: build/NAME here, build/NAME-ARCH for another."""
    return os.path.join(REPO, "build", name if arch == MACHINE else f"{name}-{arch}")


def launcher_machine(ex: str) -> str:
    """The machine of the launcher an exclave carries, from its ELF header (10.1)."""
    with open(os.path.join(ex, ".exclave", "launcher"), "rb") as f:
        head = f.read(20)
    # ELF e_machine to the name uname gives it
    names = {m.em: name for name, m in machines.TABLE.items()}
    machine = names.get(int.from_bytes(head[18:20], "little")) if len(head) == 20 else None
    if machine is None:
        sys.exit(f"{ex}: its launcher is not one of a machine the matrix knows")
    return machine


@dataclasses.dataclass(frozen=True)
class VmRow:
    """A VM of the matrix."""

    name: str
    kernel: str  # the kernel the image is expected to boot
    user: str  # the image's SSH user
    urls: list[str]  # image URL candidates: the first that downloads wins
    family: str  # the package family, a key of PACKAGES
    notes: str
    arch: str
    kernel_package: str = ""  # a kernel to install and reboot into, for a row on another page size
    image: str = ""  # the name the row's image is kept under, when another row shares it

    @property
    def libc(self) -> str:
        """The libc of the pinned Python the row takes: musl on Alpine, else glibc."""
        return "musl" if self.family == "apk" else "gnu"

    @property
    def slow(self) -> int:
        """How many times a step's allowance the row gives it: ten under emulation."""
        return 10 if self.arch != "x86_64" else 1


VMS: list[VmRow] = [
    VmRow(
        name="centos-7",
        kernel="3.10",
        user="centos",
        urls=["https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud-2211.qcow2"],
        family="centos7",
        notes="EOL; yum repos moved to vault",
        arch="x86_64",
    ),
    VmRow(
        name="ubuntu-18.04",
        kernel="4.15",
        user="ubuntu",
        urls=["https://cloud-images.ubuntu.com/bionic/current/bionic-server-cloudimg-amd64.img"],
        family="apt",
        notes="",
        arch="x86_64",
    ),
    VmRow(
        name="rocky-8",
        kernel="4.18",
        user="rocky",
        urls=[
            "https://dl.rockylinux.org/pub/rocky/8/images/x86_64/Rocky-8-GenericCloud.latest.x86_64.qcow2"
        ],
        family="dnf",
        notes="",
        arch="x86_64",
    ),
    VmRow(
        name="ubuntu-20.04",
        kernel="5.4",
        user="ubuntu",
        urls=["https://cloud-images.ubuntu.com/focal/current/focal-server-cloudimg-amd64.img"],
        family="apt",
        notes="",
        arch="x86_64",
    ),
    VmRow(
        name="fedora",
        kernel="6.x",
        user="fedora",
        urls=[
            # a release past its end of life moves from download. to archives.fedoraproject.org
            "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
            "https://download.fedoraproject.org/pub/fedora/linux/releases/43/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2",
            "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/42/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-42-1.1.x86_64.qcow2",
        ],
        family="dnf",
        notes="SELinux enforcing",
        arch="x86_64",
    ),
    VmRow(
        name="alpine",
        kernel="6.x",
        user="alpine",
        urls=[
            "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/cloud/nocloud_alpine-3.20.3-x86_64-bios-cloudinit-r0.qcow2"
        ],
        family="apk",
        notes="musl host, busybox",
        arch="x86_64",
    ),
    # the newest kernel a distribution's cloud image boots (12.1): 7.3 in October 2026
    VmRow(
        name="ubuntu-26.10",
        kernel="7.3",
        user="ubuntu",
        urls=[
            "https://cloud-images.ubuntu.com/stonking/current/stonking-server-cloudimg-amd64.img"
        ],
        family="apt",
        notes="the newest kernel",
        arch="x86_64",
    ),
    # aarch64 under TCG (12): the same suite and oracles, the arm64 launcher and exclave, ten to
    # twenty times slower
    VmRow(
        name="noble-arm64",
        kernel="6.8",
        user="ubuntu",
        urls=["https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img"],
        family="apt",
        notes="aarch64, TCG emulation",
        arch="aarch64",
    ),
    # the same image booted into Ubuntu's 64 KB-page kernel (13 item 43): cloud-init installs it
    # and reboots, and the ready mark is made only under 64 KB pages
    VmRow(
        name="noble-arm64-64k",
        kernel="6.8 with 64 KB pages",
        user="ubuntu",
        urls=["https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img"],
        family="apt",
        notes="aarch64, TCG emulation, 64 KB pages",
        arch="aarch64",
        kernel_package="linux-image-generic-64k",
        image="noble-arm64",
    ),
]

# the file cloud-init makes once a VM is ready, which VM.wait looks for
READY = "/var/tmp/exclave-ready"  # noqa: S108 -- the guest's, which cloud-init writes

# what a VM installs for the oracles. Python is not among them, since the pinned one, which
# pinned_python makes, is in the payload.
PACKAGES: dict[str, list[str]] = {
    "apt": ["strace", "bubblewrap"],
    "dnf": ["strace", "bubblewrap"],
    "apk": ["strace", "bubblewrap", "bash"],
    "centos7": ["strace"],
}
# 10.5: the row that builds the launcher again inside its copy of the exclave and compares the
# bytes with the build here. The bytes are the exclave's toolchain's, so one host shows it, the
# oldest.
REPRODUCE_ROW = "centos-7"


@dataclasses.dataclass(frozen=True)
class Row:
    """A row of the results table, and whether it records a failure."""

    vm: str
    kernel: str
    suite: str
    oracles: str
    notes: str
    failed: bool


def log(*words: object) -> None:
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def ssh_key(work: str) -> str:
    """The public half of the key the VMs take from their seed, made under work once (VM.key)."""
    key = os.path.join(work, "id_ed25519")
    if not os.path.exists(key):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    with open(key + ".pub", encoding="utf-8") as f:
        return f.read().strip()


def unpack_payload(vm: VM, payload: str, python: str) -> bool:
    """Copy the payload and the Python (pack_payload, pack_python) into the VM; unpack them in m."""
    vm.scp(payload, "payload.tar.gz")
    vm.scp(python, "python.tar.gz")
    _rc, out = vm.ssh(
        "mkdir -p m && cd m && tar xzf ../payload.tar.gz && tar xzf ../python.tar.gz "
        "&& echo unpacked",
        timeout=600 * (10 if vm.arch != "x86_64" else 1),
    )
    return "unpacked" in out


def fetch(url: str, dst: str, tries: int = 4) -> bool:
    """Download with resume and a length check.

    A connection that closes early must not leave a short image.
    """
    if os.path.exists(dst):
        return True
    tmp = dst + ".tmp"
    for attempt in range(tries):
        have = os.path.getsize(tmp) if os.path.exists(tmp) else 0
        log("downloading", url, f"from byte {have:d}" if have else "")
        try:  # noqa: PLW0717 -- one download attempt, retried whole on any failure
            headers = {"User-Agent": "exclave-matrix/0.1"}
            if have:
                headers["Range"] = f"bytes={have:d}-"
            req = urllib.request.Request(url, headers=headers)  # noqa: S310 -- VMS's https URLs
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 -- VMS's https URLs
                if have and r.status != 206:
                    have = 0  # no resume support: start over
                total = r.headers.get("Content-Range", "").split("/")[-1] or r.headers.get(
                    "Content-Length"
                )
                total = int(total) if total and total.isdigit() else None
                if have == 0 and r.status == 206:
                    total = None
                with open(tmp, "ab" if have else "wb") as f:
                    shutil.copyfileobj(r, f, 1 << 20)
            size = os.path.getsize(tmp)
            if total is not None and size != total:
                log(f"short download: {size:d} of {total:d} bytes, retrying")
                continue
            os.replace(tmp, dst)
            return True  # noqa: TRY300 -- a failed rename is logged and retried like a download
        except Exception as e:  # noqa: BLE001 -- any failure is logged and the download retried
            log("failed:", e)
            if attempt == tries - 1 and os.path.exists(tmp) and os.path.getsize(tmp) == 0:
                os.remove(tmp)
    return False


def oracle_step(script: str, opts: str, lines: int) -> str:
    """A shell step that runs an oracle on the VM's exclave and keeps its last lines.

    The last line kept is the oracle's exit status, which the pipe through tail would otherwise
    lose.
    """
    return (
        f"{{ $PWD/python/bin/python3 repo/test/{script} --exclave $PWD/ex {opts} 2>&1; "
        f'echo "oracle exit status $?"; }} | tail -{lines:d}'
    )


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = int(s.getsockname()[1])
    s.close()
    return p


def pinned_python(arch: str, libc: str) -> str:
    """The tree of the pinned Python, the version running this, built for a VM's machine and libc.

    Installed by the repository's uv into its own Python directory (scripts/lib.sh), so a VM runs
    the suite on the same Python as the reference machine whatever python3 its distribution has, or
    none. glibc builds need only glibc 2.17.
    """
    v = sys.version_info
    name = f"cpython-{v[0]:d}.{v[1]:d}.{v[2]:d}-linux-{arch}-{libc}"
    uv = os.path.join(REPO, ".uv", "bin", "uv")
    subprocess.run([uv, "python", "install", "--no-bin", "--quiet", name], check=True)
    tree_ = os.path.join(
        os.environ.get("UV_PYTHON_INSTALL_DIR", os.path.join(REPO, ".uv", "python")), name
    )
    if not os.path.isdir(tree_):
        sys.exit(f"uv installed {name} but it is not at {tree_}")
    return tree_


def without_tk(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    """Tarfile filter: Tcl/Tk, which nothing here imports, stays out of the payload."""
    base = os.path.basename(info.name)
    return (
        None
        if base.startswith(("libtcl", "libtk", "_tkinter", "tcl9", "tk9"))
        or base in {"tkinter", "idlelib", "turtledemo"}
        else info
    )


def boot(
    row: VmRow,
    images: str,
    work: str,
    pubkey: str,
    *,
    memory: int,
    lock: threading.Lock | None = None,
) -> tuple[VM | None, str]:
    """The row's VM, booted and answering ssh, or None and why not.

    The image is fetched into `images` if it is not there, seeded with the key, and started under
    `lock` where several rows start at once. An aarch64 row under emulation is given ten times the
    wait. The caller stops the VM.
    """
    name = row.name
    image = os.path.join(images, (row.image or name) + ".qcow2")
    # a VM kept with its packages installed (--prepare) boots as a new instance, so that cloud-init
    # takes this run's key, and installs nothing
    prepared = os.path.exists(ready_image(images, name))
    if prepared:
        image = ready_image(images, name)
    elif not any(fetch(u, image) for u in row.urls):
        return None, "image not available"
    seed = os.path.join(work, name + "-seed.iso")
    with open(os.path.join(work, name + "-user-data"), "w", encoding="utf-8") as f:
        f.write(user_data(row.family, pubkey, row.kernel_package, prepared=prepared))
    with open(os.path.join(work, name + "-meta-data"), "w", encoding="utf-8") as f:
        instance = f"exclave-{name}" + ("-ready" if prepared else "")
        f.write(f"instance-id: {instance}\nlocal-hostname: {name}\n")
    subprocess.run(
        [
            "cloud-localds",
            seed,
            os.path.join(work, name + "-user-data"),
            os.path.join(work, name + "-meta-data"),
        ],
        check=True,
    )
    with lock or contextlib.nullcontext():
        port = free_port()
        log("booting", name)
        vm = VM(name, image, work, row.user, port, memory=memory, arch=row.arch)
    slow = row.slow
    # a kernel to install and reboot into takes the emulated VM most of its allowance
    if not vm.wait(deadline=600 * slow * (2 if row.kernel_package else 1)):
        vm.stop()
        with open(vm.qemu_log, encoding="utf-8", errors="replace") as f:
            said = " | ".join(f.read()[-300:].split())
        return None, f"did not come up (see {name}-console.log)" + (f": {said}" if said else "")
    return vm, ""


def ready_image(images: str, name: str) -> str:
    """Where --prepare keeps the row's VM with its packages installed."""
    return os.path.join(images, name + "-ready.qcow2")


def user_data(family: str, pubkey: str, kernel_package: str = "", *, prepared: bool = False) -> str:
    if prepared:
        return "\n".join(
            [
                "#cloud-config",
                "ssh_authorized_keys:",
                "  - " + pubkey,
                "runcmd:",
                "  - touch " + READY,
                "",
            ]
        )
    pk = PACKAGES[family]
    if family == "centos7":
        return "\n".join(
            [
                "#cloud-config",
                "ssh_authorized_keys:",
                "  - " + pubkey,
                "runcmd:",
                (
                    "  - sed -i 's/^mirrorlist=/#mirrorlist=/; "
                    "s|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' "
                    "/etc/yum.repos.d/CentOS-*.repo"
                ),
                "  - yum install -y " + " ".join(pk),
                "  - touch " + READY,
                "",
            ]
        )
    # apt installs the list in one transaction, so one package the mirror has dropped fails them
    # all, as a security suite winding down after its LTS can list a file that is gone. Each
    # package is tried again on its own, then from the release's main suite.
    retry = (
        [
            "  - for p in {}; do dpkg -s $p >/dev/null 2>&1 || apt-get install -y $p || "
            "apt-get install -y $p=$(apt-cache madison $p | "
            "awk '!/security/ {{print $3; exit}}'); done".format(" ".join(pk))
        ]
        if family == "apt"
        else []
    )
    # with a kernel to boot into, the first boot installs it and reboots, and every boot marks the
    # VM ready only once its pages are 64 KB (bootcmd runs on every boot, runcmd on the first).
    # The kernel is the versioned image the meta-package names, without recommendations. The
    # meta-package also brings linux-firmware, hundreds of megabytes that take the emulated VM a
    # quarter of an hour to unpack and a second initramfs to build, for devices it does not have.
    ready = ["  - touch " + READY]
    bootcmd: list[str] = []
    if kernel_package:
        # a YAML single-quoted item: the colon and the backslashes stay as written
        pick = 'sed -n "s/^ *Depends: \\(linux-image-[0-9][^ ]*\\)/\\1/p" | head -1'
        ready = [
            (
                f"  - 'image=$(apt-cache depends {kernel_package} | {pick}); "
                'apt-get install -y --no-install-recommends "$image"\''
            ),
            "  - reboot",
        ]
        mark = f'test "$(getconf PAGESIZE)" = 65536 && touch {READY}; true'
        bootcmd = ["bootcmd:", f"  - [sh, -c, '{mark}']"]
    return "\n".join(
        [
            "#cloud-config",
            "ssh_authorized_keys:",
            "  - " + pubkey,
            "package_update: true",
            "packages:",
        ]
        + ["  - " + p for p in pk]
        + bootcmd
        + ["runcmd:"]
        + retry
        + ready
        + [""]
    )


AAVMF = "/usr/share/AAVMF"


class VM:
    """A matrix VM under QEMU, reached over ssh on a forwarded port."""

    def __init__(
        self, name: str, image: str, work: str, user: str, port: int, *, memory: int, arch: str
    ) -> None:
        self.name, self.user, self.port, self.work, self.arch = name, user, port, work, arch
        self.overlay = os.path.join(work, name + ".qcow2")
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-b", image, "-F", "qcow2", self.overlay],
            check=True,
        )
        # cloud-init grows the root; some images ship 2 GB
        subprocess.run(["qemu-img", "resize", "-q", self.overlay, "+8G"], check=True)
        self.seed = os.path.join(work, name + "-seed.iso")
        self.key = os.path.join(work, "id_ed25519")
        self.varstore: str | None = None
        common = [
            "-display",
            "none",
            "-serial",
            "file:" + os.path.join(work, name + "-console.log"),
            "-drive",
            f"file={self.overlay},if=virtio,format=qcow2",
            "-drive",
            f"file={self.seed},if=virtio,format=raw",
            "-netdev",
            f"user,id=n0,hostfwd=tcp:127.0.0.1:{port:d}-:22",
            # no option ROM: the VM boots from its disk, never the network, and the ROM is a
            # package of its own (ipxe-qemu) that a bare QEMU install lacks
            "-device",
            "virtio-net-pci,netdev=n0,romfile=",
        ]
        # no KVM for another architecture, so TCG, and UEFI firmware, which arm64 images boot from.
        # The translated code's cache is capped at 256 MB, since its default of 1 GiB fills over
        # the suite and, beside the guest's memory, ran the reference machine out of memory.
        if arch == "aarch64":
            varstore = self.varstore = os.path.join(work, name + "-vars.fd")
            shutil.copyfile(os.path.join(AAVMF, "AAVMF_VARS.fd"), varstore)
            cmd = [
                "qemu-system-aarch64",
                "-M",
                "virt",
                "-accel",
                "tcg,tb-size=256",
                "-cpu",
                "max",
                "-m",
                str(max(memory, 2048)),
                # emulated vCPUs beyond the host's cores only contend with each other
                "-smp",
                str(min(4, os.cpu_count() or 1)),
                "-drive",
                "if=pflash,format=raw,readonly=on,file=" + os.path.join(AAVMF, "AAVMF_CODE.fd"),
                "-drive",
                "if=pflash,format=raw,file=" + varstore,
                *common,
            ]
        else:
            cmd = [
                "qemu-system-x86_64",
                "-enable-kvm",
                "-cpu",
                "host",
                "-m",
                str(memory),
                "-smp",
                "2",
                *common,
            ]
        # QEMU's own output, kept beside the console log: a VM that never comes up says why there
        self.qemu_log = os.path.join(work, name + "-qemu.log")
        with open(self.qemu_log, "wb") as out:
            self.proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)

    def ssh(self, cmd: str, timeout: float = 1800) -> tuple[int, str]:
        p = subprocess.run(
            [
                "ssh",
                "-p",
                str(self.port),
                "-i",
                self.key,
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
                "-o",
                "ConnectTimeout=10",
                f"{self.user}@127.0.0.1",
                cmd,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        return p.returncode, p.stdout.decode(errors="replace")

    def scp(self, src: str, dst: str) -> None:
        subprocess.run(
            [
                "scp",
                "-q",
                "-P",
                str(self.port),
                "-i",
                self.key,
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
                src,
                f"{self.user}@127.0.0.1:{dst}",
            ],
            check=True,
        )

    def wait(self, deadline: float = 600) -> bool:
        t = time.time()
        while time.time() - t < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                _rc, out = self.ssh(f"test -e {READY} && echo ready", timeout=20)
                if "ready" in out:
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(5)
        return False

    def stop(self, keep: str = "") -> None:
        """Power the VM off and remove its disks, its disk first kept whole as keep, if given.

        The overlay grows to gigabytes over a row and says nothing afterwards that the console log
        and the row's logs do not. The image stays. A disk is kept only from a VM that powered off.
        """
        with contextlib.suppress(Exception):
            self.ssh("sudo poweroff || doas poweroff || poweroff", timeout=20)
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            keep = ""
        if keep:
            # the overlay and its image as one file, uncompressed: the cache compresses it
            tmp = keep + ".tmp"
            p = subprocess.run(
                ["qemu-img", "convert", "-O", "qcow2", self.overlay, tmp],
                capture_output=True,
                check=False,
            )
            if p.returncode == 0:
                os.replace(tmp, keep)
                log(self.name, "kept with its packages as", os.path.basename(keep))
            else:
                log(self.name, "not kept:", p.stderr.decode()[-200:])
        for f in (self.overlay, self.seed, self.varstore):
            if f is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(f)


def pack_python(work: str, arch: str, libc: str) -> str:
    """The pinned Python built for arch and libc, which a VM unpacks beside the payload."""
    packed = os.path.join(work, f"python-{arch}-{libc}.tar.gz")
    with tarfile.open(packed, "w:gz", compresslevel=1) as t:
        t.add(pinned_python(arch, libc), arcname="python", filter=without_tk)
    return packed


def pack_payload(
    work: str,
    arch: str,
    exclave: str,
    *,
    commit: str,
    docker_profile: str | None = None,
    release: str | None = None,
    fixture: str | None = None,
) -> str:
    """The payload a VM of arch unpacks: the test tree and the builds, whatever the VM's libc.

    It carries:

    - the repository's test, src, tool and unpack, its LICENSE, and what scripts/reproduce needs;
    - the launchers, launcher-old among them where built, and the command built here for arch;
    - the Docker profile, when given;
    - test/sysroot.py's output, sysroot-hello, where it was built for this machine;
    - the Go regression's programs;
    - the exclave, and the suite's pruned fixture of it as `fixture` where one was made here;
    - given release (make_release's directory) for this machine, the release.
    """
    payload = os.path.join(work, f"payload-{arch}.tar.gz")
    # packed afresh every run, so the VMs never test a stale tree
    log("packing the test tree for", arch)
    with tarfile.open(payload, "w:gz", compresslevel=1) as t:
        # the sources the suite's fixture is stamped with (suite.fixture_of)
        for d in ("test", "src", "tool", "unpack"):
            t.add(os.path.join(REPO, d), arcname="repo/" + d)
        # the text the launcher carries, which exclave_readme compares
        t.add(os.path.join(REPO, "LICENSE"), arcname="repo/LICENSE")
        # what scripts/reproduce copies and runs, and the commit it names, without a checkout
        for f in ("scripts/build", "scripts/lib.sh", "scripts/reproduce", "VERSION"):
            t.add(os.path.join(REPO, f), arcname="repo/" + f)
        info = tarfile.TarInfo("repo/COMMIT")
        info.size = len(commit) + 1
        t.addfile(info, io.BytesIO(commit.encode() + b"\n"))
        if docker_profile is not None:
            t.add(docker_profile, arcname="docker-seccomp.json")
        # the Go regression's programs, built here for the VM's machine: the VMs have no go
        go = tree.go_toolchain()
        if go is not None:
            for n, p in tree.go_build(go, os.path.join(work, "go-" + arch), arch, work):
                t.add(p, arcname=f"repo/build/go/{arch}/{n}")
            fwd = tree.go_build_cgo(go, os.path.join(work, "go-" + arch), arch, work)
            if fwd is not None:
                t.add(fwd, arcname=f"repo/build/go/{arch}/go_fwd")
        if arch == MACHINE and release is not None:
            out = os.path.join(release, "out")
            for f in sorted(os.listdir(out)):
                t.add(os.path.join(out, f), arcname="rel/" + f)
        t.add(exclave, arcname="ex")
        if fixture is not None:
            t.add(fixture, arcname="fixture")
        t.add(built("launcher", arch), arcname="repo/build/launcher")
        t.add(built("exclave", arch), arcname="repo/build/exclave")
        if os.path.exists(built("launcher-old", arch)):
            t.add(built("launcher-old", arch), arcname="repo/build/launcher-old")
        # test/sysroot.py's output: runs natively on every glibc of its machine
        if arch == MACHINE and os.path.exists(os.path.join(REPO, "build", "sysroot-hello")):
            t.add(os.path.join(REPO, "build", "sysroot-hello"), arcname="repo/build/sysroot-hello")
    return payload


def make_release(ex: str, work: str) -> tuple[str | None, list[str]]:
    """A release of the commands as scripts/release makes one, with ex its toolchain (10.5).

    Returns the directory holding the release, `out/`, or None when it could not be made, and the
    line scripts/reproduce printed for the launcher it built inside ex, `HASH launcher`, which a VM
    building it again inside its copy must print too.
    """
    rel = os.path.join(work, "release")
    shutil.rmtree(rel, ignore_errors=True)
    os.makedirs(rel)
    # the recipe is run on the tree as it stands, committed or not
    env = dict(os.environ, EXCLAVE_RELEASE_UNCOMMITTED="1")
    p = subprocess.run(
        [os.path.join(REPO, "scripts", "release"), os.path.join(rel, "out"), ex],
        capture_output=True,
        check=False,
        env=env,
    )
    if p.returncode:
        log("the release was not made:", (p.stdout + p.stderr).decode()[-300:])
        return None, []
    built = [x.split() for x in p.stdout.decode().splitlines()]
    return rel, next((x for x in built if x[1:] == ["launcher"]), [])


# The recipe for taking a release (docs/RELEASE.md), run in a VM in the directory holding the
# release's files, with the host's own tar. Each line it prints is `recipe STEP: ANSWER`:
# - the commands' archive is unpacked, which gzip's check holds whole;
# - the command it holds prints its version, running as it unpacks;
# - that command checks the row's exclave, ../ex, one of whose programs then runs.
RECIPE = r"""
say() { echo "recipe $*"; }
if tar -xzf "exclave-$(uname -m).tar.gz" 2>tar.out; then say 'unpack: ok'
else say "unpack: FAIL $(tail -1 tar.out)"; fi
command=./exclave-$(uname -m)/exclave
v=$("$command" version 2>&1)
case $v in "exclave "*) say "version: $v" ;; *) say "version: FAIL $v" ;; esac
if "$command" check ../ex >check.out 2>&1; then say 'check: ok'
else say "check: FAIL $(tail -1 check.out)"; fi
o=$(../ex/tree/usr/bin/sh -c 'echo from inside' 2>&1)
if [ "$o" = 'from inside' ]; then say 'program: ok'; else say "program: FAIL $o"; fi
"""


def take_release(answers: str) -> tuple[str, list[str]]:
    """The recipe's answers as the row's note, and its failures.

    An answer an old host gives for want of a tool is recorded, not failed. Every other step must
    pass on every row.
    """
    found = dict(re.findall(r"^recipe (\w+): (.*)$", answers, re.MULTILINE))
    steps = ("unpack", "version", "check", "program")
    fails = [
        f"FAIL recipe {k}: {found.get(k, 'no answer: ' + answers[-120:])}"
        for k in steps
        if k not in found or found[k].startswith("FAIL")
    ]
    return "recipe: " + ("failed" if fails else "unpack, version, check and a program pass"), fails


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--exclave",
        action="append",
        required=True,
        help="the gcc exclave of one machine, wrapped with its launcher; once per machine",
    )
    ap.add_argument("--only")
    ap.add_argument("--work", default=os.path.join(REPO, "build", "matrix-work"))
    ap.add_argument("--images", default=os.path.join(REPO, "build", "images"))
    ap.add_argument("--memory", type=int, default=1024)
    ap.add_argument(
        "--jobs", type=int, default=1, help="VMs at a time (default 1: 1 GB each, 2 GB emulated)"
    )
    ap.add_argument(
        "--arm64",
        action="store_true",
        help="include the emulated aarch64 VM (slow); --only names it too",
    )
    ap.add_argument(
        "--prepare",
        default="",
        help="rows whose VM, once it passes, is kept in --images with its packages installed as "
        "NAME-ready.qcow2, which later runs boot from; remove the file to install afresh",
    )
    ap.add_argument(
        "--docker-profile",
        help="Docker's default seccomp profile (scripts/inputs fetches it); "
        "without it the Docker-profile run is left out",
    )
    args = ap.parse_args()
    only = args.only.split(",") if args.only else []
    prepare = set(args.prepare.split(",")) if args.prepare else set()
    rows = [
        r
        for r in VMS
        if (not only or r.name in only)
        # the emulated rows run only when asked: ten to twenty times slower
        and (r.arch == "x86_64" or args.arm64 or r.name in only)
    ]
    for prog in ["cloud-localds", *sorted({"qemu-system-" + r.arch for r in rows})]:
        if shutil.which(prog) is None:
            sys.exit(f"need {prog}")
    exclaves: dict[str, str] = {}  # machine to its gcc exclave, told by the launcher it carries
    for given in args.exclave:
        exclaves[launcher_machine(os.path.abspath(given))] = os.path.abspath(given)
    for row in rows:
        if row.arch not in exclaves:
            sys.exit(f"row {row.name} needs an {row.arch} exclave: give it with --exclave")
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    os.makedirs(args.images, exist_ok=True)
    pubkey = ssh_key(work)
    # the payload: the row's machine's exclave (hard links preserved by tar), the repository's
    # test tree, the launchers and command built here for that machine, and, where the host has
    # go, the Go regression's programs built for it
    payloads: dict[str, str] = {}
    pythons: dict[tuple[str, str], str] = {}

    # 10.5: a release of the commands, which each row of this machine takes as docs/RELEASE.md has
    # a consumer take it, built with this machine's exclave as its toolchain. The launcher
    # scripts/reproduce built inside it there is the one REPRODUCE_ROW builds again inside its copy.
    release, reproduced = (
        make_release(exclaves[MACHINE], work) if MACHINE in exclaves else (None, [])
    )
    if MACHINE in exclaves and not reproduced:
        log("no launcher was built inside the exclave here; REPRODUCE_ROW compares no build")

    def fixture_made(ex: str) -> str | None:
        """The suite's pruned fixture of ex made here (17), whatever sources it was made with."""
        keys = fixture_of(ex)
        return keys[0] if keys and os.path.isdir(os.path.join(keys[0], "tree")) else None

    commit = (
        subprocess.run(
            ["git", "-C", REPO, "describe", "--always", "--dirty", "--exclude=*"],
            capture_output=True,
            check=False,
        )
        .stdout.decode()
        .strip()
    )

    def payload_for(arch: str) -> str:
        if arch not in payloads:
            payloads[arch] = pack_payload(
                work,
                arch,
                exclaves[arch],
                commit=commit,
                docker_profile=args.docker_profile,
                release=release if arch == MACHINE else None,
                fixture=fixture_made(exclaves[arch]),
            )
        return payloads[arch]

    def python_for(arch: str, libc: str) -> str:
        if (arch, libc) not in pythons:
            pythons[arch, libc] = pack_python(work, arch, libc)
        return pythons[arch, libc]

    start_lock = threading.Lock()

    def run_row(row: VmRow) -> Row:
        """One VM's row: boot, copy in, run the suite and the oracles, stop."""
        name, arch, notes = row.name, row.arch, row.notes
        slow = row.slow
        payload = payload_for(arch)
        python = python_for(arch, row.libc)

        def failure(kernel: str, why: str) -> Row:
            return Row(name, kernel, why, "", notes, failed=True)

        # a row named by --prepare, booted from its image, is kept once it passes, without the run's
        # files, for later runs to boot with its packages installed
        kept = ""
        if name in prepare and not os.path.exists(ready_image(args.images, name)):
            kept = ready_image(args.images, name)
        vm, why = boot(row, args.images, work, pubkey, memory=args.memory, lock=start_lock)
        if vm is None:
            return failure(row.kernel, why)
        result: Row | None = None
        try:  # noqa: PLW0717 -- the VM's whole life, which the finally shuts down
            _rc, uname = vm.ssh("uname -r")
            uname = uname.strip()
            log(name, "kernel", uname)
            if not unpack_payload(vm, payload, python):
                return failure(uname, "cannot unpack the payload")
            recipe_fails: list[str] = []
            if arch == MACHINE and release is not None:
                # the release taken as a consumer takes it, with the host's own tools
                _rc, out = vm.ssh("cd m/rel && " + RECIPE, timeout=600 * slow)
                with open(os.path.join(work, name + "-recipe.log"), "w", encoding="utf-8") as f:
                    f.write(out)
                recipe, recipe_fails = take_release(out)
                log(name, recipe)
                for f in recipe_fails:
                    log(name, f[:200])
                notes = (notes + "; " if notes else "") + recipe
            elif arch == MACHINE:
                notes = (notes + "; " if notes else "") + "recipe: no release made here"
                recipe_fails = ["FAIL no release was made here"]
            # the exclave given carries the launcher that made it, and the row tests the checkout's
            _rc, out = vm.ssh(
                "cd m && repo/build/exclave relink ex repo/build/launcher 2>&1 | tail -1",
                timeout=600 * slow,
            )
            if "relinked" not in out:
                return failure(
                    uname, "cannot relink the exclave: " + out[-200:].replace("\n", " | ")
                )
            # the groups a kernel can change, on the fixture made here. A VM's run is its only one,
            # so a fixture it made would serve no run after it.
            suite_rc, out = vm.ssh(
                "cd m && $PWD/python/bin/python3 repo/test/run.py --exclave $PWD/ex --kernel "
                f"--fixture $PWD/fixture --work $PWD/work --budget {60 * slow:d} 2>&1",
                timeout=2400 * slow,
            )
            with open(os.path.join(work, name + "-suite.log"), "w", encoding="utf-8") as f:
                f.write(out)
            suites = [x for x in out.splitlines() if "tests," in x]
            suite = (
                suites[-1] if suites else "suite did not finish: " + out[-300:].replace("\n", " | ")
            )
            fails = [x for x in out.splitlines() if x.startswith("FAIL")] + recipe_fails
            log(name, suite)
            for f in fails:
                log(name, f[:200])
            # 12, 17 item 4: a noexec mount, made as root. Natively the shell answers EACCES. The
            # launcher's loader cannot map a program there and says so. An exclave's shell answers
            # EACCES as the kernel would (7.4.5).
            _rc, out = vm.ssh(
                "S=sudo; command -v sudo >/dev/null 2>&1 || S=doas; "
                "echo 'int main(void){return 0;}' > nx.c && "
                "m/ex/tree/usr/bin/$(uname -m)-linux-gnu-gcc-13 -o nxprog nx.c && "
                "$S mkdir -p /mnt/nx && $S mount -t tmpfs -o noexec tmpfs /mnt/nx && "
                "$S cp nxprog /mnt/nx/prog && $S chmod 755 /mnt/nx/prog && "
                "mount | grep -q '/mnt/nx .*noexec' || { echo noexec setup failed; exit 0; }; "
                "/mnt/nx/prog >/dev/null 2>&1; a=$?; "
                "m/ex/.exclave/launcher /mnt/nx/prog >/dev/null 2>&1; b=$?; "
                "m/ex/tree/usr/bin/sh -c /mnt/nx/prog >/dev/null 2>&1; c=$?; $S umount /mnt/nx; "
                "echo noexec native=$a launcher=$b inside=$c",
                timeout=120,
            )
            noexecs = [x for x in out.splitlines() if x.startswith("noexec ")]
            noexec = noexecs[-1] if noexecs else "noexec: " + out[-120:].replace("\n", " | ")
            log(name, noexec)
            notes = (notes + "; " if notes else "") + noexec
            # 9: an output built inside the gcc exclave against an older glibc's sysroot
            # (test/sysroot.py) runs natively here
            _rc, out = vm.ssh(
                "if test -x m/repo/build/sysroot-hello; then "
                "o=$(m/repo/build/sysroot-hello 2>&1); r=$?; "
                'echo "sysroot-rc=$r $o"; else echo no-sysroot-hello; fi; '
                "ldd --version 2>&1 | head -1",
                timeout=60,
            )
            sysroot = " ".join(x.strip() for x in out.splitlines() if x.strip())
            # a glibc program has no loader on a musl host (9)
            ok = (
                "sysroot-rc=0 hello from a sysroot build" in sysroot
                or "no-sysroot-hello" in sysroot
                or "musl libc" in sysroot
            )
            log(name, "sysroot output:", sysroot, "" if ok else "FAIL")
            notes += "; sysroot: " + sysroot + ("" if ok else " FAIL")
            if not ok:
                fails.append("FAIL sysroot output did not run natively: " + sysroot)
            if arch == MACHINE and reproduced and name == REPRODUCE_ROW:
                # 10.5: the exclave's own toolchain builds the same launcher on this kernel's host
                _rc, out = vm.ssh(
                    "cd m && sh repo/scripts/reproduce $PWD/ex $PWD/repro 2>&1 | tail -1",
                    timeout=600 * slow,
                )
                same = out.split()[:2] == reproduced[:2]
                log(name, "reproduced:", "the same bytes" if same else "DIFFER " + out[-200:])
                notes += "; reproduced" if same else "; reproduce DIFFERS"
                if not same:
                    fails.append("FAIL the build inside the exclave differs: " + out[-200:])
            oracle, oracle_failed = "", False
            # Ubuntu 24.04 images deny unprivileged user namespaces through AppArmor
            # (kernel.apparmor_restrict_unprivileged_userns). The VM is the matrix's own, so it
            # lifts the sysctl where it exists, as the reference machine's permitted session does.
            _rc, out = vm.ssh(
                "S=sudo; command -v sudo >/dev/null 2>&1 || S=doas; "
                "$S sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 2>/dev/null; "
                "cd m && bwrap --ro-bind / / true 2>&1 && echo bwrap-ok"
            )
            if "bwrap-ok" in out:
                steps = [
                    oracle_step("oracle_resolve.py", "--work $PWD/rw", 30),
                    oracle_step("oracle_ns.py", "--work $PWD/nw", 400),
                    oracle_step("oracle_syscalls.py", "--work $PWD/sw --show 5000", 20000),
                ]
                if args.docker_profile:
                    profile = "--profile $PWD/docker-seccomp.json --work $PWD/dw"
                    steps.append(oracle_step("docker_profile.py", profile, 20))
                skipped = (
                    "" if args.docker_profile else "; echo ====; echo 'docker profile: not given'"
                )
                _rc, out = vm.ssh(
                    "cd m && " + "; echo ====; ".join(steps) + skipped, timeout=2400 * slow
                )
                # an oracle that failed, or one whose status line never came, fails the row
                statuses = re.findall(r"^oracle exit status (\d+)$", out, re.MULTILINE)
                # (77: it said it cannot run on this kernel, test/harness.py)
                oracle_failed = len(statuses) != len(steps) or any(
                    s not in {"0", str(CANNOT_RUN)} for s in statuses
                )
                with open(os.path.join(work, name + "-oracles.log"), "w", encoding="utf-8") as f:
                    f.write(out)
                keep = [
                    x.strip()
                    for x in out.splitlines()
                    if (
                        "paths:" in x
                        or "workloads," in x
                        or "cases over" in x
                        or x.startswith(("PASS exclave", "FAIL exclave"))
                        or "cannot run" in x
                        or "docker profile:" in x
                    )
                ]
                oracle = " / ".join(keep) or out[-300:].replace("\n", " | ")
                log(name, oracle)
            else:
                oracle = "no user namespaces"
            result = Row(
                name,
                uname,
                suite + ("; " + "; ".join(f[:80] for f in fails[:4]) if fails else ""),
                oracle,
                notes,
                failed=bool(suite_rc or fails or oracle_failed),
            )
        except Exception as e:  # noqa: BLE001 -- a row's failure is reported in its row
            result = failure(row.kernel, f"error: {e}")
        finally:
            if kept and result and not result.failed:
                vm.ssh(
                    "S=sudo; command -v sudo >/dev/null 2>&1 || S=doas; "
                    "rm -rf m payload.tar.gz python.tar.gz nx.c nxprog; "
                    f"$S rm -f {READY}; sync",
                    timeout=120,
                )
            vm.stop(keep=kept if result and not result.failed else "")
        return result

    # packed before the VMs start, once each, so no two rows pack at once
    for arch, libc in {(r.arch, r.libc) for r in rows}:
        payload_for(arch)
        python_for(arch, libc)
    # several VMs at a time, each with its own overlay, seed and port; the table keeps VMS's order
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(run_row, rows))
    table = ["| VM | kernel | suite | oracles | notes |", "|---|---|---|---|---|"] + [
        f"| {r.vm} | {r.kernel} | {r.suite} | {r.oracles} | {r.notes} |" for r in results
    ]
    text = "\n".join(table) + "\n"
    print(text)
    with open(os.path.join(REPO, "build", "matrix-results.md"), "w", encoding="utf-8") as f:
        f.write(text)
    return 1 if any(r.failed for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
