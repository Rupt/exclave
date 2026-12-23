/* launcher.c — entry point (DESIGN.md 7.2, 7.4.5, 7.6).
 *
 * The launcher is an ET_DYN object with no interpreter. It:
 * - relocates itself;
 * - finds its exclave from its own path and reads the manifest;
 * - decides whether it is at the border, with no filter inherited, and prepares the environment to match;
 * - installs the handler and, at the border alone, the filter;
 * - loads the program it stands for.
 *
 * That program is the original of the wrapper the launcher was run as. In loader mode it is the EXCLAVE_EXEC target,
 * when a handler or the launcher's own positional entry re-exec'd it.
 */
#include "common.h"

/* The exclave's run-time state (7.2), which the start fills. It starts a page, so that what a start writes of it is
 * one page (common.h). */
struct exclave C __attribute__((aligned(4096)));

extern char __ehdr_start[] __attribute__((visibility("hidden"))), _etext[] __attribute__((visibility("hidden"))),
    _DYNAMIC[] __attribute__((visibility("hidden")));

#if defined(__x86_64__)
__asm__(".text\n.globl _start\n.type _start,@function\n_start:\n"
        " mov %rsp, %rdi\n and $-16, %rsp\n call start_c\n hlt\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl _start\n.type _start,%function\n_start:\n"
        " mov x0, sp\n bl start_c\n brk #0\n");
#endif
/* 7, 7.4.5: the note by which a launcher recognises another in a file. Its word is FILTER_VERSION, for a person to
 * read with readelf -n. A launcher learns another's version from the filter it finds, not from a file (7.4.2). */
/* clang-format off */
__asm__(".section .note.exclave,\"a\"\n .balign 4\n"
        " .long " ASM_STR(NOTE_NAME_SIZE) "\n .long 4\n .long 1\n .asciz \"" NOTE_NAME "\"\n .balign 4\n"
        " .long " ASM_STR(FILTER_VERSION) "\n .text\n");
/* clang-format on */

/* Every exclave holds the launcher, so the launcher carries the licence's text, which the MIT licence asks to go with
 * every copy. The section is not loaded, and the strip keeps it (scripts/build). readelf -p .exclave.license shows
 * it. */
__asm__(".pushsection .exclave.license,\"\",@progbits\n"
        " .incbin \"LICENSE\"\n"
        " .byte 0\n"
        ".popsection\n");
/* The build the launcher is from (7): the project's version and the commit, as `exclave version` prints it.
 * scripts/build defines it, and readelf -p .exclave.version shows it. */
#ifndef EXCLAVE_VERSION
#define EXCLAVE_VERSION "unversioned" /* a compile outside scripts/build, as scripts/check makes */
#endif
__asm__(".pushsection .exclave.version,\"\",@progbits\n"
        " .asciz \"exclave " EXCLAVE_VERSION "\"\n"
        ".popsection\n");

/* Before the page and the version check: a message and an exit by raw syscalls, as nothing else is allowed yet. */
static __attribute__((noreturn)) void raw_fatal(const char *msg, long len)
{
    __sc6_raw(NR_write, 2, (long)msg, len, 0, 0, 0);
    for (;;) __sc6_raw(NR_exit_group, 127, 0, 0, 0, 0, 0);
}

/* 7.4.2: the syscall page's bytes. They are a block of the launcher's own text that holds nothing else, as large and
 * as aligned as the architecture's largest page. The kernel's page at its start is then the block's alone, whatever the
 * kernel's page size.
 *
 * page_init moves that page to SC_PAGE. The kernel mapped it from the launcher's file and it was never writable, so a
 * policy against memory made executable has nothing to refuse (PR_SET_MDWE, SELinux's execmem).
 *
 * The slots lie at the offsets sys.h names, with zeros between them. Each is spelled as its bytes, since an unwinder
 * knows the restorer's. */
_Static_assert(SC_JUDGE - SC_PAGE == 16 && SC_RESTORER - SC_PAGE == 32 && SC_HCALL - SC_PAGE == 48 &&
                   SC_HCALL_RET - SC_PAGE == 60 && SC_REISSUE - SC_PAGE == 80,
               "the block below lays the page out as sys.h names its slots");
/* clang-format off */
#if defined(__x86_64__)
__asm__(".pushsection .exclave.page,\"ax\",@progbits\n"
        " .balign 4096\n"
        " .hidden exclave_page\n .globl exclave_page\n"
        "exclave_page:\n"
        /* syscall; ret */
        " .byte 0x0f, 0x05, 0xc3\n"
        /* the judge slot: the same two */
        " .org exclave_page + 16, 0\n"
        " .byte 0x0f, 0x05, 0xc3\n"
        /* the restorer (sys.h): mov $15, %eax; syscall */
        " .org exclave_page + 32, 0\n"
        " .byte 0xb8, 15, 0, 0, 0, 0x0f, 0x05\n"
        /* the handler-call slot (7.5.7):
         * - call *%r11;
         * - mov $15, %rax; syscall: the restorer's bytes an unwinder knows, whose rt_sigreturn the filter refuses
         *   from SC_HCALL_RET;
         * - jmp *TRAMP_PRESENTED(%rsp): the trampoline's re-entry, kept in its block above the presented frame. */
        " .org exclave_page + 48, 0\n"
        " .byte 0x41, 0xff, 0xd3, 0x48, 0xc7, 0xc0, 0x0f, 0, 0, 0, 0x0f, 0x05, 0xff, 0xa4, 0x24\n"
        " .long " ASM_STR(TRAMP_PRESENTED) "\n"
        /* the re-issue slot (7.5.7), the record in r15: cmpq $0, 24(%r15); jne 1f; syscall; 2: mov %rax, 16(%r15);
         * ret; 1: mov $-EINTR, %rax; jmp 2b */
        " .org exclave_page + 80, 0\n"
        ".Lreissue:\n"
        " .byte 0x49, 0x83, 0x7f, 0x18, 0x00, 0x75, 0x07, 0x0f, 0x05\n"
        " .ifne . - .Lreissue - " ASM_STR(REISSUE_AFTER) "\n .error \"REISSUE_AFTER is not past the syscall\"\n .endif\n"
        " .byte 0x49, 0x89, 0x47, 0x10, 0xc3\n"
        " .ifne . - .Lreissue - " ASM_STR(REISSUE_SKIP) "\n .error \"REISSUE_SKIP is not the redirect's path\"\n .endif\n"
        " .byte 0x48, 0xc7, 0xc0, 0xfc, 0xff, 0xff, 0xff, 0xeb, 0xf2\n"
        " .org exclave_page + 4096, 0\n"
        ".popsection\n");
#elif defined(__aarch64__)
__asm__(".pushsection .exclave.page,\"ax\",@progbits\n"
        " .balign 65536\n"
        " .hidden exclave_page\n .globl exclave_page\n"
        "exclave_page:\n"
        /* svc #0; ret */
        " .inst 0xd4000001, 0xd65f03c0\n"
        /* the judge slot: the same two */
        " .org exclave_page + 16, 0\n"
        " .inst 0xd4000001, 0xd65f03c0\n"
        /* the restorer (sys.h): mov x8, #139; svc #0 */
        " .org exclave_page + 32, 0\n"
        " .inst 0xd2801168, 0xd4000001\n"
        /* the handler-call slot (7.5.7):
         * - blr x16;
         * - mov x8, #139; svc #0: the restorer's words an unwinder knows, whose rt_sigreturn the filter refuses from
         *   SC_HCALL_RET;
         * - ldr x16, [sp, #TRAMP_PRESENTED + 8]; br x16: the trampoline's re-entry, kept in its block above the
         *   presented frame. */
        " .org exclave_page + 48, 0\n"
        " .inst 0xd63f0200, 0xd2801168, 0xd4000001\n"
        " .inst 0xf94003f0 | (((" ASM_STR(TRAMP_PRESENTED) " + 8) / 8) << 10), 0xd61f0200\n"
        /* the re-issue slot (7.5.7), the record in x27: ldr x16, [x27, #24]; cbnz x16, 1f; svc #0; 2: str x0,
         * [x27, #16]; ret; 1: mov x0, #-EINTR; b 2b */
        " .org exclave_page + 80, 0\n"
        ".Lreissue:\n"
        " .inst 0xf9400f70, 0xb5000090, 0xd4000001\n"
        " .ifne . - .Lreissue - " ASM_STR(REISSUE_AFTER) "\n .error \"REISSUE_AFTER is not past the svc\"\n .endif\n"
        " .inst 0xf9000b60, 0xd65f03c0\n"
        " .ifne . - .Lreissue - " ASM_STR(REISSUE_SKIP) "\n .error \"REISSUE_SKIP is not the redirect's path\"\n .endif\n"
        " .inst 0x92800060, 0x17fffffd\n"
        " .org exclave_page + 65536, 0\n"
        ".popsection\n");
#endif
/* clang-format on */
extern const char exclave_page[] __attribute__((visibility("hidden")));

/* 7.4.2: puts the syscall page in place, by raw syscalls alone, since nothing else may run before this. A mapping of
 * no access first holds the address, so that a mapping already there is found rather than replaced by the move. Then
 * the page of the launcher's text that holds the slots moves over it. */
static void page_init(void)
{
    long m =
        __sc6_raw(NR_mmap, (long)SC_PAGE, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (m != (long)SC_PAGE) {
        if (m >= 0) __sc6_raw(NR_munmap, m, 4096, 0, 0, 0, 0);
        static const char msg[] = "launcher: cannot map the syscall page\n";
        static const char busy[] = "launcher: another launcher is already resident in this process\n";
        if (m == -EEXIST) raw_fatal(busy, sizeof busy - 1);
        raw_fatal(msg, sizeof msg - 1);
    }
    /* One page of the kernel's, whatever its size, since the kernel rounds both lengths up to it. The launcher's text
     * stays one range of addresses that no other mapping enters, so that an instruction pointer in it is the
     * launcher's (handler.c, tramp.c). The kernel leaves the page mapped where it was as well. Where it cannot (EINVAL
     * before 5.13 for a file's mapping), a mapping of no access holds the place the page left. */
    m = __sc6_raw(NR_mremap, (long)exclave_page, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
                  (long)SC_PAGE, 0);
    if (m == -EINVAL) {
        m = __sc6_raw(NR_mremap, (long)exclave_page, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, (long)SC_PAGE, 0);
        if (m == (long)SC_PAGE && __sc6_raw(NR_mmap, (long)exclave_page, 4096, PROT_NONE,
                                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != (long)exclave_page)
            m = -ENOMEM;
    }
    if (m != (long)SC_PAGE) {
        static const char moved[] = "launcher: cannot move the syscall page into place\n";
        raw_fatal(moved, sizeof moved - 1);
    }
}

static void reloc_self(void)
{
    typedef struct {
        uint64_t r_offset, r_info;
        int64_t r_addend;
    } Rela;
    enum { DT_RELA = 7, DT_RELASZ = 8, DT_RELAENT = 9 };
    unsigned long base = (unsigned long)__ehdr_start;
    long *d = (long *)_DYNAMIC;
    Rela *rela = 0;
    unsigned long relasz = 0, relaent = sizeof(Rela);
    for (; d[0]; d += 2) {
        if (d[0] == DT_RELA) rela = (Rela *)(base + (unsigned long)d[1]);
        else if (d[0] == DT_RELASZ) relasz = (unsigned long)d[1];
        else if (d[0] == DT_RELAENT) relaent = (unsigned long)d[1];
    }
    if (!rela) return;
    for (unsigned long i = 0; i < relasz / relaent; i++) {
        /* R_*_RELATIVE only */
        if ((rela[i].r_info & 0xffffffff) != R_NATIVE_RELATIVE) die("unexpected relocation in the launcher", 0, 0);
        *(unsigned long *)(base + rela[i].r_offset) = base + (unsigned long)rela[i].r_addend;
    }
}

/* The value of the last variable named name. A launcher's own variables come after the program's (exec_env), so the
 * last of a name is the one a launcher set. A copy the handler could not read to drop stays before it. */
static const char *find_env(char **envp, const char *name)
{
    size_t l = xstrlen(name);
    const char *v = 0;
    for (char **e = envp; *e; e++)
        if (xstrncmp(*e, name, l) == 0 && (*e)[l] == '=') v = *e + l + 1;
    return v;
}

/* Which of the launcher's own variables a string of the environment is (internal_var), or 0 for none. */
static int own_var(const char *e)
{
    long n = 0;
    while (n < VAR_HEAD && e[n]) n++;
    return internal_var(e, n);
}
/* 6.2: at the border the host's environment passes through, minus:
 * - the variables that would rebind the loader, the libc, the compiler or Python's own library to the host;
 * - three that name what the exclave decides for itself: the search path, the locale and the shell. They take the same
 *   values in every exclave on every host, as a reproducible build fixes them by hand;
 * - TZ, since a zone name in it selects data under /usr/share/zoneinfo that the exclave may lack. With TZ unset, any
 *   libc reads the host's /etc/localtime, an identity file (8.4).
 *
 * What an exclave wants on PATH lives in its own /usr/local/bin. An exclave that wants another locale ships the data
 * and a wrapper script. */
static int env_denied(const char *e)
{
    /* clang-format off */
    static const char *const denied[] = {
        "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "NLSPATH", "RESOLV_HOST_CONF", "HOSTALIASES", "TZDIR",
        "GCC_EXEC_PREFIX", "COMPILER_PATH", "LIBRARY_PATH", "PYTHONHOME",
        "PATH", "LANG", "LANGUAGE", "TZ", "SHELL", 0,
    };
    /* clang-format on */
    if (xstarts(e, "LD_") || xstarts(e, "LC_") || own_var(e)) return 1;
    for (int i = 0; denied[i]; i++) {
        size_t l = xstrlen(denied[i]);
        if (xstrncmp(e, denied[i], l) == 0 && e[l] == '=') return 1;
    }
    return 0;
}
/* An array of n pointers, mapped, since it is as long as the environment or the arguments, which the arena's limits
 * do not bound. */
static char **pointers(long n)
{
    long m = sys_mmap(0, VEC_BYTES(n), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map_failed(m)) die("out of memory", 0, ENOMEM);
    return (char **)m;
}
/* The program's environment. Inside, it is the kernel's vector closed up in place over the launcher's own variables,
 * which takes no memory. At the border, where the fixed variables are added, it is a vector of its own. */
static char **env_prepare(char **envp, int boundary)
{
    static const char *const fixed[] = {"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "SHELL=/bin/sh", 0};
    long n = 0;
    while (envp[n]) n++;
    char **out = boundary ? pointers(n + (long)(sizeof fixed / sizeof fixed[0])) : envp;
    long k = 0;
    for (long i = 0; i < n; i++) {
        if (boundary ? env_denied(envp[i]) : own_var(envp[i])) continue;
        out[k++] = envp[i];
    }
    /* writable: bash writes into its environment strings */
    if (boundary)
        for (int i = 0; fixed[i]; i++) out[k++] = arena_str(fixed[i], xstrlen(fixed[i]));
    out[k] = 0;
    return out;
}

/* A program at its descriptor limit may still exec, since the kernel's exec needs no descriptor (7.4.5). The launcher's
 * own opens (the manifest, the tree's top level, the program and its loader) borrow under the hard limit. The soft
 * limit is raised to the hard one, since the lowest free number may lie anywhere above a limit the program lowered
 * below its open descriptors. loader_run gives it back before the program runs. C.rlim holds the program's limits. */
static void borrow(void)
{
    if (C.rlim[0] < 16 && C.rlim[0] < C.rlim[1]) {
        unsigned long more[2] = {C.rlim[1], C.rlim[1]};
        C.borrowed = sys_prlimit(RLIMIT_NOFILE, more, 0) == 0;
    }
}
/* Gives back the descriptor room borrowed at startup, before the launcher execs another launcher, which borrows for
 * itself. */
static void unborrow(void)
{
    if (C.borrowed) {
        sys_prlimit(RLIMIT_NOFILE, C.rlim, 0);
        C.borrowed = 0;
    }
}

/* 7.6: a debugger starts its program by a vfork child's deferred PTRACE_TRACEME, so a handler's exec leaves the
 * process newly traced. Such a process execs the file the kernel ran once more, by its real path, with the same
 * arguments and the marker's value 2. That launcher takes the value for the second exec, and gdb's script reads it.
 *
 * A debugger counts the execs its start expects, the shell's and the program's, and takes the program's image for the
 * file it was given. It reads /proc/<pid>/exe only at an exec past that count. There it reads the launcher (7.6) and
 * loads its symbols and the script it carries.
 *
 * Nothing happens when no tracer remains: a request the kernel refused, or a tracer gone since. An exec that fails
 * runs the program without the second. */
static void retrace(const char *exe, char **argv, char **envp)
{
    if (!tracer_of("/proc/self/status")) return;
    long k = 0;
    while (envp[k]) k++;
    static char again[] = VAR_TRACED "=" TRACED_SECOND;
    char **env = pointers(k + 1);
    for (long i = 0; i < k; i++) env[i] = own_var(envp[i]) == IS_TRACED ? again : envp[i];
    env[k] = 0;
    int had = C.borrowed;
    unborrow();
    sys_execve(exe, argv, env);
    /* the exec failed: borrow the room again for the launcher's own opens, and give the vector back */
    if (had) borrow();
    sys_munmap(env, VEC_BYTES(k + 1));
}

/* A path kept in the arena for the life of the process: s, cut as a PATH_MAX buffer would cut it. */
static char *keep_path(const char *s)
{
    size_t l = xstrlen(s);
    return arena_str(s, l < PATH_MAX ? l : PATH_MAX - 1);
}

/* Finds the exclave above the launcher's own path and returns its manifest, open, or the error of its open. S->cur is
 * the directory in hand and S->tmp a name in it. */
static long find_exclave(struct scratch *S, const char *exe)
{
    char *d = S->cur, *p = S->tmp;
    long manifest_fd;
    scpy(d, exe, PATH_MAX);
    for (;;) {
        char *s = xstrrchr(d, '/');
        if (!s || s == d)
            die("not inside an exclave: a launcher runs from its exclave's .exclave/ or as a program in its tree/, and "
                "no directory above this one has .exclave/manifest",
                exe, 0);
        *s = 0;
        scpy(p, d, PATH_MAX);
        scat(p, "/.exclave/manifest", PATH_MAX);
        /* Opened where it is found, for read_manifest. A manifest that fails to open for a reason other than its
         * absence is still found, and read_manifest says why it cannot be read. */
        manifest_fd = sys_open(p, O_RDONLY | O_CLOEXEC, 0);
        if (manifest_fd >= 0) break;
        struct kstat st;
        if (manifest_fd != -ENOENT && manifest_fd != -ENOTDIR && sys_stat(p, &st) == 0) break;
    }
    C.dir = keep_path(d);
    scpy(p, d, PATH_MAX);
    scat(p, "/tree", PATH_MAX);
    C.root = keep_path(p);
    C.rootlen = (long)xstrlen(C.root);
    scpy(p, d, PATH_MAX);
    scat(p, "/.exclave/launcher", PATH_MAX);
    C.launcher = keep_path(p);
    struct kstat st;
    if (sys_stat(C.launcher, &st) < 0) die("exclave has no launcher", C.launcher, 0);
    C.launcher_dev = st.st_dev;
    C.launcher_ino = st.st_ino;
    C.launcher_changed[0] = (unsigned long)st.st_ctime;
    C.launcher_changed[1] = st.st_ctime_nsec;
    C.launcher_size = st.st_size;
    if (sys_stat(C.root, &st) < 0 || (st.st_mode & S_IFMT) != S_IFDIR) die("exclave has no tree/", C.root, 0);
    C.root_dev = st.st_dev;
    C.root_ino = st.st_ino;
    return manifest_fd;
}

/* A failure to read the manifest, which the message names. */
static __attribute__((noreturn)) void manifest_die(struct scratch *S, const char *what, long err)
{
    scpy(S->tmp, C.dir, PATH_MAX);
    scat(S->tmp, "/.exclave/manifest", PATH_MAX);
    die(what, S->tmp, err);
}
static void read_manifest(struct scratch *S, long fd, unsigned long *auxv)
{
    if (fd < 0) manifest_die(S, "cannot open manifest", fd);
    /* A manifest that fits a page, as most do, is read whole into the first page of S->rest, with no stat and no
     * mapping (16.4). A longer one is mapped. The parser keeps nothing of either. What it keeps is the arena's. */
    char *small = S->rest;
    const long page = 4096;
    long n = 0, r = 0;
    while (n < page && (r = sys_read((int)fd, small + n, (size_t)(page - n))) > 0) n += r;
    if (r < 0) manifest_die(S, "cannot read manifest", r);
    const char *m = small;
    size_t size = (size_t)n;
    if (n == page) {
        struct kstat st;
        if (sys_fstat(fd, &st) < 0) manifest_die(S, "cannot stat manifest", 0);
        long a = sys_mmap(0, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, (int)fd, 0);
        if (map_failed(a)) manifest_die(S, "cannot map manifest", a);
        m = (const char *)a;
        size = (size_t)st.st_size;
    }
    sys_close((int)fd);
    if (size == 0) manifest_die(S, "manifest is empty", 0);
    char err[256];
    if (manifest_parse(m, size, &C, err, sizeof err) < 0) die("bad manifest", err, 0);
    if (m != small) sys_munmap(m, size);
    int ok = isa_supported(C.cpu, auxv);
    if (ok < 0) die("the exclave names a CPU level this launcher does not know", C.cpu, 0);
    if (ok == 0) die("this CPU lacks the exclave's CPU level", C.cpu, 0);
}

/* 7.2: the launcher run as a program rather than as a wrapper, `.exclave/launcher PROGRAM ARGS...`, takes the program
 * as its first argument. It re-execs itself once, the way a handler does for a program on the loader path (7.4.5):
 * - the target goes in EXCLAVE_EXEC, the launcher's own protocol, which is removed from the program's environment;
 * - argv is shifted, so that the program's argv, cmdline and comm are its own.
 *
 * A relative program path is taken from the working directory, as execve would take it. inside means under an
 * inherited filter, where the run's world that a handler told is passed on (8.1.7). */
static __attribute__((noreturn)) void entry_exec(long argc, char **argv, char **envp, int inside)
{
    if (argc < 2)
        die("this is an exclave's launcher, behind every program in tree/: run one of those by path, or "
            ".exclave/launcher PROGRAM [ARGS...] to run another inside the exclave; the exclave's README says more",
            0, 0);
    if (xstrlen(argv[1]) >= PATH_MAX) die("program path too long", 0, ENAMETOOLONG);
    char *t = arena_alloc(PATH_MAX);
    if (argv[1][0] == '/') scpy(t, argv[1], PATH_MAX);
    else {
        if (cwd_virtual(t) < 0) die("cannot read the working directory", 0, 0);
        if (xstrlen(t) + xstrlen(argv[1]) + 2 > PATH_MAX) die("program path too long", argv[1], 0);
        if (xstrcmp(t, "/") != 0) scat(t, "/", PATH_MAX);
        scat(t, argv[1], PATH_MAX);
    }
    char *var = arena_alloc(PATH_MAX + sizeof VAR_EXEC);
    scpy(var, VAR_EXEC "=", PATH_MAX + sizeof VAR_EXEC);
    scat(var, t, PATH_MAX + sizeof VAR_EXEC);
    /* the name as given: AT_EXECFN, comm, a script's $0 (7.6) */
    char *fn = arena_alloc(PATH_MAX + sizeof VAR_EXECFN);
    scpy(fn, VAR_EXECFN "=", PATH_MAX + sizeof VAR_EXECFN);
    scat(fn, argv[1], PATH_MAX + sizeof VAR_EXECFN);
    long n = 0;
    while (envp[n]) n++;
    char **env = pointers(n + 3);
    long k = 0;
    for (long i = 0; i < n; i++) {
        int which = own_var(envp[i]);
        if (!which || (inside && which == IS_WORLD)) env[k++] = envp[i];
    }
    /* After the program's own, as a handler places them (exec_env), so that the kernel lays the program's strings out
     * contiguously after its arguments. */
    env[k++] = var;
    env[k++] = fn;
    env[k] = 0;
    unborrow();
    long r = sys_execve(C.launcher, argv + 1, env);
    die("cannot re-exec the launcher", C.launcher, r);
}

/* 7.4.5: the checks a handler's exec makes of a resolved file before it reads it (exec_checks), fatal here. The exit
 * status is a shell's: 126 for a file that exists and cannot run, 127 for one that does not. real receives the file's
 * real path. */
static void must_exec(const char *v, char *real)
{
    struct kstat st;
    long e = exec_checks(v, real, &st);
    if (e < 0) die_status(e == -ENOENT ? 127 : 126, "cannot execute", v, e);
}

/* 7.4.5: the checks exec_target makes before loading anything, for a target that arrived by EXCLAVE_EXEC from the
 * positional entry or a handler. The entry then refuses what an exec inside refuses. The target is resolved as an exec
 * resolves it and checked (must_exec). A wrapper is exec'd as itself, so that the kernel gives the program its
 * identity. */
static void loader_mode_check(struct scratch *S, char **argv, char **env2)
{
    scpy(S->arg, C.program, PATH_MAX);                        /* the target as given, for the wrapper's exec */
    long r = canon(S, C.program, AT_FDCWD, WALK_FOLLOW, S->v);
    if (r < 0) die_status(r == -ENOENT ? 127 : 126, "cannot execute", C.program, r);
    C.program = keep_path(S->v);
    must_exec(C.program, S->real);
    /* A wrapper: the kernel runs the launcher under the program's name. It is exec'd by the name the caller spelt,
     * such as /bin/sh, so that comm is the kernel's answer for that name, and the kernel follows the last link. The
     * kernel follows it on the host, though, where an absolute link of the tree leads to the host's file. The
     * spelling is exec'd only when it reaches this wrapper, and otherwise the wrapper by its own path (13 item 39). */
    if (is_wrapper_real(S->real, S->tmp) && payload_of(S->real, S->tmp)) {
        if (canon(S, S->arg, AT_FDCWD, 0, S->v2) < 0) scpy(S->v2, C.program, PATH_MAX);
        /* canon walks in S->real, so the wrapper's real path is taken again, as must_exec took it */
        to_real_exec(C.program, S->real);
        to_real_exec(S->v2, S->real2);
        long fd = sys_open(S->real2, O_PATH | O_CLOEXEC, 0);
        long n = fd < 0 ? fd : fd_real_path((int)fd, S->cur);
        if (fd >= 0) sys_close((int)fd);
        if (n < 0 || xstrcmp(S->cur, S->real) != 0) scpy(S->real2, S->real, PATH_MAX);
        unborrow();
        /* The wrapper's launcher is told the run's world, as a handler's exec would tell it (8.1.7).
         * Inside, the vector is the kernel's closed up over at least EXCLAVE_EXEC, so it has the room. */
        if (!C.boundary) {
            long k = 0;
            while (env2[k]) k++;
            env2[k] = C.worldvar;
            env2[k + 1] = 0;
        }
        long e = sys_execve(S->real2, argv, env2);
        die("cannot exec the wrapper", C.program, e);
    }
}

/* Joins dir and name into out, of PATH_MAX bytes. Answers 0 when they do not fit. */
static int join_path(char *out, const char *dir, const char *name)
{
    if (xstrlen(dir) + xstrlen(name) + 2 > PATH_MAX) return 0;
    scpy(out, dir, PATH_MAX);
    if (xstrcmp(dir, "/") != 0) scat(out, "/", PATH_MAX);
    scat(out, name, PATH_MAX);
    return 1;
}

/* 13 item 39: writes to out the $0 of a wrapped script run from outside. The spelling the kernel was given, AT_EXECFN,
 * names the file in the host's world. Its chain of host links is followed to the first name that lies in the tree,
 * each name's directory resolved on the host. That name's virtual path, its last component kept, is $0 when it leads
 * to the script, v. Otherwise $0 is v.
 *
 * A script that a link in the tree names thus gets the link's name, the last component the kernel would give it.
 * /usr/bin/psql, for one, names postgresql-common's pg_wrapper, which dispatches on its $0. */
static void outside_spelling(struct scratch *S, const char *v, const unsigned long *auxv, char *out)
{
    scpy(out, v, PATH_MAX);
    const char *fn = 0;
    for (long i = 0; auxv[i * 2] != AT_NULL; i++)
        if (auxv[i * 2] == AT_EXECFN) fn = (const char *)auxv[i * 2 + 1];
    if (!fn || !fn[0]) return;
    char *p = arena_alloc(PATH_MAX), *dir = arena_alloc(PATH_MAX), *at = arena_alloc(PATH_MAX);
    char *text = arena_alloc(PATH_MAX);
    if (fn[0] == '/') {
        if (xstrlen(fn) >= PATH_MAX) return;
        scpy(p, fn, PATH_MAX);
    } else {
        if (sys_getcwd(dir, PATH_MAX) < 0 || !join_path(p, dir, fn)) return;
    }
    for (int hop = 0; hop < MAXSYMLINKS; hop++) {
        long slash = (long)xstrlen(p) - 1;
        while (slash > 0 && p[slash] != '/') slash--;
        const char *base = p + slash + 1;
        if (!base[0] || xstrcmp(base, ".") == 0 || xstrcmp(base, "..") == 0) return;
        if (slash == 0) scpy(dir, "/", PATH_MAX);
        else {
            xmemcpy(dir, p, (size_t)slash);
            dir[slash] = 0;
        }
        long fd = sys_open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
        if (fd < 0) return;
        long n = fd_real_path((int)fd, text);
        sys_close((int)fd);
        if (n < 0 || !join_path(at, text, base)) return;
        if (starts_dir(at, C.root) && xstrcmp(at, C.root) != 0) {
            from_real(at);
            if (canon(S, at, AT_FDCWD, WALK_FOLLOW, S->v) >= 0 && xstrcmp(S->v, v) == 0) scpy(out, at, PATH_MAX);
            return;
        }
        struct kstat st;
        if (sys_lstat(at, &st) < 0 || (st.st_mode & S_IFMT) != S_IFLNK) return;
        long len = sys_readlink(at, text, PATH_MAX - 1);
        if (len <= 0) return;
        text[len] = 0;
        if (text[0] == '/') scpy(p, text, PATH_MAX);
        else {
            /* the link's directory, resolved above, is at without its last component */
            at[xstrlen(at) - xstrlen(base) - 1] = 0;
            if (!join_path(p, at[0] ? at : "/", text)) return;
        }
    }
}

/* 7.3, 7.4.5: loads the program at virtual path v, a string that lasts. A script goes through its interpreter, by the
 * kernel's convention. The file's real path is resolved where the loader keeps it, and S->tmp holds its wrapper's
 * original. */
static __attribute__((noreturn)) void run(struct scratch *S, const char *v, const char *given, long argc, char **argv,
                                          char **envp, unsigned long *auxv, int depth)
{
    char *real = loader_real(), *payload = S->tmp;
    /* as binfmt_script: five may nest (7.4.5) */
    if (depth > BINPRM_MAX_DEPTH) die_status(126, "interpreter chain too deep", v, ELOOP);
    to_real_exec(v, real);
    if (is_wrapper_real(real, payload) && payload_of(real, payload)) scpy(real, payload, PATH_MAX);
    long fd = sys_open(real, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) die("cannot open program", v, fd);
    /* the head the loader reads its headers from, of which a #! line is the first BINPRM_BUF_SIZE bytes */
    const char *head;
    long n = loader_head(S, (int)fd, &head);
    if (n >= 4 && elf_magic((const unsigned char *)head)) {
        if (!C.exe_fixed) C.exe = v;
        loader_run(S, v, (int)fd, argc, argv, envp, auxv);
    }
    sys_close((int)fd);
    if (n > BINPRM_BUF_SIZE) n = BINPRM_BUF_SIZE;
    char *line = arena_alloc(BINPRM_BUF_SIZE + 1);
    xmemcpy(line, head, (size_t)n);
    /* a script: the kernel's argv convention, with buffers that outlive this level of the interpreter chain */
    long cap = argc + 4;
    char **nargv = pointers(cap);
    char *script = arena_alloc(PATH_MAX);
    /* The script's path as it was spelt, as the kernel passes it (7.4.5). A wrapped script run from outside the
     * exclave gets a virtual path instead. The spelling names the file in the host's world, where "$0.bin" and
     * $(dirname "$0")/sibling are not (13 item 39). */
    if (depth == 0 && C.boundary && !C.loader_mode) outside_spelling(S, v, auxv, script);
    else scpy(script, given, PATH_MAX);
    long k = shebang_argv(line, n, script, argv, argc, nargv, cap);
    if (k < 0) die_status(126, k == -E2BIG ? "argument list too long" : "not an executable", v, k);
    char *iv = arena_alloc(PATH_MAX);
    long r = canon(S, nargv[0], AT_FDCWD, WALK_FOLLOW, iv);
    if (r < 0) die_status(127, "cannot resolve interpreter", nargv[0], r == -ENOENT ? 0 : r);
    /* the interpreter is checked as an exec of it would be: one under a data directory is never run (6.2) */
    must_exec(iv, real);
    run(S, iv, nargv[0], k, nargv, envp, auxv, depth + 1);
}

__attribute__((used, noreturn)) static void start_c(unsigned long *sp) /* called by _start */
{
    page_init();
    reloc_self();
    /* 7.4.2: the probe comes before any syscall an inherited filter could trap. have is the inherited filter's
     * version, nonzero when a handler or a program exec'd this launcher from inside an exclave. A filter cannot be
     * removed. One of another version traps calls this launcher does not answer, or lets through calls it would
     * trap. The launcher refuses it by name, before anything else, since the two exclaves want one launcher
     * (13 item 45). */
    int have = filter_probe();
    if (have && have != FILTER_VERSION) {
        static const char older[] =
            "launcher: this process runs under the filter of an older exclave launcher, and launchers of different "
            "filter versions do not nest: relink that exclave with the newer exclave command (exclave relink)\n";
        static const char newer[] =
            "launcher: this process runs under the filter of a newer exclave launcher, and launchers of different "
            "filter versions do not nest: relink this exclave with the newer exclave command (exclave relink)\n";
        if (have < FILTER_VERSION) raw_fatal(older, sizeof older - 1);
        raw_fatal(newer, sizeof newer - 1);
    }
    /* 7.4.2: a program's own filter, made by a launcher's handler, may be inherited. Its prologue answers the probe
     * from the judge slot with MARK_PRESENT, which outranks the launcher filter's answer. Every trapped call is then
     * judged. */
    if (have && __sc6_judge(NR_uname, (long)MAGIC, 0, 0, 0, 0, 0) == -MARK_PRESENT) program_filters = 1;
    long argc = (long)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    char **e = envp;
    while (*e) e++;
    unsigned long *auxv = (unsigned long *)(e + 1);
    /* where the kernel laid the strings, which its record of the image keeps (7.3) */
    C.arg_start = (unsigned long)argv[0];
    C.arg_end = (unsigned long)envp[0];
    /* the loader maps at the kernel's page size (7.3); a power of two, or 4 KB */
    C.pagesz = 4096;
    for (long i = 0; auxv[i * 2] != AT_NULL; i++)
        if (auxv[i * 2] == AT_PAGESZ && auxv[i * 2 + 1] >= 4096 && !(auxv[i * 2 + 1] & (auxv[i * 2 + 1] - 1)))
            C.pagesz = auxv[i * 2 + 1];

    unsigned long m = SIGSYS_BIT;                    /* 7.5.1: SIGSYS must never be blocked */
    sys_rt_sigprocmask(SIG_UNBLOCK, &m, 0, KSIGSET_SIZE);
    if (sys_prlimit(RLIMIT_NOFILE, 0, C.rlim) == 0) borrow();
    /* The start's buffers are one chunk's, each in the role common.h gives it, and are held until the jump. The pages
     * the start touches are then the ones the program's first trapped call would touch (16.4). */
    char *lock = start_map(scratch_chunk_bytes());
    if (lock) scratch_spare(lock + C.pagesz);
    struct scratch *S = scratch_get((pid_t)sys_getpid(), (pid_t)sys_gettid(), 0);
    if (!S) die("out of memory", 0, ENOMEM);
    C.exe = "";
    char *exe = S->v;                                          /* until the program is named */
    long n = sys_readlink("/proc/self/exe", exe, PATH_MAX - 1);
    if (n < 0) die("cannot read /proc/self/exe", 0, n);
    exe[n] = 0;
    /* 7.6: read only from inside, where a handler sets it, as the launcher's other variables are. A debugger's shell
     * has the arguments -c and a command beginning "exec ": gdb's startup-with-shell runs
     * SHELL -c "exec PROGRAM ARGS". A process of that shape leaves the second exec to its next exec, which its handler
     * marks, since the debugger counts the shell's exec among its start's. */
    const char *traced = have ? find_env(envp, VAR_TRACED) : 0;
    if (traced && xstrcmp(traced, TRACED_AGAIN) == 0) {
        if (argc >= 3 && xstrcmp(argv[1], "-c") == 0 && xstarts(argv[2], "exec ")) C.traced_pid = sys_getpid();
        else retrace(exe, argv, envp);
    }
    long manifest = find_exclave(S, exe);
    log_open(envp);
    /* 8.1.7: the run's world, as the launcher that exec'd this one tells it, only from inside. One told the whole reads
     * no manifest, whose CPU level the run's start has checked. */
    const char *world = have ? find_env(envp, VAR_WORLD) : 0;
    int told = world_told(&C.w, world, world ? xstrlen(world) : 0);
    if (told < 0) die(VAR_WORLD " is not one a launcher writes", world, 0);
    if (told == WORLD_WHOLE) {
        if (manifest >= 0) sys_close((int)manifest);
    } else read_manifest(S, manifest, auxv);

    const char *target, *fn, *cm;
    C.descfd = -1;
    /* A wrapper: the kernel ran the launcher under the program's name. Decided first, so that EXCLAVE_EXEC in anyone's
     * environment is inert for the whole tree. */
    if (starts_dir(exe, C.root)) {
        from_real(exe);
        C.program = keep_path(exe);
        /* The identity the kernel would have given the program (7.6). From inside, it is the name a handler exec'd
         * this wrapper by, as the kernel spells it, which that handler carries in EXCLAVE_EXECFN and EXCLAVE_COMM.
         * Only a launcher sets them. From the host, it is the kernel's own AT_EXECFN, a real path, and its last
         * component. */
        fn = have ? find_env(envp, VAR_EXECFN) : 0;
        cm = have ? find_env(envp, VAR_COMM) : 0;
        if (fn) C.execfn = keep_path(fn);
        else {
            for (long i = 0; auxv[i * 2] != AT_NULL; i++)
                if (auxv[i * 2] == AT_EXECFN) fn = (const char *)auxv[i * 2 + 1];
            if (fn) {
                scpy(S->tmp, fn, PATH_MAX);
                from_real(S->tmp);
            }
            C.execfn = keep_path(fn ? S->tmp : C.program);
        }
        scpy(C.comm, cm ? cm : base_name(C.execfn), sizeof C.comm);
    } else if ((target = find_env(envp, VAR_EXEC))) {
        /* the internal protocol of 7.4.5: re-exec'd by a handler, or by entry_exec */
        if (target[0] != '/') die(VAR_EXEC " must be an absolute path", target, 0);
        C.loader_mode = 1;
        C.program = keep_path(target);
        /* the name the program was exec'd by, and its comm, as the kernel spells them (7.6) */
        fn = find_env(envp, VAR_EXECFN);
        cm = find_env(envp, VAR_COMM);
        C.execfn = keep_path(fn ? fn : target);
        scpy(C.comm, cm ? cm : base_name(C.execfn), sizeof C.comm);
        /* A descriptor with no path (13 item 25). The kernel's identity for the program is the link's text. The dup
         * is closed once the segments are mapped. */
        if (xstarts(target, "/proc/self/fd/")) {
            long len = sys_readlink(target, S->tmp, PATH_MAX - 1);
            if (len > 0) {
                S->tmp[len] = 0;
                C.exe = keep_path(S->tmp);
                C.exe_fixed = 1;
            }
            long fd = 0;
            for (const char *q = target + 14; *q >= '0' && *q <= '9'; q++) fd = fd * 10 + (*q - '0');
            C.descfd = (int)fd;
        }
    } else {
        /* the launcher run by hand: .exclave/launcher PROGRAM ARGS... */
        entry_exec(argc, argv, envp, have != 0);
    }

    C.boundary = have == 0;
    char **env2 = env_prepare(envp, C.boundary);
    vis_init(S, told);
    cache_init(S->pid, lock);
    if (C.loader_mode) loader_mode_check(S, argv, env2);
    C.text_lo = (unsigned long)__ehdr_start;
    C.text_hi = (unsigned long)_etext;
    handler_install();
    /* 7.4.2: at the border alone; inside, the filter is the inherited one, of this version */
    if (!have) filter_install();
    log_msg(C.boundary ? "border" : "inside", C.program);
    run(S, C.program, C.execfn, argc, argv, env2, auxv, 0);
}
