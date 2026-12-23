/* common.h — shared definitions for the launcher.
 *
 * The launcher is freestanding: no libc, raw syscalls only (sys.h). Every
 * module includes this header. Section numbers in comments refer to
 * docs/DESIGN.md.
 */
#pragma once
#include "sys.h"

#ifndef FILTER_VERSION
/* 7.4.2: the filter's version, which moves whenever the trap set changes or the syscall page does. A launcher runs
 * under an inherited filter of this version alone and refuses another's by name. build/launcher-old is these
 * sources under another number, for the regression of that refusal. */
#define FILTER_VERSION 12
#endif
/* the EXCLAVE_LOG format's version, the number in every launcher line (6.2): one digit, as log_msg writes it */
#define LOG_VERSION "2"
#define PATH_MAX 4096
#define BINPRM_BUF_SIZE 256 /* the bytes of a file the kernel reads for its #! line (fs/binfmt_script.c) */
/* the interpreters an exec follows before ELOOP (fs/exec.c), which test/stackcheck.py reads */
#define BINPRM_MAX_DEPTH 5
/* the directory beside a wrapper that holds its original (6.1), by its name and as a path's last component */
#define REAL_NAME ".real"
#define REAL_DIR "/" REAL_NAME
#define NAME_MAX 255
/* the launcher's tables (8.1.1): the manifest's records, the tree's top-level entries and the identity files (8.1.5).
 * exclave wrap refuses an exclave beyond them, with the same numbers. */
#define MAX_OWN_RECORDS 256
#define MAX_HOST_RECORDS 32
#define MAX_DATA_RECORDS 32
#define MAX_TOP_LEVEL 256
#define N_IDENTITY 11
/* the identity directories (8.1.5, 8.4): the two trust directories and SSSD's state */
#define N_IDENTITY_DIRS 3
/* a manifest record's most fields, and the most bytes a field holds, a string's decoded (6.2) */
#define MANIFEST_FIELDS 8
#define MANIFEST_KEY_MAX 31 /* a key's characters, more than any key of the grammar has */
#define MANIFEST_FIELD_MAX (PATH_MAX - 1)

/* ---------- the exclave's run-time state (7.2), filled at startup ---------- */
/* The world of a run (world.c, 8.1.7): all that the visibility rule is built from. */
/* a host record, or an identity file or directory the host has, by its one name in both worlds */
struct hostmap {
    const char *v;
    int is_file;
    /* an identity directory (8.1.5, 8.4): the directories on the way to it are directories, as an identity file's are,
     * and the links at and below it are followed on the host */
    int is_identity_dir;
    const char *link; /* the directory it leads to, for one whose host name is a link, or 0 */
};
/* an exclave path inside an identity directory the host has, and its real path in the tree (8.4) */
struct mapping {
    const char *v, *real;
};
struct world {
    const char *cwd; /* the run's working directory, given to the host as a subtree (8.1.4), or 0 */
    long cwd_len;
    /* 8.1 states the limits, and exclave wrap enforces them */
    int nown, nhost, nabsent, nmap;
    int ndata; /* data directories: never executed, never a loader (6.2) */
    /* The tables, each filled from its start. First the manifest's host records, then the identity files (8.4) and the
     * identity directories, each with the directory a host link at its name resolves to. */
    struct hostmap host[MAX_HOST_RECORDS + N_IDENTITY + 2 * N_IDENTITY_DIRS];
    const char *absent[N_IDENTITY]; /* the identity files the host lacks */
    const char *data[MAX_DATA_RECORDS];
    /* the manifest's own records, then the tree's top-level entries but its placeholders */
    const char *own[MAX_OWN_RECORDS + MAX_TOP_LEVEL];
    struct mapping map[N_IDENTITY + MAX_OWN_RECORDS];
};

struct exclave {
    /* the paths are strings of the arena, each as long as it is, so that a start touches one page for them and not one
     * for each (16.4) */
    const char *dir; /* directory holding .exclave/ */
    const char *root; /* dir/tree */
    long rootlen;
    const char *launcher; /* dir/.exclave/launcher */
    unsigned long launcher_dev, launcher_ino;
    unsigned long launcher_changed[2]; /* its change time, seconds and nanoseconds (world.c) */
    long launcher_size;
    const char *program; /* virtual path of the program this process runs */
    const char *exe; /* what /proc/self/exe answers: the program, or a wrapped script's interpreter */
    /* the path the program was exec'd by, as the kernel spells it: AT_EXECFN, a script's $0 (7.6). The program may
     * write it, as it may the kernel's. */
    char *execfn;
    /* the name the kernel would set as comm: the exec'd path's last component, or empty for the name of the file
     * finally run, after an exec through a bare descriptor (7.6) */
    char comm[NAME_MAX + 1];
    int loader_mode; /* 1: re-exec'd with EXCLAVE_EXEC; program is not a wrapper */
    /* loader mode for a descriptor with no path (13 item 25): the dup to close once the segments are mapped, else -1 */
    int descfd;
    /* exe holds the descriptor's link text, the kernel's identity for such a program, and run() leaves it */
    int exe_fixed;
    int boundary; /* 1: no filter of ours inherited: this process is at the border (7.2) */
    /* a process newly traced whose launcher left the second exec to its next one, a debugger's shell (7.6): its pid */
    long traced_pid;
    char cpu[32]; /* the manifest's CPU level (7.7), read where a run starts */
    char *worldvar; /* EXCLAVE_WORLD with the run's world, for the launchers this one execs (7.4.5, world.c) */
    /* RLIMIT_NOFILE as the program had it, raised for the launcher's own opens (7.4.5) */
    unsigned long rlim[2];
    int borrowed;
    /* the kernel's argument strings, where the exec laid them: the first one's start and the environment's, each 0
     * where there is none (7.3) */
    unsigned long arg_start, arg_end;
    /* diagnostics */
    int logfd;
    unsigned long text_lo, text_hi; /* the launcher's own text range, for the nesting rule (7.5.3) */
    unsigned long root_dev, root_ino; /* the tree's root directory, so that any spelling of it is recognised */
    /* the kernel's page size, AT_PAGESZ: 4 KB, or 16 KB or 64 KB on some aarch64 kernels (7.3) */
    unsigned long pagesz;
    /* x86-64: PKRU's offset in a signal frame's XSAVE area, or 0 where the kernel gives no protection keys (7.5.6) */
    unsigned pkru_off;
    unsigned init_pkru; /* x86-64: the PKRU a process starts with */
    /* the size of a directory entry on the tree's filesystem, where a directory's size counts them, or 0 (8.3) */
    long dirent_size;
    int dirent_known;
    /* The world comes last, its tables at its end. The fields above and the entries an exclave has then fit one page,
     * the one the state begins (log.c), and a start touches no other for them (16.4). */
    struct world w;
};
extern struct exclave C;

/* ---------- the launcher's protocol with itself (7.4.5) ----------
 * Five variables:
 * - EXCLAVE_EXEC names a loader-path target;
 * - EXCLAVE_EXECFN and EXCLAVE_COMM, the identity the kernel would give the program;
 * - EXCLAVE_TRACED, a process newly traced (retrace);
 * - EXCLAVE_WORLD, the world of the run (8.1.7).
 *
 * A handler or the positional entry sets them, and the launcher they exec reads them. They are removed from the
 * environment a program is given, though the kernel's copy in /proc/<pid>/environ keeps them (13 item 46). Each name's
 * size is its length with the = that follows it. */
#define VAR_EXEC "EXCLAVE_EXEC"
#define VAR_EXECFN "EXCLAVE_EXECFN"
#define VAR_COMM "EXCLAVE_COMM"
#define VAR_TRACED "EXCLAVE_TRACED"
/* its values: a process to trace again, which its handler marks, and the second exec of that, which a debugger meets.
 * src/gdb.py reads the second and cannot include this file. */
#define TRACED_AGAIN "1"
#define TRACED_SECOND "2"
#define VAR_WORLD "EXCLAVE_WORLD"
#define WORLD_MAX 8192 /* the most bytes of it, its name with them. A longer world is told as its cwd alone. */
#define VAR_HEAD 16 /* the bytes of a string that tell whether it is one of them: the longest name, its = and one */
enum { IS_EXEC = 1, IS_EXECFN, IS_COMM, IS_TRACED, IS_WORLD };
/* which of them the n bytes at s begin, by the names above, or 0 for a variable of the program's own */
int internal_var(const char *s, long n);
/* the most variables an exec adds to a program's environment (exec_env): EXCLAVE_EXECFN, EXCLAVE_COMM, EXCLAVE_WORLD
 * again, EXCLAVE_EXEC and EXCLAVE_TRACED */
#define EXEC_ENV_EXTRA 5

/* ---------- string helpers (str.c) ---------- */
/* whether the four bytes at h begin an ELF file, as the kernel tests them (fs/binfmt_elf.c) */
static inline int elf_magic(const unsigned char *h)
{ return h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F'; }
/* the bytes of whole pages that hold n bytes, and those of a vector of n pointers mapped on its own */
#define PAGE_ROUND(n) (((size_t)(n) + 0xfff) & ~(size_t)0xfff)
#define VEC_BYTES(n) PAGE_ROUND((size_t)(n) * sizeof(char *))
char *scpy(char *d, const char *s, size_t n);
char *scat(char *d, const char *s, size_t n);
const char *base_name(const char *p);
void ltoa_(long v, char *b); /* decimal, buffer >= 24 */
void ultoa_(unsigned long u, char *b);
/* the TracerPid field of a /proc/<pid>/status head of n bytes, 0 for none (7.6) */
long status_tracer(const char *buf, long n);
int starts_dir(const char *s, const char *pfx); /* s == pfx or s starts with pfx + "/", and "/" matches all */
/* a bump allocator for the manifest's strings, the tables and the environment, never freed */
void *arena_alloc(size_t n);
char *arena_str(const char *s, size_t n);
/* The paths of struct exclave: its directory, its tree, its launcher, the program as it arrived and as the entry
 * resolved it, the exe answer, the name it was exec'd by, and the working directory given to the host. The 64 bytes
 * more are for rounding. */
#define EXCLAVE_PATHS 8
/* the arena's whole capacity, which str.c's comment counts */
#define ARENA_SIZE                                                                                                     \
    ((2 + MAX_OWN_RECORDS + MAX_HOST_RECORDS + MAX_DATA_RECORDS + MANIFEST_FIELDS) * (MANIFEST_FIELD_MAX + 17) +       \
     MAX_TOP_LEVEL * (NAME_MAX + 18) + 2 * WORLD_MAX +                                                                 \
     (N_IDENTITY_DIRS + N_IDENTITY + MAX_OWN_RECORDS) * (PATH_MAX + 16) + 4 * 64 + 3 * (PATH_MAX + 32) +               \
     6 * (BINPRM_BUF_SIZE + 17 + 2 * (PATH_MAX + 16)) + EXCLAVE_PATHS * (PATH_MAX + 16) + 64)
/* the reserve (str.c): the cache's strings, its full table of CACHE_SLOTS 16-byte slots, the arena's rest */
#define RESERVE_STEP 65536UL
#define CACHE_STRINGS (1024UL * 1024)
#define CACHE_SLOTS 16384
#define RESERVE_STRINGS_AT 0UL
#define RESERVE_TABLE_AT CACHE_STRINGS
#define RESERVE_ARENA_AT (RESERVE_TABLE_AT + CACHE_SLOTS * 16UL)
#define RESERVE_SIZE (RESERVE_ARENA_AT + ((ARENA_SIZE + RESERVE_STEP - 1) & ~(RESERVE_STEP - 1)))
char *reserve_base(long *err); /* the reserve, mapped without access at the first call, or 0 and *err where not */
long reserve_open(char *at, size_t n); /* opened for reading and writing: 0, or the negative errno */
/* the lock page, the first chunk and the reserve as one mapping: answers the lock page, or 0 */
char *start_map(size_t chunk);
_Static_assert(CACHE_STRINGS % RESERVE_STEP == 0, "the strings' size a multiple of the step");
_Static_assert(RESERVE_TABLE_AT % RESERVE_STEP == 0 && RESERVE_TABLE_AT >= RESERVE_STRINGS_AT + CACHE_STRINGS,
               "the table's part after the strings', at a step");
_Static_assert(RESERVE_ARENA_AT % RESERVE_STEP == 0 && RESERVE_ARENA_AT >= RESERVE_TABLE_AT + CACHE_SLOTS * 16UL,
               "the arena's part after the table's, at a step");
_Static_assert(RESERVE_SIZE >= RESERVE_ARENA_AT + ARENA_SIZE, "the arena's part holds the whole arena");
long shebang_argv(char *line, long n, char *script, char **argv, long argc, char **nargv, long cap);

/* ---------- logging (log.c) ---------- */
void log_open(char **envp);
void log_line(const char *what, long result, const char *path);
void log_msg(const char *a, const char *b);
__attribute__((noreturn)) void die(const char *what, const char *detail, long err);
/* the message, then death by sig with its default disposition: what the kernel does to an image it cannot load once
 * past its point of no return (SIGSEGV from bprm_execve, fs/exec.c) */
__attribute__((noreturn)) void die_signal(int sig, const char *what, const char *detail, long err);
/* 126 where a shell says so: found but not executable */
__attribute__((noreturn)) void die_status(int status, const char *what, const char *detail, long err);
/* An invariant of the launcher's own broken, as opposed to an input it refuses. Prints what, then the number that
 * shows it, a syscall's or a count, where die would print an errno's text. The process ends through the page, as for
 * any die. A trap instruction in its place could be caught by a handler of the program's for SIGILL or SIGTRAP, and
 * loop. */
__attribute__((noreturn)) void die_invariant(const char *what, long n);

/* ---------- manifest (manifest.c) ---------- */
int manifest_parse(const char *buf, size_t len, struct exclave *c, char *err, size_t errn);

/* ---------- scratch (scratch.c) ---------- */
/* Each buffer has one role, named here, so that no site reads a buffer another has reused (7.5.4).
 *
 * The start holds one chunk from its first path to the jump (launcher.c) and keeps every buffer of its own there. The
 * pages it touches are then the ones the program's first trapped call would touch, and the image carries none (16.4).
 *
 * The start's walks have the buffers in the roles below. Between its walks, it uses them one step at a time:
 * - v is the launcher's own path until the program is named, then the directories the rule's resolution has found
 *   (tree_real_of);
 * - cur and tmp are the search for the exclave, then the name a message needs, a link's text or a wrapper's original;
 * - rest is the manifest, then the listing of the tree's top level, then the head of each file loaded;
 * - comp is a file's notes;
 * - real is the working directory;
 * - given is the loader's name as the program spells it, across the walk that resolves it;
 * - extra is the program headers. */
/* What a path names (handler.c, 7.4.3): everything a handler needs to know of it. The strings are the scratch's, of
 * PATH_MAX each. */
struct target {
    char *v; /* the virtual path */
    char *real; /* the path the kernel is asked for, a wrapper's original in its place (7.4.4) */
    char *given; /* the path as the program gave it */
    int dfd; /* the descriptor given is relative to, or AT_FDCWD */
    int empty; /* no path: the descriptor's own file (AT_EMPTY_PATH) */
    int ours; /* 1 the exclave's, 0 the host's, -1 for an empty path no one has asked about */
    /* What the exclave's name is (CK_*). CK_NONE is a name that is absent, with the lookup's own error in err. 0 is a
     * host's name, which the call itself looks up. The host's is CK_NONE only where the walk looked it up. */
    int kind;
    long err;
    int slash; /* the path ends in a slash, which kind leaves out for a call on the name's parent (WALK_PARENT) */
    int as_given; /* re-issued as given, relative to dfd: a walk that stayed the host's (7.4.3) */
    int follow_end; /* the walk ended on a link the kernel is to follow (struct scratch) */
};
struct trap;
struct scratch {
    /* canon's working buffers: the walk's remaining path (a directory and a relative path, or a link's text and the
     * rest, each under PATH_MAX), the directory so far, its real path and a link's text. real and v are what canon
     * leaves for the re-issue. rest, cur and tmp are dead once canon returns, so a caller may use them until it calls
     * canon again (exec_env builds its variables there). */
    char rest[2 * PATH_MAX];
    char cur[PATH_MAX], real[PATH_MAX], tmp[PATH_MAX], v[PATH_MAX];
    char comp[PATH_MAX]; /* canon's own: the component in hand, or a descriptor's number for a magic link */
    char given[PATH_MAX]; /* the path as the program gave it (resolve), read by the checks the kernel makes on it */
    char given2[PATH_MAX]; /* the first path of a two-path syscall as given, for its re-issue as given */
    /* the first path of a two-path syscall, the directory a scoped openat2 walk may not leave, or the
     * name an exec'd program is exec'd by as the kernel spells it (7.4.5); canon never writes it */
    char v2[PATH_MAX];
    char real2[PATH_MAX]; /* a second real path: of v2 for the re-issue, of a wrapper's payload, of a descriptor */
    /* a path copied out of canon's output buffer to be canon's next input: a loader's or an interpreter's name, the
     * entry's target */
    char arg[PATH_MAX];
    struct kstat st; /* the stat the kernel's order asks for, in the scratch rather than the frame (7.5.4) */
    unsigned long how[3]; /* the open_how an openat2 is re-issued with */
    char comm[NAME_MAX + 1]; /* the comm the kernel would set for an exec'd program (7.6) */
    char extra[8192]; /* argv and envp vectors, ELF headers, a #! line, an extended open_how, a sockaddr, a listing */
    pid_t pid, tid; /* the owner, looked up once per trap */
    unsigned resolve; /* openat2's resolve flags for the walk (7.4.3); 0 for every other syscall */
    /* set by canon: the walk started at, passed through or ended in the exclave's domain, or rewrote a magic link */
    int touched_exclave;
    /* the walk ended on a link the re-issue must follow: 1 for a magic link to an object with no path, 2 for an
     * identity file's host link or a link at or below an identity directory, followed on the host (8.4) */
    int follow_end;
    int missing; /* the walk's lookup error of a host name at its end (canon), or 0 */
    int hops; /* the links the walk followed */
    int unseen; /* the walk passed a host name without asking whether it is a link, which the kernel then follows */
    const struct trap *trap; /* the trap's record */
    struct target t, old; /* what the call's path names, and the first path of a call with two (handler.c) */
    /* openat2's struct open_how as given, for a walk that never touched the exclave (7.4.3) */
    unsigned long how0[3];
};
struct scratch *scratch_get(pid_t pid, pid_t tid, unsigned long frame);
size_t scratch_chunk_bytes(void); /* the size of a chunk's mapping, before its rounding to pages */
void scratch_spare(void *mem); /* memory the start mapped for the first chunk (start_map) */
void scratch_put(struct scratch *s);
/* returns the depth, 1 for the outermost, and releases frames left by longjmp */
int nest_enter(pid_t pid, pid_t tid, unsigned long frame);
/* A vfork child's PTRACE_TRACEME, deferred to its exec (7.4.5). scratch_keep marks s as holding it, past the handler's
 * return. scratch_deferred answers the tracer the caller's names, or 0 for none, and with take releases it. */
void scratch_keep(struct scratch *s, pid_t tracer);
pid_t scratch_deferred(pid_t pid, pid_t tid, int take);

/* ---------- the world of a run (world.c, 8.1.7) ---------- */
extern const char *const volatile_dirs[]; /* 8.1.3, a 0 at the end */
enum { WORLD_NONE = 0, WORLD_CWD, WORLD_WHOLE }; /* what a launcher was told of it */
int world_told(struct world *w, const char *v, size_t n);
char *world_tell(struct scratch *S);
void world_gather(struct scratch *S);
unsigned world_in_identity_dir(const char *v);

/* ---------- visibility (vis.c) ---------- */
/* The rule built, from the world of the run. told is what this launcher was told of that (world_told). S is the start's
 * chunk, whose buffers the world is gathered in (launcher.c). */
void vis_init(struct scratch *S, int told);
int vis_is_host(const char *v, const char **real); /* 1 if host-owned; *real = host path */
char *to_real(const char *v, char *out, char *tmp); /* v -> real, with wrapper redirect; tmp PATH_MAX */
char *to_real_exec(const char *v, char *out); /* v -> real, no wrapper redirect */
char *vis_exclave_real(const char *v, char *out); /* an exclave path v -> its real path in the tree */
size_t root_elsewhere(char *r); /* the length of the prefix of r that is the tree's root by another name, or 0 */
void by_root(char *r); /* in place: a name that passes the tree's root by another, by its own */
int from_proc(char *r); /* from_real for the text of a link under /proc */
int from_real(char *r); /* in place, no buffer; -ENAMETOOLONG where the virtual name would not fit */
/* the directory the kernel named at startup for an identity directory whose host name is a link, or 0 */
const char *vis_identity_link_reached(const char *v);
int is_exclave_path(const char *v);
/* the walk's questions in one pass: 1 if the host's. *idd as vis.c says. */
int vis_walk_facts(const char *v, int *identity, int *leads, int *idd, const char **real);
/* whether every '/'-boundary prefix of p at least `from` bytes long is plainly the host's, so that the one-step check
 * may stand in */
int vis_plain_host_chain(const char *p, unsigned from);
int is_wrapper_real(const char *real, char *tmp); /* tmp PATH_MAX */
/* the same for a file real whose lstat is st */
int is_wrapper_st(const char *real, const struct kstat *st, char *tmp);
/* payload = the wrapper's original's path, dir/.real/base. Answers 1 if it fits, and makes no wrapper check. */
int payload_of(const char *wrapper, char *payload);
/* 1 if v is an identity file that is a host symlink, with out its text, -EINVAL if not a symlink, 0 otherwise */
int vis_readlink_identity(const char *v, char *out);
int vis_is_identity_file(const char *v); /* 1 if v is exactly a host identity file */
/* 1 if v is exactly an identity directory the host has as a directory, 2 if its host name is a link, else 0 */
int vis_identity_dir_kind(const char *v);
int vis_in_data(const char *v); /* 1 if v lies under a data directory (6.2) */

/* ---------- the canonicalisation cache (cache.c, 7.4.4) ---------- */
void cache_init(pid_t pid, void *page); /* pid is the process's own, page the lock's, mapped already, or 0 */
/* 1 when the caller, pid, shares the memory of its parent, ppid: a vfork child (7.5.4), by the cache's own page */
int vfork_child(pid_t pid, pid_t ppid);
/* What a name is. CK_NONE is a name the kernel answered ENOENT for. CK_FILE is a regular file, CK_WRAPPER one with an
 * original, and CK_SPECIAL a device, a FIFO or a socket. */
enum { CK_NONE = 1, CK_DIR, CK_LINK, CK_FILE, CK_WRAPPER, CK_SPECIAL };
int cache_get(const char *v, char *link_out); /* 0 on a miss. link_out, PATH_MAX, gets a symlink's text */
void cache_put(const char *v, int kind, const char *link);
/* One lstat on a miss, and one more, of the original, for a file with the launcher's inode or size. Answers the kind,
 * with a link's text in tmp, or the negative errno of a lookup that answered anything but ENOENT, which is not
 * remembered. */
int cache_classify(const char *v, const char *real, char *tmp);

/* ---------- canonicalisation (canon.c) ---------- */
/* canon's rule for the last component, after the kernel's lookup flags (fs/namei.c).
 * - WALK_FOLLOW follows a final symlink (LOOKUP_FOLLOW). Without it the walk stops at the link itself, unless a
 *   trailing slash asks for a directory, which the kernel follows (lookup_last).
 * - WALK_PARENT is a call that looks the last name up in its parent (filename_parentat): a create, a delete, a rename,
 *   link's new name, open with O_CREAT. When a trailing slash ends the path, the walk stops before the last
 *   component, whatever it is. The caller judges the slash, as the kernel does after the parent's walk: EISDIR for
 *   O_CREAT before any lookup, EEXIST or ENOENT for a create, ENOTDIR for a delete. Without a trailing slash,
 *   WALK_FOLLOW decides, since O_CREAT follows what the lookup found (open_last_lookups). */
#define WALK_FOLLOW 1
#define WALK_PARENT 2
_Static_assert(WALK_FOLLOW == 1, "a caller passes a truth value for it: follow, or do not");
void walk_forget(struct scratch *S);
int canon(struct scratch *S, const char *path, int dfd, int follow_last, char *out); /* 0 or -errno */
int has_openat2(void);
int kernel_enters_tree(struct scratch *S, const char *path, int dfd, int follow);
int through_magic(struct scratch *S, const char *path, int dfd, char *out);
void target_from_walk(struct scratch *S, int parent);

/* ro.c: what a call that would change an exclave's file answers (8.2) */
enum { RO_KERNEL = 0, RO_PERMISSION = 1 };
enum { LAST_NAME = 0, LAST_DOT, LAST_DOTDOT, LAST_ROOT }; /* a path's last component (last_special) */
int open_changes(long flags);
long ro_open(const struct target *t, long flags);
long ro_create(const struct target *t, int is_dir);
long ro_change(const struct target *t, int bad_times);
long ro_truncate(const struct target *t);
long ro_delete(const struct target *t, int special, int is_rmdir);
long ro_rename(const struct target *old, int old_special, const struct target *new, int new_special, int noreplace);
long ro_link(const struct target *old, const struct target *new);
int fd_virtual(int fd, char *out);
long fd_real_path(int fd, char *out); /* the kernel's own name for the descriptor, its length or -errno */
long cwd_real_path(char *out);
int cwd_virtual(char *out);
int is_self_exe(const char *p, pid_t pid); /* /proc/self/exe in any spelling, for this process */
/* another process's exe link v whose text is the launcher: 1 with text (PATH_MAX) replaced by the program it runs, -1
 * for a process the caller traces (canon.c), and 0 otherwise. */
int other_exe(const struct scratch *S, const char *v, char *text);
/* the TracerPid of the status file at path, 0 for none or one unreadable (7.6) */
long tracer_of(const char *path);

/* ---------- loader (loader.c) ---------- */
/* the buffer the program's real path is resolved into, PATH_MAX, which loader_run loads and gdb's script reads (7.6) */
char *loader_real(void);
/* Reads the first bytes of fd, the file the startup loads, into S->rest for loader_run. Returns their count, with
 * *bytes the bytes, which last until the next walk. */
long loader_head(struct scratch *S, int fd, const char **bytes);
/* fd is the file at loader_real(), open, its head read by loader_head. S is the start's chunk, released before the
 * jump. */
__attribute__((noreturn)) void loader_run(struct scratch *S, const char *vpath, int fd, long argc, char **argv,
                                          char **envp, const unsigned long *auxv);
/* path, relative to dfd, opened with flags and O_CLOEXEC: the descriptor or -errno. When the program is at its
 * descriptor limit, the soft limit is raised to the hard one for the open (7.4.5). */
long open_borrowed(const char *path, int flags);
/* 1 has interp, 0 none, <0 -errno as load_elf_binary answers before its point of no return. buf >= 7680 bytes.
 * is_launcher: whether the file carries a launcher's note. */
int elf_probe(const char *real, char *interp, int *is_launcher, void *buf);
/* the kernel's checks of a program's interpreter once opened (load_elf_binary, before begin_new_exec): 0 or -errno.
 * EIO for a header the file does not hold whole, ELIBBAD for one that is not this machine's ELF. buf >= 208 bytes. */
int elf_interp_probe(const char *real, void *buf);
/* 7.4.5: an exec's checks of a file before it reads it, in the kernel's order:
 * - the name's own error;
 * - EACCES for a directory or a special file;
 * - the kernel's own answer to X_OK for this process, triads and search included.
 *
 * st gets its stat. A handler makes them of an exec inside, and the start of its target, of a loader a header names
 * and of a descriptor's file alike. */
long exec_file_checks(const char *real, struct kstat *st);
/* The same of a virtual path v, whose real path real gets. First comes EACCES for one under a data directory, which is
 * never executed (6.2). */
long exec_checks(const char *v, char *real, struct kstat *st);

/* ---------- filter (filter.c) ---------- */
struct sock_filter {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
/* the program seccomp takes, and the return of a constant action, which the handler looks for in a program's own */
struct sock_fprog {
    unsigned short len;
    const struct sock_filter *filter;
};
#define RET_K 0x06 /* BPF_RET | BPF_K */
/* 7.4.2: the probe's answer, an errno the kernel can carry that holds the filter's version in its low byte */
#define PROBE_BASE 0x800U
#define PROBE_ERRNO(v) (PROBE_BASE | (unsigned)(v))
_Static_assert(FILTER_VERSION <= 0xff, "the probe's errno holds the filter's version in its low byte");
/* 0 where no filter of ours is inherited, otherwise the inherited filter's version (7.4.2) */
int filter_probe(void);
void filter_install(void);
/* A program's own filter, body of n instructions, made into the one the handler installs for it (7.4.2). out, which
 * holds BPF_MAXINSNS, gets the prologue, the body with each return of an action other than ALLOW sent through the
 * page's exemption, and the epilogue. Returns its length, or -EINVAL where the kernel refuses the body, -ENOSYS where
 * the launcher does. */
long filter_wrap(const struct sock_filter *body, long n, struct sock_filter *out);
extern const int path_syscalls[];
extern const int n_path_syscalls;

/* ---------- handler (handler.c) ---------- */
void handler_install(void);
/* 1 once a program's filter may exist in this process: set before an install, and by the start under one (7.4.2) */
extern volatile int program_filters;
/* The trap's record (7.5.7), made by the handler's entry stub on its stack before anything else. Its address is in a
 * register reserved for it throughout the launcher's code (r15, x27). It is what a trampoline reads of a trap it
 * interrupts. The offsets are the re-issue slot's and the entry stub's (launcher.c, handler.c). */
struct trap {
    unsigned long magic; /* TRAP_MAGIC */
    void *uc; /* the trap's frame */
    long answer; /* the call's answer, ANSWER_NONE until there is one */
    long redirected; /* a program's handler redirected the program */
};
/* spelt once and without a suffix: the entry stub's assembly takes the same token through ASM_STR (handler.c) */
#define TRAP_MAGIC 0x7472617065786331
#define ASM_STR_(x) #x
#define ASM_STR(x) ASM_STR_(x)
/* the name of the note by which a launcher recognises another in a file (7.4.5), and its size with the terminator */
#define NOTE_NAME "exclave"
#define NOTE_NAME_SIZE 8
_Static_assert(sizeof NOTE_NAME == NOTE_NAME_SIZE, "the note's size is its name's with the terminator");
#define ANSWER_NONE (-0x7fffffffffffffffL - 1)
void exclave_on_sigsys(int sig, void *info, void *uc, struct trap *rec);
/* the entry stub and its labels (handler.c): before the record exists, its tail's test and write, its last return */
extern char exclave_sigsys_entry[], exclave_sigsys_set[], exclave_sigsys_tail[], exclave_sigsys_done[],
    exclave_sigsys_ret[];

/* ---------- trampolines (tramp.c, 7.5.7) ---------- */
#define TRAMP_SLOTS 256UL
#if defined(__x86_64__)
#define TRAMP_STUB 16UL /* a stub's bytes */
#define TRAMP_PRESENTED 1040 /* the presented frame: the pretcode slot, then room for glibc's ucontext_t whole */
#else
#define TRAMP_STUB 8UL
#define TRAMP_PRESENTED 4688 /* the kernel's rt_sigframe: siginfo, then the ucontext with 4096 bytes of records */
#endif
#define TRAMP_BLOCK 112 /* the trampoline's own block above the presented frame */
struct tramp_slot {
    void *h; /* the program's handler; 0 until published */
    unsigned long mask; /* its sa_mask as the kernel stores it, without SIGKILL and SIGSTOP */
    unsigned long restorer; /* the restorer installed with the stub, by which a delivery is told from a call */
    unsigned long forced; /* the launcher set SA_RESTORER and the restorer, the program having given none */
};
extern struct tramp_slot exclave_slots[TRAMP_SLOTS];
extern char exclave_stubs[];
/* the stub for the program's handler h, its mask and the restorer installed with it: an address to install, or h itself
 * when no slot is left */
unsigned long tramp_stub_for(unsigned long h, unsigned long mask, unsigned long restorer, unsigned long forced);
/* the slot a handler address names, or -1 when it is no stub's */
long tramp_slot_of(unsigned long h);
/* The signals the program has had a handler for, never cleared (do_sigaction). A handler may jump away from the
 * launcher's work, so the few places that open a descriptor block these with signals_off and hand its answer to
 * signals_on (7.5.7). A signal that has none now stays open: a Ctrl-C ends a program stuck on a dead mount. */
extern unsigned long exclave_handled;
unsigned long signals_off(void);
int one_thread(void); /* 1 where the caller is its process's only thread */
void signals_on(unsigned long was);

/* ---------- the unit tests' hooks (-DHOST_TEST): what a source adds for test/ and the fuzz target ---------- */
#ifdef HOST_TEST
const void *filter_for_test(int *n); /* filter.c: the program as built */
const int *filter_list_for_test(int which, int *n); /* and one of its lists of syscalls */
void cache_test_hold(void); /* cache.c: the lock as a thread mid-insert holds it */
void cache_test_release(void);
void arena_reset(void); /* str.c: the arena emptied, for a parser run again */
extern int reserve_test_fail; /* str.c: the reserve's mapping made to fail */
void scratch_test_between(void *chunk); /* scratch.c calls it between a sweep's judgement and its release */
#endif

/* ---------- CPU level (isa.c) ---------- */
/* 1 yes, 0 no, -1 an unknown string. auxv gives AT_HWCAP on aarch64. */
int isa_supported(const char *isa, const unsigned long *auxv);
#if !defined(__aarch64__)
/* the x86-64 decision, testable on the host */
int isa_x86_level_ok(int level, unsigned c1, unsigned b7, unsigned cx, unsigned long xcr0);
#endif
