/* tramp.c — the trampolines a program's signal handlers are installed behind (DESIGN.md 7.5.7).
 *
 * Every handler a program installs is recorded in a slot, and the slot's stub is installed in its place.
 *
 * A delivery whose interrupted counter lies outside the launcher jumps straight to the program's handler, the kernel's
 * frame untouched.
 *
 * A delivery that lands while the launcher works on a call that does not wait is put back in the thread's queue,
 * blocked until the trap returns, so the program's handler runs after the call, as natively.
 *
 * Any other delivery that lands during a trapped call gets a frame of the trampoline's own, of the kernel's layout,
 * describing the trap site with the call as it stands. The handler is called from the page's handler-call slot, so that
 * its return address is the restorer's own instructions and unwinders walk into the program's frames. Its return comes
 * back through the filter's refusal of that rt_sigreturn, and what the handler left decides what the program does.
 *
 * The code that runs during a delivery lies in the section exclave_tramp and calls nothing outside it. A signal that
 * lands there counts as outside the launcher, where the reserved register holds the program's value.
 */
#include <stdbool.h>

#include "common.h"

struct tramp_slot exclave_slots[TRAMP_SLOTS];
static unsigned nslots;

/* The stub for the program's handler h with its mask, its installed restorer and how. A slot that holds the same
 * four is reused. Otherwise another is claimed by a compare-and-swap bounded at TRAMP_SLOTS. Its fields are written
 * first and the handler published last, with release order, so that a reader acquiring a handler finds the rest. With
 * no slot left, answers h itself. */
unsigned long tramp_stub_for(unsigned long h, unsigned long mask, unsigned long restorer, unsigned long how)
{
    unsigned n = __atomic_load_n(&nslots, __ATOMIC_ACQUIRE);
    for (unsigned i = 0; i < n; i++)
        if ((unsigned long)__atomic_load_n(&exclave_slots[i].h, __ATOMIC_ACQUIRE) == h &&
            exclave_slots[i].mask == mask && exclave_slots[i].restorer == restorer && exclave_slots[i].how == how)
            return (unsigned long)exclave_stubs + i * TRAMP_STUB;
    do
        if (n >= TRAMP_SLOTS) return h;
    while (!__atomic_compare_exchange_n(&nslots, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    exclave_slots[n].mask = mask;
    exclave_slots[n].restorer = restorer;
    exclave_slots[n].how = how;
    __atomic_store_n(&exclave_slots[n].h, (void *)h, __ATOMIC_RELEASE);
    return (unsigned long)exclave_stubs + n * TRAMP_STUB;
}

long tramp_slot_of(unsigned long h)
{
    unsigned long d = h - (unsigned long)exclave_stubs;
    if (d >= TRAMP_SLOTS * TRAMP_STUB || d % TRAMP_STUB) return -1;
    long i = (long)(d / TRAMP_STUB);
    return __atomic_load_n(&exclave_slots[i].h, __ATOMIC_ACQUIRE) ? i : -1;
}

/* the block above the presented frame. Its offsets are the assembly's below and the handler-call slot's. */
struct tramp_block {
    unsigned long magic;     /* 0: TRAMP_MAGIC */
    void *reentry;           /* 8: where the handler-call slot jumps back to */
    char *kframe;            /* 16: the kernel's frame for this delivery, at its restorer's address (x86-64) */
    char *resume;            /* 24: the ucontext the program resumes from */
    unsigned long saved;     /* 32: the reserved register as the delivery found it */
    void *handler;           /* 40 */
    unsigned long entry_x30; /* 48: aarch64, the restorer the kernel set */
    unsigned long fr[2];     /* 56: aarch64, a frame record of the trap site's x29 and x30 */
    unsigned long kind;      /* 72 */
    unsigned long f2pc;      /* 80: the counter the delivery interrupted */
    unsigned long reg_len;   /* 88: aarch64, the bytes of records copied out */
    unsigned long slot;      /* 96 */
    unsigned long sig;       /* 104 */
};
_Static_assert(sizeof(struct tramp_block) == TRAMP_BLOCK, "the block's size is the assembly's");
/* each field the assembly below names by its offset, and the record's, which the re-issue slot and the entry stubs
 * name */
#define AT(f, n) _Static_assert(__builtin_offsetof(struct tramp_block, f) == (n), "the assembly's offset of " #f)
AT(magic, 0);
AT(reentry, 8);
AT(kframe, 16);
AT(saved, 32);
AT(handler, 40);
AT(entry_x30, 48);
AT(fr, 56);
AT(slot, 96);
AT(sig, 104);
#undef AT
_Static_assert(__builtin_offsetof(struct trap, uc) == 8, "the record's frame, as the entry stubs name it");
_Static_assert(__builtin_offsetof(struct trap, answer) == 16, "the record's answer, as the re-issue slot names it");
_Static_assert(__builtin_offsetof(struct trap, redirected) == 24, "the record's flag, as the re-issue slot names it");
/* without a suffix: the assembly below takes the same token, as the assembler's symbol */
#define TRAMP_MAGIC 0x7472616d706f6c31
__asm__(".set exclave_tramp_magic, " ASM_STR(TRAMP_MAGIC));
_Static_assert(sizeof(struct tramp_slot) == 32, "a slot's size, the assembly's index shift of 5");
_Static_assert(__builtin_offsetof(struct tramp_slot, restorer) == 16, "the restorer, as the stubs' compare reads it");
_Static_assert(TRAMP_PRESENTED % 16 == 0 && TRAMP_BLOCK % 16 == 0, "the presented frame keeps the stack's alignment");

/* gcc keeps the name the assembly calls, never a clone's. clang, which only checks this file, has no noclone. */
#ifdef __clang__
#define TRAMP __attribute__((section("exclave_tramp"), used, noinline))
#else
#define TRAMP __attribute__((section("exclave_tramp"), used, noinline, noclone))
#endif
#define INL static inline __attribute__((always_inline))

/* The frame's parts, by architecture (7.5.2): the ucontext from the frame's base, the siginfo, and the general
 * registers the trampoline presents, each run of them contiguous in the frame. On x86-64 those are r8 to r15, rdi,
 * rsi, rbp, rbx, rdx, rax, rcx, rsp, rip and eflags. On aarch64 they are x0 to x30, sp, pc and pstate. */
#if defined(__x86_64__)
#define UC_OF(base) ((base) + 8)
#define INFO_OF(uc) ((uc) + 304)
#define NREGS 18
#define INSN 2
#define UC_HEAD 304 /* the whole kernel ucontext */
#else
#define UC_OF(base) ((base) + 128)
#define INFO_OF(uc) ((uc) - 128)
#define NREGS 34
#define INSN 4
#define UC_HEAD 184 /* uc_flags to fault_address */
#define RESERVED 464
#define ESR_MAGIC 0x45535201U
#endif
#define UC_STACK 16
#define KIND_STUB 1  /* a second signal onto a handler not yet entered */
#define KIND_ENTRY 2 /* the entry stub, before the record exists */
#define KIND_DONE 3  /* the trap's frame being returned through, the record gone */
#define KIND_TRAP 4  /* anywhere else in the launcher: the record names the trap */
#define AS_IS 0
#define NOT_MADE 1
#define MADE 2

INL unsigned long *regs(char *uc) { return (unsigned long *)(uc + UC_GREGS_OFF); }
INL void copy_words(void *dst, const void *src, unsigned long bytes)
{
    unsigned long *d = dst;
    const unsigned long *s = src;
    for (unsigned long i = 0; i < bytes / 8; i++) d[i] = s[i];
}
INL int seccomp_frame(const char *uc) { return *(const int *)(INFO_OF(uc) + SI_CODE_OFF) == SYS_SECCOMP; }
/* An invariant of the launcher's own broken. The message is said, and the process ends through the page, where no
 * handler of the program's can catch it. A handler for SIGILL or SIGTRAP could catch a trap instruction here, since
 * the trampoline's own frames count as outside the launcher, and loop. */
INL __attribute__((noreturn)) void broken(void)
{
    static const char msg[] = "launcher: a signal delivery found the trampoline's state broken\n";
    __sc6(NR_write, 2, (long)msg, sizeof msg - 1, 0, 0, 0);
    for (;;) __sc6(NR_exit_group, 127, 0, 0, 0, 0, 0);
}

/* a counter in the launcher but not in the trampoline or its handler-call slot, as the assembly's tests tell it */
extern char __start_exclave_tramp[] __attribute__((visibility("hidden")));
extern char __stop_exclave_tramp[] __attribute__((visibility("hidden")));
extern char __ehdr_start[] __attribute__((visibility("hidden"))), _etext[] __attribute__((visibility("hidden")));
INL int in_launcher(unsigned long pc)
{
    if (pc >= (unsigned long)__start_exclave_tramp && pc < (unsigned long)__stop_exclave_tramp) return 0;
    if (pc >= (unsigned long)__ehdr_start && pc < (unsigned long)_etext) return 1;
    return pc - SC_PAGE < 4096 && pc - SC_HCALL >= 32;
}
INL int at_stub(unsigned long pc)
{
    unsigned long d = pc - (unsigned long)exclave_stubs;
    return d < TRAMP_SLOTS * TRAMP_STUB && d % TRAMP_STUB == 0;
}
/* the counter lies in the entry stub, or on the way out, where the record is not to be read */
INL int in_entry(unsigned long pc)
{ return pc >= (unsigned long)exclave_sigsys_entry && pc < (unsigned long)exclave_sigsys_set; }
INL int on_way_out(unsigned long pc, const unsigned long *g)
{
    /* The page's return about to return into the restorer: the way out of a trap that a handler landing in the entry
     * stub ended, with the reserved register still the program's. A call of the launcher's own returns into its
     * text. */
#if defined(__x86_64__)
    int ended = pc == SC_PAGE + INSN && *(const unsigned long *)g[REG_SP] == SC_RESTORER;
#else
    int ended = pc == SC_PAGE + INSN && g[30] == SC_RESTORER;
#endif
    return pc == (unsigned long)exclave_sigsys_ret || ended || pc - SC_RESTORER < 16;
}

/* Whether a signal may wait for the trap's end. One that a fault raises may not, since the instruction would only fault
 * again, and nor may one whose action the kernel has reset, since a second delivery would find the default. */
#define FAULTS                                                                                                         \
    (1UL << (SIGILL - 1) | 1UL << (SIGTRAP - 1) | 1UL << (SIGBUS - 1) | 1UL << (SIGFPE - 1) | 1UL << (SIGSEGV - 1) |   \
     SIGSYS_BIT)
INL int may_wait(unsigned long sig, unsigned long slot)
{ return !(1UL << (sig - 1) & FAULTS) && !(exclave_slots[slot].how & SLOT_ONCE); }

/* the frame of the trap being returned through, where a delivery lands on the way out */
INL char *frame_out(unsigned long pc, const unsigned long *g)
{
#if defined(__x86_64__)
    return (char *)g[REG_SP] + (pc - SC_RESTORER < 16 ? 0 : 8);
#else
    (void)pc;
    return (char *)g[REG_SP] + 128;
#endif
}
/* What a delivery interrupts of the launcher's work. A delivery onto stubs not yet entered is judged by where the
 * first of them landed.
 * - rec: the trap's record, or 0 on the way out and where no trap is interrupted.
 * - uc: the trap's frame, or 0 where there is none, or nothing of the launcher's is blocked yet.
 * - waits: the signal may wait, and so may each of those stubs'. A handler that does not wait would otherwise run with
 *   this one blocked.
 * - keep: the signals those stubs' actions block.
 * - made: the re-issue is made and the slot has yet to write its answer in the record, which is answer. */
struct under {
    struct trap *rec;
    char *uc;
    int waits, made;
    unsigned long keep;
    long answer;
};
INL struct under trap_under(const struct tramp_block *b)
{
    const unsigned long *g = regs(UC_OF(b->kframe));
    unsigned long pc = b->f2pc;
    struct under u = {0, 0, may_wait(b->sig, b->slot), 0, 0, 0};
    while (at_stub(pc)) {
        unsigned long slot = (pc - (unsigned long)exclave_stubs) / TRAMP_STUB;
        if (!may_wait(g[REG_ARG0], slot)) u.waits = 0;
        u.keep |= exclave_slots[slot].mask | 1UL << (g[REG_ARG0] - 1);
        g = regs(UC_OF((char *)g[REG_SP]));
        pc = g[REG_PC];
    }
    if (!in_launcher(pc) || in_entry(pc)) return u;
    if (on_way_out(pc, g)) {
        u.uc = frame_out(pc, g);
        return u;
    }
    u.rec = (struct trap *)b->saved;
    if (!u.rec || u.rec->magic != TRAP_MAGIC) broken();
    u.uc = u.rec->uc;
    u.made = pc - SC_REISSUE >= REISSUE_AFTER && pc - SC_REISSUE < REISSUE_SKIP;
    u.answer = (long)g[REG_RESULT];
    return u;
}
INL unsigned long *mask_of(char *uc) { return (unsigned long *)(uc + UC_SIGMASK_OFF); }
/* names the record to a delivery that lands in a syscall of the trampoline's own */
INL void set_record(struct trap *rec)
{
#if defined(__x86_64__)
    __asm__ volatile("mov %0, %%r15" ::"r"(rec) : "memory");
#else
    __asm__ volatile("mov x27, %0" ::"r"(rec) : "memory");
#endif
}

/* Puts this delivery back in the thread's queue, blocked until the trap returns (7.5.7). 1 where it did: the launcher
 * goes on, and the return through the trap's frame, whose mask is the program's, delivers the signal again.
 * - All are blocked first. A handler landing before the record holds this signal would run with it blocked, and by a
 *   longjmp leave it so. The return through the delivery's frame sets the mask again.
 * - A handler without SA_SIGINFO sees no siginfo, so its signal is sent plainly.
 * - The queue may be full, and then the handler runs now. */
TRAMP static int put_back(struct tramp_block *b, struct trap *rec)
{
    char *f2 = UC_OF(b->kframe);
    unsigned long bit = 1UL << (b->sig - 1), all = ~SIGSYS_BIT, was;
    __sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&all, (long)&was, KSIGSET_SIZE, 0, 0);
    /* another real-time signal of the number is queued: this one, put back, would come after it */
    unsigned long queued = 0;
    if (b->sig >= SIGRTMIN) __sc6(NR_rt_sigpending, (long)&queued, KSIGSET_SIZE, 0, 0, 0, 0);
    long pid = __sc6(NR_getpid, 0, 0, 0, 0, 0, 0), tid = __sc6(NR_gettid, 0, 0, 0, 0, 0, 0);
    int info = (exclave_slots[b->slot].how & SLOT_INFO) != 0;
    if (queued & bit || __sc6(info ? NR_rt_tgsigqueueinfo : NR_tgkill, pid, tid, (long)b->sig,
                              info ? (long)INFO_OF(f2) : 0, 0, 0) < 0) {
        __sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&was, 0, KSIGSET_SIZE, 0, 0);
        return 0;
    }
    rec->held |= bit;
    *mask_of(f2) |= bit;
    return 1;
}

/* Lets the signals put back so far be delivered, ahead of a handler that runs now. It would otherwise run with them
 * blocked, and leave them so by a longjmp. They came first, so their handlers run with the program's mask, and this
 * handler's own is set after them. Until then the thread blocks this signal's number, whose action the kernel may have
 * reset, and what an unentered stub's action does. A handler let in is not shown those (others_of).
 * The record says meanwhile that none waits, so what else lands runs at once. On the way out the trap's record is gone,
 * and the handlers find one that says the call is over. */
TRAMP static void let_waiting_in(struct tramp_block *b, const struct under *u)
{
    char *top = UC_OF(b->kframe);
    unsigned long all = ~SIGSYS_BIT, now, program = *mask_of(u->uc), bit = 1UL << (b->sig - 1);
    /* What the record says was put back, this delivery's frame aside: one may have been since, as put_back failed for
     * this one. On the way out it is whatever the trap's frame does not block. */
    unsigned long own = (u->rec ? u->rec->held : *mask_of(top)) & ~program & ~u->keep & all;
    if (!own) return;
    __sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&all, (long)&now, KSIGSET_SIZE, 0, 0);
    struct trap over = {.magic = TRAP_MAGIC, .uc = u->uc, .answer = ANSWER_NONE, .redirected = 1, .held = 0};
    struct trap *rec = u->rec ? u->rec : &over;
    unsigned long held = rec->held, mask = (*mask_of(top) & ~own) | (now & bit);
    /* a call just made is made for the handlers let in too, where the slot has not written its answer yet */
    if (u->made) rec->answer = u->answer;
    __atomic_store_n(&rec->held, 0UL, __ATOMIC_SEQ_CST);
    set_record(rec);
    __sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&mask, 0, KSIGSET_SIZE, 0, 0);
    /* The frames the launcher's work resumes through, those of the stubs not yet entered among them, block the signals
     * no more, and have the program's mask as the handlers left it. Then this handler's mask is set, as the kernel had
     * it. A handler that lands as it is set may change the program's again. */
    do {
        unsigned long gone = own | (program & ~u->keep), pc = b->f2pc;
        char *f = top;
        program = *mask_of(u->uc);
        *mask_of(f) = (*mask_of(f) & ~gone) | program;
        while (at_stub(pc)) {
            f = UC_OF((char *)regs(f)[REG_SP]);
            *mask_of(f) = (*mask_of(f) & ~gone) | program;
            pc = regs(f)[REG_PC];
        }
        mask = *mask_of(top) | (now & (exclave_slots[b->slot].mask | bit));
        __sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&mask, 0, KSIGSET_SIZE, 0, 0);
    } while (__atomic_load_n(mask_of(u->uc), __ATOMIC_SEQ_CST) != program);
    __atomic_store_n(&rec->held, held & ~own, __ATOMIC_SEQ_CST);
}

/* Where the delivery landed, what the program resumes from, and how its call stands (7.5.7): the redirect flag, then
 * the re-issue slot's counter, then the record's answer. Called twice per delivery on the same inputs. */
TRAMP static int resolve(struct tramp_block *b, long *answer)
{
    char *f2 = UC_OF(b->kframe);
    unsigned long *g2 = regs(f2), pc = b->f2pc;
    if (at_stub(pc)) {
        b->kind = KIND_STUB;
        b->resume = f2;
        return AS_IS;
    }
    if (in_entry(pc)) {
        b->kind = KIND_ENTRY;
        b->resume = (char *)g2[REG_ARG2];
        return seccomp_frame(b->resume) ? NOT_MADE : AS_IS;
    }
    if (on_way_out(pc, g2)) {
        b->kind = KIND_DONE;
        b->resume = frame_out(pc, g2);
        return AS_IS;
    }
    struct trap *rec = (struct trap *)b->saved;
    /* an invariant of the launcher's own: in its text, the register names a live record */
    if (!rec || rec->magic != TRAP_MAGIC) broken();
    b->kind = KIND_TRAP;
    b->resume = rec->uc;
    if (!seccomp_frame(b->resume) || rec->redirected) return AS_IS;
    unsigned long r = pc - SC_REISSUE;
    if (r < REISSUE_AFTER) return NOT_MADE;
    if (r < REISSUE_SKIP) {
        *answer = (long)g2[REG_RESULT];
        return MADE;
    }
    if (rec->answer != ANSWER_NONE) {
        *answer = rec->answer;
        return MADE;
    }
    return NOT_MADE;
}

/* the general registers presented: the resume frame's, with the counter and the result register as the call stands */
TRAMP static void presented(struct tramp_block *b, int state, long answer, unsigned long *out)
{
    copy_words(out, regs(b->resume), NREGS * 8UL);
    /* a stub landing: the counter is the handler about to run, as natively */
    if (b->kind == KIND_STUB)
        out[REG_PC] = (unsigned long)exclave_slots[(b->f2pc - (unsigned long)exclave_stubs) / TRAMP_STUB].h;
    if (state == NOT_MADE) out[REG_PC] -= INSN;
    if (state == MADE) out[REG_RESULT] = (unsigned long)answer;
}

#if defined(__aarch64__)
/* The records after a frame's registers, read with one checked bound: the 4096 bytes of __reserved less a
 * terminator's 16. Each record is at least 16 bytes and 16-aligned. Answers the bytes of the records before the
 * terminator, or before the first that breaks the bound. *esr gets the offset of an esr_context, or -1. */
TRAMP static unsigned long records(const char *res, long *esr)
{
    unsigned long off = 0;
    *esr = -1;
    while (off + 16 <= 4096 - 16) {
        unsigned magic = *(const unsigned *)(res + off), size = *(const unsigned *)(res + off + 4);
        if (magic == 0 || size < 16 || size % 16 || size > 4096 - 16 - off) break;
        if (magic == ESR_MAGIC) *esr = (long)off;
        off += size;
    }
    return off;
}
#endif

/* The launcher's call for a program that a handler redirected: a re-issue not made, or rewound to be made again, ends
 * with EINTR, and the entry stub's write of the answer is passed over. */
INL void end_call(const struct tramp_block *b, unsigned long *g2)
{
    if (b->f2pc - SC_REISSUE < REISSUE_AFTER) {
        g2[REG_PC] = SC_REISSUE + REISSUE_AFTER;
        g2[REG_RESULT] = (unsigned long)-EINTR;
    }
    if (b->f2pc >= (unsigned long)exclave_sigsys_tail && b->f2pc < (unsigned long)exclave_sigsys_done)
        g2[REG_PC] = (unsigned long)exclave_sigsys_done;
}

/* What the delivery's frame blocks beyond the program's mask, for handlers the kernel has begun to run and that are not
 * entered. *ahead says that this handler was let in ahead of them (let_waiting_in): it is shown the program's mask, and
 * what it leaves is the program's. Any other runs on top of them, as natively. It is shown what they block, and the
 * program does not keep that. */
INL unsigned long others_of(const struct tramp_block *b, int *ahead)
{
    *ahead = b->kind == KIND_TRAP && !((const struct trap *)b->saved)->held;
    return *mask_of(UC_OF(b->kframe)) & ~*mask_of(b->resume);
}

/* 1 where the signal was put back and no handler is to run */
TRAMP static long exclave_tramp_present(struct tramp_block *b)
{
    char *f2 = UC_OF(b->kframe), *P = (char *)b - TRAMP_PRESENTED, *puc = UC_OF(P);
    unsigned long *g2 = regs(f2);
    b->f2pc = g2[REG_PC];
    b->saved = g2[REG_RECORD];
    b->handler = exclave_slots[b->slot].h;
    const struct under u = trap_under(b);
    if (u.rec && u.rec->held && u.waits && put_back(b, u.rec)) return 1;
    if (u.uc) let_waiting_in(b, &u);
    long answer = 0;
    int state = resolve(b, &answer);
    /* this delivery's own: its siginfo, its frame's fields and its mask, in which none put back is blocked now */
    copy_words(INFO_OF(puc), INFO_OF(f2), 128);
    copy_words(puc, f2, UC_HEAD);
    int ahead;
    unsigned long others = others_of(b, &ahead);
    if (ahead) *mask_of(puc) &= ~others;
    unsigned long *pr = regs(puc);
    presented(b, state, answer, pr);
    copy_words(puc + UC_STACK, b->resume + UC_STACK, 24);
#if defined(__x86_64__)
    /* the floating-point state, by the pointer to the resume frame's save area */
    *(unsigned long *)(puc + UC_FPREGS_OFF) = *(unsigned long *)(b->resume + UC_FPREGS_OFF);
#else
    /* the floating-point records, the resume frame's, with this delivery's esr_context */
    long esr1, esr2;
    unsigned long n = records(b->resume + RESERVED, &esr1);
    records(f2 + RESERVED, &esr2);
    copy_words(puc + RESERVED, b->resume + RESERVED, n);
    *(unsigned long *)(puc + RESERVED + n) = 0; /* the terminator */
    *(unsigned long *)(puc + RESERVED + n + 8) = 0;
    if (esr1 >= 0 && esr2 >= 0)
        *(unsigned long *)(puc + RESERVED + esr1 + 8) = *(unsigned long *)(f2 + RESERVED + esr2 + 8);
    b->reg_len = n;
    b->fr[0] = regs(b->resume)[29];
    b->fr[1] = regs(b->resume)[30];
#endif
    return 0;
}

TRAMP static void exclave_tramp_after(struct tramp_block *b)
{
    char *f2 = UC_OF(b->kframe), *P = (char *)b - TRAMP_PRESENTED, *puc = UC_OF(P);
    unsigned long *g2 = regs(f2), *pr = regs(puc), e[NREGS];
    /* a handler that returned with a stack pointer not its own finds no block here */
    if (b->magic != TRAMP_MAGIC) broken();
    long answer = 0;
    int state = resolve(b, &answer);
    presented(b, state, answer, e);
    int changed = 0;
    for (int i = 0; i < NREGS; i++) changed |= pr[i] != e[i];
    struct trap *rec = b->kind == KIND_TRAP ? (struct trap *)b->saved : 0;
    /* The mask the handler left, SIGSYS never blocked (7.5.1). The rest of the launcher's work runs with it, and the
     * program has it after the trap. */
    int ahead;
    unsigned long mask = *mask_of(puc) & ~SIGSYS_BIT, others = others_of(b, &ahead);
    *mask_of(f2) = ahead ? mask | others : mask;
    *mask_of(b->resume) = ahead ? mask : mask & ~others;
    copy_words(b->resume + UC_STACK, puc + UC_STACK, 24);
#if defined(__aarch64__)
    /* exactly the bytes copied out, never a length from headers the handler may have edited */
    copy_words(b->resume + RESERVED, puc + RESERVED, b->reg_len);
#endif
    if (changed) copy_words(regs(b->resume), pr, NREGS * 8UL);
    if (rec && changed) rec->redirected = 1;
    /* by this handler, or by one let in before it */
    if (rec && rec->redirected) end_call(b, g2);
    if (!changed) return;
    /* a stub landing whose handler left the counter as presented: the stub runs next, its own handler presented */
    if (b->kind == KIND_STUB && pr[REG_PC] == e[REG_PC]) g2[REG_PC] = b->f2pc;
    if (b->kind == KIND_ENTRY) {
        /* no record yet: the trap ends at once, through a return in the page to the launcher's restorer */
#if defined(__x86_64__)
        g2[REG_PC] = SC_PAGE + INSN;
        g2[REG_SP] = (unsigned long)b->resume - 8;
#else
        g2[REG_PC] = SC_PAGE + INSN;
        g2[REG_SP] = (unsigned long)b->resume - 128;
        g2[30] = SC_RESTORER;
#endif
    }
}

/* The stubs, then the trampoline. Outside the launcher it jumps to the program's handler with the kernel's registers.
 * Elsewhere it builds the presented frame and calls the handler from the page (7.5.7). Offsets: the block at
 * TRAMP_PRESENTED above the presented frame, its fields as struct tramp_block. */
#if defined(__x86_64__)
__asm__(".section exclave_tramp,\"ax\",@progbits\n"
        ".globl exclave_stubs\n"
        ".hidden exclave_stubs, __start_exclave_tramp, __stop_exclave_tramp, __ehdr_start, _etext\n"
        ".balign 16\n"
        "exclave_stubs:\n"
        ".set exclave_stub_i, 0\n"
        ".rept 256\n"
        "  .balign 16\n"
        "  mov $exclave_stub_i, %r11d\n"
        "  jmp exclave_tramp_entry\n"
        "  .set exclave_stub_i, exclave_stub_i + 1\n"
        ".endr\n"
        "exclave_tramp_entry:\n"
        /* a call, not a delivery: the return address is not the restorer installed with the stub, so the program's
         * handler is called with the arguments and the return address as given */
        "  mov %r11, %rax\n"
        "  shl $5, %rax\n"
        "  lea exclave_slots(%rip), %rcx\n"
        "  add %rcx, %rax\n"
        "  mov 16(%rax), %rcx\n"
        "  cmp (%rsp), %rcx\n"
        "  je 0f\n"
        "  jmp *(%rax)\n"
        "0:\n"
        /* A delivery: the frame comes from the stack pointer, as the kernel lays rt_sigframe out, its restorer's
         * address then the ucontext. It does not come from rdx, which a handler ending in a sibling call to this stub
         * leaves as it likes. */
        "  lea 8(%rsp), %rdx\n"
        "  mov 168(%rdx), %rax\n" /* the interrupted rip */
        "  lea exclave_stubs(%rip), %rcx\n"
        "  sub %rcx, %rax\n"
        "  cmp $4096, %rax\n"
        "  jae 1f\n"
        "  test $15, %al\n"
        "  jz 2f\n" /* a stub's first instruction */
        "  jmp 3f\n"
        "1:\n"
        "  mov 168(%rdx), %rax\n"
        "  lea __start_exclave_tramp(%rip), %rcx\n"
        "  cmp %rcx, %rax\n"
        "  jb 4f\n"
        "  lea __stop_exclave_tramp(%rip), %rcx\n"
        "  cmp %rcx, %rax\n"
        "  jb 3f\n" /* in the trampoline: as outside */
        "4:\n"
        "  lea __ehdr_start(%rip), %rcx\n"
        "  cmp %rcx, %rax\n"
        "  jb 5f\n"
        "  lea _etext(%rip), %rcx\n"
        "  cmp %rcx, %rax\n"
        "  jb 2f\n" /* in the launcher */
        "5:\n"
        "  sub $0x7fe00000, %rax\n"
        "  cmp $4096, %rax\n"
        "  jae 3f\n" /* not in the page: outside */
        "  sub $48, %rax\n"
        "  cmp $32, %rax\n"
        "  jb 3f\n" /* the handler-call slot: as outside */
        "2:\n"
        "  jmp exclave_tramp_slow\n"
        "3:\n"
        "  shl $5, %r11\n"
        "  lea exclave_slots(%rip), %rax\n"
        "  mov (%rax,%r11), %rax\n"
        "  mov %rax, -8(%rsp)\n" /* below the stack pointer, where a nested frame starts 128 bytes lower */
        "  mov 64(%rdx), %r11\n"
        "  mov 152(%rdx), %rcx\n"
        "  xor %eax, %eax\n"
        "  jmp *-8(%rsp)\n"
        "exclave_tramp_slow:\n"
        "  mov %rsp, %rax\n"
        "  sub $1152, %rsp\n"     /* TRAMP_BLOCK + TRAMP_PRESENTED */
        "  mov %rax, 1056(%rsp)\n" /* kframe */
        "  mov %r11, 1136(%rsp)\n" /* slot */
        "  mov %rdi, 1144(%rsp)\n" /* sig */
        "  movabs $exclave_tramp_magic, %rax\n"
        "  mov %rax, 1040(%rsp)\n"
        "  lea exclave_tramp_reentry(%rip), %rax\n"
        "  mov %rax, 1048(%rsp)\n"
        "  lea 1040(%rsp), %rdi\n"
        "  sub $8, %rsp\n"
        "  call exclave_tramp_present\n"
        "  add $8, %rsp\n"
        "  test %eax, %eax\n"
        "  jnz 6f\n" /* put back: the launcher goes on */
        "  lea 8(%rsp), %rdx\n"     /* the presented ucontext */
        "  mov 1080(%rsp), %r11\n" /* handler */
        "  mov 128(%rdx), %rbx\n"
        "  mov 120(%rdx), %rbp\n"
        "  mov 72(%rdx), %r12\n"
        "  mov 80(%rdx), %r13\n"
        "  mov 88(%rdx), %r14\n"
        "  mov 96(%rdx), %r15\n"
        "  mov 1144(%rsp), %edi\n"
        "  lea 304(%rdx), %rsi\n"
        "  mov %rdx, %rsp\n"
        "  xor %eax, %eax\n"
        "  jmp *exclave_hcall(%rip)\n"
        "exclave_tramp_reentry:\n" /* from the handler-call slot, the stack pointer at the presented ucontext */
        "  sub $8, %rsp\n"
        "  mov 1072(%rsp), %r15\n" /* the reserved register as the delivery found it */
        "  lea 1040(%rsp), %rdi\n"
        "  sub $8, %rsp\n"
        "  call exclave_tramp_after\n"
        "  add $8, %rsp\n"
        "6:\n"
        "  mov 1056(%rsp), %rsp\n"
        "  ret\n" /* through the kernel's frame, into the program's restorer */
        ".balign 8\n"
        "exclave_hcall: .quad 0x7fe00030\n"
        ".text\n");
_Static_assert(TRAMP_PRESENTED == 1040 && TRAMP_BLOCK == 112, "the assembly's offsets");
_Static_assert(TRAMP_SLOTS == 256 && TRAMP_STUB == 16, "the assembly's stubs, their count and a stub's bytes");
_Static_assert((TRAMP_SLOTS * TRAMP_STUB) == 4096, "the assembly's test of a counter among the stubs");
_Static_assert(SC_HCALL == 0x7fe00030, "the assembly's handler-call slot");
#elif defined(__aarch64__)
__asm__(".section exclave_tramp,\"ax\",%progbits\n"
        ".globl exclave_stubs\n"
        ".hidden exclave_stubs, __start_exclave_tramp, __stop_exclave_tramp, __ehdr_start, _etext\n"
        ".balign 16\n"
        "exclave_stubs:\n"
        ".set exclave_stub_i, 0\n"
        ".rept 256\n"
        "  movz w16, #exclave_stub_i\n"
        "  b exclave_tramp_entry\n"
        "  .set exclave_stub_i, exclave_stub_i + 1\n"
        ".endr\n"
        "exclave_tramp_entry:\n"
        /* a call, not a delivery: x30 is not the restorer installed with the stub, so the program's handler is called
         * with the arguments and the return address as given */
        "  adrp x17, exclave_slots\n"
        "  add x17, x17, :lo12:exclave_slots\n"
        "  add x17, x17, x16, lsl #5\n"
        "  ldr x17, [x17, #16]\n"
        "  cmp x17, x30\n"
        "  b.eq 0f\n"
        "  adrp x17, exclave_slots\n"
        "  add x17, x17, :lo12:exclave_slots\n"
        "  add x17, x17, x16, lsl #5\n"
        "  ldr x16, [x17]\n"
        "  br x16\n"
        "0:\n"
        "  sub sp, sp, #16\n"
        "  str x15, [sp]\n"
        "  ldr x17, [sp, #584]\n" /* the interrupted pc: 16 + 128 + 440 */
        "  adrp x15, exclave_stubs\n"
        "  add x15, x15, :lo12:exclave_stubs\n"
        "  sub x15, x17, x15\n"
        "  cmp x15, #2048\n"
        "  b.hs 1f\n"
        "  tst x15, #7\n"
        "  b.eq 2f\n"
        "  b 3f\n"
        "1:\n"
        "  adrp x15, __start_exclave_tramp\n"
        "  add x15, x15, :lo12:__start_exclave_tramp\n"
        "  cmp x17, x15\n"
        "  b.lo 4f\n"
        "  adrp x15, __stop_exclave_tramp\n"
        "  add x15, x15, :lo12:__stop_exclave_tramp\n"
        "  cmp x17, x15\n"
        "  b.lo 3f\n"
        "4:\n"
        "  adrp x15, __ehdr_start\n"
        "  add x15, x15, :lo12:__ehdr_start\n"
        "  cmp x17, x15\n"
        "  b.lo 5f\n"
        "  adrp x15, _etext\n"
        "  add x15, x15, :lo12:_etext\n"
        "  cmp x17, x15\n"
        "  b.lo 2f\n"
        "5:\n"
        "  movz x15, #0x7fe0, lsl #16\n"
        "  sub x17, x17, x15\n"
        "  cmp x17, #4096\n"
        "  b.hs 3f\n"
        "  sub x17, x17, #48\n"
        "  cmp x17, #32\n"
        "  b.lo 3f\n"
        "2:\n"
        "  ldr x15, [sp]\n"
        "  add sp, sp, #16\n"
        "  b exclave_tramp_slow\n"
        "3:\n"
        "  adrp x15, exclave_slots\n"
        "  add x15, x15, :lo12:exclave_slots\n"
        "  add x15, x15, x16, lsl #5\n"
        "  ldr x16, [x15]\n"
        "  ldr x15, [sp]\n"
        "  add sp, sp, #16\n"
        "  ldr x17, [sp, #448]\n" /* x17 as interrupted: 128 + 184 + 17 * 8 */
        "  br x16\n"
        "exclave_tramp_slow:\n"
        "  mov x17, sp\n"
        "  mov x15, #4800\n" /* TRAMP_BLOCK + TRAMP_PRESENTED */
        "  sub sp, sp, x15\n"
        "  mov x15, #4688\n"
        "  add x15, sp, x15\n"
        "  str x17, [x15, #16]\n"
        "  str x16, [x15, #96]\n"
        "  str x0, [x15, #104]\n"
        "  str x30, [x15, #48]\n"
        "  movz x9, #(exclave_tramp_magic & 0xffff)\n"
        "  movk x9, #((exclave_tramp_magic >> 16) & 0xffff), lsl #16\n"
        "  movk x9, #((exclave_tramp_magic >> 32) & 0xffff), lsl #32\n"
        "  movk x9, #((exclave_tramp_magic >> 48) & 0xffff), lsl #48\n"
        "  str x9, [x15]\n"
        "  adr x9, exclave_tramp_reentry\n"
        "  str x9, [x15, #8]\n"
        "  mov x0, x15\n"
        "  bl exclave_tramp_present\n"
        "  mov x15, #4688\n"
        "  add x15, sp, x15\n"
        "  cbnz x0, 6f\n" /* put back: the launcher goes on */
        "  add x2, sp, #128\n" /* the presented ucontext */
        "  ldr x18, [x2, #328]\n"
        "  ldp x19, x20, [x2, #336]\n"
        "  ldp x21, x22, [x2, #352]\n"
        "  ldp x23, x24, [x2, #368]\n"
        "  ldp x25, x26, [x2, #384]\n"
        "  ldp x27, x28, [x2, #400]\n"
        "  add x29, x15, #56\n"
        "  ldr x16, [x15, #40]\n"
        "  ldr x0, [x15, #104]\n"
        "  mov x1, sp\n"
        "  movz x9, #0x7fe0, lsl #16\n"
        "  add x9, x9, #48\n"
        "  br x9\n"
        "exclave_tramp_reentry:\n" /* from the handler-call slot, the stack pointer at the presented frame */
        "  mov x15, #4688\n"
        "  add x0, sp, x15\n"
        "  ldr x27, [x0, #32]\n"
        "  bl exclave_tramp_after\n"
        "  mov x15, #4688\n"
        "  add x15, sp, x15\n"
        "6:\n"
        "  ldr x30, [x15, #48]\n"
        "  ldr x17, [x15, #16]\n"
        "  mov sp, x17\n"
        "  ret\n" /* through the kernel's frame, into the program's restorer */
        ".text\n");
_Static_assert(TRAMP_PRESENTED == 4688 && TRAMP_BLOCK == 112, "the assembly's offsets");
_Static_assert(TRAMP_SLOTS == 256 && TRAMP_STUB == 8, "the assembly's stubs, their count and a stub's bytes");
_Static_assert((TRAMP_SLOTS * TRAMP_STUB) == 2048, "the assembly's test of a counter among the stubs");
_Static_assert(SC_HCALL == 0x7fe00030, "the assembly's handler-call slot");
#endif
