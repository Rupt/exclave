/* sanitize.c — linked into every unit test and fuzz harness (scripts/gate's unit step, scripts/extra's fuzz step). A
 * sanitiser's finding exits 99 rather than its default 1, which a caller reads as an answer. */
#include <stdio.h>
#include <unistd.h>

const char *__asan_default_options(void);
const char *__ubsan_default_options(void);
/* LeakSanitizer attaches to its own threads, which Yama's ptrace_scope 2 and 3 refuse. It then fails the program. */
int __lsan_is_turned_off(void);
int __lsan_is_turned_off(void)
{
    FILE *f = fopen("/proc/sys/kernel/yama/ptrace_scope", "re");
    int scope = f ? fgetc(f) : '0';
    if (f) fclose(f);
    return scope >= '2' && geteuid() != 0;
}
const char *__asan_default_options(void) { return "exitcode=99"; }
const char *__ubsan_default_options(void) { return "exitcode=99"; }
