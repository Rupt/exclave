/* execstack.c — a nested function whose address is taken puts a trampoline on the stack. The program's PT_GNU_STACK
 * asks for an executable stack, which the loader must honour. Prints "result 12" when run with no arguments. */
#include <stdio.h>
static int apply(int (*f)(int), int x) { return f(x); }
int main(int argc, char **argv)
{
    (void)argv;
    int k = argc + 6;
#pragma GCC diagnostic push
/* the trampoline a nested function needs is what this test is about */
#pragma GCC diagnostic ignored "-Wtrampolines"
    int add(int x) { return x + k; }
#pragma GCC diagnostic pop
    printf("result %d\n", apply(add, 5));
    return 0;
}
