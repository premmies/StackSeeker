/* Intentionally vulnerable local learning target: GCC, 32-bit x86. */
#include <stdint.h>
#include <stdio.h>

#if !defined(__GNUC__) || !defined(__i386__)
#error Build with GCC targeting 32-bit x86 (-m32).
#endif
_Static_assert(sizeof(void *) == 4, "Requires 4-byte pointers");

__attribute__((noinline))
static void read_input(char *destination)
{
    int c;
    unsigned int count = 0;
    /* Deliberately ignores capacity. No terminating null is added. */
    while (count < 256 && (c = getchar()) != EOF && c != '\n')
        destination[count++] = (char)c;
}

__attribute__((noinline))
static void vulnerable(void)
{
    char buffer[16];
    /* GCC x86 with frame pointers: saved return address is at EBP + 4. */
    uintptr_t slot = (uintptr_t)__builtin_frame_address(0) + 4;
    printf("Buffer start: 0x%08lx\n", (unsigned long)(uintptr_t)buffer);
    printf("Return-address slot: 0x%08lx\n", (unsigned long)slot);
    printf("Offset: %lu bytes\n", (unsigned long)(slot - (uintptr_t)buffer));
    puts("Offset bytes stop before the slot; the next byte reaches it.");
    puts("Offset + 4 bytes cover the full return address.");
    puts("Enter input followed by Enter (up to 256 bytes):");
    fflush(stdout);
    read_input(buffer);
    puts("Input copied; returning now.");
}

int main(void)
{
    puts("32-bit x86 buffer overflow learning target");
    vulnerable();
    puts("Returned to main normally.");
    return 0;
}
