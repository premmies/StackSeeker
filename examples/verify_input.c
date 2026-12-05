#include <stdio.h>
#include <string.h>
#ifndef BUFFER_SIZE
#define BUFFER_SIZE 16
#endif

__attribute__((noinline))
void inspect_input(void)
{
    char buffer[BUFFER_SIZE];
    memset(buffer, 0xCC, sizeof buffer);
    buffer[0] = '\0';
    __asm__ volatile (".global input_before\ninput_before:" : : : "memory");
    fgets(buffer, sizeof buffer, stdin);
    __asm__ volatile (".global input_after\ninput_after:" : : : "memory");
    puts(buffer);
}

int main(void)
{
    inspect_input();
    return 0;
}
