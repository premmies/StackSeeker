#include <stdio.h>
#ifndef BUFFER_SIZE
#define BUFFER_SIZE 16
#endif
_Static_assert(BUFFER_SIZE >= 2, "Buffer must hold text and a terminator");

__attribute__((noinline))
int count_vowels(void)
{
    char buffer[BUFFER_SIZE];
    unsigned int count = 0;
    if (!fgets(buffer, sizeof buffer, stdin))
        return 0;
    for (unsigned int i = 0; buffer[i]; ++i) {
        char c = buffer[i];
        if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u')
            ++count;
    }
    return (int)count;
}

int main(void)
{
    printf("Vowels: %d\n", count_vowels());
    return 0;
}
