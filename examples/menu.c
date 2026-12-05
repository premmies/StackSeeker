#include <stdio.h>
#ifndef BUFFER_SIZE
#define BUFFER_SIZE 16
#endif

__attribute__((noinline))
void process_message(void)
{
    char buffer[BUFFER_SIZE];
    if (fgets(buffer, sizeof buffer, stdin))
        printf("Message: %s", buffer);
}

int main(void)
{
    int choice;
    puts("Enter 1 to process a message:");
    if (scanf("%d", &choice) != 1)
        return 0;
    /* Consume the menu line, including its newline, before reading a message. */
    int c;
    while ((c = getchar()) != '\n' && c != EOF) {}
    if (choice == 1)
        process_message();
    return 0;
}
