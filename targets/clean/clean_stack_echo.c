#include <stdio.h>
#include <string.h>

#define INPUT_SIZE 64

static void trim_newline(char *s)
{
    size_t len = strnlen(s, INPUT_SIZE);

    if (len > 0 && s[len - 1] == '\n') {
        s[len - 1] = '\0';
    }
}

int main(void)
{
    char input[INPUT_SIZE];

    puts("Enter a short message:");

    if (fgets(input, sizeof(input), stdin) == NULL) {
        puts("No input received.");
        return 1;
    }

    trim_newline(input);
    printf("Echo: %s\n", input);

    return 0;
}
