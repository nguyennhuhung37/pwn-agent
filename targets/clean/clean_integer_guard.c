#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_long(const char *prompt, long *out)
{
    char line[64];
    char *end = NULL;
    long value;

    puts(prompt);

    if (fgets(line, sizeof(line), stdin) == NULL) {
        return 0;
    }

    line[strcspn(line, "\n")] = '\0';
    errno = 0;
    value = strtol(line, &end, 10);

    if (errno != 0 || end == line || *end != '\0') {
        return 0;
    }

    *out = value;
    return 1;
}

int main(void)
{
    long a;
    long b;
    long result;

    if (!read_long("First signed integer:", &a) ||
        !read_long("Second signed integer:", &b)) {
        puts("Invalid integer.");
        return 1;
    }

    if ((b > 0 && a > LONG_MAX - b) || (b < 0 && a < LONG_MIN - b)) {
        puts("Overflow rejected.");
        return 1;
    }

    result = a + b;
    printf("Safe sum: %ld\n", result);

    return 0;
}
