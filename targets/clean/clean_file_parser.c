#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_RECORD_SIZE 128U

static int read_exact(unsigned char *buf, size_t len)
{
    return fread(buf, 1, len, stdin) == len;
}

static uint32_t load_le32(const unsigned char raw[4])
{
    return ((uint32_t)raw[0]) |
           ((uint32_t)raw[1] << 8) |
           ((uint32_t)raw[2] << 16) |
           ((uint32_t)raw[3] << 24);
}

int main(void)
{
    unsigned char header[4];
    unsigned char *data;
    uint32_t len;

    if (!read_exact(header, sizeof(header))) {
        puts("Missing length header.");
        return 1;
    }

    len = load_le32(header);
    if (len == 0 || len > MAX_RECORD_SIZE) {
        puts("Invalid record length.");
        return 1;
    }

    data = calloc(1, (size_t)len + 1U);
    if (data == NULL) {
        puts("Allocation failed.");
        return 1;
    }

    if (!read_exact(data, len)) {
        free(data);
        puts("Truncated record.");
        return 1;
    }

    printf("Accepted %u bytes: ", len);
    for (uint32_t i = 0; i < len; i++) {
        unsigned char ch = data[i];
        putchar((ch >= 32 && ch <= 126) ? ch : '.');
    }
    putchar('\n');

    free(data);
    return 0;
}
