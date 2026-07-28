#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOT_COUNT 3
#define NOTE_SIZE 48

static char *notes[SLOT_COUNT];

static int read_line(char *buf, size_t size)
{
    size_t len;

    if (size == 0 || fgets(buf, size, stdin) == NULL) {
        return 0;
    }

    len = strnlen(buf, size);
    if (len > 0 && buf[len - 1] == '\n') {
        buf[len - 1] = '\0';
    }

    return 1;
}

static int read_choice(void)
{
    char line[16];
    char *end = NULL;
    long value;

    if (!read_line(line, sizeof(line))) {
        return -1;
    }

    value = strtol(line, &end, 10);
    if (end == line || *end != '\0' || value < 0 || value > 3) {
        return -1;
    }

    return (int)value;
}

static void add_note(void)
{
    char buf[NOTE_SIZE];

    for (size_t i = 0; i < SLOT_COUNT; i++) {
        if (notes[i] == NULL) {
            puts("Text:");
            if (!read_line(buf, sizeof(buf))) {
                puts("Input error.");
                return;
            }

            notes[i] = calloc(1, NOTE_SIZE);
            if (notes[i] == NULL) {
                puts("Allocation failed.");
                return;
            }

            memcpy(notes[i], buf, strnlen(buf, sizeof(buf)));
            puts("Saved.");
            return;
        }
    }

    puts("No free slots.");
}

static void list_notes(void)
{
    for (size_t i = 0; i < SLOT_COUNT; i++) {
        if (notes[i] != NULL) {
            printf("%zu: %s\n", i, notes[i]);
        }
    }
}

static void clear_notes(void)
{
    for (size_t i = 0; i < SLOT_COUNT; i++) {
        free(notes[i]);
        notes[i] = NULL;
    }
}

int main(void)
{
    int choice;

    for (;;) {
        puts("1. add");
        puts("2. list");
        puts("0. exit");
        choice = read_choice();

        if (choice == 1) {
            add_note();
        } else if (choice == 2) {
            list_notes();
        } else if (choice == 0) {
            clear_notes();
            puts("Bye.");
            return 0;
        } else {
            puts("Invalid choice.");
        }
    }
}
