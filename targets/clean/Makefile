CC ?= gcc
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

TARGETS := clean_stack_echo clean_menu_notes clean_integer_guard clean_file_parser

.PHONY: all clean check

all: $(TARGETS)

clean_stack_echo: clean_stack_echo.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean_menu_notes: clean_menu_notes.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean_integer_guard: clean_integer_guard.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean_file_parser: clean_file_parser.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

check: all
	printf 'hello clean world\n' | ./clean_stack_echo
	printf '1\nalpha\n2\n0\n' | ./clean_menu_notes
	printf '40\n2\n' | ./clean_integer_guard
	printf '\005\000\000\000hello' | ./clean_file_parser

clean:
	rm -f $(TARGETS)
