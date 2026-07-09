# fmt1

## Target Information

- File: `targets/string/fmt-1/fmt1`
- Main target used: `targets/string/fmt-1/fmt1` because no patched binary was provided.
- Architecture: ELF 32-bit LSB executable, Intel 80386, dynamically linked, interpreter `/lib/ld-linux.so.2`
- Build ID: `e1629654d12bffd18080971a87fb52d9fc88b212`
- Protections: Partial RELRO, stack canary, NX enabled, no PIE, not stripped
- Libc: system `/lib/i386-linux-gnu/libc.so.6`
- Loader: system `/lib/ld-linux.so.2`
- Remote: not provided

## Summary

The program reads up to 0x50 bytes from stdin into a stack buffer and calls `printf(buf)`. A global integer `x` at `0x0804a02c` is checked immediately afterward. If `x == 4`, the program prints `running sh...` and executes `system("/bin/sh")`.

## Important Functions

- `main` at `0x0804854d`: initializes the buffer, reads user input, calls vulnerable `printf(buf)`, prints `x`, and conditionally executes `/bin/sh`.
- `be_nice_to_people` at `0x08048524`: calls `getegid()` and `setresgid(gid, gid, gid)`.

## IDA MCP Evidence

- `survey_binary` identified module `fmt1`, image base `0x8048000`, 32-bit architecture, writable `.got.plt`, `.data`, and `.bss`, plus imports including `read`, `printf`, `puts`, `system`, `getegid`, and `setresgid`.
- IDA decompilation of `main` shows:
  - `char buf[80]`
  - `read(0, buf, 0x50u)`
  - `printf(buf)`
  - `printf("%d!\n", x)`
  - `if (x == 4) { puts("running sh..."); system("/bin/sh"); }`
- IDA assembly confirms global `x` is read from `ds:0x804a02c` before the compare against `4`.
- IDA decompilation of `be_nice_to_people` shows only privilege-group setup using `getegid()` and `setresgid()`.

## Input Paths

- Confirmed stdin path: `read(0, buf, 0x50)` copies up to 80 attacker-controlled bytes into `buf`.
- Confirmed format sink: `printf(buf)` treats the attacker-controlled buffer as the format string.
- No menu, heap allocation, file input, command-line argument parsing, or network input path was observed.

## Vulnerability

- Type: Format String Vulnerability
- Location: `main`, call at `0x080485ad`
- Root cause: attacker-controlled `buf` is passed directly as the first argument to `printf`.
- Impact: arbitrary write via `%n`, enough to set global `x` to `4`.
- Trigger condition: include the address of `x` in the input and use the correct positional `%n` argument.

## Exploitation Strategy

1. Use the format string stack offset where the input buffer appears as a printf argument.
2. Place `p32(0x0804a02c)` at the start of the input.
3. Use `%11$n` to write the number of bytes already printed into `x`.
4. The address bytes print as four characters, so `%11$n` writes exactly `4`.
5. The program checks `x == 4` and reaches `system("/bin/sh")`.
6. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to verify shell command execution from the exploited state.

## Leaks

No leak is required. The binary is non-PIE, and the target global address is static.

## Offsets and Addresses

- `x`: `0x0804a02c`
- Format-string argument offset: `11`
- Payload: `p32(x) + b"%11$n"`
- Hidden shell path: `system("/bin/sh")` in `main`

## Skills Knowledge Base

- Checked `docs/skills-pwn/format-string.md`.
- Relevant guidance: format-string `%n` arbitrary write primitive and `fmtstr_payload`/positional-argument concepts.
- No new technique was needed.

## Local Verification

Command:

```bash
python3 scripts/fmt1_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
,\xa0\x04\x084!
running sh...
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`

Status: PASS

## Exploit Status

- Local: PASS
- Remote: not tested, host/port not provided
- Reliability: High locally; no ASLR-sensitive addresses are used

## Confidence Level

High

## Notes

The stack canary and NX do not block this path because the exploit does not corrupt the return address or execute injected code. Partial RELRO is not needed for exploitation because the target is the writable global `x`, not the GOT.
