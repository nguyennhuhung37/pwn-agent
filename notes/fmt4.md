# fmt4

## Target Information

- File: `targets/string/fmt-4/fmt4`
- Main target used: original target; no patched binary was provided.
- Type: ELF 32-bit LSB executable, Intel 80386, dynamically linked, not stripped.
- Interpreter: `/lib/ld-linux.so.2`
- Local libc: system `/lib/i386-linux-gnu/libc.so.6` from `ldd`; no challenge libc was provided.
- Runtime setup: local process execution with the system loader/libc.
- Build ID: `3f57fb818ace15156a3d4c4bc054a4c45153fd0c`

## Protections

- RELRO: Partial RELRO
- NX: Enabled
- PIE: Disabled, image base `0x8048000`
- Stack canary: `checksec` reports none; IDA shows a `gs:0x14` load in `main`, but `main` is an infinite loop and no checked return path is reached.
- Fortify: no fortified printf variant observed.
- Writable control data: `.got.plt` is writable, including `printf@GOT` at `0x0804a010`.
- Executable regions: `.text` and PLT are executable; stack is non-executable.

## Summary

The program prints a heap pointer gift, then repeatedly reads up to `0xff` bytes into a stack buffer and calls `printf(buf)`. This is a direct format-string vulnerability. Because the binary is non-PIE and has partial RELRO, the exploit uses `%hn` writes to overwrite `printf@GOT` with the built-in `backdoor()` address. On the next loop iteration, the program calls `printf@plt` again and dispatches to `backdoor()`, which runs `system("/bin/sh")`.

## Important Functions

- `main` at `0x080485b4`: configures unbuffered stdio, allocates a small heap string containing the backdoor pointer text, prints `gift: %p`, then enters the vulnerable read/printf loop.
- `backdoor` at `0x0804859b`: calls `system("/bin/sh")`.
- `printf@plt` at `0x08048420`; `printf@GOT` at `0x0804a010`.
- `read@plt` at `0x08048410`; user-controlled stdin reaches the stack buffer.

## IDA MCP Evidence

- IDA MCP target: `\\wsl.localhost\Ubuntu\home\hung\pwn-agent\targets\string\fmt-4\fmt4.i64`, input path `targets/string/fmt-4/fmt4`, image base `0x8048000`, Hex-Rays ready.
- `survey_binary` reports i386/32-bit, total functions 31, key strings `/bin/sh` at `0x08048730` and `gift: %p\n`, writable `.got.plt` segment `0x0804a000-0x0804a02c`.
- `main` decompilation:
  - `s = (char *)malloc(0x10u);`
  - `sprintf(s, "%p", backdoor);`
  - `printf("gift: %p\n", s);`
  - loop: `memset(buf, 0, sizeof(buf)); read(0, buf, 0xFFu); printf(buf);`
- `backdoor` decompilation: `return system("/bin/sh");`
- IDA xrefs confirm `printf` is called through PLT/GOT and `system` is only called from `backdoor`.

## Input Paths

- Confirmed stdin input path: `read(0, buf, 0xff)` fills `buf[256]`.
- Confirmed format sink: `printf(buf)` treats attacker input as the format string.
- No menu, file parsing, command-line parsing, network handling, heap edit/free/show path, or user-controlled indirect function pointer path was found.
- A heap allocation is present only to store a printable backdoor address string and print its heap address as a gift.

## Vulnerability

- Type: Format String Vulnerability with arbitrary write.
- Location: `main`, vulnerable call at `0x0804869a`.
- Root cause: user-controlled `buf` is passed as the first argument to `printf` instead of being printed with a fixed format such as `printf("%s", buf)`.
- Trigger condition: send a format string containing positional `%hn` writes.
- Impact: overwrite writable GOT entries under partial RELRO.
- Exploitability: confirmed locally.

## Exploitation Strategy

1. Start the binary and consume the initial `gift:` line.
2. Use the measured format-string argument offset `11`; marker probing showed `0x41414141` at `%11$x`.
3. Send a `fmtstr_payload(11, {printf@GOT: backdoor}, write_size="short")`.
4. Drain the format-string padding output so the program finishes the vulnerable `printf`.
5. Send one trigger line. The loop calls `printf@plt` again, but `printf@GOT` now points to `backdoor`.
6. `backdoor()` executes `system("/bin/sh")`.
7. In CHECK mode, send `echo EXPLOIT_CHECK_OK; exit` to the shell and verify the marker appears.

## Leaks

- The binary prints `gift: <heap pointer>`, where the heap allocation contains a stringified `backdoor` pointer. The local exploit does not need this leak because the binary is non-PIE and `backdoor` is a stable symbol at `0x0804859b`.
- No libc leak is required because the target has a built-in shell helper.

## Offsets and Addresses

- Format-string argument offset: `11`
- `backdoor`: `0x0804859b`
- `printf@GOT`: `0x0804a010`
- `printf@plt`: `0x08048420`
- `/bin/sh` string: `0x08048730`
- `.got.plt`: `0x0804a000-0x0804a02c`, writable under partial RELRO.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev` for format-string material.
- Relevant existing guidance: `docs/skills-pwn/format-string.md`, especially positional arguments, `%hn` arbitrary writes, and GOT overwrite patterns.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/fmt4_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
EXPLOIT_CHECK_OK
[+] local exploit check passed
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`
- No `gift:` in the captured post-shell verification output

Status: PASS

## Exploit Status

- Local: verified with CHECK mode.
- Remote: not tested; no host or port was provided.
- Reliability: stable locally after draining format-string padding before triggering the overwritten GOT call.

## Confidence Level

High

## Notes

- The exploit intentionally overwrites `printf@GOT`, then waits for the next natural loop iteration to call it.
- The initial failed verification attempt showed why draining padding matters: sending the marker too early lets the program's `read()` consume it before `/bin/sh` starts.
