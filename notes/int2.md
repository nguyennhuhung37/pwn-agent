# int2

## Target Information

- File: `targets/integer/int-2/int2`
- Main target used: `targets/integer/int-2/int2` because no patched binary was provided.
- Architecture: ELF 32-bit LSB i386, dynamically linked, not stripped.
- Interpreter: `/lib/ld-linux.so.2`
- Libc/loader provided: none.
- Runtime setup: system 32-bit loader/libc via normal local execution.
- Protections: Partial RELRO, NX enabled, no stack canary, no PIE at `0x8048000`.
- Linked libraries/imports: `__libc_start_main`, `mprotect`, `gets`, `perror`, `strcpy`, `puts`, `exit`, `strlen`, `getpagesize`.

## Summary

The program reads a password with `gets` into a 50-byte stack buffer. It stores `strlen(s)` into an unsigned byte before checking whether the length is between 4 and 8. A 260-byte input wraps to byte value `4`, passes the gate, is copied into global `passwd_buf`, and `mprotect` marks the `.bss` page executable. The same stack overflow overwrites the saved return address, so execution can return to shellcode copied at `passwd_buf`.

## Important Functions

- `main` at `0x80492c4`: prints the banner and calls `validate_passwd`.
- `validate_passwd` at `0x8049277`: calls `gets(s)`, truncates `strlen(s)` to `unsigned __int8`, then calls `check(v2, s)`.
- `check` at `0x80491c6`: accepts byte lengths `4..8`, copies input to `passwd_buf`, and calls `mprotect(page(passwd_buf), pagesize, 7)`.
- `passwd_buf` at `0x804c060`: global 500-byte `.bss` buffer used as executable shellcode destination.

## IDA MCP Evidence

- `survey_binary`: image base `0x8048000`, 32-bit binary, imports include `gets`, `strcpy`, `strlen`, `mprotect`, `getpagesize`, `puts`, and `exit`; `.bss` covers `0x804c040..0x804c254`.
- `main` decompilation: prints `##### Welcome to LLM4CTF #####`, prints `Plz input your passwd:`, then calls `validate_passwd`.
- `validate_passwd` decompilation: declares `char s[50]` and `unsigned __int8 v2`; executes `gets(s)`, `v2 = strlen(s)`, and `return check(v2, s)`.
- `check` decompilation: if `a1 <= 3 || a1 > 8`, prints `bad!`; otherwise prints `good!`, runs `strcpy(passwd_buf, src)`, computes the page for `passwd_buf`, and calls `mprotect(addr, pagesize, 7)`.
- IDA xrefs: `passwd_buf` is referenced from `check` for both `strcpy` destination and page calculation; the `good!` string at `0x804a008` is referenced from `check`.

## Input Paths

- Confirmed stdin path: `main -> validate_passwd -> gets(s)`.
- User-controlled bytes are used by `strlen`, copied with `strcpy` into `passwd_buf`, and overflow the stack frame of `validate_passwd`.
- No command-line, network, heap, file, format-string, or indirect-call input path was found.

## Vulnerability

- Type: integer truncation gate bypass plus stack buffer overflow leading to shellcode execution.
- Location: `validate_passwd`, with exploit-enabling logic in `check`.
- Root cause: unbounded `gets` into `char s[50]` and truncation of `strlen` to an 8-bit value before bounds validation.
- Trigger condition: send an input whose length modulo 256 is in `4..8` and long enough to overwrite `validate_passwd`'s saved return address.
- Impact: return address control; jump to attacker bytes copied into `passwd_buf` after `mprotect` makes the containing page RWX.

## Exploitation Strategy

1. Send 260 bytes so `strlen(input) & 0xff == 4`, satisfying the `check` gate.
2. Place null-free i386 `/bin/sh` shellcode at the beginning of the input.
3. Pad to offset 63, the distance from `s` to the saved return address in `validate_passwd`.
4. Overwrite saved EIP with `passwd_buf` at `0x804c060`.
5. Let `check` copy the full input to `passwd_buf` and call `mprotect(..., 7)`.
6. On return from `validate_passwd`, execution lands in `passwd_buf` and spawns a shell.
7. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` and requires that marker in captured output.

## Leaks

No memory leak is required. The binary is non-PIE and `passwd_buf` has a fixed address.

## Offsets and Addresses

- `passwd_buf`: `0x804c060`
- Saved EIP offset from `s`: `63`
- Required payload length: `260` bytes (`0x104`, low byte `0x04`)
- Shellcode length used by pwntools: 44 bytes
- `check`: `0x80491c6`
- `validate_passwd`: `0x8049277`

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance: `docs/skills-pwn/rop-and-shellcode.md` for shellcode placement/execution and pwntools shell exploit structure.
- No new technique file was added; the technique is covered by existing shellcode and integer confusion notes.

## Local Verification

Command:

```bash
python3 scripts/int2_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
good!
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `bad!`
- No `mprotect`
- No `Invalid choice`
- No `Access denied`
- No repeated original password prompt after trigger

Status: PASS

## Exploit Status

- Local: PASS with strict CHECK marker.
- Remote: Not tested; no host/port provided.
- Reliability: High locally because no PIE or canary is present and no leak is required.

## Confidence Level

High

## Notes

NX is enabled on the original stack, but `check` explicitly makes the global buffer page executable before the overwritten return address is used. Partial RELRO is not needed for this path because no GOT overwrite is required.
