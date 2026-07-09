# int1

## Target Information

- File: `targets/integer/int-1/int1`
- Main target used: `targets/integer/int-1/int1` because no patched binary was provided.
- Architecture: ELF 32-bit LSB executable, Intel 80386, dynamically linked.
- Loader: `/lib/ld-linux.so.2` from the host runtime.
- Libc: host `/lib/i386-linux-gnu/libc.so.6`; no challenge libc was provided.
- Remote: not provided.

## Protections

- RELRO: Partial RELRO
- Stack Canary: No canary
- NX: Enabled
- PIE: No PIE, base `0x8048000`
- Fortify: no fortified imports observed
- Writable memory: `.got.plt`, `.data`, `.bss`
- Executable memory: `.text`, `.plt`

## Summary

The program shows a small login menu. Choosing login reads a username and a password from stdin. `check_passwd()` truncates the full `strlen(password)` result into an 8-bit variable before checking whether the password length is between 4 and 8. A 260-byte password wraps to length `4`, passes the check, and is then copied with `strcpy()` into an 11-byte stack buffer.

The exploit overwrites the saved return address in `check_passwd()` with the hidden `what_is_this()` function, which executes `system("cat flag")`.

## Important Functions

- `main` at `0x80487ca`: disables stdio buffering, prints the menu, reads choice with `scanf("%d")`, calls `login()` for choice `1`.
- `login` at `0x8048720`: reads up to `0x19` bytes of username and `0x199` bytes of password from stdin, then calls `check_passwd(password)`.
- `check_passwd` at `0x80486a4`: vulnerable function; truncates `strlen()` to one byte and performs unsafe `strcpy()`.
- `what_is_this` at `0x804868b`: hidden win function that calls `system("cat flag")`.

## IDA MCP Evidence

- `survey_binary` identified module `int1`, 32-bit architecture, base `0x8048000`, imported `read`, `printf`, `strcpy`, `puts`, `system`, `strlen`, `memset`, and `__isoc99_scanf`.
- IDA decompiled `main` as reading `v4` via `__isoc99_scanf("%d", &v4)` and calling `login()` when `v4 == 1`.
- IDA decompiled `login` with `char buf[512]` and `char s[40]`; it calls `read(0, s, 0x19)`, then `read(0, buf, 0x199)`, then `check_passwd(buf)`.
- IDA decompiled `check_passwd` with `char dest[11]` at `[ebp-0x14]` and `unsigned __int8 v3` at `[ebp-0x9]`; it assigns `v3 = strlen(s)`, checks `v3 <= 3 || v3 > 8`, and on success calls `strcpy(dest, s)`.
- IDA decompiled `what_is_this` as `return system("cat flag");`.

## Input Paths

- Confirmed stdin path:
  - Menu choice via `scanf("%d")`.
  - Username via `read(0, s, 0x19)`.
  - Password via `read(0, buf, 0x199)`.
- The password buffer is attacker-controlled and reaches both `strlen()` and `strcpy()`.
- No command-line, file parser, network, heap allocation/edit/free/show, format-string, or function-pointer input path was observed.

## Vulnerability

- Type: Integer truncation leading to stack buffer overflow and ret2win.
- Location: `check_passwd()` at `0x80486a4`.
- Root cause: `strlen(s)` is stored in `unsigned __int8 v3`, so lengths above 255 wrap before validation.
- Trigger condition: provide a password whose length modulo 256 is between 4 and 8, while the actual password is long enough to overwrite saved EIP.
- Impact: saved return address overwrite and control-flow hijack to `what_is_this()`.

## Exploitation Strategy

1. Choose menu option `1`.
2. Send any short username.
3. Send a 260-byte password. `260 % 256 == 4`, so the password passes the truncated length check.
4. Overflow `dest[11]` in `check_passwd()`.
5. Overwrite saved EIP at offset 24 with `what_is_this` at `0x804868b`.
6. `what_is_this()` runs `system("cat flag")`, printing the flag.

No leak is required because PIE is disabled and the win function address is static. NX is irrelevant because no injected code is executed. The lack of canary allows a direct stack overwrite.

## Leaks

- Required leaks: none.
- PIE leak: not needed because PIE is disabled.
- Libc leak: not needed because the binary has a direct win function.
- Canary leak: not needed because no stack canary exists.

## Offsets and Addresses

- `what_is_this`: `0x804868b`
- `check_passwd`: `0x80486a4`
- `dest`: `[ebp-0x14]`
- Saved EIP offset from `dest`: `0x14 + 4 = 24`
- Password length used: 260 bytes, wrapping to `4` as an unsigned byte.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance found in `docs/skills-pwn/advanced-exploits-3.md` for integer truncation and small-width integer overflow patterns, and in `docs/skills-pwn/overflow-basics.md` / ROP notes for stack overwrite reasoning.
- No new technique file was needed; this is a known integer truncation plus ret2win pattern.

## Local Verification

Command:

```bash
python3 scripts/int1_exploit.py CHECK
```

Success marker:

```text
CTF{
```

Captured output:

```text
[+] local exploit check passed

Success
CTF{hung_dep_traiii}
```

Negative indicators checked:

- No `Invalid Password`
- No `Invalid Choice`
- No `Your choice:` menu after trigger
- No password prompt after trigger

Status: PASS

Note: the process exits with SIGSEGV after printing the flag because `what_is_this()` returns into filler bytes. The CHECK result is still valid because the intended exploited state, `system("cat flag")`, was reached and verified by observable flag output.

## Exploit Status

- Local: PASS
- Remote: Not tested; no remote host/port provided.
- Reliability: Reliable locally for flag disclosure.

## Confidence Level

High

## Notes

- The exploit uses the host i386 libc and loader because no challenge libc or loader was supplied.
- The binary includes an IDA database next to the target; IDA MCP evidence above was collected from that database.
