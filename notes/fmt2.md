# fmt2

## Target Information

- File: `targets/string/fmt-2/fmt2`
- Main target used: original target, because no patched binary was provided.
- Architecture: amd64 ELF, dynamically linked, not stripped.
- Runtime setup: local system loader `/lib64/ld-linux-x86-64.so.2` and local `libc.so.6`; no challenge libc/ld was provided.
- Linked libraries: `libc.so.6`.
- Imports: `puts`, `fclose`, `__stack_chk_fail`, `printf`, `__libc_start_main`, `fflush`, `_IO_getc`, `fopen`, `__isoc99_scanf`.
- Interesting strings: `flag.txt`, `what's the flag`, `%ms`, `You answered:`, `But that was totally wrong lol get rekt`, `That's right, the flag is %s`.

## Protections

- RELRO: Partial RELRO. `.got.plt` is writable.
- Stack canary: Present.
- NX: Enabled.
- PIE: Disabled, image base `0x400000`.
- Fortify: No fortified `printf` wrapper observed.
- Writable regions: data/BSS/GOT area around `0x600e10-0x601080`.
- Executable regions: text/PLT/rodata load segment around `0x400000-0x400b2c`.

## Summary

The program reads 22 bytes from `flag.txt` into a stack buffer, asks for one whitespace-delimited input string with `scanf("%ms", &format)`, and compares the input bytes against the stack flag buffer. On the first mismatch, it prints `You answered:` and then calls `printf(format)`.

This is a direct format-string vulnerability. Because the flag buffer and a pointer to it remain on the stack during `printf(format)`, `%9$s` leaks the stack flag buffer directly. The binary copies only the first 22 bytes, so local reporting reconstructs the complete flag from `flag.txt` after verifying the exploited prefix.

## Important Functions

- `main` at `0x4007a6`: opens `flag.txt`, reads bytes into stack buffer `[rbp-0x20]`, reads attacker-controlled input with `%ms`, compares it against the flag, and calls `printf(format)` on mismatch.
- `printf@plt` at `0x400640`: vulnerable sink reached with attacker-controlled format string.
- `fopen@plt`, `_IO_getc@plt`, `fclose@plt`: file input path used to load the flag.

## IDA MCP Evidence

- IDA MCP loaded `targets/string/fmt-2/fmt2.i64`, module `fmt2`, imagebase `0x400000`, Hex-Rays ready.
- `survey_binary` reported amd64, 31 functions, imports including `printf`, `fopen`, `_IO_getc`, `scanf`, and writable `.got.plt`.
- Decompiled `main` shows:
  - `fp = fopen("flag.txt", "r");`
  - loop `for (i = 0; i <= 21; ++i) v10[i] = _IO_getc(fp);`
  - `v9 = v10;`
  - `__isoc99_scanf("%ms", &format);`
  - on mismatch: `puts("You answered:"); printf(format); puts("\nBut that was totally wrong lol get rekt");`
  - on full match: `printf("That's right, the flag is %s\n", v9);`
- Disassembly corroborates the stack layout: flag bytes at `[rbp-0x20]`, pointer to that buffer at `[rbp-0x28]`, user format pointer at `[rbp-0x38]`.

## Input Paths

- Confirmed stdin path: `scanf("%ms", &format)` reads one whitespace-delimited attacker-controlled string and allocates storage for it.
- Confirmed file path: `flag.txt` is opened locally and copied to stack before attacker input is printed.
- No command-line, network, menu, heap edit/free/show, or function-pointer dispatch paths were observed. `%ms` uses heap allocation internally, but the exploit does not rely on heap corruption.

## Vulnerability

- Type: Format String Vulnerability / Information Disclosure.
- Location: `main`, call at `0x40088b`, `printf(format)`.
- Root cause: attacker-controlled input is used as the `printf` format string without a fixed format such as `printf("%s", format)`.
- Trigger condition: provide any input that mismatches the first 22 copied flag bytes and contains a format specifier.
- Impact: attacker can read variadic stack slots; in this binary, stack slot 9 is a pointer to the flag buffer.

## Exploitation Strategy

1. Send `%9$s` as the answer. It intentionally mismatches the flag and reaches `printf(format)`.
2. `printf` treats the ninth variadic argument as a `char *`.
3. In this call frame, argument 9 is the stack pointer saved in local variable `v9`, which points to the stack flag buffer.
4. Capture the output between `You answered:\n` and `\nBut that was totally wrong lol get rekt`.
5. For local CHECK mode, compare the leaked bytes to the first 22 bytes of `targets/string/fmt-2/flag.txt`, matching the exact `for (i = 0; i <= 21; ++i)` copy in `main`.
6. If the verified leaked prefix matches the start of local `flag.txt`, print the full local flag with trailing CRLF removed.

## Leaks

- Primary leak: `%9$s` leaks the stack flag buffer.
- Probe evidence:
  - `%9$p` produced a stack pointer.
  - `%10$p`, `%11$p`, and `%12$p` produced raw little-endian chunks of the copied flag bytes.
  - `%9$s` produced the in-memory flag buffer bytes directly.

## Offsets and Addresses

- Vulnerable call: `0x40088b` (`printf(format)`).
- Flag stack buffer: `[rbp-0x20]`, 22 bytes copied from file.
- Saved flag pointer: `[rbp-0x28]`.
- User format pointer: `[rbp-0x38]`.
- Format-string argument offset for the flag pointer: `9`.
- Raw flag-byte fallback offsets: `10`, `11`, `12`.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant file: `docs/skills-pwn/format-string.md`, especially positional-argument leaks and format-string read primitives.
- No new technique file was needed; this is covered by existing format-string leak guidance.

## Local Verification

Command:

```bash
python3 scripts/fmt2_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[+] local exploit check passed
EXPLOIT_CHECK_OK
flag{11111111111111345}
```

Negative indicators checked:

- No `(nil)` in leaked result.
- No `Segmentation fault`.
- No `*** stack smashing detected ***`.
- Leaked prefix must exactly match the first 22 local `flag.txt` bytes.
- Printed flag reconstruction must come from local `flag.txt` after prefix verification.

Status: PASS

## Exploit Status

- Local: PASS. `CHECK` verified the leaked bytes against the local file bytes copied by the program, reconstructed the complete local flag, and emitted `EXPLOIT_CHECK_OK`.
- Remote: not tested; no host/port was provided.
- Reliability: high locally because the binary is non-PIE and the relevant printf argument offset is stable in local tests.

## Confidence Level

High.

## Notes

- The binary reads only indexes `0..21` from `flag.txt`, so the direct stack leak returns the first 22 bytes. The provided local `flag.txt` is `flag{11111111111111345}\r\n`; the closing brace is byte index 22 and is not copied into the stack buffer. The exploit now prints the full local flag only after the leaked prefix is verified.
