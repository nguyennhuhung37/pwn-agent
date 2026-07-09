# rop9

## Target Information

- File: `targets/stack/rop-9/rop9`
- Main target used: `targets/stack/rop-9/rop9` (no patched binary provided)
- Architecture: ELF 32-bit LSB executable, Intel 80386
- Linking: statically linked, not stripped
- Protections: Partial RELRO, NX enabled, no stack canary, no PIE at `0x8048000`
- Libc / loader: no external libc or loader provided; binary has no dynamic section
- Remote: not provided

## Summary

The program asks for a magic word, reads it with `gets()` into a 56-byte stack buffer, and returns. A hidden `get_flag(int, int)` function opens `flag.txt` and prints it only when called with two magic constants. The exploit overwrites saved EIP and calls `get_flag(0x308cd64f, 0x195719d1)`.

## Important Functions

- `main` at `0x08048a20`: prints `Qual a palavrinha magica? `, then calls `gets()` on a stack buffer at `esp+4`.
- `get_flag` at `0x080489a0`: checks `arg1 == 0x308cd64f` and `arg2 == 0x195719d1`, then reads and prints `flag.txt`.
- `exit` at `0x0804e6a0`: used as the post-`get_flag` return target.

## IDA MCP Evidence

- `survey_binary`: module `rop9`, 32-bit image base `0x8048000`, 926 functions, static-style symbol set, root functions include `_start`, `main`, and `get_flag`.
- `main` decompilation:

```c
char v4[56];
printf("Qual a palavrinha magica? ", v4[0]);
gets(v4);
return 0;
```

- `main` assembly places the input buffer at `[esp+4]` after `sub esp, 0x3c`; saved return is reached after `0x38` bytes.
- `get_flag` decompilation checks `a1 == 814536271` (`0x308cd64f`) and `a2 == 425138641` (`0x195719d1`), then opens `flag.txt` in text mode and prints bytes with `putchar`.
- IDA xrefs: `gets` has one code xref from `main` at `0x8048a36`; `get_flag` has no normal callers; the prompt string is referenced by `main`; `flag.txt` is referenced by `get_flag`.

## Input Paths

- Confirmed: stdin reaches `gets(v4)` in `main`.
- No command-line, file parsing, network, heap menu, format string, or indirect-call input path was observed in the challenge wrapper.

## Vulnerability

- Type: Stack-based buffer overflow / ret2win.
- Location: `main` at `0x08048a36`.
- Root cause: unbounded `gets()` writes into a 56-byte stack buffer.
- Impact: saved EIP control with no canary and fixed code addresses.
- Required primitive: overwrite return address and provide i386 cdecl stack arguments.

## Exploitation Strategy

1. Send 56 padding bytes to fill `v4` up to saved EIP.
2. Overwrite saved EIP with `get_flag` (`0x080489a0`).
3. Put `exit` (`0x0804e6a0`) as the return address after `get_flag`.
4. Put cdecl arguments `0x308cd64f` and `0x195719d1` after the return address.
5. Verify by observing `flag.txt` contents printed from the exploited control flow.

## Leaks

No leak is required. PIE is disabled, the binary is static, and the target function and constants are fixed.

## Offsets and Addresses

- Offset to saved EIP: `56` (`0x38`)
- `get_flag`: `0x080489a0`
- `exit`: `0x0804e6a0`
- Magic argument 1: `0x308cd64f`
- Magic argument 2: `0x195719d1`

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance: `docs/skills-pwn/rop-and-shellcode.md` for ROP chain layout and cdecl-style stack argument placement.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/rop9_exploit.py CHECK
```

Runtime setup:

- Local process runs `targets/stack/rop-9/rop9` with cwd set to `targets/stack/rop-9`.
- No provided libc/ld is used because the binary is static.
- Since no local `flag.txt` was provided, CHECK mode creates a temporary `flag.txt` containing `EXPLOIT_CHECK_OK`, verifies output, then removes it.
- Normal mode is non-interactive because this exploit prints `flag.txt` via `get_flag` and exits; it does not spawn a shell.

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
Qual a palavrinha magica? EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `Access denied`
- No `Invalid choice`
- No `safe function`
- No repeated original prompt after the success marker

Status: PASS

## Exploit Status

- Local: verified with CHECK mode.
- Remote: not tested; no host or port provided.
- Reliability: high locally because no ASLR-dependent addresses or leaks are required.

## Confidence Level

High

## Notes

The initial prompt has no newline and may be flushed together with the flag output when stdout is piped. The exploit script therefore does not block waiting for the prompt before sending the payload, and the negative prompt check only treats a prompt after the marker as failure.

If `flag.txt` is absent in normal mode, `get_flag` dereferences the failed `fopen` result and the target exits without output. The script reports that as a missing-output failure instead of opening an interactive session.
