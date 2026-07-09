# rop3

## Target Information

- Main target used: `targets/stack/rop-3/rop3_patched`
- Original binary: `targets/stack/rop-3/rop3`
- File type: ELF 32-bit LSB executable, Intel 80386, dynamically linked, not stripped
- Interpreter: `./ld-2.21.so`
- Libc: `targets/stack/rop-3/libc.so.6`
- Loader: `targets/stack/rop-3/ld-2.21.so`
- Runtime setup: local process is run from `targets/stack/rop-3` so the relative interpreter and RUNPATH load the provided loader/libc.
- Linked libc observed by `ldd`: `libc.so.6 => ./libc.so.6`

## Protections

- Architecture: i386
- RELRO: Partial RELRO
- Stack canary: None
- NX: Enabled
- PIE: Disabled, base `0x8047000`
- GNU_STACK: RW, not executable
- Writable memory: `.got.plt`, `.data`, `.bss`
- Executable memory: `.text`, `.plt`
- ASLR impact: binary text addresses are stable because PIE is disabled; libc address must be leaked.

## Summary

`main` calls `be_nice_to_people`, then `vulnerable_function`, then writes `Hello, World\n`. The vulnerable function reads `0x100` bytes from stdin into a 136-byte stack buffer. With no canary and NX enabled, the exploit uses a two-stage ret2libc ROP chain: first leak `read@libc` via `write@plt`, then re-enter the vulnerable function and call `system("/bin/sh")`.

Relevant skill checked: `docs/skills-pwn/rop-and-shellcode.md`, especially the two-stage ret2libc leak-and-shell pattern.

## Important Functions

- `main` at `0x080484c6`: calls `be_nice_to_people()`, calls `vulnerable_function()`, then `write(1, "Hello, World\n", 0xd)`.
- `vulnerable_function` at `0x08048474`: stack overflow via `read(0, buf, 0x100)`.
- `be_nice_to_people` at `0x0804849d`: calls `getegid()` and `setresgid(gid, gid, gid)`.

## IDA MCP Evidence

- IDA MCP opened `rop3_patched` from `targets/stack/rop-3/rop3_patched`, image base `0x8047000`, Hex-Rays ready.
- `survey_binary` reported 32-bit architecture, non-PIE image base `0x8047000`, writable `.got.plt` at `0x08049ff4-0x0804a018`, executable `.text`, imports `read`, `write`, `getegid`, `setresgid`, and `__libc_start_main`.
- `vulnerable_function` decompilation:

```c
ssize_t vulnerable_function()
{
  _BYTE buf[136]; // [esp+10h] [ebp-88h] BYREF
  return read(0, buf, 0x100u);
}
```

- `vulnerable_function` assembly confirms `sub esp, 98h`, `lea eax, [ebp+buf]`, `read(0, buf, 0x100)`, followed by `leave; retn`.
- `main` decompilation confirms the only user-controlled input path is through `vulnerable_function`.
- `be_nice_to_people` decompilation confirms it only normalizes gids with `getegid`/`setresgid`; it is not a vulnerability source.

## Input Paths

- Confirmed: stdin reaches `read(0, stack_buf, 0x100)` in `vulnerable_function`.
- Not present: command-line parsing, file input, network input, heap allocation/edit/free/show paths, format string input, or function pointer dispatch.

## Vulnerability

- Type: Stack-based buffer overflow, ret2libc/ROP.
- Location: `vulnerable_function` at `0x08048474`.
- Root cause: reads 256 bytes into a 136-byte local buffer.
- Saved EIP offset: `0x88 + 4 = 140` bytes.
- Impact: attacker controls the saved return address and stack arguments for i386 cdecl calls.
- Mitigations: NX prevents shellcode on the stack; no PIE keeps PLT/GOT/function addresses stable; no canary allows direct saved EIP overwrite.

## Exploitation Strategy

1. Overflow saved EIP after 140 bytes.
2. Stage 1 ROP: call `write(1, read@got, 4)` to leak the resolved libc address of `read`.
3. Return to `vulnerable_function` for a second controlled read.
4. Compute `libc_base = leaked_read - libc.symbols["read"]`.
5. Stage 2 ROP: call `system("/bin/sh")`, then `exit`.
6. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to the spawned shell and verifies the marker is present.

## Leaks

- Leaked pointer: `read@got`
- Leak primitive: `write@plt(fd=1, buf=read@got, n=4)`
- Example CHECK leak: `read@libc = 0xf7eb7bf0`, `libc base = 0xf7dde000`

## Offsets and Addresses

- Overflow offset: `140`
- `vulnerable_function`: `0x08048474`
- `main`: `0x080484c6`
- `write@plt`: `0x080483a0`
- `read@got`: `0x0804a000`
- Provided libc offsets:
  - `read`: `0x000d9bf0`
  - `system`: `0x0003b340`
  - `exit`: `0x0002edd0`
  - `/bin/sh`: `0x0015f803`

## Local Verification

Command:

```bash
python3 scripts/rop3_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[*] read@libc leak: 0xf7eb7bf0
[*] libc base: 0xf7dde000
b'EXPLOIT_CHECK_OK\n'
[+] local exploit check passed
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`
- No `Hello, World`

Status: PASS

## Exploit Status

- Local: PASS with strict CHECK mode.
- Remote: Not tested; HOST and PORT were empty placeholders.
- Reliability: Stable locally with ASLR because libc is leaked each run.

## Confidence Level

High

## Notes

- The exploit uses the patched binary as requested.
- No new skill file was needed because the technique is already covered by `docs/skills-pwn/rop-and-shellcode.md`.
