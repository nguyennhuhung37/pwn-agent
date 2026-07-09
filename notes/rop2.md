# rop2

## Target Information

- File: `targets/stack/rop-2/rop2`
- Main target used: `targets/stack/rop-2/rop2` because no patched binary was provided.
- Architecture: ELF 32-bit LSB executable, Intel 80386, dynamically linked, interpreter `/lib/ld-linux.so.2`, not stripped.
- Protections: Partial RELRO, no stack canary, NX enabled, no PIE at `0x8048000`.
- Libc: system host `/lib/i386-linux-gnu/libc.so.6`; no challenge libc was provided.
- Loader: system host `/lib/ld-linux.so.2`; no challenge loader was provided.
- Remote: not provided.

## Summary

The program calls `be_nice_to_people()`, then reads attacker-controlled stdin in `vulnerable_function()`, then normally writes `Hello, World\n`. The vulnerable read copies up to `0x100` bytes into a 136-byte stack buffer, allowing saved EIP control. NX is enabled, so the exploit uses ret2plt: return to `system@plt` with the existing `/bin/bash` string in `.rodata`.

## Important Functions

- `main` at `0x0804850a`: calls `be_nice_to_people()`, then `vulnerable_function()`, then `write(1, "Hello, World\n", 0xd)`.
- `vulnerable_function` at `0x080484b8`: declares `buf[136]` and calls `read(0, buf, 0x100)`.
- `not_called` at `0x080484a4`: hidden function that calls `system("/bin/date")`; useful as evidence of imported `system`, but it does not spawn a shell.
- `be_nice_to_people` at `0x080484e1`: calls `getegid()` and `setresgid(egid, egid, egid)`.

## IDA MCP Evidence

- IDA MCP `survey_binary`: input path is `targets/stack/rop-2/rop2`, imagebase `0x8048000`, 32-bit, 28 functions, imports include `read`, `system`, `write`, `getegid`, and `setresgid`.
- IDA MCP `survey_binary`: strings include `/bin/bash` at `0x08048610`, `/bin/date` at `0x0804861a`, and `Hello, World\n` at `0x08048624`.
- IDA MCP `analyze_function(main)`: decompiled as `be_nice_to_people(); vulnerable_function(); return write(1, "Hello, World\n", 0xDu);`.
- IDA MCP `analyze_function(vulnerable_function)`: decompiled as `_BYTE buf[136]; return read(0, buf, 0x100u);`.
- IDA MCP `analyze_function(not_called)`: decompiled as `return system("/bin/date");`.
- IDA MCP `xrefs_to`: `vulnerable_function` has a code xref from `main`; `not_called` has no callers; `/bin/date` is referenced from `not_called`.

## Input Paths

Confirmed stdin data flow:

1. `main` calls `vulnerable_function`.
2. `vulnerable_function` calls `read(0, buf, 0x100)`.
3. `buf` is only 136 bytes at `[ebp-0x88]`, so bytes after offset 140 overwrite saved EIP.

No command-line, file, network, heap, menu, or format-string input paths were observed.

## Vulnerability

- Type: Stack Buffer Overflow with ret2plt / ROP.
- Location: `vulnerable_function` at `0x080484b8`.
- Root cause: unbounded `read` size relative to stack buffer size, `0x100` bytes into `buf[136]`.
- Trigger: send at least 144 bytes to stdin so saved EIP is overwritten.
- Impact: control saved EIP and call `system@plt("/bin/bash")`.
- Mitigations: NX blocks injected shellcode; no PIE gives stable code and string addresses; no canary allows direct saved EIP overwrite; Partial RELRO is not needed for this exploit.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant existing guidance: `docs/skills-pwn/rop-and-shellcode.md`, especially ROP chain construction and shell verification notes.
- No new technique was needed.

## Exploitation Strategy

1. Overflow the 136-byte buffer and saved EBP with `140` padding bytes.
2. Overwrite saved EIP with `system@plt` at `0x080483a0`.
3. Place a dummy return address after `system`.
4. Place the argument pointer `0x08048610`, which points to `/bin/bash` in `.rodata`.
5. In `CHECK` mode, send `echo EXPLOIT_CHECK_OK; exit` to the spawned shell and require that marker in captured output.

## Leaks

No leak is required. The binary is non-PIE, and the exploit uses PLT and `.rodata` addresses from the main executable.

## Offsets and Addresses

- Offset to saved EIP: `140` bytes (`0x88` buffer + 4 saved EBP).
- `system@plt`: `0x080483a0`.
- `/bin/bash`: `0x08048610`.
- `/bin/date`: `0x0804861a`.
- `not_called`: `0x080484a4`.

## Local Verification

Command:

```bash
python3 scripts/rop2_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `Hello, World`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`

Status: PASS

## Exploit Status

- Local: PASS with system libc/loader.
- Remote: Not tested; host and port were not provided.
- Reliability: High locally because no ASLR-sensitive addresses are required.

## Confidence Level

High

## Notes

The hidden `not_called` function is not the best final target because it executes `/bin/date`. The working exploit calls `system@plt` directly with the separate `/bin/bash` string already present in the binary.
