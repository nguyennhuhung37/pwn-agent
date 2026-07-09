# rop1

## Target Information

- File: `targets/stack/rop-1/rop1`
- Main target used: `targets/stack/rop-1/rop1` because no patched binary was provided
- Architecture: ELF 32-bit LSB executable, Intel 80386, dynamically linked, not stripped
- Loader: `/lib/ld-linux.so.2`
- Libc: system `/lib/i386-linux-gnu/libc.so.6`; no challenge libc was provided
- Runtime setup: local execution with the binary interpreter and system i386 libc
- Imports: `read`, `getegid`, `system`, `__libc_start_main`, `write`, `setresgid`
- Interesting strings: `/bin/bash` at `0x08048610`, `Hello, World\n` at `0x0804861a`

## Protections

- RELRO: Partial RELRO
- Stack Canary: no canary
- NX: enabled
- PIE: disabled, image base `0x08048000`
- Writable regions: `.got`, `.got.plt`, `.data`, `.bss`
- Executable regions: `.init`, `.plt`, `.text`, `.fini`; stack is RW only via `GNU_STACK`
- ASLR impact: binary text addresses are static because PIE is disabled; libc addresses are randomized but not needed for the ret2win path

## Summary

The binary calls a vulnerable stdin read and then normally prints `Hello, World`. A hidden function named `not_called` invokes `system("/bin/bash")`. Since the binary is non-PIE and has no stack canary, the stack overflow can directly overwrite the saved return address with `not_called`.

## Important Functions

- `main` at `0x0804850a`: calls `be_nice_to_people()`, then `vulnerable_function()`, then writes `Hello, World\n`.
- `vulnerable_function` at `0x080484b8`: calls `read(0, buf, 0x100)` with `buf` at `ebp-0x88`.
- `not_called` at `0x080484a4`: calls `system("/bin/bash")`.
- `be_nice_to_people` at `0x080484e1`: calls `getegid()` and `setresgid(egid, egid, egid)`.

## IDA MCP Evidence

- IDA survey reported module `rop1`, 32-bit architecture, base address `0x8048000`, and string `/bin/bash` at `0x8048610`.
- IDA decompiled `main` as: `be_nice_to_people(); vulnerable_function(); return write(1, "Hello, World\n", 0xDu);`.
- IDA decompiled `vulnerable_function` as `read(0, buf, 0x100u)` where `buf` is `_BYTE buf[136]` at `[ebp-88h]`.
- IDA decompiled `not_called` as `return system("/bin/bash");`.
- IDA xrefs show `/bin/bash` is referenced only from `not_called` at `0x080484aa`.

## Input Paths

- Confirmed: user-controlled data enters through stdin via `read(0, buf, 0x100)`.
- Confirmed: there are no menu, heap, file, network, or format-string input paths in the analyzed code.
- Confirmed: the overflow data reaches saved EBP and saved EIP on the stack.

## Vulnerability

- Type: stack-based buffer overflow / ret2win
- Location: `vulnerable_function` at `0x080484b8`
- Root cause: `read` copies up to `0x100` bytes into a 136-byte stack buffer.
- Trigger condition: provide more than 140 bytes so saved EIP is overwritten.
- Impact: control of return address; redirect execution to `not_called`.
- Required primitive: saved EIP overwrite.

## Exploitation Strategy

1. Send `140` bytes of padding to reach saved EIP (`0x88` byte buffer offset + 4-byte saved EBP).
2. Overwrite saved EIP with `not_called` (`0x080484a4`).
3. Pad the first-stage input to exactly `0x100` bytes so the vulnerable `read` completes before CHECK commands are sent.
4. Let `not_called` call `system("/bin/bash")`.
5. In CHECK mode, send `echo EXPLOIT_CHECK_OK; exit` to the spawned shell and require the marker in captured output.

## Leaks

No leak is required. PIE is disabled, the ret2win target address is static, and no libc address is needed.

## Offsets and Addresses

- Buffer start: `ebp-0x88`
- Saved EIP offset: `0x88 + 4 = 140`
- `not_called`: `0x080484a4`
- `/bin/bash`: `0x08048610`
- `read` size: `0x100`

## Skills Knowledge Base Checked

- `docs/skills-pwn/overflow-basics.md`: stack overflow offset calculation and no-PIE/no-canary direct control-flow hijack guidance.
- `docs/skills-pwn/rop-and-shellcode.md`: ROP and shell execution notes, including shell input ordering after exploitation.
- No new technique file was needed; this is covered by existing ret2win/stack overflow material.

## Local Verification

Command:

```bash
python3 scripts/rop1_exploit.py CHECK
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

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`
- No `Hello, World`

Status: PASS

## Exploit Status

- Local: PASS with CHECK mode
- Remote: not tested; no host or port provided
- Reliability: high locally because the exploit does not depend on ASLR or libc offsets

## Confidence Level

High

## Notes

The exploit sends a full `0x100`-byte first stage before shell commands. This avoids a false negative where the vulnerable `read` can consume the CHECK command bytes before `/bin/bash` starts.

After `exit` terminates the spawned shell, the process may SIGSEGV because the return address after `not_called` is filler. This occurs after `EXPLOIT_CHECK_OK` is executed and captured; it is not used as the success condition.
