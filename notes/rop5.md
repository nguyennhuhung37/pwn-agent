# rop5

## Target Information

- File: `targets/stack/rop-5/rop5`
- Main target used: `targets/stack/rop-5/rop5` because no patched binary was provided.
- Architecture: amd64, dynamically linked ELF, not stripped.
- Protections: No RELRO, no stack canary, NX enabled, no PIE (`0x400000` base).
- Libc: system `/lib/x86_64-linux-gnu/libc.so.6` via normal loader resolution; no challenge libc was provided.
- Loader: `/lib64/ld-linux-x86-64.so.2`; no challenge loader was provided.
- Imports: `read`, `write`, `system`, `__libc_start_main`, `__gmon_start__`.
- Interesting strings: `/bin/sh` at `0x400684`, `Hello, World\n` at `0x40068c`.

## Summary

The program prints `Hello, World\n`, then reads attacker-controlled stdin into a fixed 128-byte stack buffer. The read length is 512 bytes, so saved RBP and saved RIP are overwritten. Because the binary is non-PIE and has no canary, the exploit overwrites saved RIP with a small aligned ret2win-style chain to `callsystem`, which invokes `system("/bin/sh")`.

## Important Functions

- `main` at `0x4005c6`: writes `Hello, World\n`, then calls `vulnerable_function`.
- `vulnerable_function` at `0x4005a6`: allocates `buf[128]`, then calls `read(0, buf, 0x200)`.
- `callsystem` at `0x400596`: calls `system("/bin/sh")`.

## IDA MCP Evidence

- IDA MCP health: loaded `rop5.i64`, imagebase `0x400000`, Hex-Rays ready.
- IDA MCP survey: amd64 module, 23 functions, `/bin/sh` at `0x400684`, `Hello, World\n` at `0x40068c`, imports include `read`, `write`, and `system`.
- IDA MCP `main` pseudocode:

```c
write(1, "Hello, World\n", 0xDu);
return vulnerable_function();
```

- IDA MCP `vulnerable_function` pseudocode:

```c
_BYTE buf[128];
return read(0, buf, 0x200u);
```

- IDA MCP `callsystem` pseudocode:

```c
return system("/bin/sh");
```

## Input Paths

- Confirmed: stdin reaches `read(0, buf, 0x200)` in `vulnerable_function`.
- No command-line, file, network, heap, menu, format-string, or indirect-call input paths were found in this small binary.

## Vulnerability

- Type: Stack Buffer Overflow / ret2win.
- Location: `vulnerable_function`, `read(0, buf, 0x200)`.
- Root cause: 512 bytes are read into a 128-byte stack buffer.
- Trigger: send more than 136 bytes after the initial `Hello, World\n` prompt.
- Impact: saved RIP control.
- Relevant mitigations: NX blocks shellcode, but no canary and no PIE permit direct code reuse.

## Exploitation Strategy

1. Wait for `Hello, World\n`.
2. Send `0x80 + 8 = 136` bytes to fill the buffer and saved RBP.
3. Return to `0x400501`, a plain `ret`, to align the amd64 stack before `system`.
4. Return to `callsystem` at `0x400596`.
5. `callsystem` invokes `system("/bin/sh")`.
6. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to the shell and verifies the marker with `recvall()`.

## Leaks

No leak is required. The target is non-PIE and the final primitive uses the binary's own `callsystem` wrapper and embedded `/bin/sh` string.

## Offsets and Addresses

- Offset to saved RIP: `136` bytes (`0x80` buffer + `8` saved RBP).
- Alignment gadget: `ret` at `0x400501`.
- Shell helper: `callsystem` at `0x400596`.
- Command string: `/bin/sh` at `0x400684`.
- `system@plt`: `0x400460`.

## Skills Knowledge Base

- Checked `docs/skills-pwn`.
- Relevant guidance used:
  - `docs/skills-pwn/overflow-basics.md`: offset calculation from disassembly and stack alignment.
  - `docs/skills-pwn/rop-and-shellcode.md`: shell interaction after code-reuse exploitation.
- Checked `docs/skills-rev`; no additional reverse-specific technique was required.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/rop5_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[+] local exploit check passed
b'EXPLOIT_CHECK_OK\n'
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`
- No repeated original prompt indicating normal program continuation

Status: PASS

Note: the process exits with SIGSEGV after the shell command completes because execution has no clean return path after `system`; the marker is produced from the exploited shell before that crash.

## Exploit Status

- Local: PASS with CHECK marker verification.
- Remote: Not tested; no host or port were provided.
- Reliability: High locally for the provided binary and host libc/loader.

## Confidence Level

High

## Notes

The exploit uses the system libc and loader because no challenge-specific libc or ld path was provided. If remote deployment uses the same binary but a restrictive shell environment, the ret2win control-flow primitive should still be valid, but shell behavior may vary.
