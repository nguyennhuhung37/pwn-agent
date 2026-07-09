# rop6

## Target Information

- File: `targets/stack/rop-6/rop6`
- Main target used: `targets/stack/rop-6/rop6` because no patched binary was provided.
- Architecture: amd64, dynamically linked ELF, not stripped.
- Protections: No RELRO, no stack canary, NX enabled, no PIE (`0x400000` base).
- Libc: system `/lib/x86_64-linux-gnu/libc.so.6` via normal loader resolution; no challenge libc was provided.
- Loader: `/lib64/ld-linux-x86-64.so.2`; no challenge loader was provided.
- Imports: `system`, `read`, `__libc_start_main`, `__gmon_start__`.
- Interesting strings/data: `echo Input:` at `0x4006d4`, `echo 'Hello World!'` at `0x4006e0`, `/bin/sh` at `0x600a90` (`hint`).

## Summary

The program prints an input prompt by calling `system("echo Input:")`, then reads attacker-controlled stdin into a fixed 128-byte stack buffer. The read length is 512 bytes, so saved RBP and saved RIP are overwritten. Because the binary is non-PIE and has no canary, the exploit directly returns into a small ROP chain that calls `system("/bin/sh")`.

## Important Functions

- `main` at `0x400620`: calls `vulnerable_function`, then normally calls `system("echo 'Hello World!'")`.
- `vulnerable_function` at `0x4005f6`: allocates `buf[128]`, prints `Input:`, then calls `read(0, buf, 0x200)`.
- `__libc_csu_init` at `0x400650`: contains useful pop gadgets; the exploit uses `pop rdi; ret` at `0x4006b3`.

## IDA MCP Evidence

- IDA MCP health: loaded `rop6.i64`, imagebase `0x400000`, Hex-Rays ready.
- IDA MCP survey: amd64 module, 20 functions, imports include `system` and `read`, writable `.data` contains global `hint`, and executable `.text` is fixed because PIE is disabled.
- IDA MCP `vulnerable_function` pseudocode:

```c
ssize_t vulnerable_function()
{
  _BYTE buf[128]; // [rsp+0h] [rbp-80h] BYREF

  system("echo Input:");
  return read(0, buf, 0x200u);
}
```

- IDA MCP `main` pseudocode:

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  vulnerable_function();
  return system("echo 'Hello World!'");
}
```

- IDA MCP xrefs: `main` calls `vulnerable_function` at `0x400634`; `vulnerable_function` references `echo Input:` at `0x4005fe`; `main` references `echo 'Hello World!'` at `0x400639`.

## Input Paths

- Confirmed: stdin reaches `read(0, buf, 0x200)` in `vulnerable_function`.
- No command-line, file, network, heap, menu, format-string, or attacker-controlled indirect-call path was found in this small binary.

## Vulnerability

- Type: Stack Buffer Overflow / direct ROP.
- Location: `vulnerable_function`, `read(0, buf, 0x200)`.
- Root cause: 512 bytes are read into a 128-byte stack buffer.
- Trigger: send more than 136 bytes after the `Input:` prompt.
- Impact: saved RIP control.
- Relevant mitigations: NX blocks injected shellcode, but no canary and no PIE allow fixed-address code reuse.

## Exploitation Strategy

1. Wait for `Input:\n`.
2. Send `0x80 + 8 = 136` bytes to fill the stack buffer and saved RBP.
3. Return to a plain `ret` at `0x4004a1` for amd64 stack alignment before `system`.
4. Use `pop rdi; ret` at `0x4006b3` to set `RDI = 0x600a90`.
5. Call `system@plt` at `0x4004c0`, which executes `/bin/sh`.
6. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` and verifies the marker with `recvall()`.

## Leaks

No leak is required. ASLR affects libc, but the exploit calls the binary's fixed `system@plt` and uses the binary's fixed `.data` `/bin/sh` string.

## Offsets and Addresses

- Offset to saved RIP: `136` bytes (`0x80` buffer + `8` saved RBP).
- Alignment gadget: `ret` at `0x4004a1`.
- Argument gadget: `pop rdi; ret` at `0x4006b3`.
- Command string: `/bin/sh` at `0x600a90` (`hint`).
- `system@plt`: `0x4004c0`.
- `read@plt`: `0x4004d0`.
- `vulnerable_function`: `0x4005f6`.
- `main`: `0x400620`.

## Skills Knowledge Base

- Checked `docs/skills-pwn`.
- Relevant guidance used:
  - `docs/skills-pwn/overflow-basics.md`: no PIE plus no canary allows direct ROP; use stack alignment before libc calls.
  - `docs/skills-pwn/rop-and-shellcode.md`: use `pop rdi; ret` and shell marker verification after ROP-spawned shells.
- Checked `docs/skills-rev`; no additional reverse-specific technique was required.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/rop6_exploit.py CHECK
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
- No `Hello World!`
- No repeated original input prompt

Status: PASS

## Exploit Status

- Local: PASS with CHECK marker verification.
- Remote: Not tested; no host or port were provided.
- Reliability: High locally for the provided binary and host libc/loader.

## Confidence Level

High

## Notes

The exploit uses the system libc and loader because no challenge-specific libc or ld path was provided. If a remote service exposes the same binary, the direct ROP path should still be valid because the final call goes through `system@plt` and fixed binary data, but remote shell behavior depends on the service wrapper.
