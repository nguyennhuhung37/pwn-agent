# rop8

## Target Information

- File: `targets/stack/rop-8/rop8`
- Main target used: `targets/stack/rop-8/rop8` because no patched binary was provided.
- SHA-256: `c33df49ad429ee12d64590ec3b910f351b600510c26241aa57c27ac7f5d95633`
- Architecture: ELF 64-bit LSB executable, x86-64, dynamically linked, not stripped.
- Interpreter: `/lib64/ld-linux-x86-64.so.2`
- Libc: system libc via `ldd`; no challenge libc was provided.
- Loader: system loader; no challenge loader was provided.
- Remote: not configured; no host/port were provided.

## Protections

- RELRO: Partial RELRO
- Canary: No canary
- NX: Disabled; `GNU_STACK` is `RWE`
- PIE: No PIE, base `0x400000`
- Stack: Executable
- RWX: present
- ASLR impact: stack address changes, but the program leaks the stack buffer pointer at runtime.

## Summary

The binary prints the address of a local stack buffer and then reads `0x400` bytes into that same 16-byte buffer. Because the stack is executable and there is no canary, the exploit overwrites the saved return address with the leaked stack address plus an offset to attacker-supplied shellcode.

## Important Functions

- `main` at `0x400607`: initializes a 16-byte local buffer, prints its address, then reads attacker-controlled input into it.
- Imports: `puts`, `printf`, `read`, `setvbuf`, `__libc_start_main`.

## IDA MCP Evidence

- IDA survey identified module `rop8`, x86-64, base `0x400000`, 22 functions, and strings:
  - `Welcome to CTFHub ret2shellcode!`
  - `What is it : [%p] ?\n`
  - `Input someting : `
- IDA decompiled `main`:

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  _QWORD buf[2]; // [rsp+0h] [rbp-10h] BYREF

  buf[0] = 0;
  buf[1] = 0;
  setvbuf(_bss_start, 0, 1, 0);
  puts("Welcome to CTFHub ret2shellcode!");
  printf("What is it : [%p] ?\n", buf);
  puts("Input someting : ");
  read(0, buf, 0x400u);
  return 0;
}
```

- IDA assembly confirms `buf` is at `[rbp-0x10]`, `read` uses `edx = 0x400`, and the function returns through `leave; ret`.
- IDA data-flow trace for `0x400739` shows the printed `%p` argument comes from `lea rax, [rbp+buf]`, confirming it leaks the stack buffer.
- IDA data-flow trace for `0x40074e` confirms the input prompt is printed immediately before the oversized `read`.

## Input Paths

- Confirmed: stdin reaches `read(0, buf, 0x400)`.
- Confirmed: the same stack buffer is printed with `%p` before input.
- No menu, heap path, file path, network path, function pointer path, or format-string-controlled input was observed.

## Vulnerability

- Type: Stack-based buffer overflow with ret2shellcode.
- Location: `main`, `read(0, buf, 0x400)`.
- Root cause: reads up to 1024 bytes into a 16-byte stack buffer.
- Trigger: send more than 24 bytes after the leak is printed.
- Impact: saved return address control.
- Required primitives:
  - Stack address leak from `printf("...%p...", buf)`.
  - Return address overwrite at offset 24.
  - Executable stack for shellcode execution.

## Exploitation Strategy

1. Receive program output through `Input someting` and parse the leaked buffer address.
2. Build payload:
   - 24 bytes padding from `buf` to saved RIP.
   - Saved RIP = leaked `buf + 32`.
   - `amd64` `/bin/sh` shellcode placed immediately after RIP.
3. Send the payload.
4. In `CHECK` mode, send `echo EXPLOIT_CHECK_OK; exit` to the spawned shell.
5. Treat the exploit as successful only if the marker is captured and the original prompt is absent after control transfer.

## Leaks

- Stack leak: `printf("What is it : [%p] ?\n", buf)` leaks the exact stack buffer address.
- No PIE/libc leak is required.

## Offsets and Addresses

- `main`: `0x400607`
- `read@plt`: `0x400500`
- `printf@plt`: `0x4004f0`
- Stack buffer: `[rbp-0x10]`
- Buffer size: 16 bytes
- Read size: `0x400`
- Offset to saved RIP: 24 bytes
- Shellcode entry: leaked buffer address + 32

## Skills Knowledge Base Checked

- `docs/skills-pwn/rop-and-shellcode.md`: shellcode and small-buffer shellcode guidance.
- `docs/skills-pwn/overflow-basics.md`: stack overflow guidance.
- `docs/skills-pwn/SKILL.md`: pwn index mentions stack/global buffer overflow and related patterns.
- No new technique file was needed; this is a standard ret2shellcode case.

## Local Verification

Command:

```bash
python3 scripts/rop8_exploit.py CHECK
```

Also verified from the `scripts/` directory:

```bash
cd scripts && python3 rop8_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[+] Starting local process '/home/hung/pwn-agent/targets/stack/rop-8/rop8': pid 24886
[*] leaked stack buffer: 0x7ffc8ac2f2b0
[*] returning to shellcode at 0x7ffc8ac2f2d0
[+] local exploit check passed
b' : \nEXPLOIT_CHECK_OK\n'
```

Negative indicators checked:

- No repeated `Welcome to CTFHub ret2shellcode` prompt after exploitation.
- No repeated `What is it` prompt after exploitation.
- No repeated `Input someting` prompt after exploitation.
- No `Access denied`.
- No `Invalid choice`.
- No `Choice:`.
- No `Bye`.

Status: PASS

## Exploit Status

- Local: verified with `CHECK`; marker observed from shell.
- Remote: not tested; host/port were not provided.
- Reliability: high locally because the target leaks the stack address every run and NX is disabled.

## Confidence Level

High

## Notes

- Runtime setup uses the system loader/libc. If remote uses a differently configured target with NX enabled or without the stack leak, this exploit path would need to be revisited.
