# rop7

## Target Information

- File: `targets/stack/rop-7/rop7`
- Main target used: original target binary; no patched binary was provided.
- Architecture: ELF64 x86-64, dynamically linked, not stripped.
- Libc: system libc from `/lib/x86_64-linux-gnu/libc.so.6`; no challenge libc was provided.
- Loader: system `/lib64/ld-linux-x86-64.so.2`; no challenge loader was provided.
- Remote: not provided.

## Protections

- RELRO: Partial RELRO
- Stack canary: No canary
- NX: Enabled
- PIE: No PIE, image base `0x400000`
- SHSTK/IBT notes are present in checksec output, but local ROP execution is still possible in this environment.
- Writable memory: `.bss` includes global `str` at `0x404090`.
- Executable memory: `.text` is executable; stack is non-executable.

## Summary

The program prints two prompts, reads up to `0x200` bytes from stdin into a 16-byte stack buffer, prints `bye!`, and returns. The oversized `read` gives saved return address control at offset 24. Since the binary is non-PIE and includes helper functions/gadgets, the exploit uses ROP to write `sh` into the zeroed global buffer `str`, then calls `shell(str)`, which wraps `system(str)`.

## Important Functions

- `main` at `0x40126d`: initializes stdio, prints prompts, and performs the vulnerable `read`.
- `write_str` at `0x401196`: copies six argument bytes into global `str[0..5]`.
- `shell` at `0x4011eb`: calls `system(a1)`.
- `gadgets` at `0x401251`: intentional gadget cluster for argument setup.

## IDA MCP Evidence

- IDA MCP `survey_binary` reported module `rop7`, base `0x400000`, 28 functions, imports including `puts`, `setbuf`, `system`, and `read`, and writable `.bss` from `0x404060` to `0x4040a0`.
- IDA MCP decompiled `main` as:

```c
_BYTE buf[16];
initial(argc, argv, envp);
puts("welcome to ROP");
puts("input your name plz");
read(0, buf, 0x200u);
puts("bye!");
return 0;
```

- IDA MCP decompiled `shell` as `return system(a1);`.
- IDA MCP decompiled `write_str` as writing six argument bytes into `str`, `byte_404091`, `byte_404092`, `byte_404093`, `byte_404094`, and `byte_404095`.
- IDA MCP disassembly for `gadgets` showed useful pop gadgets around `0x401259` through `0x401269`.
- IDA MCP xrefs showed `.read` is referenced at `0x4012b9` from `main`, `.system` is referenced at `0x401202` from `shell`, and `str` is written at `0x4011b5` from `write_str`.

## Input Paths

- Confirmed stdin path: `read(0, buf, 0x200)` in `main`.
- No command-line, file, network, heap, format-string, function-pointer, or menu input paths were found.

## Vulnerability

- Type: Stack-based buffer overflow with ROP.
- Location: `main`, `read(0, buf, 0x200)`.
- Root cause: 512-byte read into a 16-byte stack buffer.
- Trigger: Send more than 24 bytes to overwrite saved RIP.
- Impact: Control flow hijack to binary gadgets/functions.

## Exploitation Strategy

1. Overflow `buf` and overwrite saved RIP at offset 24.
2. Use binary gadgets to set `rdi='s'`, `rsi='h'`, `rdx=0`, `rcx=0`, `r8=0`, and `r9=0`.
3. Call `write_str` so global `str` becomes `sh\0`.
4. Set `rdi = str`.
5. Use a single `ret` gadget for amd64 stack alignment.
6. Call `shell(str)`, which executes `system("sh")`.
7. In CHECK mode, send `echo EXPLOIT_CHECK_OK; exit` to the spawned shell and verify the marker.

## Leaks

No leak is required because the binary is non-PIE and the exploit uses only binary-local addresses plus the PLT-backed `system` wrapper.

## Offsets and Addresses

- Offset to saved RIP: `24`
- `write_str`: `0x401196`
- `shell`: `0x4011eb`
- `str`: `0x404090`
- `pop rdi; ret`: `0x401259`
- `pop rdi; pop rsi; ret`: `0x40125b`
- `pop rdx; ret`: `0x40125e`
- `pop rcx; ret`: `0x401261`
- `pop r8; pop r9; pop r10; ret`: `0x401263`
- Alignment `ret`: `0x40101a`

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance: `docs/skills-pwn/rop-and-shellcode.md`, especially ROP chain building and stack-alignment considerations.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/rop7_exploit.py CHECK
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
- No original `welcome to ROP` or `input your name plz` prompt after trigger

Status: PASS

## Exploit Status

- Local: PASS
- Remote: Not tested; host/port were not provided.
- Reliability: Stable locally; depends only on fixed non-PIE binary addresses.

## Confidence Level

High

## Notes

GDB confirmed the chain reaches `write_str`, writes `73 68 00 00 00 00` at `0x404090`, and reaches `shell` with `rdi = 0x404090`. The extra `ret` before `shell` is required to keep stack alignment correct for the libc `system` call path. The local process exits with SIGSEGV after the spawned shell exits because the ROP chain does not provide a clean post-`shell` return address; CHECK still passes because the marker is produced by the exploited shell before that exit.
