# rop4

## Target Information

- Main target used: `targets/stack/rop-4/rop4`
- Optional libc/loader/patched/original/remote: not provided; placeholders were empty.
- File type: ELF 32-bit LSB executable, Intel 80386, statically linked, not stripped.
- Architecture: i386
- Libc: statically linked into the binary.
- Loader: none; `ldd` reports `not a dynamic executable`.
- Runtime setup: local process executes `targets/stack/rop-4/rop4` directly from `targets/stack/rop-4`.

## Protections

- RELRO: Partial RELRO
- Stack canary: None
- NX: Enabled
- PIE: Disabled, base `0x8048000`
- GNU_STACK: RW, not executable
- Writable memory: RW load segment around `0x080eef90`; `.bss` starts at `0x080efc80`.
- Executable memory: RX load segment including `.text`.
- ASLR impact: binary addresses are stable because PIE is disabled and libc is statically linked into the executable.

## Summary

`main` clears a global byte, calls `be_nice_to_people`, then calls `vulnerable_function`. The vulnerable function reads `0x200` bytes from stdin into a 136-byte stack buffer. With no canary and stable static addresses, the exploit overwrites saved EIP and directly calls the linked `execve("/bin/sh", NULL, NULL)` function.

Relevant skill checked: `docs/skills-pwn/rop-and-shellcode.md`, especially ROP chain building and shell interaction after `execve`.

## Important Functions

- `vulnerable_function` at `0x08048f3b`: reads attacker-controlled stdin into a fixed stack buffer.
- `be_nice_to_people` at `0x08048f64`: calls `getegid()` and `setresgid(gid, gid, gid)`.
- `main` at `0x08048f8d`: clears `exec_string`, calls `be_nice_to_people`, then returns the result of `vulnerable_function`.
- `execve` at `0x080ad110`: statically linked libc function used as the final control-flow target.
- `exit` at `0x08049820`: return address after `execve` if it fails.

## IDA MCP Evidence

- `server_health` reported IDB `targets/stack/rop-4/rop4.i64`, module `rop4`, input path `targets/stack/rop-4/rop4`, image base `0x8048000`, auto-analysis ready, and Hex-Rays ready.
- `survey_binary` reported 32-bit architecture, image size `0xa9494`, MD5 `1335faffcedb7c31f82b4604f589028f`, SHA256 `33d814510ee7d11123898b45987f03cb21175f3324769d663c1bba815116af20`, 1168 named functions, 979 strings, and RX `.text` at `0x8048300-0x80c534c`.
- `analyze_component(main, vulnerable_function, be_nice_to_people)` reported:
  - `main` calls `be_nice_to_people` and `vulnerable_function`.
  - `vulnerable_function` calls `read`.
  - `be_nice_to_people` calls `getegid` and `setresgid`.
- `vulnerable_function` decompilation:

```c
int vulnerable_function()
{
  _BYTE v1[136]; // [esp+10h] [ebp-88h] BYREF

  return read(0, v1, 512); /*0x8048f62*/
}
```

- `main` decompilation:

```c
int __cdecl main(int argc, const char **argv, const char **envp)
{
  LOBYTE(exec_string) = 0; /*0x8048f93*/
  be_nice_to_people(); /*0x8048f9a*/
  return vulnerable_function(); /*0x8048fa4*/
}
```

- `be_nice_to_people` decompilation:

```c
int be_nice_to_people()
{
  int v1; // [esp+1Ch] [ebp-Ch]

  v1 = getegid(); /*0x8048f6f*/
  return setresgid(v1, v1, v1); /*0x8048f8b*/
}
```

## Input Paths

- Confirmed: stdin reaches `read(0, stack_buf, 0x200)` in `vulnerable_function`.
- Not present in the challenge logic: menu input, command-line parsing, file parsing, network handling, heap allocation/edit/free/show paths, format string input, or user-controlled function pointers.

## Vulnerability

- Type: Stack-based buffer overflow with static ret2libc-style call to `execve`.
- Location: `vulnerable_function` at `0x08048f3b`.
- Root cause: `read` accepts 512 bytes into a 136-byte local buffer.
- Required trigger: send more than 140 bytes to overwrite saved EIP.
- Impact: attacker controls the saved return address and the i386 cdecl stack arguments.
- Why exploitable: no stack canary blocks the overwrite; NX only prevents stack shellcode, but the statically linked `execve` function and `/bin/sh` string are available at stable non-PIE addresses.

## Exploitation Strategy

1. Overflow 136 bytes of buffer plus 4 bytes of saved EBP.
2. Set saved EIP to `execve`.
3. Set the post-`execve` return address to `exit`.
4. Provide stack arguments for i386 cdecl:
   - `filename = 0x080cbf4f`, the static `/bin/sh\x00` string.
   - `argv = 0`
   - `envp = 0`
5. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` after the hijack and verifies the marker appears in shell output.

## Leaks

- No leak is required because the executable is static and non-PIE.

## Offsets and Addresses

- Overflow offset: `140`
- `vulnerable_function`: `0x08048f3b`
- `main`: `0x08048f8d`
- `execve`: `0x080ad110`
- `exit`: `0x08049820`
- `/bin/sh\x00`: `0x080cbf4f`
- `.bss`: `0x080efc80`
- Useful gadgets observed but not needed:
  - `ret`: `0x080481cb`
  - `pop esi; pop edi; pop ebp; ret`: `0x0804859c`

## Local Verification

Command:

```bash
python3 scripts/rop4_exploit.py CHECK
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

Status: PASS

## Exploit Status

- Local: PASS with strict CHECK mode.
- Remote: Not tested; HOST and PORT were empty placeholders.
- Reliability: Stable locally because no address leak is required and the binary is non-PIE/static.

## Confidence Level

High

## Notes

- No new skill file was needed because the technique is covered by the existing ROP knowledge base.
