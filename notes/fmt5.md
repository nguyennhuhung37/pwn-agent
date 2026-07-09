# fmt5

## Target Information

- File: `targets/string/fmt-5/fmt5_patched`
- Original: `targets/string/fmt-5/fmt5`
- Architecture: ELF 32-bit LSB i386, dynamically linked, not stripped
- Protections: Partial RELRO, NX enabled, no PIE, no stack canary reported by checksec
- Libc: `targets/string/fmt-5/libc6_2.35-0ubuntu3.4_i386.so`
- Loader: not provided; local testing uses the system `/lib/ld-linux.so.2`
- Runtime setup: run from `targets/string/fmt-5` so `RUNPATH=.` resolves local `libc.so.6 -> libc6_2.35-0ubuntu3.4_i386.so`

## Summary

The program prints `Do you know repeater?`, then loops forever reading up to 100 bytes from stdin into a stack buffer and calling `printf(buf)`. This is a direct format string vulnerability. Because the binary is non-PIE and has partial RELRO, the writable `printf@GOT` entry can be overwritten with libc `system`. The next loop iteration calls `printf@plt(buf)`, which dispatches to `system(buf)`.

## Important Functions

- `main` at `0x0804854b`: configures unbuffered streams, prints the banner, loops over `read`, `printf`, and `putchar`.
- `read@plt` at `0x080483f0`: reads attacker-controlled stdin bytes into `buf`.
- `printf@plt` at `0x08048400`: vulnerable sink and later hijacked dispatch point.
- `putchar@plt` at `0x08048430`: prints a newline after each vulnerable `printf`.

## IDA MCP Evidence

- IDA MCP `survey_binary`: module `fmt5_patched`, image base `0x8047000`, 32-bit, `.got.plt` is writable at `0x0804a000-0x0804a024`, `.text` is executable, `.bss` is writable.
- IDA MCP `survey_binary`: imports include `setbuf`, `read`, `printf`, `puts`, `__libc_start_main`, and `putchar`.
- IDA MCP `analyze_function main`: decompilation shows `char buf[100]` and an infinite loop:
  - `read(0, buf, 0x64u);`
  - `printf(buf);`
  - `putchar(10);`
- IDA MCP `analyze_function main`: the only user-controlled data path is stdin into `buf`, then directly into the `printf` format argument.

## Input Paths

- Confirmed stdin path: `read(0, buf, 0x64)` accepts raw attacker-controlled bytes.
- Confirmed format sink: `printf(buf)` interprets those bytes as a format string.
- No command-line, file, network, heap allocation/edit/free/show, or function-pointer input path was observed.

## Vulnerability

- Type: Format String Vulnerability with libc leak and GOT overwrite.
- Location: `main`, call at `0x080485ca`, `printf(buf)`.
- Root cause: attacker-controlled bytes are passed as the first argument to `printf` instead of a fixed format like `printf("%s", buf)`.
- Trigger condition: send a crafted format string through stdin.
- Impact: arbitrary read via `%s` and arbitrary write via `%hn`, enabling control-flow hijack through writable GOT.

## Exploitation Strategy

1. Use `%10$.4s` with `printf@GOT` appended at stack argument 10 to leak the resolved libc `printf` address.
2. Compute libc base using the provided libc: `libc_base = leaked_printf - libc.symbols["printf"]`.
3. Compute `system = libc_base + libc.symbols["system"]`.
4. Use `fmtstr_payload(6, {printf@GOT: system}, write_size="short")` to overwrite `printf@GOT`.
5. Drain the large format-padding output until the loop newline.
6. Send `/bin/sh\x00`; the next `printf@plt(buf)` call becomes `system("/bin/sh")`.
7. In CHECK mode, send `echo EXPLOIT_CHECK_OK; exit` and require the marker in captured output.

## Leaks

- Leak target: `printf@GOT` at `0x0804a014`.
- Leak format: `LEAK:%10$.4s:END` with `0x0804a014` placed 16 bytes into the input buffer.
- Format argument facts: the buffer starts at argument 6; a dword at buffer offset 16 is argument 10.

## Offsets and Addresses

- `printf@GOT`: `0x0804a014`
- Format string base offset for writes: `6`
- Appended leak address argument: `10`
- Provided libc `printf`: `0x57a90`
- Provided libc `system`: `0x48170`
- Provided libc `/bin/sh`: `0x1bd0f5` (not required because the exploit sends `/bin/sh`)

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev` for format-string guidance.
- Relevant existing guidance: `docs/skills-pwn/format-string.md`, especially positional arguments, `%s` leaks, `%hn` arbitrary writes, and GOT overwrite patterns.
- No new skill file was needed; this challenge uses covered format-string techniques.

## Local Verification

Command:

```bash
python3 scripts/fmt5_exploit.py CHECK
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

- No `Do you know repeater?`
- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`
- No `not found`

Status: PASS

## Exploit Status

- Local: PASS with provided libc loaded through `RUNPATH=.` from the target directory.
- Remote: Not tested; host and port were not provided.
- Reliability: Stable locally. The trigger uses `/bin/sh\x00` to prevent stale bytes from the raw `read()` buffer from being interpreted by the shell.

## Confidence Level

High

## Notes

- `checksec` reports no canary. IDA shows a `gs:0x14` read stored in a local, but `main` is an infinite loop with no canary-checking epilogue on the reachable path.
- The provided dynamic linker path was empty, so the script does not force a custom loader. It sets the process working directory to `targets/string/fmt-5` so the patched binary loads the provided libc symlink.
