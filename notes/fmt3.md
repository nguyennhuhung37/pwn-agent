# fmt3

## Target Information

- File: `targets/string/fmt-3/fmt3`
- Main target used: `targets/string/fmt-3/fmt3` because no patched binary was provided.
- File type: ELF 64-bit LSB executable, x86-64, dynamically linked, stripped.
- Protections: Full RELRO, NX enabled, no stack canary, no PIE (`0x400000`).
- Libc: system `/lib/x86_64-linux-gnu/libc.so.6`; no challenge libc was provided.
- Loader: system `/lib64/ld-linux-x86-64.so.2`; no challenge loader was provided.
- Imported functions: `putchar`, `strcpy`, `puts`, `write`, `setbuf`, `system`, `printf`, `memset`, `read`, `__libc_start_main`, `memcpy`, `fflush`, `atol`.

## Summary

The program is a small account manager. Registration and edit store a username and password in stack-backed account fields. The show option prints both fields directly as format strings. The exploit leaks the menu frame pointer with `%6$p`, computes the saved return address slot, places that address in the password field where it becomes printf argument 11, and uses `%11$hn` to redirect the menu function return to the built-in `system("/bin/sh")` helper.

## Important Functions

- `0x4008a6`: hidden shell helper; IDA decompiles it as `return system("/bin/sh");`. The exploit returns to `0x4008aa` to enter at `mov edi, offset "/bin/sh"; call system`.
- `0x400903`: registration path. Reads up to 20 bytes for username and password and copies 40 account bytes back to the caller.
- `0x400b07`: vulnerable show path. Calls `printf(&format)` for username and `printf((char *)&a9 + 4)` for password.
- `0x400b41`: edit path. Reads up to 300 bytes into temporary buffers but only commits input when the low byte of the read count is 1..20.
- `0x400d2b`: menu loop. Option 1 shows account, option 2 edits account, option 3 returns after printing `byebyeT.T`.
- `0x400dd8`: `main`, initializes the account, loops until registration succeeds, then calls the menu loop.

## IDA MCP Evidence

- IDA MCP server was connected to `targets/string/fmt-3/fmt3.i64`, image base `0x400000`, Hex-Rays ready.
- `sub_4008A6` decompilation: `return system("/bin/sh");`; disassembly loads `0x400f38` into `edi` and calls `system`.
- `sub_400B07` decompilation: writes `Welc0me to sangebaimao!\n`, then calls `printf(&format)`, then calls `printf((const char *)&a9 + 4)`.
- `sub_400D2B` decompilation: menu loop dispatches option 1 to `sub_400B07`, option 2 to `sub_400B41`, and option 3 to `sub_400D1A` before returning.
- `main` decompilation shows the account fields are stack locals passed by value into `sub_400D2B`, so the menu loop saved return address is reachable through stack-relative format-string arguments after a frame leak.

## Input Paths

- Confirmed stdin paths: registration username/password, menu option input, edit username/password.
- No command-line, file, network, heap allocation/edit/free/show, or function-pointer input path was observed.
- User-controlled format strings enter through account username/password and reach `printf` in `sub_400B07`.

## Vulnerability

- Type: Format String Vulnerability with stack leak and `%hn` write.
- Location: `sub_400B07` at `0x400b28` and `0x400b39`.
- Root cause: user-controlled account fields are passed directly as `printf` format strings instead of `printf("%s", field)`.
- Impact: arbitrary half-word write to a stack address placed in the password-backed positional argument slot.

## Exploitation Strategy

1. Register a valid account.
2. Edit username to `%6$p.` and show account to leak the menu function frame pointer.
3. Compute `saved_ret = leaked_rbp + 8`; this slot initially contains `0x400e98`.
4. Edit username to `%2218c%11$hn`; `2218 == 0x08aa`.
5. Edit password to `b"AAAA" + p64(saved_ret) + b"BBBBBBBB"`, which places `saved_ret` at username-printf argument 11.
6. Show account to perform the `%hn` write, changing the saved return from `0x400e98` to `0x4008aa`.
7. Choose quit. The menu function prints `byebyeT.T`, returns to `0x4008aa`, and executes `system("/bin/sh")`.
8. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to verify shell command execution.

## Leaks

- Required leak: stack/menu frame pointer via `%6$p`.
- No PIE leak is required because the binary is non-PIE.
- No libc leak is required because the binary imports `system` and contains `/bin/sh`.

## Offsets and Addresses

- Hidden shell helper: `0x4008a6`.
- Practical shell entry: `0x4008aa`.
- Original menu saved return: `0x400e98`.
- Username format-string leak argument: `%6$p`.
- Password raw-address argument during username printf: `%11$...`.
- Saved return slot: `leaked_menu_rbp + 8`.
- Half-word written: `0x08aa` via `%11$hn`.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant existing guidance: `docs/skills-pwn/format-string.md`, especially positional arguments and `%hn` arbitrary-write primitives.
- No new skill file was needed; this is covered by existing format-string guidance.

## Local Verification

Command:

```bash
python3 scripts/fmt3_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
b'byebyeT.T\nEXPLOIT_CHECK_OK\n'
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `error options`
- No original menu prompt after final trigger

Status: PASS

Note: the target process segfaults after the shell exits because control returns through the helper's nonstandard cleanup path, but the success marker is captured from the spawned shell before that crash.

## Exploit Status

- Local: verified with CHECK mode.
- Remote: not tested; no remote host/port were provided.
- Reliability: high locally. Uses a runtime stack leak, so ASLR is handled.

## Confidence Level

High

## Notes

- Full RELRO blocks GOT overwrite, but it does not prevent writing a stack saved return address with `%hn`.
- NX is irrelevant because the exploit reuses the built-in `system("/bin/sh")` helper.
