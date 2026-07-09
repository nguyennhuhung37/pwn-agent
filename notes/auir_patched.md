# auir_patched

## Target Information

- File: `targets/heap/heap-6/auir_patched`
- Main target used: patched binary `targets/heap/heap-6/auir_patched`
- Architecture: amd64 ELF, stripped, dynamically linked, interpreter `./ld-2.23.so`
- Libc: `targets/heap/heap-6/libc-2.23.so`
- Loader: `targets/heap/heap-6/ld-2.23.so`
- Runtime support used locally: old `libstdc++.so.6` and `libgcc_s.so.1` symlinked into a temporary runtime directory because the target directory contains a zero-byte `libc.so.6` placeholder and host C++ runtime requires newer glibc symbols.
- Remote: not provided

## Protections

- Partial RELRO
- No stack canary
- NX enabled
- No PIE (`0x400000` code, writable GOT at `0x605000`)
- RUNPATH includes `$ORIGIN`

## Summary

The binary is a menu-driven heap challenge with create, destroy, fix, and display operations. The destroy operation frees a heap pointer without clearing the global pointer table, giving UAF display and double-use behavior. The fix operation reads an attacker-supplied size into an existing allocation without checking the original allocation size, giving a heap overflow.

## Important Functions

- `main` at `0x4023e0`: prints menu and dispatches options 1-5.
- `sub_400EA0`: create zealot. Reads size, calls `malloc(size)`, reads exactly that size, stores pointer at `0x605310 + count * 8`.
- `sub_401300`: destroy zealot. Reads index and calls `free(ptr_table[index])`; does not clear the entry.
- `sub_401680`: fix zealot. Reads index and new size, then `read(0, ptr_table[index], size)` without allocation-size validation.
- `sub_402060`: display skills. Writes 8 bytes from `ptr_table[index]`.

## IDA MCP Evidence

- IDA survey: stripped amd64 ELF, image base `0x3fa000`, imports include `malloc`, `free`, `read`, `write`, C++ iostream functions; `.got.plt` is writable.
- IDA `sub_400EA0`: decompiler and disassembly show `malloc(v8)`, `read(0, allocated_ptr, requested_size)`, and storing into global table `0x605310`.
- IDA `sub_401300`: decompiler shows `free(*(&buf + index))`; disassembly at `0x401496` loads `QWORD PTR [rdi*8+0x605310]` and calls `free@plt`.
- IDA `sub_401680`: disassembly at `0x401acf`/`0x401adb` loads `ptr_table[index]` and uses the newly entered size as `read` length.
- IDA `sub_402060`: disassembly at `0x402237` loads `ptr_table[index]`, then `write(1, ptr, 8)`.

## Input Paths

- Menu choice via `std::cin >> int`.
- Create size via `std::cin >> int`, content via `read`.
- Destroy index via `std::cin >> int`.
- Fix index and size via `std::cin >> int`, replacement content via `read`.
- Display index via `std::cin >> int`, 8-byte leak via `write`.

## Vulnerability

- Type: Use-after-free plus heap overflow.
- Location: `sub_401300` leaves freed pointers in `ptr_table`; `sub_401680` trusts attacker-controlled edit size.
- Root cause: no pointer clearing, no bounds checking against original allocation size.
- Impact: libc leak via freed unsorted chunk, unsafe unlink to pivot the global pointer table, arbitrary write, GOT overwrite.

## Exploitation Strategy

1. Allocate a large chunk and a guard chunk.
2. Free the large chunk and display it to leak the unsorted-bin fd pointer (`main_arena+88`).
3. Compute libc base with `leak - (__malloc_hook + 0x68)`.
4. Allocate adjacent `0x80` chunks and place a fake chunk inside the first.
5. Overflow into the next chunk header, clear `PREV_INUSE`, and set `prev_size`.
6. Free the next chunk to trigger unsafe unlink. The fake `fd`/`bk` target `ptr_table[3]`, making it point near the pointer table.
7. Use fix on index 3 to set `ptr_table[3] = free@GOT`.
8. Use fix on index 3 again to write `system` to `free@GOT`.
9. Free a chunk containing `/bin/sh`.

## Leaks

- Leak source: display on a freed large chunk.
- Observed CHECK leak: `0x73429fdc4b78`.
- Libc base formula: `leak - 0x3c4b78`.
- Observed CHECK libc base: `0x73429fa00000`.

## Offsets and Addresses

- Pointer table: `0x605310`
- `free@GOT`: `0x605060`
- `__malloc_hook`: `0x3c4b10`
- Unsorted fd offset: `0x3c4b78`
- `system`: `0x45390`

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant references found in `docs/skills-pwn/heap-techniques.md`: UAF, fastbin/double-free, unsorted-bin leak/attack, hook overwrite, and arbitrary read/write patterns.
- Relevant references found in `docs/skills-pwn/field-notes.md`: UAF, fastbin, unsorted-bin, and heap-overflow patterns.
- No new technique file added; this is a standard libc 2.23 UAF/overflow plus unsafe-unlink/GOT-overwrite chain.

## Local Verification

Command:

```bash
python3 scripts/auir_patched_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[*]BREAKING....
EXPLOIT_CHECK_OK
[*]SUCCESSFUL!
|-------------------------------|
[1]MAKE ZEALOTS
[2]DESTROY ZEALOTS
[3]FIX ZEALOTS
[4]DISPLAY SKILLS
[5]GO HOME
|-------------------------------|
>>
```

Negative indicators checked:

- Original menu appeared after the shell command exited.
- Therefore CHECK mode exits non-zero.

Status: FAIL

## Exploit Status

- Local: exploit reaches command execution and prints the marker, but strict CHECK fails because the parent program returns to the original menu after the spawned `/bin/sh` exits.
- Remote: not tested; no host/port provided.
- Reliability: command execution path is demonstrated locally, but strict shell persistence verification is not satisfied.

## Confidence Level

Low, because AGENTS.md requires negative indicators to be absent and local CHECK failed.

## Notes

The exploit script intentionally treats the menu reappearing as failure even though `EXPLOIT_CHECK_OK` is printed from the hijacked `system("/bin/sh")` state. This is stricter than many CTF writeups but matches the required verification rule.
