# oob3 - dream_heaps_patched

## Target Information

- File: `targets/out-of-bounds/oob3/dream_heaps_patched`
- Main target used: patched binary
- Architecture: ELF64 amd64, dynamically linked, not stripped
- Runtime: `targets/out-of-bounds/oob3/ld-2.27.so --library-path targets/out-of-bounds/oob3 targets/out-of-bounds/oob3/dream_heaps_patched`
- Libc: `targets/out-of-bounds/oob3/libc-2.27.so`
- Loader: `targets/out-of-bounds/oob3/ld-2.27.so`
- Note: `libc.so.6` in the target directory was symlinked to `libc-2.27.so` so the supplied loader can resolve the binary's `NEEDED libc.so.6`.

## Protections

- RELRO: Partial RELRO
- Canary: Enabled
- NX: Enabled
- PIE: Disabled, image base `0x3ff000`
- RUNPATH: `.`
- Writable targets: `.got.plt`, `.bss`
- Executable memory: normal RX text/libc mappings only

## Summary

The program is a heap menu for writing, reading, editing, and deleting dreams. The vulnerability is signed out-of-bounds indexing in the global heap pointer and size arrays. There is no lower-bound check and the upper-bound check uses `idx <= INDEX`, allowing negative indexes and future/overlapping indexes. After 8 allocations, `HEAP_PTRS[8]` overlaps `SIZES[0..1]`, which creates a large controlled edit length. That overflow is used for tcache poisoning and then for arbitrary read/write through the global pointer table.

## Important Functions

- `new_dream` at `0x4007e6`: reads a signed size, `malloc(size)`, reads content, stores pointer in `HEAP_PTRS[INDEX]`, stores size in `SIZES[INDEX]`, then increments `INDEX`.
- `read_dream` at `0x4008a2`: asks for signed index and, if `idx <= INDEX`, prints `printf("%s", HEAP_PTRS[idx])`.
- `edit_dream` at `0x400937`: asks for signed index and, if `idx <= INDEX`, reads `SIZES[idx]` bytes into `HEAP_PTRS[idx]`, then writes a trailing NUL at `ptr + size`.
- `delete_dream` at `0x4009ec`: asks for signed index and, if `idx <= INDEX`, calls `free(HEAP_PTRS[idx])`, then clears `HEAP_PTRS[idx]`.
- `main` at `0x400a88`: menu dispatcher.

## IDA MCP Evidence

- IDA survey: 37 total functions, symbols present, base `0x3ff000`, imports include `free`, `puts`, `printf`, `read`, `malloc`, `scanf`, and `exit`.
- IDA globals: `INDEX = 0x60208c`, `HEAP_PTRS = 0x6020a0`, `SIZES = 0x6020e0`.
- `new_dream` pseudocode: `HEAP_PTRS[INDEX] = buf; SIZES[INDEX++] = v1;` with no capacity check.
- `read_dream` pseudocode: only checks `if (v1 <= INDEX)`, then `printf("%s", HEAP_PTRS[v1])`.
- `edit_dream` pseudocode: only checks `if (v1 <= INDEX)`, then `read(0, HEAP_PTRS[v1], SIZES[v1])` and writes `*((char *)buf + size) = 0`.
- `delete_dream` pseudocode: only checks `if (v1 <= INDEX)`, then `free(HEAP_PTRS[v1])`.

## Input Paths

- Stdin menu choice through `scanf("%d")`.
- Allocation size through `scanf("%d")`.
- Dream content through `read(0, buf, size)`.
- Dream index through `scanf("%d")` in read/edit/delete.
- No command-line, file, or network input was found locally.

## Vulnerability

- Type: signed out-of-bounds array access plus heap metadata corruption.
- Location: `read_dream`, `edit_dream`, `delete_dream`, and unbounded `new_dream`.
- Root cause: `idx <= INDEX` is used without `idx >= 0` or per-slot allocation validation, and `new_dream` never checks the maximum number of slots.
- Impact: corrupts/reinterprets global heap metadata; enables tcache poisoning, arbitrary read, arbitrary write, and control-flow hijack through writable GOT.

## Exploitation Strategy

1. Allocate 9 chunks of request size `0x80`. Allocation 8 makes `HEAP_PTRS[8]` overlap `SIZES[0..1]`, so `SIZES[1]` becomes the high dword of a heap pointer (`0x5555` locally), giving `edit(1)` a large overflow length.
2. Free chunks 6 and 7 into the glibc 2.27 tcache bin for chunk size `0x90`.
3. Use `edit(1)` to overflow from chunk 1 into freed chunk 7's tcache `fd`, poisoning it to `HEAP_PTRS` at `0x6020a0`.
4. Allocate twice. The second allocation returns a chunk overlapping the global `HEAP_PTRS` table.
5. Write fake pointers/sizes into `.bss`: index 2 points at `puts@GOT` for a libc leak, index 3 points back at `HEAP_PTRS` to rewrite the table, and index 0 points at `free@GOT` for the final write.
6. Leak `puts`, compute libc base, then rewrite `free@GOT` with libc one-gadget offset `0x10a38c`.
7. Trigger `delete(1)`, which calls `free@plt` and reaches the one-gadget `execve("/bin/sh", rsp+0x70, environ)`.
8. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to the spawned shell and verifies the marker without the original menu.

## Leaks

- Libc leak: `read_dream(2)` prints raw bytes from `puts@GOT`.
- Leak validation: low 12 bits must match `libc.sym.puts`.

## Offsets and Addresses

- `HEAP_PTRS`: `0x6020a0`
- `SIZES`: `0x6020e0`
- `INDEX`: `0x60208c`
- `free@GOT`: `0x602018`
- `puts@GOT`: `0x602020`
- `puts` libc offset: `0x809c0`
- One-gadget used: `libc_base + 0x10a38c`
- Tcache request size: `0x80`, chunk size `0x90`
- Overflow offset from chunk 1 user data to chunk 7 user data: `(7 - 1) * 0x90 = 0x360`

## Skills Knowledge Base

Checked:

- `docs/skills-pwn/advanced-exploits-3.md`: OOB and arbitrary read/write to GOT overwrite patterns.
- `docs/skills-pwn/heap-techniques.md`: heap grooming, tcache poisoning, GOT/write target considerations.
- `docs/skills-pwn/overflow-basics.md`: heap-menu pointer overwrite and index-bound patterns.

No new technique file was added; the exploit uses existing OOB, tcache poisoning, arbitrary read/write, and GOT hijack patterns.

## Local Verification

Command:

```bash
python3 scripts/oob3_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[+] local exploit check passed
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No original `What would you like to do?` menu after trigger
- No original `1: Write dream` menu after trigger
- No `Bye`

Status: PASS

## Exploit Status

- Local: PASS
- Remote: Not tested; no host/port were provided.
- Reliability: High locally with supplied `ld-2.27.so` and `libc-2.27.so`.

## Confidence Level

High

## Notes

- The earlier `system("/bin/sh")` variant executed the marker but returned to the program menu after shell exit, so it was rejected under the strict negative-indicator rule.
- The final one-gadget variant replaces the process with a shell, so `CHECK` captures only the marker and no resumed menu.
