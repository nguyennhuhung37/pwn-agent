# babyheap

## Target Information

- File: `targets/heap/heap-7/babyheap_patched`
- Architecture: x86-64 ELF PIE, stripped
- Build ID: `afa4d4d076786b1a690f1a49923d1e054027e8e7`
- Protections: Full RELRO, stack canary, NX, PIE, FORTIFY
- Libc: `targets/heap/heap-7/libc.so` (`GNU C Library (Ubuntu GLIBC 2.29-0ubuntu2)`)
- Loader: `targets/heap/heap-7/ld-2.29.so`
- Runtime setup: local exploit creates `/tmp/babyheap_heap7_runtime` with `libc.so.6` symlinked to the real provided `libc.so` because the provided `targets/heap/heap-7/libc.so.6` is a zero-byte placeholder.
- Remote: not provided.

## Summary

The target is the DEF CON Quals 2019 `babyheap` style menu heap challenge. It supports allocate, free, show, and exit. Allocation has a one-byte overflow: after storing the requested size, the content loop writes byte `size` before stopping, so a request of `0xf8` writes `0xf9` bytes into a `0x100` chunk and can overwrite the next chunk's size LSB.

The exploit first fills the `0x180` tcache bin and leaks libc from an unsorted-bin split. It then corrupts a `0x100` chunk size from `0x101` to `0x181`, causing that chunk to enter the wrong tcache bin. Reallocating it as a large chunk overlaps a neighboring freed tcache chunk and poisons its `next` pointer to `__malloc_hook`. A one-gadget is written to `__malloc_hook`, and the next `malloc` spawns a shell.

## Important Functions

- `main` at `0x17be`: sets buffering for `stdout`, `stdin`, `stderr`, then calls the menu loop.
- `sub_151B` at `0x151b`: menu loop. Accepts command bytes `M`, `F`, `S`, `E`.
- `sub_1223` at `0x1223`: allocation handler.
- `sub_13CC` at `0x13cc`: free handler.
- `sub_143C` at `0x143c`: show handler.
- `sub_11C5` at `0x11c5`: numeric input helper using `read(0, buf, 4)` and `strtol`.

## IDA MCP Evidence

- `survey_binary` confirmed PIE image base `0x0`, `.text` at `0x10e0-0x1881`, writable `.bss` at `0x4020-0x4100`, imports for `malloc`, `free`, `read`, `memset`, `strtol`, `puts`, `__printf_chk`, and no process/network/file APIs.
- `main` decompilation shows only `setvbuf` calls followed by `sub_151B()`.
- `sub_151B` decompilation shows the menu strings and dispatch to `sub_1223` for `M`, `sub_13CC` for `F`, `sub_143C` for `S`, and exit for `E`.
- `sub_1223` disassembly shows requested sizes `1..0x178`; requests `<= 0xf8` call `malloc(0xf8)`, larger requests call `malloc(0x178)`. The requested size is stored beside the pointer in `qword_4060`.
- `sub_1223` content loop writes `dl` to `[chunk + rbx]`, then increments `rbx`, and only exits when the previous `rbx` equals the requested size. This confirms a one-byte overflow.
- `sub_13CC` decompilation checks index `<= 9`, zeroes `stored_size` bytes with `memset`, calls `free`, then clears the table pointer and size.
- `sub_143C` disassembly checks index `<= 9` and calls `puts(chunk_ptr)`, providing an unterminated string leak primitive for allocated chunks.
- `sub_11C5` decompilation confirms numeric input enters via stdin and is parsed with `strtol`.

## Input Paths

- User command: stdin, `read(0, command_buf, 2)`.
- Allocation size: stdin, `read(0, 4-byte stack buffer, 4)` then `strtol`.
- Allocation content: stdin, repeated one-byte `read(0, buf, 1)` until newline, NUL, or after the off-by-one write.
- Free/show index: stdin through the same numeric input helper.

## Vulnerability

- Type: Heap off-by-one overflow into next chunk metadata.
- Location: `sub_1223` allocation content loop.
- Root cause: loop writes at offset `requested_size` before stopping, while the backing allocation is only `0xf8` or `0x178` user bytes.
- Impact: corrupt the low byte of the next chunk's size field. In the exploit, `0x101` is changed to `0x181`, placing a `0x100` chunk in the `0x180` tcache bin and creating overlap.
- Mitigations: Full RELRO prevents GOT overwrite; NX prevents shellcode; PIE/ASLR require a libc leak; tcache key checks prevent trivial double-free but do not prevent this cross-bin poisoning.

## Exploitation Strategy

1. Allocate seven `0x178` chunks, one additional `0x178` chunk for unsorted, and two guards.
2. Free the first eight chunks. Seven fill the `0x180` tcache bin; the eighth goes to unsorted.
3. Allocate `0xf8` with empty content so malloc splits the unsorted chunk without overwriting its stale fd/bk data.
4. Show index `0` to leak the unsorted-bin pointer and compute libc base using offset `0x1e4e10`.
5. Allocate one `0x178` chunk to reduce the `0x180` tcache count.
6. Allocate three adjacent `0xf8` chunks at indices `2`, `3`, and `4`.
7. Free index `4`, then index `2`.
8. Reallocate index `2` with `0xf8` bytes plus `0x81`, corrupting index `3` chunk size from `0x101` to `0x181`.
9. Free index `3`; it enters the `0x180` tcache bin even though its physical size is `0x100`.
10. Allocate `0x178` from that poisoned bin. This overlaps freed index `4`, and content at offset `0x100` overwrites index `4`'s tcache `next` pointer with `__malloc_hook`.
11. Pop index `4`, then allocate again to receive a pointer to `__malloc_hook`.
12. Write one-gadget `libc_base + 0xe2383` to `__malloc_hook`.
13. Trigger another malloc and verify shell command execution.

## Leaks

- Leak source: `puts` on an allocated chunk split from unsorted.
- Leaked value: unsorted-bin list head pointer.
- Libc base formula: `libc_base = leak - 0x1e4e10`.

## Offsets and Addresses

- Global chunk table: `qword_4060` in PIE `.bss`.
- `__malloc_hook`: libc offset `0x1e4c30`.
- One-gadget: libc offset `0xe2383`.
- Unsorted-bin leak offset used: `0x1e4e10`.
- `/bin/sh`: libc offset `0x1afb84` (not used by final script).
- `system`: libc offset `0x52fd0` (not used by final script).

## Local Verification

Command:

```bash
python3 scripts/babyheap_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
[x] Starting local process '/tmp/babyheap_heap7_runtime/ld-2.29.so'
[+] Starting local process '/tmp/babyheap_heap7_runtime/ld-2.29.so': pid 2302
[*] unsorted-bin leak: 0x7b5014269e10
[*] libc base: 0x7b5014085000
[x] Receiving all data
[x] Receiving all data: 0B
[x] Receiving all data: 17B
[*] Process '/tmp/babyheap_heap7_runtime/ld-2.29.so' stopped with exit code 0 (pid 2302)
[+] Receiving all data: Done (17B)
b'EXPLOIT_CHECK_OK\n'
[+] local exploit check passed
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Command:\n> `
- No `Show Error`
- No `Free Error`
- No `Malloc Error`
- No original menu after shell trigger

Status: PASS

## Exploit Status

- Local: PASS with provided `ld-2.29.so` and provided `libc.so`.
- Remote: Not tested; no host/port provided.
- Reliability: High locally. The leak and one-gadget path were verified through CHECK mode.

## Confidence Level

High

## Notes

- The exploit uses the patched binary as requested.
- The `libc.so.6` file in the target directory is empty, so the script does not use it directly. It uses `libc.so` and creates a runtime `libc.so.6` symlink.
- The public DEF CON Quals 2019 babyheap writeups match the local IDA evidence and were used as supporting technique guidance, but the final exploit was verified locally against this workspace binary and libc.
