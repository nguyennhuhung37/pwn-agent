# 0CTF BabyHeap

## Target Information

- File: `targets/heap/heap-5/0ctfbabyheap_patched`
- Main target used: patched binary
- Architecture: amd64 PIE ELF
- Libc: `targets/heap/heap-5/libc-2.23.so`
- Loader: `targets/heap/heap-5/ld-2.23.so`
- Runtime setup: exploit runs `ld-2.23.so --library-path /tmp/heap5-runtime 0ctfbabyheap_patched`; `/tmp/heap5-runtime/libc.so.6` is a symlink to the provided libc, avoiding `LD_PRELOAD` pollution in the spawned shell.
- Protections: Full RELRO, stack canary, NX, PIE, RW RUNPATH `.`, no symbols, no Fortify.
- Imports: `calloc`, `free`, `read`, `write`, `atol`, `printf`, `puts`, `mmap`, `open`, `close`, `alarm`, `setvbuf`, `exit`.

## Summary

The binary is a menu-driven heap challenge with allocate, fill, free, and dump operations over 16 heap entries. `Fill` accepts an arbitrary user-supplied length and reads that many bytes into the selected chunk without checking the originally allocated size. This gives a heap overflow into adjacent chunk metadata.

The exploit uses glibc 2.23 fastbin metadata corruption to create an overlapping allocation, leaks libc through an unsorted-bin chunk, then performs a 0x70 fastbin attack against `__malloc_hook - 0x23` and writes a one-gadget. The next allocation triggers `__malloc_hook` and spawns a shell.

## Important Functions

- `main` at `0x111d`: menu loop; dispatches choices 1-4 to allocate/fill/free/dump and choice 5 exits.
- `sub_B70` at `0xb70`: initialization; disables buffering, sets alarm, mmaps a randomized 0x1000 region for the chunk table, and returns an offset into it.
- `sub_D48` at `0xd48`: allocate; finds a free slot, clamps requested size to 4096, calls `calloc(size, 1)`, and records `{in_use, size, ptr}`.
- `sub_E7F` at `0xe7f`: fill; reads `Index`, then attacker-controlled `Size`, then calls raw read helper into the chunk pointer.
- `sub_F50` at `0xf50`: free; clears slot state and pointer, then calls `free(ptr)`.
- `sub_1051` at `0x1051`: dump; writes exactly the stored allocation size from the chunk pointer.
- `sub_11B2` at `0x11b2`: raw `read(0, ptr, requested_size)` loop.
- `sub_130F` at `0x130f`: raw `write(1, ptr, stored_size)` loop.
- `sub_138C` at `0x138c`: reads up to 7 bytes and parses with `atol`.

## IDA MCP Evidence

- IDA `survey_binary` identified amd64, PIE image base `0x0`, 57 functions, menu strings, and imports including `calloc`, `free`, `read`, and `write`.
- IDA decompilation of `main` shows the menu dispatch: choice 1 calls `sub_D48`, choice 2 calls `sub_E7F`, choice 3 calls `sub_F50`, choice 4 calls `sub_1051`.
- IDA decompilation of `sub_D48` shows chunk records are 24 bytes each: active flag at `record+0`, stored size at `record+8`, pointer at `record+16`.
- IDA decompilation of `sub_E7F` confirms the vulnerability: the user enters a fresh fill size and the function calls `sub_11B2(chunk_ptr, user_size)` without comparing `user_size` to the stored allocation size.
- IDA decompilation of `sub_F50` confirms there is no direct UAF in the slot table: it clears active, size, and pointer around `free(ptr)`.
- IDA decompilation of `sub_1051` confirms the leak primitive after overlap: dump writes from the stored pointer for the stored allocation size.

## Input Paths

- All attacker input is from stdin through the menu.
- Numeric input uses `sub_138C`, which reads up to 7 bytes and returns `atol`.
- Heap contents are provided through `Fill`, which uses `read` and accepts arbitrary bytes including NULs.
- Heap disclosure is through `Dump`, which calls `write` on the selected chunk pointer.

## Vulnerability

- Type: heap overflow leading to fastbin metadata corruption and overlapping chunks.
- Location: `sub_E7F` / Fill.
- Root cause: user-controlled fill length is not bounded by the chunk's stored allocation size.
- Impact: overwrite adjacent heap chunk headers and freed fastbin `fd` pointers.
- Mitigations: Full RELRO blocks GOT overwrite; PIE hides binary addresses; NX blocks shellcode; canary is irrelevant because the bug is heap-based. glibc 2.23 still has `__malloc_hook`, making a libc hook overwrite viable after a libc leak.

## Exploitation Strategy

1. Allocate four `0x30` chunks, one `0x80` victim chunk, and one `0x30` guard chunk.
2. Forge a fake `0x40` fastbin chunk at the end of chunk 3's user area.
3. Free chunks 2 and 1, then overflow chunk 0 into chunk 1's fastbin `fd`; change only the low byte so it points to the fake chunk at heap page offset `0xf0`.
4. Allocate twice from the 0x40 fastbin. The second allocation returns a pointer overlapping chunk 4's header.
5. Restore chunk 4's header after `calloc` zeroing, free chunk 4 into the unsorted bin, and dump through the overlapping allocation to leak `main_arena+0x58`.
6. Compute libc base as `unsorted_fd - 0x3c4b78`.
7. Consume the unsorted chunk, allocate three fresh `0x60` chunks, free two, and overflow the first into the second freed chunk's `fd`.
8. Set the 0x70 fastbin `fd` to `__malloc_hook - 0x23`, allocate onto it, and write `0x13` bytes of padding plus one-gadget `libc_base + 0x4526a`.
9. Trigger another allocation; `calloc` reaches `__malloc_hook` and executes the one-gadget.
10. CHECK mode sends `echo EXPLOIT_CHECK_OK; exit` to verify shell command execution.

## Leaks

- Leak source: unsorted-bin `fd` pointer from freed chunk 4, read through the overlapping allocation.
- Observed final-check leak: `unsorted fd leak: 0x7ab38cdc4b78`.
- Libc base formula: `libc_base = unsorted_fd - 0x3c4b78`.
- Observed final-check libc base: `0x7ab38ca00000`.

## Offsets and Addresses

- Fastbin overlap fake chunk low byte: `0xf0`.
- Unsorted-bin leak offset: `main_arena+0x58 = 0x3c4b78`.
- `__malloc_hook`: libc offset `0x3c4b10`.
- Fastbin target: `__malloc_hook - 0x23`.
- One-gadget used: libc offset `0x4526a`.
- Other one-gadgets checked in script: `0x45216`, `0xf0274`, `0xf1117`.

## Skills Knowledge Base Checked

- `docs/skills-pwn/heap-techniques.md`: fastbin, heap overflow, unsorted-bin leak guidance.
- `docs/skills-pwn/heap-fsop.md`: glibc 2.23 hook/unsorted-bin context and Full RELRO alternatives.
- `docs/skills-pwn/SKILL.md`: note that Full RELRO pushes exploitation toward libc hooks on glibc versions where hooks exist.

No new technique file was needed; the exploit uses existing heap overflow, fastbin overlap, unsorted-bin leak, and libc hook overwrite patterns.

## Local Verification

Command:

```bash
python3 scripts/0ctfbabyheap_exploit.py CHECK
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

- No original menu prompt after the shell trigger.
- No `Invalid choice`.
- No allocator corruption message.
- No abort before marker capture.

Status: PASS

## Exploit Status

- Local: verified PASS with provided `ld-2.23.so` and `libc-2.23.so`.
- Remote: not tested; no host/port provided.
- Reliability: high locally. The heap low-byte target is stable because the relevant offsets within the heap page are deterministic for this allocation sequence.

## Confidence Level

High

## Notes

- The initial runtime directory contains a zero-byte `libc.so.6`, so the exploit creates `/tmp/heap5-runtime/libc.so.6` as a symlink to the provided libc and uses `ld-2.23.so --library-path /tmp/heap5-runtime`.
- Avoid `LD_PRELOAD` for the final runtime because a spawned `/bin/sh` inherits it and may fail to execute commands against the host system libc.
