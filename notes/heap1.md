# heap1

## Target Information

- File: `targets/heap/heap-1/heap1`
- Main target used: `targets/heap/heap-1/heap1` because no patched binary was provided.
- Architecture: ELF 32-bit LSB i386, dynamically linked, not stripped.
- Loader: `/lib/ld-linux.so.2`
- Libc: system `/lib/i386-linux-gnu/libc.so.6`; no challenge libc was provided.
- Runtime setup: local process is launched with cwd `targets/heap/heap-1` so `magic()` can run `cat flag`.

## Protections

- RELRO: Partial RELRO
- Stack Canary: Found
- NX: Enabled
- PIE: Disabled, image base `0x8048000`
- Fortify: not indicated by `checksec`
- Writable regions: `.got.plt`, `.data`, `.bss`
- Executable regions: `.text`, `.plt`

## Summary

`heap1` is a menu-driven note app. Each note is an 8-byte heap struct containing a function pointer and a content pointer. Deleting a note frees both chunks but does not clear `notelist[index]` or decrement `count`, leaving a stale pointer. Printing the deleted note performs an indirect call through the stale note struct. By grooming fastbins, a later content allocation reuses the freed note struct and overwrites its function pointer with `magic()`, which runs `system("cat flag")`.

## Important Functions

- `main` (`0x08048a38`): menu loop, dispatches add/delete/print/exit.
- `add_note` (`0x08048676`): allocates an 8-byte note struct, stores `print_note_content`, asks for size, allocates content, reads user content.
- `del_note` (`0x08048804`): frees note content then note struct, but does not null the global pointer.
- `print_note` (`0x080488d5`): validates index, then calls `(*(notelist[index]))(notelist[index])`.
- `print_note_content` (`0x0804865b`): prints `*(note + 4)`.
- `magic` (`0x08048986`): calls `system("cat flag")`.

## IDA MCP Evidence

- IDA `survey_binary` reports i386, base `0x8048000`, writable `.got.plt/.data/.bss`, and imported `read`, `malloc`, `free`, `system`, `atoi`, `setvbuf`.
- IDA decompiled `add_note`: `*(&notelist + i) = malloc(8u)`, `*(_DWORD *)*(&notelist + i) = print_note_content`, `*(_DWORD *)(note + 4) = malloc(size)`, then `read(0, content, size)`.
- IDA decompiled `del_note`: `free(note->content); free(note); puts("Success");` with no `notelist[index] = NULL`.
- IDA decompiled `print_note`: `(*(void (__cdecl **)(_DWORD))*(&notelist + v1))(*(&notelist + v1));`, confirming an indirect call through user-reclaimable freed memory.
- IDA decompiled `magic`: `return system("cat flag");`.

## Input Paths

- Stdin menu input is read with `read(0, buf, 4)` and parsed by `atoi`.
- Add path reads the note size with `read(0, buf, 8)` and content with `read(0, content, size)`.
- Delete and print paths read a user-controlled index with `read(0, buf, 4)`.
- No command-line, file, or network input path is used locally.

## Vulnerability

- Type: Use-after-free / stale heap pointer / function pointer overwrite.
- Location: `del_note` fails to clear `notelist[index]`; `print_note` later dereferences and calls through it.
- Root cause: Freed note structs remain reachable through the global `notelist`.
- Trigger condition: Delete a note, reclaim the freed note struct with controlled content, then print the stale index.
- Impact: Control of the indirect function pointer in the note struct.

## Exploitation Strategy

1. Add two notes with 16-byte content. Their content chunks are a different fastbin size from the 8-byte note structs.
2. Delete note 0 and note 1. This leaves stale global pointers to freed note structs.
3. Add a third note with 8-byte content. The new note struct reuses a freed note-1 struct, and its 8-byte content allocation reuses the freed note-0 struct.
4. Write `p32(0x08048986)` into that content allocation, overwriting the stale note-0 function pointer with `magic`.
5. Print note 0. `print_note` calls the overwritten function pointer and reaches `magic()`.
6. CHECK mode verifies the resulting `flag{` output and fails on crash/error indicators.

## Leaks

No leak is required. PIE is disabled, and `magic()` has a fixed address in the main binary.

## Offsets and Addresses

- `magic`: `0x08048986`
- `print_note_content`: `0x0804865b`
- `notelist`: `0x0804a070`
- `count`: `0x0804a06c`
- Note struct layout: offset `+0x0` function pointer, offset `+0x4` content pointer.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance: `docs/skills-pwn/heap-techniques.md` on heap grooming via application operations and `docs/skills-pwn/heap-techniques-2.md` / `field-notes.md` on UAF and function-pointer reuse patterns.
- No new technique file was needed.

## Local Verification

Command:

```bash
python3 scripts/heap1_exploit.py CHECK
```

Success marker:

```text
flag{
```

Captured output:

```text
[+] local exploit check passed
flag{use_after_free}----------------------
       HackNote
----------------------
 1. Add note
 2. Delete note
 3. Print note
 4. Exit
----------------------
Your choice :
```

Negative indicators checked:

- No `Invalid choice`
- No `Out of bound`
- No `Alloca Error`
- No crash indicators

Status: PASS. The success marker was captured from the exploited `magic()` call. Because this is a non-shell ret2win-style primitive, `magic()` returns after `system("cat flag")` and the menu is printed again; the exploit does not claim shell execution.

## Exploit Status

- Local: Verified with CHECK mode.
- Remote: Not tested; no HOST/PORT was provided.
- Reliability: Expected deterministic locally because it relies on fixed-size fastbin reuse and a non-PIE `magic()` address.

## Confidence Level

High for local execution.

## Notes

This is a non-shell exploit. The final observable success condition is the flag output from `magic()`, not shell command execution.
