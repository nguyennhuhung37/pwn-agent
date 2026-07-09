# heap2

## Target Information

- File: `targets/heap/heap-2/heap2`
- Main target used: `targets/heap/heap-2/heap2` because no patched binary was provided
- Architecture: ELF 64-bit LSB executable, x86-64
- Build: dynamically linked, interpreter `/lib64/ld-linux-x86-64.so.2`, not stripped
- Libc: system `/lib/x86_64-linux-gnu/libc.so.6`; no challenge libc provided
- Loader: system `/lib64/ld-linux-x86-64.so.2`; no challenge loader provided
- Remote: not provided

Protections:

```text
RELRO:   Full RELRO
Canary:  found
NX:      enabled
PIE:     No PIE, base 0x400000
FORTIFY: enabled
SHSTK:   enabled
IBT:     enabled
```

Important imports:

```text
puts, __stack_chk_fail, system, __libc_start_main, fgets, gets,
malloc, __printf_chk, setvbuf, strtoul, exit
```

Important symbols:

```text
main       0x401170
my_print   0x401300
read_int   0x4013b0
EZ_WIN     0x4014a0
new_meme   0x4014e0
edit_meme  0x401600
print_meme 0x4016c0
memes      0x404030
```

## Summary

The program is a menu-based heap challenge that creates "meme" objects. Each object is a heap struct containing a callback pointer and a content pointer:

```c
struct meme {
    void (*print)(char *);
    char *content;
};
```

`edit_meme()` uses `gets()` on the content pointer, so a controlled content chunk can overflow into an adjacent heap object. By grooming two 24-byte content allocations, meme 0's content is placed immediately before meme 1's object. Overflowing meme 0 content overwrites meme 1's print callback with the non-PIE address of `EZ_WIN`, then printing meme 1 spawns `/bin/sh`.

## Important Functions

- `main`: loops over menu choices; 1 = new, 2 = edit, 3 = print, 4 = exit.
- `new_meme`: reads a size up to `0x200`, allocates a meme object, stores `my_print` at offset 0 and a content allocation at offset 8, then reads initial content with bounded `fgets`.
- `edit_meme`: reads an index, verifies `memes[index]` is non-null, then calls unsafe `gets()` on `memes[index]->content`.
- `print_meme`: reads an index, loads `memes[index]`, and indirectly calls the callback stored at object offset 0 with the content pointer as the first argument.
- `EZ_WIN`: prints `EAAAAAAAAAAAASYYYYYYYYYYYYY`, calls `system("/bin/sh")`, then exits.

## IDA MCP Evidence

- IDA survey identified the open database for `heap2`, base `0x400000`, non-PIE image, `.text` at `0x401170-0x4017c5`, and writable `.bss` containing `memes` at `0x404030`.
- `main` decompilation shows `print_menu(); v3 = read_int();` and dispatches `new_meme()`, `edit_meme()`, `print_meme()`, or exits.
- `new_meme` decompilation shows:
  - size is rejected only if `size > 0x200`.
  - first free slot in `memes` is selected.
  - `malloc(8)` is assigned to the slot.
  - object offset 0 is initialized to `my_print`.
  - object offset 8 is initialized to `malloc(size)`.
  - initial content is read by `fgets(content, size, stdin)`.
- `edit_meme` decompilation shows:
  - index is `(unsigned int)read_int()`.
  - if the selected slot is non-null, it calls `gets(*(memes[index] + 8))`.
  - no length is enforced during edit.
- `print_meme` decompilation shows:
  - it loads `v0 = memes[(unsigned int)read_int()]`.
  - if non-null, it executes `(*(fn *)v0)(*(v0 + 8))`.
- `EZ_WIN` decompilation shows `puts("EAAAAAAAAAAAASYYYYYYYYYYYYY"); system("/bin/sh"); exit(0);`.

## Input Paths

Confirmed user-controlled paths:

- Menu choice through `read_int()`.
- New meme size through `read_int()`.
- Initial content through bounded `fgets()`.
- Edit index through `read_int()`.
- Edit content through unbounded `gets()`.
- Print index through `read_int()`.

Hypothesis checked and used:

- Two consecutive `new_meme(24, ...)` calls produce the useful layout:

```text
meme0 object | meme0 content | meme1 object | meme1 content
```

The distance from `meme0->content` to `meme1->print` is `0x20` bytes.

## Vulnerability

- Type: Heap buffer overflow leading to function pointer overwrite.
- Location: `edit_meme()` at the `gets(meme->content)` call.
- Root cause: content allocations are size-limited only during creation; edit uses `gets()` and ignores the allocation size.
- Impact: overwrite the callback pointer in an adjacent meme object and redirect indirect control flow.
- Mitigations bypassed:
  - NX is irrelevant because no injected code is needed.
  - Canary is irrelevant because the overflow is on the heap.
  - Full RELRO blocks GOT overwrite, but the exploit overwrites a heap callback instead.
  - No PIE gives a stable `EZ_WIN` address.
  - SHSTK/IBT do not block this direct function-pointer dispatch to an existing function entry.

## Exploitation Strategy

1. Create meme 0 with content size `24`.
2. Create meme 1 with content size `24`.
3. Edit meme 0 with:

```text
0x20 bytes padding
p64(0x4014a0)  # meme1->print = EZ_WIN
p64(0)         # meme1->content argument, ignored by EZ_WIN
```

4. Print meme 1 to call the overwritten callback.
5. `EZ_WIN` executes `system("/bin/sh")`.
6. In `CHECK` mode, send `echo EXPLOIT_CHECK_OK; exit` and require the marker in captured output.

## Leaks

No information leak is required. The binary is non-PIE and the target callback address is static:

```text
EZ_WIN = 0x4014a0
```

## Offsets and Addresses

- Overflow offset from meme 0 content to meme 1 callback: `0x20`.
- `EZ_WIN`: `0x4014a0`.
- `my_print`: `0x401300`.
- `memes`: `0x404030`.
- `new_meme`: `0x4014e0`.
- `edit_meme`: `0x401600`.
- `print_meme`: `0x4016c0`.

## Skills Knowledge Base

Checked:

- `docs/skills-pwn`
- `docs/skills-rev`

Relevant existing technique:

- `docs/skills-pwn/overflow-basics.md`, `Struct Pointer Overwrite (Heap Menu Challenges)`.
- `docs/skills-pwn/heap-techniques-2.md`, adjacent struct/function pointer overflow family.

No new skill file was needed because the technique already exists in the knowledge base.

## Local Verification

Command:

```bash
python3 scripts/heap2_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
EAAAAAAAAAAAASYYYYYYYYYYYYY
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `There's no meme there!`
- No `Invalid choice!`
- No `Choice:`
- No `Bye bye!`
- No normal `Content:` print path

Status: PASS

## Exploit Status

- Local: verified with `CHECK` mode.
- Remote: not tested because no host or port was provided.
- Reliability: high locally; no leak-dependent state and no ASLR-dependent addresses.

## Confidence Level

High

## Notes

- Runtime used the local system libc/loader because no challenge libc or loader was provided.
- The exploit script supports `GDB`, `REMOTE HOST=<host> PORT=<port>`, `CHECK`, `LIBC=<path>`, and `LD=<path>` arguments.
