# heap_golf1

## Target Information

- File: `targets/heap/heap-4/heap_golf1`
- Main target used: `targets/heap/heap-4/heap_golf1` because no patched binary was provided.
- Architecture: ELF64 x86-64, dynamically linked, not stripped.
- Protections: Partial RELRO, stack canary, NX enabled, no PIE (`0x400000` base).
- Libc: system libc from local WSL; no challenge libc was provided.
- Loader: `/lib64/ld-linux-x86-64.so.2`; no challenge loader was provided.
- Imported functions: `free`, `write`, `__stack_chk_fail`, `system`, `read`, `__libc_start_main`, `malloc`, `atoi`.
- Interesting strings: `cat flag.txt`, `target green provisioned.`, `enter -1 to exit simulation, -2 to free course.`, `Size of green to provision: `, `You're too far under par.`

## Summary

The program is a small heap-allocation challenge. It allocates an initial target chunk and stores that pointer in both `ptr[0]` and a separate local pointer (`v7`). The `-2` menu option frees all tracked chunks and reallocates a new `ptr[0]`, but it does not update `v7`. Subsequent allocations write the allocation index into each returned chunk. By grooming allocator LIFO reuse, the stale original target chunk is returned when the current index is `4`, causing the program to call `win_func()`.

## Important Functions

- `main` at `0x400707`: allocation loop, bulk free path, stale target check.
- `win_func` at `0x4006f6`: calls `system("cat flag.txt")`.

## IDA MCP Evidence

- IDA MCP `survey_binary` reported image base `0x400000`, writable `.got.plt` from `0x601000` to `0x601058`, and `win_func` / `main` entry points.
- IDA MCP decompiled `main`: `v7 = malloc(0x20)`, `ptr[0] = v7`, then menu loop reads up to 4 bytes and parses `atoi(buf)`.
- IDA MCP decompiled `main`: on `v6 == -2`, the program runs `free(ptr[i])` for `i < v4`, then does `ptr[0] = malloc(0x20)` and resets `v4 = 1`; `v7` is not refreshed.
- IDA MCP decompiled `main`: normal allocation path does `v8 = malloc(v6); *v8 = v4; ptr[v4++] = v8;`.
- IDA MCP decompiled `main`: after each menu action, `if (*v7 == 4) win_func();`.
- IDA MCP decompiled `win_func`: `return system("cat flag.txt");`.
- IDA MCP assembly showed unusual I/O: prompts use `write(0, ...)` and input uses `read(1, buf, 4)`, so local automation must use a PTY.

## Input Paths

- User input is read from file descriptor 1 into an 8-byte stack buffer with `read(1, buf, 4)`.
- The input is parsed by `atoi`.
- `-1` exits.
- `-2` frees all tracked chunks and provisions a new target chunk.
- Any other integer is passed to `malloc`, and the current index is written into the returned heap chunk.

## Vulnerability

- Type: Use-after-free / stale heap pointer with allocator reuse.
- Location: `main`, stale `v7` after the `-2` free-course path.
- Root cause: the program frees the original target chunk through `ptr[0]` but continues checking `*v7`; `v7` still points to freed memory.
- Impact: allocator grooming can make a later allocation return the stale target chunk and write attacker-selected loop index `4`, triggering `win_func`.
- Relevant mitigations: NX and stack canary are irrelevant because no code injection or stack corruption is needed. No PIE gives stable `win_func`, but direct address control is not required. Partial RELRO is not needed.

## Exploitation Strategy

1. Allocate four chunks of size `32`. Each returned chunk receives indexes `1`, `2`, `3`, and `4`.
2. Send `-2`, freeing chunks in ascending order: original target, then the four user chunks.
3. The allocator reuses the same-size freed chunks in LIFO order.
4. The automatic `malloc(0x20)` after `-2` consumes the last freed user chunk.
5. Four more `malloc(32)` calls return the remaining chunks; the fourth returns the original target chunk while `v4 == 4`.
6. The write `*v8 = v4` stores `4` into the stale `v7` chunk.
7. The check `if (*v7 == 4)` calls `win_func`, which runs `cat flag.txt`.

## Leaks

No pointer leak is required. The exploit relies only on deterministic same-size freed-chunk reuse.

## Offsets and Addresses

- `main`: `0x400707`
- `win_func`: `0x4006f6`
- `system@got`: `0x601030`
- `malloc@got`: `0x601048`
- Allocation size used: `32` bytes, producing same-bin reuse with the original `malloc(0x20)` target chunk.

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance found in `docs/skills-pwn/field-notes.md`: heap feng shui, tcache/fastbin reuse, and UAF patterns.
- Relevant guidance found in `docs/skills-pwn/heap-fsop.md`: stale pointers after freeing create UAF conditions, although this challenge uses a simpler stale data check instead of FILE exploitation.
- No new technique file was added because UAF/freelist reuse is already covered.

## Local Verification

Command:

```bash
python3 scripts/heap_golf1_exploit.py CHECK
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

- No `You're too far under par.`
- No `Invalid choice`
- No `Access denied`
- No original prompt/menu after trigger

Status: PASS

## Exploit Status

- Local: Verified with CHECK mode.
- Remote: Not tested; no host or port was provided.
- Reliability: Expected stable locally because it uses same-size LIFO chunk reuse and no leaks.

## Confidence Level

High for local execution.

## Notes

- Plain shell pipes fail because the target reads from fd 1 and writes prompts to fd 0. The exploit script starts the local target with `stdin=PTY, stdout=PTY`.
- Local CHECK mode creates a temporary FIFO named `flag.txt`; `cat flag.txt` prints the marker and blocks, preventing the normal prompt from continuing after the trigger.
