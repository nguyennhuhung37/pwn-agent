# Auth Patched

## Target Information

- File: `targets/heap/heap-3/auth_patched`
- Architecture: ELF 64-bit x86-64, dynamically linked, not stripped
- Main target used: patched binary `auth_patched`
- Protections: Partial RELRO, stack canary, NX enabled, no PIE
- Libc: `targets/heap/heap-3/libc-2.23.so`
- Loader: `targets/heap/heap-3/ld-2.23.so`
- Runtime note: `targets/heap/heap-3/libc.so.6` is a zero-byte file, so local execution must stage a directory where `libc.so.6` symlinks to `libc-2.23.so`.

## Summary

The program implements a small login menu with an authorization level. Normal `set-auth` rejects levels above 4, while `get-flag` requires authorization level 5.

The exploitable bug is heap object reuse with an uninitialized authorization field. A short username allocated by `strdup` can be freed by `reset`; the next `login` reuses that freed 0x20 chunk as the 0x10 user object. Since the user object's `auth` field at offset `+8` is not initialized during login, bytes from the old username become the new authorization level.

## Important Functions

- `main` at `0x400aa5`: command loop and login/auth/reset logic.
- `menu` at `0x400a58`: prints command help.
- `give_flag` at `0x4009b6`: opens `flag.txt`, reads up to 48 bytes, and prints it.

## IDA MCP Evidence

- IDA MCP loaded `auth_patched.i64`, module `auth_patched`, image base `0x3fe000`, Hex-Rays ready.
- `main` reads commands with `fgets(s, 512, stdin)` and dispatches with `strncmp`.
- `login` parses the argument from input offset `+6`, allocates `malloc(0x10)`, then stores `strdup(name)` at `*(user + 0)`.
- `login` does not initialize `*(uint32_t *)(user + 8)`.
- `set-auth` parses input offset `+9`, accepts only values `<= 4`, and writes the value to `*(uint32_t *)(user + 8)`.
- `get-flag` checks `*(uint32_t *)(user + 8) == 5` before calling `give_flag`.
- `reset` calls `free(*(void **)user)` and then sets the local user pointer to `0`, but it does not free the user struct.
- Xrefs: `give_flag` is called only from `main` at `0x400da5`; `menu` is called from `main` at `0x400ae5` and after invalid options at `0x400e41`.

## Input Paths

- stdin menu command input via `fgets`.
- `login [name]` controls bytes copied into a heap allocation through `strdup`.
- `set-auth [level]` controls the auth field only for values 0 through 4.
- `reset` frees the username allocation, enabling heap reuse on the next `login`.

## Vulnerability

- Type: Use-after-free style heap chunk reuse / uninitialized field authorization bypass.
- Location: `main`, `login` and `reset` handlers.
- Root cause: `reset` frees only the username chunk, while the next `login` allocates a user struct of the same fastbin size as a short username. The auth field in the new struct is never initialized.
- Impact: Attacker-controlled stale username bytes at offset `+8` become `auth == 5`, bypassing the `set-auth <= 4` guard and reaching `give_flag`.

## Exploitation Strategy

1. Start under the supplied loader and libc, staged so `./ld-2.23.so` and `libc.so.6` resolve correctly.
2. `login` with a short 9-byte username: `b"A" * 8 + b"\x05"`.
3. `reset` to free the username chunk.
4. `login B`; `malloc(0x10)` reuses the freed username chunk as the new user struct.
5. The new struct's auth field at offset `+8` contains `0x00000005`.
6. `get-flag` reaches `give_flag`.

## Leaks

No memory leak is required. The exploit relies on deterministic fastbin reuse under glibc 2.23 and the non-PIE binary's normal low heap layout when launched through its interpreter from the staged runtime directory.

## Offsets and Addresses

- `main`: `0x400aa5`
- `give_flag`: `0x4009b6`
- `get-flag` auth compare: `0x400d8c`
- `give_flag` call: `0x400da5`
- User struct size request: `0x10`
- User struct layout: `+0x0` username pointer, `+0x8` uint32 auth
- Stale username payload: offset `8` byte `0x05`

## Local Verification

Command:

```bash
python3 scripts/auth_patched_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
Logged in as B [5]

Enter your command:
> EXPLOIT_CHECK_OK


Enter your command:
>
```

Negative indicators checked:

- No `Must have authorization level 5.`
- No `Login first`
- No `Flag File is Missing`
- No `Couldn't read flag file.`
- No `Invalid command`
- No `Invalid option`
- No `Logged in as B [0-4]`

Status: PASS

## Exploit Status

- Local: PASS with `CHECK` mode.
- Remote: Not tested; no host or port was provided.
- Reliability: High locally. The script stages symlinks in a temp directory so the supplied loader and libc are used and heap pointers remain valid.

## Confidence Level

High

## Notes

The binary also contains a pointer truncation at `0x400c4a` (`cdqe` after `strdup`). Running the loader manually with an absolute target path mapped the heap high and caused a crash on `show`; direct execution from the staged runtime directory produced the intended low heap mapping at `0x603000`.
