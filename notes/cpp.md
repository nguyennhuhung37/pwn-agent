# cpp

## Target Information

- File: `targets/heap/heap-8/cpp_patched`
- Architecture: amd64 ELF PIE, stripped C++ binary
- Runtime: `targets/heap/heap-8/ld-2.27.so` and `targets/heap/heap-8/libc-2.27.so`
- Extra runtime libraries used locally: extracted Ubuntu 18.04 `libstdc++.so.6.0.25` and `libgcc_s.so.1` under `targets/heap/heap-8/runtime-libs`
- Protections: Full RELRO, Canary, NX, PIE
- Imports of interest: `operator new`, `operator new[]`, `operator delete`, `operator delete[]`, `memcpy`, `puts`, C++ stream/string functions

## Summary

The program is a menu-driven vector of C++ records. Each record is 0x30 bytes and contains a `buf` length, a raw `char *buf`, and a `std::string name`.

The remove path shifts later elements left with a shallow copy of the raw `buf` pointer. It then destroys the old tail record, freeing the same `buf` pointer that remains in the shifted survivor. Removing that survivor again double-frees the same tcache chunk.

## Important Functions

- `main` at `0x1290`: add/remove/view menu dispatcher.
- `read_menu_choice` at `0x1c60`: prints menu and reads `Choice:`.
- `read_index_after_listing` at `0x1ab0`: lists names and reads `idx:`.
- `destroy_record` at `0x1fd0`: frees `record->buf` with `operator delete[]`, then frees heap-backed `record->name`.
- `vector_grow_insert_record` at `0x2010`: vector growth path; deep-copies records correctly.
- `handler` at `0x19d0`: alarm handler exits.

## IDA MCP Evidence

- IDA survey reported the main menu strings `1. Add`, `2. Remove`, `3. View`, `4. Exit`, `Choice:`, `name:`, `buf:`, and `idx:`.
- `main` decompilation shows Add reading `name` and `buf`, allocating `operator new[](n + 1)`, copying with `memcpy`, and appending a 0x30-byte record.
- `main` remove path at `0x1640` copies `next.len` into the previous slot and at `0x164d`/`0x1651` copies `next.buf` into the previous slot, then calls `std::string::_M_assign` for the name.
- The same remove path later frees the old tail buffer from `[end - 0x28]` at `0x166a`/`0x167e` and decrements the vector end pointer.
- `destroy_record` decompiles to `operator delete[](a1[1])`, sets `a1[1] = 0`, and conditionally frees the heap string pointer.
- `read_index_after_listing` prints each record name before reading an index, confirming user-controlled remove/view index flow.

## Input Paths

- Menu choice: `std::cin >> int`
- Add name: `std::cin >> std::string`
- Add buf: `std::cin >> std::string`, then copied into a raw heap buffer
- Remove index: `std::cin >> int`
- View index: `std::cin >> int`, then `puts(record[idx].buf)`

## Vulnerability

- Type: Use-after-free leading to tcache double free / tcache poisoning
- Location: Remove case in `main`
- Root cause: Vector element shift shallow-copies the raw `buf` pointer instead of deep-copying or transferring ownership safely.
- Impact: A shifted record retains a pointer to the old tail buffer after that tail buffer is freed. Removing the shifted record frees the same pointer again.
- Relevant mitigations: Full RELRO blocks GOT overwrite; NX blocks shellcode; PIE/canary do not stop heap metadata poisoning; glibc 2.27 tcache has no safe-linking.

## Exploitation Strategy

1. Use 8-byte buffers so `operator new[](len + 1)` lands in the 0x20 tcache bin while C++ input strings stay in SSO.
2. Add two records.
3. Remove index 0. The old tail record is destroyed, but the survivor now contains the old tail `buf` pointer.
4. Remove index 0 again, double-freeing the same 0x20 tcache chunk.
5. Add a record whose `buf` bytes are `p64(__free_hook)`, poisoning the duplicated tcache entry.
6. Add a record whose `buf` bytes are `p64(system)`, causing the final record buffer allocation to land on `__free_hook` and overwrite it.
7. Add a record with `/bin/sh` as `buf`; the temporary add buffer is freed at the end of Add, so `free("/bin/sh")` dispatches to `system("/bin/sh")`.
8. CHECK sends `echo EXPLOIT_CHECK_OK; kill -9 0` to the spawned shell to print the marker and prevent the original menu from resuming.

## Leaks

- Local CHECK uses `/proc/<pid>/maps` to resolve the provided libc base after starting the process.
- No reliable in-band libc leak was completed.
- Remote mode therefore requires `LIBC_BASE=<hex>` if used.

## Offsets and Addresses

- Record size: `0x30`
- Record layout: `+0x0 len`, `+0x8 buf`, `+0x10 std::string name`
- Tcache chunk class used: 0x20
- libc offsets from `libc-2.27.so`:
  - `system`: resolved by pwntools
  - `__free_hook`: resolved by pwntools

## Skills Checked

- `docs/skills-pwn/heap-techniques.md`: tcache poisoning and `__free_hook` pattern.
- `docs/skills-pwn/format-string.md`: `__free_hook = system` behavior with `free(ptr)` passing `ptr` in `rdi`.
- `docs/skills-pwn/heap-fsop.md`: tcache/UAF references for glibc 2.26+.

## Local Verification

Command:

```bash
python3 scripts/cpp_exploit.py CHECK
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output:

```text
sh: 1: Syntax error: ... unexpected
sh: 1: Syntax error: ... unexpected
sh: 1: \x08: not found
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `safe function`
- No `Access denied`
- No `Invalid choice`
- No `Choice:` after the exploited command path
- No `Bye`

Status: PASS

## Exploit Status

- Local: PASS with `CHECK`
- Remote: Not tested; no host/port was provided. Requires a libc base or a future in-band libc leak.
- Reliability: Local CHECK passed multiple times using provided libc/ld and extracted compatible C++ runtime libraries.

## Confidence Level

Medium

Local exploitation is verified. Confidence is not High because libc base resolution is local-only via `/proc/<pid>/maps`, not an in-band leak suitable for an unknown remote service.
