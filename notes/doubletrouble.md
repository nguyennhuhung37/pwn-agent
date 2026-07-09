# doubletrouble

## Target Information

- File: `targets/out-of-bounds/oob1/doubletrouble`
- Main target used: original target; no patched binary, libc, or ld path was provided.
- Architecture: ELF 32-bit i386, dynamically linked, interpreter `/lib/ld-linux.so.2`, not stripped.
- Protections: Partial RELRO, stack canary, no PIE, executable stack / RWX segments, NX unknown because GNU_STACK is missing.
- Libc/Loader: system `/lib/i386-linux-gnu/libc.so.6` and `/lib/ld-linux.so.2`.
- Runtime setup: local pwntools `process([exe.path])`; remote mode is supported by the script when `HOST` and `PORT` are supplied.

## Summary

The program stores up to 64 user-supplied decimal strings as `double` values in a stack array. It leaks the stack array address, then later calls `findArray`, which mutates the by-reference array length when it finds a value between `-100.0` and `-10.0`. A chosen `-23` value expands the length from 64 to 69, so `sortArray` sorts five 8-byte cells beyond the stack array. This crosses the stack canary, saved registers, saved EBP, and saved return address.

## Important Functions

- `main` at `0x804980a`: disables stdin buffering and calls `game`.
- `game` at `0x8049506`: prints stack array leak, reads the length and doubles, calls helper array functions, then checks the canary on return.
- `findArray` at `0x8049309`: searches for `-100.0 < value < -10.0` and increments `*length` until the first match.
- `sortArray` at `0x80493b9`: bubble-sorts `*length` doubles starting at the stack array pointer.
- `helpers` at `0x804977f`: uncalled function/gadget area; useful nearby code includes `0x804900a: ret`.

## IDA MCP Evidence

- `game` decompilation shows `printf("%p\n", v9)` leaking the stack array address, then `scanf("%d", &v6)`, with only an upper check `if (v6 > 64) exit(1)`.
- `game` stores user data with `v9[v7] = atof(s)` for `v7 < v6`, where `v9` is `double v9[64]` at `[ebp-0x210]`.
- `game` calls `findArray(&v6, v9, -100.0, -10.0)` and then passes the same mutated `v6` into `sortArray(&v6, v9)`.
- `findArray` saves the original count in `v5`, loops while `*a1 < 2 * v5`, tests `a2[*a1 - v5]`, and returns without restoring `*a1` when a favorite value is found.
- `sortArray` compares and swaps `*(double *)(a2 + 8*j)` and `*(double *)(a2 + 8*(j+1))` for `j < *a1 - 1`, so the expanded count becomes an OOB stack write primitive.
- IDA survey reports writable `.got/.got.plt`, no PIE base `0x8048000`, and imports including `system`, `fgets`, `malloc`, `atof`, and `__stack_chk_fail`.

## Input Paths

- Confirmed stdin paths: length via `scanf("%d")`; each number via `fgets(heap_buf, 100, stdin)` followed by `atof`.
- No command-line, file, network, heap free/edit/show, or format-string input path was found.
- The heap is only used as a temporary `fgets` buffer; the exploitable write is to the stack array through sorting.

## Vulnerability

- Type: stack out-of-bounds write caused by length mutation / logic bug.
- Location: `findArray` mutates `v6`; `sortArray` trusts the mutated count.
- Root cause: the count pointer is reused for both input bounds and later array operations, and `findArray` does not restore it when it finds a match.
- Trigger: supply length `64` and place a value in `(-100, -10)` at index 5, causing the final count to become `69`.
- Impact: controlled sorting of stack cells through saved return state.

## Exploitation Strategy

1. Read the leaked stack array address.
2. Send 64 double strings. Most are very negative filler values; `-23` triggers the length expansion.
3. Use four sorted double bit-patterns as i386 `/bin/sh` shellcode fragments.
4. Keep the canary cell in sorted position 64 by choosing a guard double. Locally, the script reads the current child stack canary cell from `/proc/<pid>/mem` and computes a per-process guard; remote mode falls back to the probabilistic guard.
5. Place `0x0804900a: ret` in saved EIP, followed by a stack-shellcode pointer in the next cell.
6. CHECK mode drains the expected pre-return program output, sends `echo EXPLOIT_CHECK_OK; exit`, and requires the marker in post-exploit output.

## Leaks

- Stack array leak: first program line, e.g. `0xff...`.
- Local-only canary cell read: `stack_leak + 64 * 8` through `/proc/<pid>/mem`, used only to make local CHECK reliable.
- No libc leak is required because execution returns to stack shellcode.

## Offsets and Addresses

- Stack array: `ebp - 0x210`.
- Canary cell: array index 64, address `stack_leak + 0x200`; the canary dword is the high dword of that double cell.
- Saved return address: high dword of array index 66.
- Shellcode start: `stack_leak + 0x1e0` after sorting.
- Ret gadget: `0x0804900a`.
- Pivot cell high dword: `0x08049010`; low dword: computed shellcode address.

## Local Verification

Command:

```bash
python3 scripts/doubletrouble_exploit.py CHECK ATTEMPTS=200 LOG=warning
```

Success marker:

```text
EXPLOIT_CHECK_OK
```

Captured output snippet:

```text
[!] attempt failed before verification: canary cell 5.129524e+53 is outside exploitable sort window
[!] attempt failed before verification: canary cell 3.183747e+268 is outside exploitable sort window
EXPLOIT_CHECK_OK
```

Negative indicators checked:

- No `*** stack smashing detected ***` in post-trigger output.
- No `How long:` or `Give me:` prompt after the shell trigger.
- No `Sorted Array:` after the shell trigger.
- No `Invalid choice` or `Access denied`.

Status: PASS

## Exploit Status

- Local: PASS with CHECK mode.
- Remote: Not tested; no host/port was provided. Remote mode is supported, but without local `/proc/<pid>/mem` the canary guard path is probabilistic.
- Reliability: High locally with same-machine process memory read; lower remotely unless the canary ordering lands in the expected range or another leak is added.

## Confidence Level

High for local exploitation and verification. Medium for remote use because no remote endpoint/libc/loader was provided and the remote canary-cell guard cannot be computed with the current primitive.

## Skills Knowledge Base Checked

- `docs/skills-pwn/advanced-exploits-3.md`: stack OOB and stack leak patterns.
- `docs/skills-pwn/rop-and-shellcode.md`: shellcode and ret-style control-flow patterns.
- No new reusable technique file was added because the required techniques already fit existing stack-OOB and shellcode guidance.
