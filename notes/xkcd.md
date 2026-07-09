# xkcd

## Target Information

- File: `targets/out-of-bounds/oob2/xkcd`
- Main target used: original target, no patched binary provided
- Architecture: amd64, statically linked ELF executable, not stripped, debug info present
- Protections: No RELRO, no stack canary, NX enabled, No PIE (`0x400000`)
- Libc: static in target; no external libc provided
- Loader: static in target; no external loader provided
- Remote: not provided

## Summary

The service parses XKCD-style requests:

```text
SERVER, ARE YOU STILL THERE? IF SO, REPLY "<text>" (<n> LETTERS)
```

It reads `flag` into a global buffer at `0x6b7540`, copies user reply text into `globals` at `0x6b7340`, then prints `globals`. Because the two buffers are `0x200` bytes apart and the reply copy is not null-terminated, sending exactly `0x200` bytes causes `puts(globals)` to continue into the adjacent flag buffer. The program writes `globals[n] = 0` before validating `n`, so the attacker chooses the terminator position to make `strlen(globals)` pass.

## Important Functions

- `main` at `0x400f5e`: opens `flag`, reads it into BSS, parses input, copies reply data, applies the flawed length check, and prints `globals`.
- `fgetln` at `0x40117e`: wrapper around `getline`; stores the read length through the caller-provided pointer and returns the reusable line buffer.
- `memcpy` at `0x41fce0`: copies `strlen(reply)` bytes to `globals` without copying a trailing NUL.
- `puts` at `0x408260`: prints `globals`, producing the adjacent-memory disclosure.

## IDA MCP Evidence

- IDA MCP `server_health`: active database is `targets/out-of-bounds/oob2/xkcd.i64`, image base `0x400000`, Hex-Rays ready.
- IDA MCP `survey_binary`: module `xkcd`, amd64, base `0x400000`, static-style binary with no imports, `main` present as root function.
- IDA MCP `main` decompile:
  - `bzero(&unk_6B7540, 256)` at `0x400fb4`.
  - `fopen64("flag", ...)` at `0x400fc8`.
  - `fread(&unk_6B7540, 1, 256, v14)` at `0x400ffd`.
  - `memcpy(globals, s1, strlen(s1))` at `0x4010e0`.
  - `globals[v11] = 0` at `0x401138`.
  - `if (v11 > strlen(globals)) puts("NICE TRY")` at `0x401152`.
  - `puts(globals)` at `0x40116d`.
- IDA MCP xrefs:
  - `globals` (`0x6b7340`) is referenced only by `main` at `0x4010db`, `0x401138`, `0x401145`, and `0x401168`.
  - `unk_6B7540` (`0x6b7540`) is referenced only by `main` at `0x400faf` and `0x400ff8`.
  - `fgetln` is called by `main` at `0x401018`.
- IDA MCP `fgetln` decompile: wraps `getline(&_fgetln_int_buf, &_fgetln_int_len, stdin)` and returns `_fgetln_int_buf`.

## Input Paths

- Confirmed stdin path: `getline` in `fgetln` reads attacker-controlled lines.
- `strtok` requires the literal request prefix, quoted reply body, and `(<n> LETTERS)` suffix.
- User-controlled reply bytes flow into `memcpy(globals, reply, strlen(reply))`.
- User-controlled integer `n` from `sscanf("%d LETTERS", &v11)` controls the NUL write `globals[n] = 0`.

## Vulnerability

- Type: Out-of-bounds read / adjacent global buffer disclosure.
- Location: `main`, around `0x4010e0` to `0x40116d`.
- Root cause: `memcpy` copies the reply without a trailing NUL, and `globals[n] = 0` is performed before checking whether `n <= strlen(globals)`.
- Trigger condition: send a reply of `0x200` bytes so `puts(globals)` reaches the adjacent flag buffer, then set `n = 0x200 + desired_flag_prefix_len`.
- Impact: disclosure of the flag buffer loaded from `./flag`.

## Exploitation Strategy

1. Start a fresh target process or remote connection for each probe, because each successful probe writes a NUL into the in-memory flag area.
2. Send a valid request with `0x200` filler bytes in the quoted reply.
3. Set `n = 0x200 + k`.
4. The program writes a NUL at `globals[n]`, computes `strlen(globals)`, accepts the request when `n` is within the real string length, and prints `globals`.
5. Parse bytes after the `0x200` filler as a flag prefix.
6. Increase `k` until the process returns `NICE TRY`; keep the longest accepted flag-shaped leak.

## Leaks

- Required leak: adjacent BSS flag buffer.
- No PIE/libc/stack leak is required because this exploit is a data disclosure, not control-flow hijack.

## Offsets and Addresses

- `globals`: `0x6b7340`
- Flag buffer: `0x6b7540`
- Distance from `globals` to flag buffer: `0x200`
- NUL write: `0x401138`, `globals[v11] = 0`
- Bounds check after write: `0x40114a` to `0x401152`
- Print primitive: `0x401168` to `0x40116d`

## Skills Knowledge Base

Checked:

- `docs/skills-pwn/heap-techniques.md`: missing null-termination can leak adjacent memory; arrange adjacent objects and use incremental offsets.
- `docs/skills-pwn/advanced-exploits-3.md`: OOB read patterns that leak memory incrementally.
- `docs/skills-pwn/advanced-exploits-5.md`: general OOB memory access pattern where a buffer is addressed beyond its intended boundary.

No new technique file was needed; this is covered by existing OOB/adjacent-memory leak notes.

## Local Verification

Command:

```bash
python3 scripts/xkcd_exploit.py CHECK
```

Success marker:

```text
flag{...}
```

Captured output snippet:

```text
[*] leaked 17 byte(s): b'flag{g0ttem_b0yz}'
[+] local exploit check passed
flag{g0ttem_b0yz}
```

Negative indicators checked:

- No primary `NICE TRY`
- No primary `MALFORMED REQUEST`
- No `Could not open the flag.`
- No `Access denied`
- No `Invalid choice`
- No original prompt/menu continuation

Status: PASS

## Exploit Status

- Local: PASS
- Remote: not tested; host/port were not provided
- Reliability: high locally; the BSS offset is fixed in a non-PIE static binary, and the script reconnects/restarts per probe to avoid corrupting later flag bytes

## Confidence Level

High

## Notes

- Local flag file bytes end with CRLF; the script strips surrounding whitespace before CHECK verification and display.
- The target exits with code 255 after EOF due a trailing malformed parse, but the exploit verifies only the first exploited response. This trailing EOF behavior occurs after the leak and is not treated as success or failure by itself.
