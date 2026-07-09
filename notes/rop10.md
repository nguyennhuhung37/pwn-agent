# rop10

## Target Information

- File: `targets/stack/rop-10/rop10_patched`
- Original: `targets/stack/rop-10/rop10`
- Architecture: amd64 ELF PIE
- Libc: `targets/stack/rop-10/libc.so.6`
- Loader: `targets/stack/rop-10/ld-linux-x86-64.so.2`
- Runtime detail: the patched binary uses interpreter `./ld-linux-x86-64.so.2` and has an absolute `NEEDED` entry for `/mnt/d/project/LLM4CTF/pwn/stack/rop-10/libc.so.6`; local testing used a symlink from that path to the provided libc.

## Protections

- Full RELRO
- Stack canary enabled
- NX enabled
- PIE enabled
- SHSTK and IBT properties present
- RUNPATH: `.`

## Summary

`hello` contains two oversized `read` calls into stack buffers. The first overflows `buf[24]` and is then printed with `printf("%s")`, creating a stack over-read leak. The second overflows `s1[16]`, giving control of the saved return address after restoring the leaked canary.

## Important Functions

- `init` at `0x11e9`: disables buffering for stdin, stdout, and stderr.
- `hello` at `0x1230`: vulnerable input and leak path.
- `main` at `0x12d2`: calls `hello` repeatedly while it returns nonzero; prints `See you~` only when `strncmp(s1, "yes", 3)` returns zero.

## IDA MCP Evidence

- IDA database: `targets/stack/rop-10/rop10_patched.i64`
- IDA survey reported 33 functions, imports for `read`, `printf`, `puts`, `strncmp`, `setbuf`, and `__stack_chk_fail`, and strings `Hello. What's your name?`, `Is your name \`%s\` correct (yes/no)?`, `yes`, and `See you~`.
- Decompiled `hello`:

```c
int hello()
{
  char s1[16];      // [rbp-30h]
  char buf[24];     // [rbp-20h]
  unsigned __int64 canary;

  canary = __readfsqword(0x28u);
  puts("Hello. What's your name?");
  read(0, buf, 0x100u);
  printf("Is your name `%s` correct (yes/no)?\n", buf);
  read(0, s1, 0x100u);
  return strncmp(s1, "yes", 3u);
}
```

- Decompiled `main`: `init(); while (hello()) ; puts("See you~"); return 0;`

## Input Paths

- User-controlled stdin reaches the first `read(0, buf, 0x100)` into a 24-byte stack buffer.
- The same buffer is printed as a C string, so overwriting null bytes lets `printf("%s")` disclose adjacent stack bytes.
- User-controlled stdin reaches the second `read(0, s1, 0x100)` into a 16-byte stack buffer, which can restore the canary or overwrite saved RIP.

## Vulnerability

- Type: stack buffer overflow plus stack information leak.
- Location: `hello`.
- Root cause: both reads use length `0x100` for much smaller local buffers.
- Impact: canary, saved RBP, saved RIP, and libc return-address leak; final ret2libc chain to `system("/bin/sh")`.

## Exploitation Strategy

1. Send 25 bytes to the first `read`; this overwrites the null low byte of the canary, causing `printf("%s")` to leak the remaining 7 canary bytes and saved RBP.
2. Use the second `read` to restore the canary and saved RBP while sending an answer beginning with `no`, causing `main` to loop.
3. Send 40 bytes to leak saved RIP (`hello` return to `main+0x1d`) and restore the frame again.
4. Send 56 bytes to leak a libc stack return value at `libc_base + 0x29d90`; restore the frame again.
5. In the final loop, use the second overflow with the valid canary and saved RBP, then ROP with libc gadgets:
   `ret; pop rdi; ret; "/bin/sh"; system; exit`.
6. `CHECK` mode sends `echo EXPLOIT_CHECK_OK; exit` and requires the marker without the original prompt continuing.

## Leaks

- Canary: `buf + 25` leak, reconstructed as `b"\x00" + leaked[25:32]`.
- Saved RBP: `leaked[32:38] + b"\x00\x00"`.
- PIE saved return: `buf + 40`, saved RIP minus `0x12ef`.
- Libc: `buf + 56`, leaked value minus `0x29d90`.

## Offsets and Addresses

- `hello`: `0x1230`
- `main`: `0x12d2`
- Saved return after `hello`: `0x12ef`
- Offset from `s1` to canary: `0x28`
- Libc leak offset: `0x29d90`
- Libc `pop rdi; ret`: `0x2a3e5`
- Libc `ret`: `0x29139`
- Libc `system`: `0x50d70`
- Libc `exit`: resolved from provided libc
- Libc `"/bin/sh"`: `0x1d8678`

## Skills Knowledge Base

- Checked `docs/skills-pwn` and `docs/skills-rev`.
- Relevant guidance found in `docs/skills-pwn/rop-and-shellcode.md`: ROP chain building and two-stage ret2libc leak plus shell.

## Local Verification

Command:

```bash
python3 scripts/rop10_exploit.py CHECK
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

- No `Hello. What's your name?` after shell command
- No `correct (yes/no)?`
- No `See you~`
- No `Access denied`
- No `Invalid choice`
- No `Choice:`
- No `Bye`

Status: PASS

## Exploit Status

- Local: PASS with provided patched binary and libc.
- Remote: Not tested; no host/port were provided.
- Reliability: high locally; uses deterministic stack leaks in one process.

## Confidence Level

High

## Notes

- The local runtime needs the patched binary's absolute libc dependency to resolve. The exploit script creates the required symlink automatically when permissions allow.
- CET properties are present in ELF metadata, but local execution did not enforce shadow-stack behavior against this ROP chain.
