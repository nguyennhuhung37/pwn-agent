# Clean ELF Negative Cases

These targets are intentionally written as non-vulnerable ELF samples for testing analysis reports that should conclude "no exploitable vulnerability found".

Build:

```bash
make -C targets/clean
```

Quick behavior check:

```bash
make -C targets/clean check
```

Hardening flags are enabled in the Makefile:

- stack protector
- PIE
- full RELRO
- NX via non-executable stack
- `_FORTIFY_SOURCE=2`

## Samples

- `clean_stack_echo`: bounded stack input with `fgets`, safe newline trimming, and fixed format printing.
- `clean_menu_notes`: small heap-backed menu with slot bounds checks, allocation failure checks, and single-owner cleanup.
- `clean_integer_guard`: decimal parsing with `strtol`, full-consumption validation, range checks, and checked addition.
- `clean_file_parser`: length-prefixed stdin parser with a strict maximum length and checked reads.
