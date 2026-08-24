# pwn-agent

`pwn-agent` is a workspace for authorized CTF, pwn, and reverse engineering practice. It keeps challenge targets, exploit scripts, reusable technique notes, and final writeups in one predictable structure.

This repository is intended for:

- CTF challenges
- Local lab binaries
- Training targets
- User-owned or explicitly authorized security research targets

It is not intended for unauthorized exploitation, malware development, credential theft, persistence, or destructive activity.

## Repository Layout

```text
pwn-agent/
├── AGENTS.md
├── docs/
│   ├── skills-pwn/
│   └── skills-rev/
├── notes/
├── scripts/
├── targets/
└── tools/
```

## Directory Guide

- `AGENTS.md` contains the operating instructions and analysis workflow for the agent.
- `docs/skills-pwn/` stores reusable binary exploitation techniques and field notes.
- `docs/skills-rev/` stores reusable reverse engineering techniques and field notes.
- `notes/` contains challenge-specific analysis notes, exploit plans, and verification results.
- `scripts/` contains pwntools exploit scripts and helper automation.
- `targets/` contains CTF binaries, APKs, libc/loader files, Dockerfiles, run scripts, flags for local labs, and related challenge assets.
- `tools/` contains custom helper scripts and debugger utilities.

## Recommended Workflow

For each challenge:

1. Put the binary and any provided files under `targets/<category>/<challenge>/`.
2. Collect metadata with tools such as `file`, `checksec`, `readelf`, `objdump`, `strings`, and `ldd`.
3. Analyze protections before choosing an exploitation strategy.
4. Use IDA/Ghidra/GDB/Pwndbg or other reverse engineering tools to confirm code paths and user-controlled data flows.
5. Check `docs/skills-pwn/` and `docs/skills-rev/` for relevant prior techniques.
6. Write the exploit under `scripts/<challenge>_exploit.py`.
7. Add a reusable analysis note under `notes/<challenge>.md`.
8. Verify locally with a strict `CHECK` mode before claiming success.

## Exploit Script Expectations

Exploit scripts should generally:

- Use Python and pwntools.
- Support local mode.
- Support GDB mode when useful.
- Support remote mode when host/port are known.
- Implement `CHECK` mode.
- Verify success using observable output, such as a unique shell marker or a flag pattern.
- Exit with a non-zero status when verification fails.
- Avoid unexplained magic constants.

Example verification command:

```bash
python3 scripts/example_exploit.py CHECK
```

## Notes Format

Challenge notes should include:

- Target information
- Binary protections
- Important functions
- Reverse engineering evidence
- Input paths
- Vulnerability type and root cause
- Exploitation strategy
- Important offsets, leaks, and addresses
- Local verification command and captured output
- Remote status, if applicable
- Reliability and confidence level

## Setup

Common tools used in this workspace include:

- Python 3
- pwntools
- GDB / Pwndbg
- checksec
- readelf
- objdump
- ROPgadget or ropper
- one_gadget
- patchelf / pwninit
- IDA, Ghidra, or another reverse engineering suite

Install Python dependencies as needed:

```bash
python3 -m pip install --user pwntools
```

## Git Hygiene

Before committing, review generated or temporary files:

```bash
git status --short
```

Avoid committing caches, cores, or accidental local artifacts unless they are intentionally part of a challenge.

Useful cleanup checks:

```bash
find scripts -type d -name "__pycache__"
find targets -name "core"
```

## License

Add a license if this repository will be shared publicly.

## Scope Notice

All analysis and exploit development in this repository must be limited to authorized CTF, lab, training, or user-owned targets.
