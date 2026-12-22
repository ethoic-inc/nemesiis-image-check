# Handoff

## State (2026-12-21)
- v0.1.0 is the latest release. `main` adds (not yet released, version 0.2.0): registry login (Docker config, credential helpers, `--username`/`--password-stdin`), zstd layers (Python 3.14+ or the `zstd` program), PATCHED without `--deep` (reads lower layers until settled), other .NET Framework 4.x CVEs (`--fail-on outdated`, `--latest`), CI on Python 3.8 to 3.14. 50 unit tests. An independent review found a credential leak through redirects and early PATCHED verdicts with an unread older copy; both are fixed. A second review (2026-12-21) found that a layer whose whiteout covers a file the same layer adds could read PATCHED; fixed here, but **v0.1.0 still has it**, so release v0.2.0 soon.
- Login was tested against a local HTTPS registry (Basic and Bearer), not against a real cloud registry.
- Tested on real images:
  - `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` and `4.8-20261208-windowsservercore-ltsc2019` read PATCHED.
  - `4.8.1-20261013-` reads VULNERABLE (4.8.9344.0). `-20260908-` also lists 21 other missing CVE fixes.
- A census tool exists in `census/` (raw output gitignored, never published). Census results and disclosure plans are kept privately, not in this repo.

## Next
- Release v0.2.0 and move the `v0` tag (needs Jake's yes).
- Known limits: other-CVE data is 4.7+ on Windows Server only (no .NET 3.5, no client Windows).
