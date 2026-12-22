# Handoff

## State (2026-12-22)
- **v0.2.0 is released** (2026-12-22, `v0` points to it): registry login (Docker config, credential helpers, `--username`/`--password-stdin`), zstd layers (Python 3.14+ or the `zstd` program), PATCHED without `--deep` (reads lower layers until settled), other .NET Framework 4.x CVEs (`--fail-on outdated`, `--latest`). It also fixes a false PATCHED in v0.1.0 with `--deep`, when a layer's whiteout covered a file the same layer added. 50 unit tests on Python 3.8 to 3.14, two independent reviews.
- Not released yet: scanning no longer keeps every tar header in memory.
- Login was tested against a local HTTPS registry (Basic and Bearer), not against a real cloud registry.
- Tested on real images:
  - `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` and `4.8-20261208-windowsservercore-ltsc2019` read PATCHED.
  - `4.8.1-20261013-` reads VULNERABLE (4.8.9344.0). `-20260908-` also lists 21 other missing CVE fixes.
- A census tool exists in `census/` (raw output gitignored, never published). Census results and disclosure plans are kept privately, not in this repo.

## Next
- Low priority: a long chain of old GNU sparse headers can still use a lot of memory on a hostile image (no wrong verdict).
- Known limits: other-CVE data is 4.7+ on Windows Server only (no .NET 3.5, no client Windows).
