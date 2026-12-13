# Handoff

## State (2026-12-12)
- v0.1.0 is the latest release. `main` adds (not yet released, version 0.2.0): registry login (Docker config, credential helpers, `--username`/`--password-stdin`), zstd layers (Python 3.14+ or the `zstd` program), PATCHED without `--deep` (reads lower layers until settled), other .NET Framework 4.x CVEs (`--fail-on outdated`, `--latest`), CI on Python 3.8 to 3.14. 47 unit tests. An independent review found a credential leak through redirects and early PATCHED verdicts with an unread older copy; both are fixed.
- Login was tested against a local HTTPS registry (Basic and Bearer), not against a real cloud registry.
- Tested on real images:
  - `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` and `4.8-20261208-windowsservercore-ltsc2019` read PATCHED.
  - `4.8.1-20261013-` reads VULNERABLE (4.8.9344.0). `-20260908-` also lists 21 other missing CVE fixes.
- The census finished on 2026-12-10. It scanned 184 web repositories:
  - 88% of the repositories that ship .NET Framework ASP.NET are vulnerable, 34% when weighted by pulls.
  - The totals-only findings are in the project folder, not in this repo. Raw data stays in `census/data/`, which is gitignored and never published.
- Private notices: MSRC no longer takes email (auto-reply to the 2026-12-10 notice), so it still needs filing at https://msrc.microsoft.com/report. The other two popular images have no published contact.

## Next
- Publish the census findings, totals only, on or after 2026-12-17. That is the date given in the notices.
- Release v0.2.0 and move the `v0` tag (needs Jake's yes).
- Known limits: other-CVE data is 4.7+ on Windows Server only (no .NET 3.5, no client Windows).
