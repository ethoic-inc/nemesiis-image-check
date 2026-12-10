# Handoff

## State (2026-12-10)
- v0.1.0 is public. It does registry and archive scanning, keeps a layer cache, stops early with REVIEW and reads every layer with `--deep`. 27 unit tests. An independent security review found issues and they are fixed: archive layer digests are verified and ERROR fails the CI gate.
- Tested on real images:
  - `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` reads PATCHED with `--deep` (4.8.9366.0, all 10 layers).
  - The `-20261013-` image reads VULNERABLE (4.8.9344.0).
- The census finished on 2026-12-10. It scanned 184 web repositories:
  - 88% of the repositories that ship .NET Framework ASP.NET are vulnerable, 34% when weighted by pulls.
  - The totals-only findings are in the project folder, not in this repo. Raw data stays in `census/data/`, which is gitignored and never published.
- Private notices: MSRC was sent on 2026-12-10. The other two popular images have no published contact.

## Next
- Publish the census findings, totals only, on or after 2026-12-17. That is the date given in the notices.
- Registry login for private images; zstd layers.
