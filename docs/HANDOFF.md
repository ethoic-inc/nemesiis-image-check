# Handoff

## State (2026-12-10)
- v0.1.0 written: registry and archive scanning, layer cache, early stop with REVIEW, `--deep`. 24 unit tests.
- Proven on real images: `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` reads PATCHED with `--deep` (4.8.9366.0, all 10 layers); the `-20261013-` image reads VULNERABLE (4.8.9344.0).
- Census done 2026-12-10: 184 web repos scanned, 88% of .NET Framework ASP.NET repos vulnerable, 34% pull-weighted. Totals-only findings are in the project folder. Raw data stays in `census/data/`, gitignored.
- Not public. Publishing the repo and the census needs the maintainer's approval, and popular-image maintainers get a private notice first.

## Next
- Send private notices (3 repos over 100k pulls), wait 7 days, then publish the repo and findings once approved.
- Registry login for private images; zstd layers.
