# Handoff

## State (2026-12-10)
- v0.1.0 is public. It does registry and archive scanning, keeps a layer cache, stops early with REVIEW and reads every layer with `--deep`. 27 unit tests. An independent security review found issues and they are fixed: archive layer digests are verified and ERROR fails the CI gate.
- Tested on real images:
  - `aspnet:4.8.1-20261208-windowsservercore-ltsc2022` reads PATCHED with `--deep` (4.8.9366.0, all 10 layers).
  - The `-20261013-` image reads VULNERABLE (4.8.9344.0).
- A census tool exists in `census/` (raw output gitignored, never published). Census results and disclosure plans are kept privately, not in this repo.

## Next
- Registry login for private images; zstd layers.
