# nemesiis-image-check: rules for AI assistants

A zero-dependency Python CLI that checks Windows container images for NemesIIS (CVE-2026-142748), the ASP.NET runtime-compilation flaw in .NET Framework. It reads System.Web.dll versions from image layers in a registry or a `docker save` archive, and also reports other .NET Framework 4.x CVEs the image lacks. Repo: `ethoic-inc/nemesiis-image-check`.

## Rules that must hold
- **Single file, standard library only, Python 3.8+.** `nemesiis_image_check.py` must run with nothing installed.
- **Never touch a running server.** No HTTP to IIS sites, no exploit or probe traffic. The tool reads image layers only.
- **Never overclaim.** PATCHED needs every System.Web.dll copy at or above the fix and no unread layer that could hold an older .NET 3.5 copy. Otherwise REVIEW.
- **Fixed builds live in the `FIXED_*` constants** and come from Microsoft's December 2026 CVRF (`api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec`). Check that file before changing them.
- **`ADVISORY_ROWS` is `parse_cvrf` output** for Microsoft's 2026 CVRF files through `ADVISORIES_THROUGH`. Never hand-edit a build number; regenerate and update both together.
- **Credentials** go only to the registry and its https token server: never to foreign-layer URLs, never printed or cached. The census stays anonymous.
- **Registry data is hostile.** Verify every blob digest, keep the https-only redirect handler that strips Authorization across hosts, follow foreign-layer URLs only to Microsoft hosts, and pass printed text through `clean()`. Output is ASCII.
- **Exit codes:** 1 vulnerable or no fix, 2 review (with `--fail-on review` or `outdated`), 3 usage error or crash. `--fail-on outdated` also exits 1 on a missing CVE fix.

## Census
- `census/` builds a corpus of public Docker Hub Windows images and scans them. Raw output (`census/data/`, gitignored) names publishers: never commit or publish it. Published findings are totals only; popular-image maintainers get a private notice before publication; small publishers are never named.
- Respect Docker Hub's anonymous pull limit (the census waits on 429). Do not use credentials or rotate addresses to get around it.

## Work
- Tests: `python3 -m unittest discover -s tests -v`
- Start of session: read this file and `docs/HANDOFF.md`. Branches `claude/<topic>` or `codex/<topic>`, merged by PR.
- **Contact:** hello@ethoic.com. No personal email addresses anywhere.
- **Ownership:** Ethoic Inc is the copyright holder (see `LICENSE`); attribution is "An open-source project from Ethoic Inc", never "Ethoic Inc." with a period. No IP-paperwork details in this repo.

## Release (autonomous release rule)
Merging to main deploys: no. No deploying workflow, Pages project or other hookup (checked 2026-12-13); Action users pin a tag (`@v0`).
- **Before:** record `git rev-parse origin/main`.
- **Deploy:** merge-only on `main` (public Action/CLI releases publish only on explicit version tags).
- **Health check:** `python3 -m unittest discover -s tests` exits 0.
- **Rollback:** open and merge a revert PR on `main`.
