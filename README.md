# nemesiis-image-check

Check Windows container images for **NemesIIS (CVE-2026-142748)**, the code-injection flaw in ASP.NET runtime compilation on .NET Framework. CISA added it to the Known Exploited Vulnerabilities catalogue on 2026-12-09.

Host checkers already exist. This one looks inside **images**: it reads `System.Web.dll` from the image layers in a registry or a `docker save` archive and compares its file version with Microsoft's December 2026 fixed builds. It never contacts a running server.

An open-source project from Ethoic Inc

## Quick start

```bash
python3 nemesiis_image_check.py mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-20261013-windowsservercore-ltsc2022
```

```
VULNERABLE    mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-20261013-windowsservercore-ltsc2022  [windows/10.0.20348.5870]
              System.Web.dll 4.8.9344.0 is older than fixed 4.8.9366.0 (windows/microsoft.net/assembly/gac_32/...)
              IIS: installed
```

No install, no Docker daemon, no dependencies: Python 3.8+ only. Public images need no login.

```bash
docker save myapp:latest -o myapp.tar
python3 nemesiis_image_check.py --archive myapp.tar
```

## Verdicts

| Verdict | Meaning | Exit |
|---|---|---|
| `VULNERABLE` | A `System.Web.dll` copy is older than Microsoft's fix for its line and OS | 1 |
| `NO_FIX` | Built on Windows Server 2012 / 2012 R2, which got no fix | 1 |
| `REVIEW` | Could not prove it is patched (unread lower layers, unknown OS build, unreadable file) | 0, or 2 with `--fail-on review` |
| `ERROR` | The scan did not finish (network, rate limit, bad reference, unreadable archive) | 3, or 0 with `--fail-on never` |
| `PATCHED` | Every copy is at or above the fixed build | 0 |
| `NOT_AFFECTED` | No .NET Framework ASP.NET in the image (for example ASP.NET Core or plain Server Core) | 0 |

The tool reads layers top-down and stops at the first layer that holds .NET 4.x `System.Web.dll`, which keeps scans to a few hundred MB. A .NET 3.5 copy in a lower layer can then go unread, so a clean result is `REVIEW` until you add `--deep` (reads every layer, 1-2 GB for a Windows base).

Fixed builds, from Microsoft's December 2026 security update data:

| Line | Fixed `System.Web.dll` |
|---|---|
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
| 4.8 | 4.8.4813.0 |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 3.5 (2.0.50727) | .8990 on Server 2016, .9077 on Server 2019, .9192 on Server 2022 and 2025 |

Older 4.x lines are out of support and reported `VULNERABLE`.

## Options

```
nemesiis-image-check [images ...] [--archive PATH] [--file LIST]
                     [--deep] [--cache DIR] [--max-layer-mb N]
                     [--json] [--fail-on vulnerable|review|never] [--quiet]
```

`--cache DIR` keeps per-layer results so shared base layers are read once. `--file` takes one image per line.

## GitHub Action

```yaml
- uses: ethoic-inc/nemesiis-image-check@v0
  with:
    images: myregistry.example.com/shop/web:latest
    fail-on: vulnerable
```

## What it does not do

- It does not decide whether your app uses runtime compilation. Microsoft says affected apps are those that allow it; a precompiled app may still be exposed through other pages. Patch either way.
- It does not log in to private registries yet. Use `docker save` and `--archive`.
- It does not read zstd-compressed layers.

## Fix

Rebuild on a current base image (for example `mcr.microsoft.com/dotnet/framework/aspnet` tags dated 2026-12-08 or later) and redeploy. Pinning an old digest keeps the old `System.Web.dll`.

## Licence

MIT. Copyright Ethoic Inc, contact hello@ethoic.com
