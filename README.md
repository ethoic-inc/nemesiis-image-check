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

No install, no Docker daemon, no dependencies: Python 3.8+ only.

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

The tool reads layers top-down and stops as soon as the verdict is settled. A vulnerable image is usually settled within a few hundred MB. Calling an image patched means ruling out an older .NET 3.5 copy lower down, so it may keep reading into the base layers (1-2 GB for a Windows base); `--cache` makes that a one-time cost per base image. `--deep` reads every layer regardless. A layer over `--max-layer-mb` gives `REVIEW` if a patched .NET 4.x was already found above it (not with `--deep`), otherwise `ERROR`.

Fixed builds, from Microsoft's December 2026 security update data:

| Line | Fixed `System.Web.dll` |
|---|---|
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
| 4.8 | 4.8.4813.0 |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 3.5 (2.0.50727) | .8990 on Server 2016, .9077 on Server 2019, .9192 on Server 2022 and 2025 |

Older 4.x lines are out of support and reported `VULNERABLE`.

## Other .NET Framework CVEs

The verdict above is about NemesIIS only. The output also lists other .NET Framework CVEs that the image's 4.x patch level lacks:

```
              .NET Framework 4.8.9363.0: also lacks fixes for 1 other CVE(s): CVE-2026-...
```

`--fail-on outdated` fails the build on any of them. The built-in table covers Microsoft's 2026 security data through December; `--latest` also loads the months published since, from `api.msrc.microsoft.com`.

Limits: the level is the newest DLL build in the `v4.0.30319` framework directory, compared with Microsoft's fixed build for that line. It covers 4.7 and later on Windows Server images, not .NET 3.5 or client Windows. Those read "not assessed", which `--fail-on outdated` treats as `REVIEW` when the image has ASP.NET.

## Private registries

Log in with `docker login` (or your cloud's credential helper) and scan as usual: the tool reads the same Docker config. Docker itself is not required:

```bash
echo "$TOKEN" | python3 nemesiis_image_check.py --username USER --password-stdin myregistry.example.com/shop/web:latest
```

Credentials are sent only to that registry and its https token server.

zstd-compressed layers need Python 3.14+ or the `zstd` program on the `PATH`.

## Options

```
nemesiis-image-check [images ...] [--archive PATH] [--file LIST]
                     [--deep] [--cache DIR] [--max-layer-mb N]
                     [--username USER --password-stdin] [--latest]
                     [--json] [--fail-on vulnerable|outdated|review|never] [--quiet]
```

`--cache DIR` keeps per-layer results so shared base layers are read once. `--file` takes one image per line.

## GitHub Action

```yaml
- uses: ethoic-inc/nemesiis-image-check@v0
  with:
    images: myregistry.example.com/shop/web:latest
    fail-on: vulnerable
```

For a private registry, run your usual login step (for example `docker/login-action`) first.

## What it does not do

- It does not decide whether your app uses runtime compilation. Microsoft says affected apps are those that allow it; a precompiled app may still be exposed through other pages. Patch either way.
- It does not check your application's own code, NuGet packages or IIS configuration.

## Fix

Rebuild on a current base image (for example `mcr.microsoft.com/dotnet/framework/aspnet` tags dated 2026-12-08 or later) and redeploy. Pinning an old digest keeps the old `System.Web.dll`.

## Licence

MIT. Copyright Ethoic Inc, contact hello@ethoic.com
