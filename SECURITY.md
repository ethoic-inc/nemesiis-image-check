# Security policy

## Reporting a vulnerability in nemesiis-image-check

Please use GitHub's private vulnerability reporting: **Security tab > Report a vulnerability**. Do not open a public issue for anything exploitable. If you cannot use GitHub, email hello@ethoic.com.

Of particular interest: a crafted image or registry response that makes the tool report PATCHED for a vulnerable image, path traversal through layer or cache names, and credential leaks across registry redirects.

## Scope

This tool reads container image layers. It sends no traffic to web servers. Reports about NemesIIS itself belong with Microsoft (MSRC).

## Supported versions

Only the latest release receives fixes.
