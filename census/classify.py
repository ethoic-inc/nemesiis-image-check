#!/usr/bin/env python3
"""Pre-filter the corpus with Docker Hub's catalogue (layer sizes and build steps), so the
census spends registry pulls only on images that can run ASP.NET on .NET Framework.

Reads the catalogue only: no registry manifest pulls. Adds "class" and "signals" to each row.
Classes:
  web        build steps show IIS or ASP.NET            -> scanned first
  unknown    no build steps published                   -> scanned after "web"
  no-web     Server Core style image, no IIS/ASP.NET    -> skipped (no web server to attack)
  nano       Nano Server size base (no .NET Framework)  -> skipped
"""

import argparse
import json
import re
import sys
import time

from build_corpus import get

WEB = re.compile(r"aspnet|asp\.net|(?<![a-z])iis|w3svc|servicemonitor|web-server|web-asp|inetpub|wwwroot|"
                 r"system\.web|web\.config|\.aspx|msdeploy|webdeploy|appcmd|sitecore|umbraco|dotnetnuke|"
                 r"episerver|kentico|sharepoint", re.I)
NANO_MAX_BYTES = 700 * 1024 * 1024   # shortcut: size heuristic for a Nano Server base; Server Core is 1.4 GB+


def classify(layers):
    steps = [l.get("instruction") or "" for l in layers]
    signals = sorted({m.group(0).lower() for s in steps for m in WEB.finditer(s)})
    total = sum(int(l.get("size") or 0) for l in layers)
    if signals:
        return "web", signals, total
    if total and total < NANO_MAX_BYTES:
        return "nano", signals, total
    if not any(s.strip() for s in steps):
        return "unknown", signals, total
    return "no-web", signals, total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("-o", "--out", required=True)
    args = ap.parse_args()
    rows = [json.loads(l) for l in open(args.corpus) if l.strip()]
    counts = {}
    with open(args.out, "w") as fh:
        for r in rows:
            imgs = get("https://hub.docker.com/v2/repositories/{}/tags/{}/images".format(r["repo"], r["tag"])) or []
            layers = next((i.get("layers") or [] for i in imgs
                           if i.get("os") == "windows" and i.get("architecture") == "amd64"), [])
            r["class"], r["signals"], r["catalogue_bytes"] = classify(layers)
            counts[r["class"]] = counts.get(r["class"], 0) + 1
            fh.write(json.dumps(r) + "\n")
            time.sleep(0.3)
    sys.stderr.write("classes: {}\n".format(counts))


if __name__ == "__main__":
    main()
