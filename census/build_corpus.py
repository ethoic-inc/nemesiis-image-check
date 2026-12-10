#!/usr/bin/env python3
"""Build the census corpus: public Docker Hub repositories that publish a Windows amd64 image.

Uses only Docker Hub's catalogue API (search and tag listings), which does not count
against registry pull limits. Output: JSON lines, one repository each, with the most
recently pushed Windows tag. Raw output names publishers: keep it out of public places.
"""

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request

UA = "nemesiis-image-check-census/0.1"
QUERIES = ["aspnet", "asp.net", "iis", "dotnet framework", "netframework", "net-framework",
           "windowsservercore", "servercore", "windows server", "webforms", "wcf", "sitecore",
           "umbraco", "dotnetnuke", "episerver", "kentico", "sharepoint", "windows", "ltsc2019",
           "ltsc2022", "ltsc2016", "framework 4.8", "mvc", "nanoserver"]


def get(url):
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read(16 * 1024 * 1024))
        except Exception as e:  # noqa: BLE001 - keep going on a flaky catalogue API
            code = getattr(e, "code", None)
            if code == 404:
                return None
            time.sleep(2 ** attempt * (10 if code == 429 else 1))
    return None


def search(query, max_pages, min_pulls):
    out = []
    url = "https://hub.docker.com/v2/search/repositories/?" + urllib.parse.urlencode(
        {"query": query, "page_size": 100})
    for _ in range(max_pages):
        d = get(url)
        if not d:
            break
        for r in d.get("results") or []:
            if (r.get("pull_count") or 0) >= min_pulls:
                out.append(r)
        url = d.get("next")
        if not url:
            break
        time.sleep(0.5)
    return out


def windows_tag(repo):
    """Most recently pushed tag carrying a windows/amd64 image, from the first 100 tags by push date."""
    url = "https://hub.docker.com/v2/repositories/{}/tags/?page_size=100&ordering=last_updated".format(repo)
    d = get(url)
    if not d:
        return None
    for t in d.get("results") or []:
        for img in t.get("images") or []:
            if img.get("os") == "windows" and img.get("architecture") == "amd64":
                return {"tag": t["name"], "tag_pushed": t.get("tag_last_pushed") or t.get("last_updated"),
                        "os_version": img.get("os_version")}
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--min-pulls", type=int, default=1000)
    ap.add_argument("--max-pages", type=int, default=10)
    args = ap.parse_args()
    repos = {}
    for q in QUERIES:
        for r in search(q, args.max_pages, args.min_pulls):
            name = r["repo_name"] if "/" in r["repo_name"] else "library/" + r["repo_name"]
            repos.setdefault(name, r.get("pull_count") or 0)
        sys.stderr.write("query {!r}: {} repos so far\n".format(q, len(repos)))
    found = 0
    with open(args.out, "w") as fh:
        for i, (name, pulls) in enumerate(sorted(repos.items(), key=lambda kv: -kv[1])):
            wt = windows_tag(name)
            if wt:
                found += 1
                fh.write(json.dumps(dict(repo=name, pulls=pulls, **wt)) + "\n")
                fh.flush()
            if i % 50 == 0:
                sys.stderr.write("{}/{} checked, {} with Windows images\n".format(i, len(repos), found))
            time.sleep(0.3)
    sys.stderr.write("done: {} Windows repositories\n".format(found))


if __name__ == "__main__":
    main()
