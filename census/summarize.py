#!/usr/bin/env python3
"""Aggregate census results into publishable totals. Prints no publisher or image names."""

import argparse
import json
import statistics
from datetime import datetime, timezone

ORDER = ["VULNERABLE", "NO_FIX", "REVIEW", "ERROR", "PATCHED", "NOT_AFFECTED"]


def parse_time(s):
    if not s:
        return None
    try:
        return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def bucket(days):
    if days is None:
        return "unknown"
    if days <= 30:
        return "built in the last 30 days"
    if days <= 365:
        return "1-12 months old"
    if days <= 3 * 365:
        return "1-3 years old"
    return "over 3 years old"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--corpus", help="classified corpus, to count repositories the scan skipped")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    rows = [json.loads(l) for l in open(args.results) if l.strip()]
    repo_verdicts = {}
    image_rows = []
    for r in rows:
        verdicts = [x.get("verdict") for x in r["results"]]
        worst = min(verdicts, key=lambda v: ORDER.index(v) if v in ORDER else 99)
        repo_verdicts[r["repo"]] = (worst, r)
        for x in r["results"]:
            image_rows.append((r, x))
    counts = {v: 0 for v in ORDER}
    for worst, _ in repo_verdicts.values():
        counts[worst] = counts.get(worst, 0) + 1
    netfx = [(w, r) for w, r in repo_verdicts.values() if w in ("VULNERABLE", "PATCHED", "NO_FIX", "REVIEW")]
    vuln = [r for w, r in netfx if w in ("VULNERABLE", "NO_FIX")]
    iis_rows = [(r, x) for r, x in image_rows if x.get("iis") and x.get("verdict") in ("VULNERABLE", "PATCHED", "NO_FIX", "REVIEW")]
    iis_vuln = [1 for r, x in iis_rows if x["verdict"] in ("VULNERABLE", "NO_FIX")]
    pulls_all = sum(r.get("pulls", 0) for _, r in netfx)
    pulls_vuln = sum(r.get("pulls", 0) for r in vuln)
    ages = []
    age_buckets = {}
    for r, x in image_rows:
        if x.get("verdict") not in ("VULNERABLE", "NO_FIX"):
            continue
        t = parse_time(x.get("created"))
        days = (now - t).days if t else None
        if days is not None:
            ages.append(days)
        b = bucket(days)
        age_buckets[b] = age_buckets.get(b, 0) + 1
    versions = {}
    for r, x in image_rows:
        for p, v in (x.get("system_web") or {}).items():
            if "/system.web/v4.0_" in p and v:
                versions[v] = versions.get(v, 0) + 1
    gb = sum(x.get("bytes_downloaded", 0) for _, x in image_rows) / 1e9
    summary = {
        "generated": now.strftime("%Y-%m-%d %H:%M UTC"),
        "repositories_scanned": len(repo_verdicts),
        "verdicts": counts,
        "netfx_repositories": len(netfx),
        "vulnerable_share_of_netfx": round(100.0 * len(vuln) / len(netfx), 1) if netfx else None,
        "iis_images": len(iis_rows),
        "vulnerable_share_of_iis_images": round(100.0 * len(iis_vuln) / len(iis_rows), 1) if iis_rows else None,
        "pull_weighted_vulnerable_share": round(100.0 * pulls_vuln / pulls_all, 1) if pulls_all else None,
        "vulnerable_pulls_total": pulls_vuln,
        "vulnerable_image_age_median_days": int(statistics.median(ages)) if ages else None,
        "vulnerable_image_age_buckets": age_buckets,
        "distinct_v4_system_web_builds": len(versions),
        "oldest_v4_build": min(versions, key=lambda v: tuple(int(p) for p in v.split("."))) if versions else None,
        "data_downloaded_gb": round(gb, 1),
    }
    if args.corpus:
        classes = {}
        for l in open(args.corpus):
            if l.strip():
                c = json.loads(l).get("class", "unclassified")
                classes[c] = classes.get(c, 0) + 1
        summary["windows_repositories_found"] = sum(classes.values())
        summary["repositories_by_class"] = classes
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        for k, v in summary.items():
            print("{:<36} {}".format(k, v))


if __name__ == "__main__":
    main()
