#!/usr/bin/env python3
"""Run nemesiis-image-check over the census corpus. Resumable; respects Docker Hub's pull limit.

Output: JSON lines in census/data/results.jsonl. Raw results name publishers: keep them private.
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nemesiis_image_check as n  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--max-layer-mb", type=int, default=6000)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--classes", default="web,unknown",
                    help="corpus classes to scan, in priority order (see classify.py)")
    args = ap.parse_args()
    done = set()
    if os.path.exists(args.out):
        with open(args.out) as fh:
            for line in fh:
                done.add(json.loads(line)["repo"])
    cache = n.LayerCache(args.cache)
    corpus = [json.loads(l) for l in open(args.corpus) if l.strip()]
    order = args.classes.split(",")
    todo = [c for c in corpus if c["repo"] not in done and c.get("class", "unknown") in order]
    # Most-pulled first within each class, so the images that matter most finish first.
    todo.sort(key=lambda c: (order.index(c.get("class", "unknown")), -int(c.get("pulls") or 0)))
    if args.limit:
        todo = todo[:args.limit]
    log = lambda m: sys.stderr.write("    " + n.clean(m) + "\n")  # noqa: E731
    with open(args.out, "a") as out:
        for i, c in enumerate(todo, 1):
            ref = "{}:{}".format(c["repo"], c["tag"])
            sys.stderr.write("[{}/{}] {}\n".format(i, len(todo), n.clean(ref)))
            started = time.time()
            try:
                results = n.scan_registry_image(ref, cache=cache, log=log, wait_on_limit=True,
                                                timeout=120, max_layer_bytes=args.max_layer_mb * 1024 * 1024)
            except Exception as e:  # noqa: BLE001 - one bad image must not stop the census
                results = [{"image": ref, "verdict": n.ERROR, "reason": n.clean(e)}]
            out.write(json.dumps(dict(c, results=results, scanned_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                      seconds=round(time.time() - started))) + "\n")
            out.flush()


if __name__ == "__main__":
    main()
