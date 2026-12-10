#!/usr/bin/env python3
"""nemesiis-image-check: find NemesIIS (CVE-2026-142748) in Windows container images.

Reads the System.Web.dll file version straight out of an image's layers, from a
registry or a `docker save` archive, on any OS. It never runs the image and never
sends traffic to the application. An open-source project from Ethoic Inc
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import struct
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.1.0"

CVE = "CVE-2026-142748"
USER_AGENT = "nemesiis-image-check/" + __version__

# Fixed System.Web.dll builds from Microsoft's Security Update Guide (CVRF 2026-Dec,
# CVE-2026-142748, released 2026-12-08). Check against MSRC before changing.
FIXED_V4_47 = (4, 7, 4152, 0)          # .NET Framework 4.6.2 - 4.7.2
FIXED_V4_48 = (4, 8, 4813, 0)          # .NET Framework 4.8
FIXED_V4_481 = (4, 8, 9366, 0)         # .NET Framework 4.8.1
FIXED_V4_481_26H2 = (4, 8, 10011, 0)   # .NET Framework 4.8.1, Windows 11 26H2 branch
# .NET Framework 3.5 (System.Web.dll 2.0.50727.x) is serviced per OS branch, keyed by OS build.
FIXED_V2_BY_OS = {14393: 8990, 17763: 9077}
FIXED_V2_DEFAULT = 9192                 # Server 2022, Server 2025, Windows 10 21H2+/11
NO_FIX_OS = {9200, 9600}                # Server 2012 / 2012 R2: no update published
KNOWN_OS = {14393, 17763, 19044, 19045, 20348, 22000, 22621, 22631, 26100, 26200, 26300, 28000}

# Where System.Web.dll lives inside a Windows image, relative to the layer's Files/ root.
GAC4 = "windows/microsoft.net/assembly/gac_{}/system.web/v4.0_4.0.0.0__b03f5f7f11d50a3a/system.web.dll"
GAC2 = "windows/assembly/gac_{}/system.web/2.0.0.0__b03f5f7f11d50a3a/system.web.dll"
TARGETS = {
    "windows/microsoft.net/framework64/v4.0.30319/system.web.dll": 4,
    "windows/microsoft.net/framework/v4.0.30319/system.web.dll": 4,
    GAC4.format("64"): 4,
    GAC4.format("32"): 4,
    "windows/microsoft.net/framework64/v2.0.50727/system.web.dll": 2,
    "windows/microsoft.net/framework/v2.0.50727/system.web.dll": 2,
    GAC2.format("64"): 2,
    GAC2.format("32"): 2,
}
W3WP = "windows/system32/inetsrv/w3wp.exe"
IIS_HINTS = re.compile(r"w3svc|web-server|iis-webserver|iis-aspnet|servicemonitor", re.I)

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
FOREIGN_HOSTS = ("mcr.microsoft.com", "go.microsoft.com")
MAX_JSON = 8 * 1024 * 1024
MAX_DLL = 64 * 1024 * 1024
CHUNK = 1024 * 1024

VULNERABLE, PATCHED, NOT_AFFECTED, NO_FIX, REVIEW, ERROR = (
    "VULNERABLE", "PATCHED", "NOT_AFFECTED", "NO_FIX", "REVIEW", "ERROR")


class CheckError(Exception):
    pass


def clean(text):
    """Printable ASCII only, so hostile image names cannot inject terminal escapes."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))


def vstr(v):
    return ".".join(str(x) for x in v) if v else "-"


# ---------------------------------------------------------------- PE version

def pe_file_version(data):
    """FileVersion from VS_FIXEDFILEINFO, or None. Works on any PE without parsing sections."""
    sig = b"\xbd\x04\xef\xfe"
    start = 0
    while True:
        i = data.find(sig, start)
        if i < 0 or i + 16 > len(data):
            return None
        struc, ms, ls = struct.unpack_from("<III", data, i + 4)
        if struc in (0x00010000, 0x00000000):
            return (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
        start = i + 1


# ---------------------------------------------------------------- verdict logic

def fixed_for(major, version, os_build):
    """(fixed_version or None, status) for one System.Web.dll copy."""
    if os_build in NO_FIX_OS:
        return None, NO_FIX
    if major == 4:
        if version[:2] == (4, 8):
            if version[2] >= 10000:
                return FIXED_V4_481_26H2, None
            if version[2] >= 9000:
                return FIXED_V4_481, None
            return FIXED_V4_48, None
        if version[:2] == (4, 7):
            return FIXED_V4_47, None
        return None, VULNERABLE  # 4.0 - 4.6.1: out of support, never fixed
    if major == 2:
        if os_build is None:
            return None, REVIEW
        if os_build not in KNOWN_OS:
            return None, REVIEW
        return (2, 0, 50727, FIXED_V2_BY_OS.get(os_build, FIXED_V2_DEFAULT)), None
    return None, REVIEW


def judge(files, os_build, complete):
    """Verdict for one image platform.

    files: {target_path: version tuple or None (unreadable)} for copies present in the image.
    complete: True when every layer was read, so absent files are really absent.
    """
    if not files:
        return (NOT_AFFECTED, "no System.Web.dll in the image (.NET Framework not installed)") if complete \
            else (REVIEW, "System.Web.dll not found in the layers read; rerun with --deep")
    worst = None
    reasons = []
    for path in sorted(files):
        ver = files[path]
        major = TARGETS[path]
        if ver is None:
            reasons.append("unreadable version: " + path)
            worst = worst or REVIEW
            continue
        fix, status = fixed_for(major, ver, os_build)
        if status == NO_FIX:
            return NO_FIX, "Windows Server 2012/2012 R2 base: Microsoft published no fix"
        if status == VULNERABLE:
            return VULNERABLE, "System.Web.dll {} is a .NET Framework build Microsoft never fixed ({})".format(vstr(ver), path)
        if status == REVIEW:
            reasons.append("cannot place {} {} without a known OS build".format(path, vstr(ver)))
            worst = worst or REVIEW
            continue
        if ver < fix:
            return VULNERABLE, "System.Web.dll {} is older than fixed {} ({})".format(vstr(ver), vstr(fix), path)
    if worst:
        return REVIEW, "; ".join(reasons)
    has_v2 = any(TARGETS[p] == 2 for p in files)
    if not complete and not has_v2:
        return REVIEW, ("v4 System.Web.dll is patched; .NET 3.5 copies in lower layers were not read "
                        "(rerun with --deep to confirm)")
    return PATCHED, "every System.Web.dll copy is at or above the fixed build"


# ---------------------------------------------------------------- layer reading

class HashingReader(object):
    def __init__(self, raw):
        self.raw = raw
        self.sha = hashlib.sha256()
        self.count = 0

    def read(self, n=-1):
        data = self.raw.read(n if n is not None and n >= 0 else CHUNK)
        self.sha.update(data)
        self.count += len(data)
        return data

    def drain(self):
        while self.read(CHUNK):
            pass


def norm(name):
    n = name.replace("\\", "/").lstrip("./").lower()
    while n.startswith("/"):
        n = n[1:]
    if n.startswith("files/"):
        n = n[6:]
    return n


def scan_layer_stream(fileobj, compression):
    """Read one layer tar stream. Returns {'files': {path: version-str or None}, 'whiteouts': [...], 'w3wp': bool}."""
    if compression == "zstd":
        raise CheckError("zstd-compressed layer: not supported by the standard library")
    mode = "r|gz" if compression == "gzip" else "r|"
    found = {}
    by_path = {}   # every system.web.dll regular file seen, for hardlink resolution
    links = {}
    whiteouts = []
    w3wp = False
    try:
        tar = tarfile.open(fileobj=fileobj, mode=mode)
        for m in tar:
            n = norm(m.name)
            base = n.rsplit("/", 1)[-1]
            if base.startswith(".wh."):
                parent = n.rsplit("/", 1)[0] if "/" in n else ""
                rest = base[4:]
                target = (parent + "/" + rest) if parent else rest
                if rest == ".wh..opq":
                    target = parent + "/"
                whiteouts.append(target)
                continue
            if n == W3WP:
                w3wp = True
            if base != "system.web.dll":
                continue
            if m.isfile():
                if m.size > MAX_DLL:
                    by_path[n] = None
                else:
                    f = tar.extractfile(m)
                    ver = pe_file_version(f.read()) if f else None
                    by_path[n] = ver
            elif m.islnk():
                links[n] = norm(m.linkname)
        tar.close()
    except (tarfile.TarError, EOFError, OSError, gzip.BadGzipFile if hasattr(gzip, "BadGzipFile") else OSError) as e:
        raise CheckError("unreadable layer: {}".format(e))
    for path, ver in by_path.items():
        if path in TARGETS:
            found[path] = vstr(ver) if ver else None
    for path, target in links.items():
        if path in TARGETS:
            ver = by_path.get(target)
            found[path] = vstr(ver) if ver else None
    return {"files": found, "whiteouts": sorted(set(whiteouts)), "w3wp": w3wp}


def compression_of(media_type, head=b""):
    mt = (media_type or "").lower()
    if "zstd" in mt:
        return "zstd"
    if "gzip" in mt or head[:2] == b"\x1f\x8b":
        return "gzip"
    return "tar"


# ---------------------------------------------------------------- registry client

class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """https only, and never forward credentials to another host (blob CDNs)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise CheckError("refusing non-https redirect")
        new = urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            for h in list(new.headers):
                if h.lower() == "authorization":
                    del new.headers[h]
        return new


_OPENER = urllib.request.build_opener(_SafeRedirect)


def parse_ref(ref):
    """(registry_host, repository, reference) for an image reference."""
    ref = ref.strip()
    if not ref or any(c.isspace() for c in ref):
        raise CheckError("invalid image reference")
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "docker.io", ref
    if "@" in path:
        repo, reference = path.split("@", 1)
    else:
        last = path.rsplit("/", 1)[-1]
        if ":" in last:
            repo, reference = path.rsplit(":", 1)
        else:
            repo, reference = path, "latest"
    if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    if not re.match(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*$", repo) or not re.match(r"^[A-Za-z0-9_.:+-]+$", reference):
        raise CheckError("invalid image reference")
    return registry, repo, reference


class Registry(object):
    def __init__(self, host, repo, timeout=60, wait_on_limit=False, log=None):
        self.host, self.repo, self.timeout = host, repo, timeout
        self.token = None
        self.wait_on_limit = wait_on_limit
        self.log = log or (lambda msg: None)
        self.ratelimit_remaining = None

    def _open(self, url, accept=None, auth=True):
        headers = {"User-Agent": USER_AGENT}
        if accept:
            headers["Accept"] = accept
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, headers=headers)
        return _OPENER.open(req, timeout=self.timeout)

    def _authenticate(self, challenge):
        m = re.match(r"\s*Bearer\s+(.*)", challenge or "", re.I)
        if not m:
            raise CheckError("registry needs credentials this tool does not handle")
        params = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        realm = params.pop("realm", "")
        if urllib.parse.urlsplit(realm).scheme != "https":
            raise CheckError("refusing non-https token realm")
        params.setdefault("scope", "repository:{}:pull".format(self.repo))
        with self._open(realm + "?" + urllib.parse.urlencode(params), auth=False) as r:
            body = json.loads(r.read(MAX_JSON))
        self.token = body.get("token") or body.get("access_token")
        if not self.token:
            raise CheckError("registry gave no token")

    def get(self, path, accept=None):
        url = "https://{}/v2/{}/{}".format(self.host, self.repo, path)
        for attempt in range(6):
            try:
                resp = self._open(url, accept)
                rl = resp.headers.get("ratelimit-remaining")
                if rl:
                    self.ratelimit_remaining = rl
                return resp
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    self._authenticate(e.headers.get("WWW-Authenticate"))
                    continue
                if e.code == 429 and self.wait_on_limit and attempt < 5:
                    ra = (e.headers.get("Retry-After") or "").strip()
                    wait = int(ra) if ra.isdigit() else 900
                    self.log("rate limited by {}; waiting {}s".format(self.host, wait))
                    time.sleep(min(wait, 3600))
                    continue
                if e.code == 404:
                    raise CheckError("not found: {}/{}".format(self.repo, path.split("/")[-1]))
                if e.code == 429:
                    raise CheckError("rate limited by {} (Docker Hub allows 100 anonymous manifest pulls an hour)".format(self.host))
                raise CheckError("registry error {} for {}".format(e.code, path.split("/")[0]))
            except urllib.error.URLError as e:
                if attempt < 2:
                    time.sleep(3)
                    continue
                raise CheckError("network error: {}".format(e.reason))
        raise CheckError("registry did not answer")

    def json(self, path, accept=None):
        with self.get(path, accept) as r:
            data = r.read(MAX_JSON + 1)
            ctype = r.headers.get("Content-Type", "")
        if len(data) > MAX_JSON:
            raise CheckError("manifest too large")
        return json.loads(data), ctype, data

    def open_blob(self, layer):
        digest = layer.get("digest", "")
        try:
            return self.get("blobs/" + digest)
        except CheckError:
            for url in layer.get("urls") or []:
                parts = urllib.parse.urlsplit(url)
                if parts.scheme == "https" and parts.hostname and \
                        any(parts.hostname == h or parts.hostname.endswith("." + h) for h in FOREIGN_HOSTS):
                    return self._open(url, auth=False)
            raise


# ---------------------------------------------------------------- image sources

class LayerCache(object):
    """Per-layer-digest results on disk, so shared base layers are read once."""

    def __init__(self, path):
        self.path = path
        if path:
            os.makedirs(path, exist_ok=True)

    def _file(self, digest):
        if not re.match(r"^sha256:[0-9a-f]{64}$", digest or ""):
            return None
        return os.path.join(self.path, digest.replace(":", "_") + ".json")

    def get(self, digest):
        f = self.path and self._file(digest)
        if f and os.path.exists(f):
            with open(f) as fh:
                return json.load(fh)
        return None

    def put(self, digest, result):
        f = self.path and self._file(digest)
        if f:
            tmp = f + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(result, fh)
            os.replace(tmp, f)


def read_registry_layer(reg, layer):
    resp = reg.open_blob(layer)
    try:
        hr = HashingReader(resp)
        result = scan_layer_stream(hr, compression_of(layer.get("mediaType")))
        hr.drain()
    finally:
        resp.close()
    digest = layer.get("digest", "")
    if digest.startswith("sha256:") and "sha256:" + hr.sha.hexdigest() != digest:
        raise CheckError("layer digest mismatch for " + digest[:19])
    result["bytes"] = hr.count
    return result


def os_build_of(config):
    ver = (config or {}).get("os.version") or ""
    m = re.match(r"^10\.0\.(\d+)", ver)
    if m:
        return int(m.group(1))
    m = re.match(r"^6\.(2|3)\.", ver)
    if m:
        return 9200 if m.group(1) == "2" else 9600
    return None


def iis_hint(config):
    cfg = (config or {}).get("config") or {}
    blob = json.dumps([cfg.get("Entrypoint"), cfg.get("Cmd"), cfg.get("ExposedPorts"),
                       [h.get("created_by") for h in (config or {}).get("history") or []]])
    return bool(IIS_HINTS.search(blob))


def evaluate(layers, read_layer, config, deep, cache, log, max_layer_bytes=None):
    """Walk layers top-down. layers: list of layer descriptors (base first)."""
    os_build = os_build_of(config)
    files = {}
    resolved = set()
    w3wp = False
    complete = True
    read_layers = 0
    downloaded = 0
    for idx in range(len(layers) - 1, -1, -1):
        layer = layers[idx]
        digest = layer.get("digest")
        result = cache.get(digest) if digest else None
        if result is None:
            if max_layer_bytes and int(layer.get("size") or 0) > max_layer_bytes:
                raise CheckError("layer {} is larger than the --max-layer-mb limit".format((digest or "")[:19]))
            log("reading layer {}/{} {} ({} MB)".format(len(layers) - idx, len(layers), (digest or "")[:19],
                                                        int(layer.get("size") or 0) // (1024 * 1024)))
            result = read_layer(layer)
            downloaded += result.get("bytes", 0)
            if digest:
                cache.put(digest, result)
        read_layers += 1
        w3wp = w3wp or result.get("w3wp", False)
        for wo in result.get("whiteouts", []):
            for t in TARGETS:
                if t not in resolved and (t == wo or (wo.endswith("/") and t.startswith(wo))):
                    resolved.add(t)
        for path, ver in result.get("files", {}).items():
            if path not in resolved:
                resolved.add(path)
                files[path] = tuple(int(x) for x in ver.split(".")) if ver else None
        has_v4 = any(TARGETS[p] == 4 for p in files)
        if not deep and has_v4 and idx > 0:
            complete = False
            break
    verdict, reason = judge(files, os_build, complete)
    return {
        "verdict": verdict,
        "reason": reason,
        "os_build": os_build,
        "system_web": {p: vstr(v) if v else None for p, v in sorted(files.items())},
        "iis": True if (w3wp or iis_hint(config)) else (False if complete else None),
        "layers_total": len(layers),
        "layers_read": read_layers,
        "bytes_downloaded": downloaded,
        "complete": complete,
    }


def scan_registry_image(ref, deep=False, cache=None, log=None, wait_on_limit=False, timeout=60, max_layer_bytes=None):
    log = log or (lambda m: None)
    cache = cache or LayerCache(None)
    host, repo, reference = parse_ref(ref)
    reg = Registry(host, repo, timeout=timeout, wait_on_limit=wait_on_limit, log=log)
    top, ctype, raw = reg.json("manifests/" + reference, MANIFEST_TYPES)
    results = []
    entries = []
    if "manifests" in top:
        for m in top.get("manifests") or []:
            plat = m.get("platform") or {}
            if plat.get("os") == "windows" and plat.get("architecture", "amd64") == "amd64":
                entries.append(m)
        if not entries:
            return [{"image": ref, "platform": "-", "verdict": NOT_AFFECTED,
                     "reason": "no Windows platform in this image", "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}]
        manifests = []
        for m in entries:
            man, _, mraw = reg.json("manifests/" + m["digest"], MANIFEST_TYPES)
            manifests.append((m["digest"], man))
    else:
        manifests = [("sha256:" + hashlib.sha256(raw).hexdigest(), top)]
    for digest, man in manifests:
        cfg_desc = man.get("config") or {}
        with reg.get("blobs/" + cfg_desc.get("digest", "")) as r:
            cdata = r.read(MAX_JSON + 1)
        if "sha256:" + hashlib.sha256(cdata).hexdigest() != cfg_desc.get("digest"):
            raise CheckError("config digest mismatch")
        config = json.loads(cdata)
        base = {"image": ref, "digest": digest, "platform": "{}/{}".format(config.get("os", "?"), config.get("os.version", "?"))}
        if config.get("os") != "windows":
            base.update({"verdict": NOT_AFFECTED, "reason": "not a Windows image"})
            results.append(base)
            continue
        base["created"] = config.get("created")
        base.update(evaluate(man.get("layers") or [], lambda l: read_registry_layer(reg, l), config, deep, cache, log,
                             max_layer_bytes))
        results.append(base)
    return results


def scan_archive(path, deep=True, cache=None, log=None):
    """A `docker save` tarball (manifest.json) or an OCI image layout tar (index.json)."""
    log = log or (lambda m: None)
    cache = cache or LayerCache(None)
    results = []
    with tarfile.open(path, "r:*") as outer:
        names = {norm_member(m.name): m for m in outer.getmembers()}

        def read_member(name, limit=None):
            m = names.get(norm_member(name))
            if m is None:
                raise CheckError("archive is missing " + clean(name))
            f = outer.extractfile(m)
            return f.read(limit) if limit else f

        images = []
        if "manifest.json" in names:
            for entry in json.loads(read_member("manifest.json", MAX_JSON)):
                cfg = json.loads(read_member(entry["Config"], MAX_JSON))
                layers = [{"member": l} for l in entry.get("Layers") or []]
                images.append((",".join(entry.get("RepoTags") or []) or entry["Config"], cfg, layers))
        elif "index.json" in names:
            idx = json.loads(read_member("index.json", MAX_JSON))
            stack = list(idx.get("manifests") or [])
            while stack:
                d = stack.pop(0)
                blob = "blobs/" + d["digest"].replace(":", "/")
                doc = json.loads(read_member(blob, MAX_JSON))
                if "manifests" in doc:
                    stack.extend(doc["manifests"])
                    continue
                cfg = json.loads(read_member("blobs/" + doc["config"]["digest"].replace(":", "/"), MAX_JSON))
                layers = [{"member": "blobs/" + l["digest"].replace(":", "/"), "digest": l["digest"],
                           "mediaType": l.get("mediaType"), "size": l.get("size")} for l in doc.get("layers") or []]
                name = (d.get("annotations") or {}).get("org.opencontainers.image.ref.name") or d["digest"]
                images.append((name, cfg, layers))
        else:
            raise CheckError("not a docker save or OCI layout archive")

        def read_layer(layer):
            f = read_member(layer["member"])
            head = f.read(2)
            f.seek(0)
            hr = HashingReader(f)
            res = scan_layer_stream(hr, compression_of(layer.get("mediaType"), head))
            hr.drain()
            digest = layer.get("digest", "")
            if digest.startswith("sha256:") and "sha256:" + hr.sha.hexdigest() != digest:
                raise CheckError("layer digest mismatch for " + clean(digest[:19]))
            res["bytes"] = 0
            return res

        for name, cfg, layers in images:
            base = {"image": clean(name), "platform": "{}/{}".format(cfg.get("os", "?"), cfg.get("os.version", "?"))}
            if cfg.get("os") != "windows":
                base.update({"verdict": NOT_AFFECTED, "reason": "not a Windows image"})
            else:
                base["created"] = cfg.get("created")
                base.update(evaluate(layers, read_layer, cfg, deep, cache, log))
            results.append(base)
    return results


def norm_member(name):
    return name.replace("\\", "/").lstrip("./")


# ---------------------------------------------------------------- CLI

def print_text(results, out):
    for r in results:
        out.write("{:<13} {}  [{}]\n".format(r["verdict"], clean(r["image"]), clean(r.get("platform", "-"))))
        out.write("              {}\n".format(clean(r.get("reason", ""))))
        sw = r.get("system_web") or {}
        for p, v in sw.items():
            out.write("              {} {}\n".format(clean(v or "unreadable"), clean(p)))
        if "iis" in r:
            out.write("              IIS: {}\n".format({True: "installed", False: "not installed", None: "unknown"}[r["iis"]]))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nemesiis-image-check",
                                 description="Find NemesIIS ({}) in Windows container images by reading "
                                             "System.Web.dll from the image layers.".format(CVE))
    ap.add_argument("images", nargs="*", help="image references, e.g. mcr.microsoft.com/dotnet/framework/aspnet:4.8.1")
    ap.add_argument("--archive", action="append", default=[], help="a `docker save` or OCI layout tarball")
    ap.add_argument("--file", help="read image references from this file, one per line")
    ap.add_argument("--deep", action="store_true", help="read every layer instead of stopping at the newest System.Web.dll")
    ap.add_argument("--cache", help="directory for per-layer results, so shared base layers are read once")
    ap.add_argument("--max-layer-mb", type=int, default=0, help="skip (ERROR) any uncached layer larger than this")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--fail-on", choices=["vulnerable", "review", "never"], default="vulnerable")
    ap.add_argument("--quiet", action="store_true", help="no progress messages")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 3 if e.code not in (0, None) else 0
    refs = list(args.images)
    if args.file:
        try:
            with open(args.file) as fh:
                refs += [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
        except OSError as e:
            sys.stderr.write("cannot read --file: {}\n".format(clean(e)))
            return 3
    if not refs and not args.archive:
        ap.print_usage(sys.stderr)
        return 3
    log = (lambda m: None) if args.quiet else (lambda m: sys.stderr.write("  " + clean(m) + "\n"))
    cache = LayerCache(args.cache)
    results = []
    for ref in refs:
        try:
            results += scan_registry_image(ref, deep=args.deep, cache=cache, log=log,
                                           max_layer_bytes=args.max_layer_mb * 1024 * 1024 or None)
        except Exception as e:  # one bad image or hostile registry reply must not hide the rest
            results.append({"image": clean(ref), "verdict": ERROR, "reason": clean(e)})
    for path in args.archive:
        try:
            results += scan_archive(path, deep=True, cache=cache, log=log)
        except Exception as e:
            results.append({"image": clean(path), "verdict": ERROR, "reason": clean(e)})
    if args.json:
        json.dump({"tool": USER_AGENT, "cve": CVE, "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_text(results, sys.stdout)
    verdicts = {r["verdict"] for r in results}
    if args.fail_on != "never" and verdicts & {VULNERABLE, NO_FIX}:
        return 1
    if args.fail_on == "review" and verdicts & {REVIEW}:
        return 2
    if args.fail_on != "never" and ERROR in verdicts:
        return 3  # a scan that did not run must not pass a CI gate
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(3)
    except Exception as e:  # never let a crash exit 1, which means "vulnerable"
        sys.stderr.write("nemesiis-image-check: {}\n".format(clean(e)))
        sys.exit(3)
