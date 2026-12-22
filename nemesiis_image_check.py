#!/usr/bin/env python3
"""nemesiis-image-check: find NemesIIS (CVE-2026-142748) in Windows container images.

Reads the System.Web.dll file version straight out of an image's layers, from a
registry or a `docker save` archive, on any OS. It never runs the image and never
sends traffic to the application. An open-source project from Ethoic Inc
"""

import argparse
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.2.0"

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

# Other .NET Framework CVEs. Any DLL in these folders can carry a month's cumulative update.
CLR_DLL = re.compile(r"^windows/microsoft\.net/framework(?:64)?/v4\.0\.30319/[^/]+\.dll$")
SERVER_BUILDS = {"2016": 14393, "2019": 17763, "2022": 20348, "2025": 26100}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
MSRC_CVRF = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
MAX_LAYER = 20 * 1024 ** 3  # a layer whose manifest gives no size
MAX_CVRF = 128 * 1024 * 1024
ADVISORY_COLUMNS = (("4.7", 14393), ("4.7", 17763), ("4.8", 14393), ("4.8", 17763),
                    ("4.8", 20348), ("4.8.1", 20348), ("4.8.1", 26100))
# (third part of the fixed build per column, 0 = no update listed; CVE numbers of 2026)
# Generated with parse_cvrf() from Microsoft's CVRF 2026-Jan to 2026-Dec.
ADVISORY_ROWS = (
    ((0, 0, 0, 0, 4801, 9332, 9332),
     "23666 32226 33116"),
    ((0, 0, 4802, 0, 4802, 9334, 9334),
     "35433"),
    ((0, 0, 4802, 4802, 4802, 9334, 9334),
     "32177"),
    ((4143, 4143, 4803, 4803, 4803, 9339, 0),
     "47302 50304 50324 50355 50368 50411 50525 50527 50646 50647 50648 50649 50650 50652 50653 50659"),
    ((4143, 4143, 4803, 4803, 4803, 9339, 9340),
     "47304"),
    ((4144, 4144, 4805, 4805, 4805, 9343, 9344),
     "62872 62897 65810 70354"),
    ((4145, 4145, 4806, 4806, 4806, 9347, 9347),
     "69522"),
    ((4150, 4150, 4806, 4811, 4811, 9363, 9363),
     "62886"),
    ((4150, 4150, 4811, 4811, 4811, 9363, 9363),
     "58280 69651 70007 70035 70174 83520 84008 85363 87697 96222 96224 96233 96958 96959 96960 97788 "
     "97801 102869 108398"),
    ((4152, 4152, 4813, 4813, 4813, 9366, 9366),
     "142748"),
)
ADVISORIES_THROUGH = (2026, 12)

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
FOREIGN_HOSTS = ("mcr.microsoft.com", "go.microsoft.com")
MAX_JSON = 8 * 1024 * 1024
MAX_DLL = 64 * 1024 * 1024
MAX_TAR_HEADER = 1024 * 1024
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


def judge(files, os_build, complete, resolved=None):
    """Verdict for one image platform.

    files: {target_path: version tuple or None (unreadable)} for copies present in the image.
    complete: True when every layer was read, so absent files are really absent.
    resolved: targets settled by the layers read (a copy or a deletion); defaults to the files.
    """
    if not files:
        return (NOT_AFFECTED, "no System.Web.dll in the image (.NET Framework not installed)") if complete \
            else (REVIEW, "System.Web.dll not found, and not every layer was read")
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
    seen = files if resolved is None else resolved
    if not complete and not all(t in seen for t in TARGETS):
        return REVIEW, "the System.Web.dll copies seen are patched; lower layers that may hold others were not read"
    return PATCHED, "every System.Web.dll copy is at or above the fixed build"


# ---------------------------------------------------------------- other .NET Framework CVEs

_PRODUCT = re.compile(r"Microsoft \.NET Framework (?:3\.5 AND )?(\S+) on Windows Server (2016|2019|2022|2025)"
                      r"(?: \(Server Core installation\))?$")
_FIXED_BUILD = {"4.7": r"4\.7\.0?(\d{4})\b", "4.8": r"4\.8\.0?([1-8]\d{3})\b",
                "4.8.1": r"4\.8\.(?:1\.0?)?((?:9|1\d)\d{3})\b"}


def built_in_advisories():
    """{cve: {(line, os_build): fixed third build part}}"""
    table = {}
    for builds, numbers in ADVISORY_ROWS:
        for number in numbers.split():
            table["CVE-2026-" + number] = {c: b for c, b in zip(ADVISORY_COLUMNS, builds) if b}
    return table


def parse_cvrf(doc):
    """Windows Server .NET Framework 4.x fixes in one month of Microsoft's CVRF data."""
    products = {}
    for p in doc["ProductTree"]["FullProductName"]:
        m = _PRODUCT.match(p.get("Value") or "")
        if m:
            group = m.group(1)
            line = group if group in ("4.8", "4.8.1") else "4.7" if "4.7" in group else None
            if line:
                products[p["ProductID"]] = (line, SERVER_BUILDS[m.group(2)])
    table = {}
    for v in doc.get("Vulnerability") or []:
        cve = str(v.get("CVE") or "")
        if not re.match(r"^CVE-\d{4}-\d+$", cve):
            continue
        for r in v.get("Remediations") or []:
            for pid in r.get("ProductID") or []:
                column = products.get(pid)
                m = column and re.search(_FIXED_BUILD[column[0]], r.get("FixedBuild") or "")
                if m:
                    fixes = table.setdefault(cve, {})
                    fixes[column] = min(int(m.group(1)), fixes.get(column, 99999))
    return table


def fetch_cvrf(url):
    """One month of CVRF, or None if Microsoft has not published it."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with _OPENER.open(req, timeout=120) as r:
            data = r.read(MAX_CVRF + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise CheckError("MSRC error {} (--latest)".format(e.code))
    except urllib.error.URLError as e:
        raise CheckError("cannot reach MSRC for --latest: {}".format(e.reason))
    if len(data) > MAX_CVRF:
        raise CheckError("MSRC data too large (--latest)")
    return json.loads(data)


def latest_advisories(today=None, fetch=fetch_cvrf, log=lambda m: None):
    """(table, last month included): the built-in table plus every month published since."""
    table = built_in_advisories()
    year, month = through = ADVISORIES_THROUGH
    today = today or time.gmtime()[:2]
    while (year, month) <= tuple(today):
        name = "{}-{}".format(year, MONTHS[month - 1])
        log("reading Microsoft security data " + name)
        doc = fetch(MSRC_CVRF + name)
        if doc:
            for cve, fixes in parse_cvrf(doc).items():
                table.setdefault(cve, {}).update(fixes)
            through = (year, month)
        year, month = (year, month + 1) if month < 12 else (year + 1, 1)
    return table, through


def framework_status(build, os_build, table, through):
    """Which other listed CVEs a .NET Framework 4.x patch level lacks. missing is None if not assessed."""
    ver = tuple(int(x) for x in build.split("."))
    line = "4.7" if ver[:2] == (4, 7) else "4.8.1" if ver[2] >= 9000 else "4.8"
    column = (line, os_build)
    missing = None
    if any(column in fixes for fixes in table.values()):
        missing = sorted((c for c, fixes in table.items() if c != CVE and ver[2] < fixes.get(column, 0)),
                         key=lambda c: [int(x) for x in c.split("-")[1:]])
    return {"build": build, "line": line, "missing": missing,
            "through": "{}-{}".format(through[0], MONTHS[through[1] - 1])}


# ---------------------------------------------------------------- layer reading

class HashingReader(object):
    def __init__(self, raw, limit=None):
        self.raw, self.limit = raw, limit
        self.sha = hashlib.sha256()
        self.count = 0

    def read(self, n=-1):
        data = self.raw.read(n if n is not None and n >= 0 else CHUNK)
        self.sha.update(data)
        self.count += len(data)
        if self.limit and self.count > self.limit:
            raise CheckError("layer is larger than the manifest declares")
        return data

    def drain(self):
        while self.read(CHUNK):
            pass


def norm(name):
    n = posixpath.normpath("/" + name.replace("\\", "/")).lstrip("/").lower()
    if n.startswith("files/"):
        n = n[6:]
    return n


@contextlib.contextmanager
def decompressed(fileobj, compression):
    """zstd needs help: the standard library on Python 3.14+, otherwise the `zstd` program."""
    if compression != "zstd":
        yield fileobj
        return
    try:
        from compression import zstd
    except ImportError:
        pass
    else:
        with zstd.ZstdFile(fileobj) as f:
            yield f
            while f.read(CHUNK):
                pass
        return
    exe = shutil.which("zstd")
    if not exe:
        raise CheckError("zstd-compressed layer: install the `zstd` program or use Python 3.14+")
    with tempfile.TemporaryFile() as tmp:
        shutil.copyfileobj(fileobj, tmp, CHUNK)
        tmp.seek(0)
        proc = subprocess.Popen([exe, "-dcq"], stdin=tmp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            yield proc.stdout
            while proc.stdout.read(CHUNK):
                pass
            if proc.wait() != 0:
                raise CheckError("unreadable layer: zstd could not decompress it")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()


class _TarInfo(tarfile.TarInfo):
    """tarfile reads long-name and pax headers whole into memory, so refuse ones no real layer has."""

    def _proc_member(self, tar):
        if self.size > MAX_TAR_HEADER and self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK,
                                                        tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE):
            raise CheckError("unreadable layer: oversized tar header")
        return super()._proc_member(tar)


def scan_layer_stream(fileobj, compression):
    """Read one layer tar stream.

    Returns {'files': {path: version-str or None}, 'clr': version-str or None, 'whiteouts': [...], 'w3wp': bool}.
    """
    mode = "r|gz" if compression == "gzip" else "r|"
    found = {}
    clr = None
    by_path = {}   # every system.web.dll regular file seen, for hardlink resolution
    links = {}
    whiteouts = []
    w3wp = False
    try:
        with decompressed(fileobj, compression) as stream:
            tar = tarfile.open(fileobj=stream, mode=mode, tarinfo=_TarInfo)
            for m in tar:
                tar.members = []  # tarfile keeps every header it has read; a hostile layer can hold millions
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
                is_web, is_clr = base == "system.web.dll", bool(CLR_DLL.match(n))
                if not (is_web or is_clr):
                    continue
                if m.isfile():
                    ver = None
                    if m.size <= MAX_DLL:
                        f = tar.extractfile(m)
                        ver = pe_file_version(f.read()) if f else None
                    if is_web:
                        by_path[n] = ver
                    if is_clr and ver and ver[:2] in ((4, 7), (4, 8)) and (clr is None or ver > clr):
                        clr = ver
                elif m.islnk() and is_web:
                    links[n] = norm(m.linkname)
            tar.close()
    except CheckError:
        raise
    except Exception as e:  # truncated, corrupt or hostile data fails in many ways
        raise CheckError("unreadable layer: {}".format(e))
    for path, ver in by_path.items():
        if path in TARGETS:
            found[path] = vstr(ver) if ver else None
    for path, target in links.items():
        if path in TARGETS:
            ver = by_path.get(target)
            found[path] = vstr(ver) if ver else None
    return {"files": found, "clr": vstr(clr) if clr else None, "whiteouts": sorted(set(whiteouts)), "w3wp": w3wp}


def compression_of(media_type, head=b""):
    mt = (media_type or "").lower()
    if "zstd" in mt or head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if "gzip" in mt or head[:2] == b"\x1f\x8b":
        return "gzip"
    return "tar"


# ---------------------------------------------------------------- registry client

def _origin(url):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """https only, and never forward credentials to another host (blob CDNs)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise CheckError("refusing non-https redirect")
        new = urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)
        if new is not None and _origin(newurl) != _origin(req.full_url):
            for h in list(new.headers):
                if h.lower() == "authorization":
                    del new.headers[h]
        return new


_OPENER = urllib.request.build_opener(_SafeRedirect)


def _config_host(key):
    host = key.split("://", 1)[-1].split("/", 1)[0].lower()
    return "registry-1.docker.io" if host in ("docker.io", "index.docker.io", "registry.hub.docker.com") else host


def _credential_helper(name, server):
    if not re.match(r"^[A-Za-z0-9_.-]+$", name):
        return None
    try:
        p = subprocess.run(["docker-credential-" + name, "get"], input=server.encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=30)
        out = json.loads(p.stdout.decode()) if p.returncode == 0 else {}
        user, secret = out.get("Username"), out.get("Secret")
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        return None
    if not secret:
        return None
    return (None, None, secret) if user == "<token>" else (user, secret, None)


def docker_credentials(host):
    """(user, password, identity_token) that `docker login` stored for this registry, or None."""
    path = os.path.join(os.environ.get("DOCKER_CONFIG") or os.path.expanduser("~/.docker"), "config.json")
    try:
        with open(path) as fh:
            config = json.load(fh)

        def lookup(section):
            for key, value in (config.get(section) or {}).items():
                if _config_host(key) == host:
                    return key, value
            return None, None

        key, entry = lookup("auths")
        helper = lookup("credHelpers")[1] or config.get("credsStore")
        if helper:
            server = "https://index.docker.io/v1/" if host == "registry-1.docker.io" else key or host
            found = _credential_helper(helper, server)
            if found:
                return found
        entry = entry or {}
        if entry.get("identitytoken"):
            return None, None, entry["identitytoken"]
        user, sep, password = base64.b64decode(entry.get("auth") or "").decode("utf-8").partition(":")
        return (user, password, None) if sep else None
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def _basic(creds):
    return "Basic " + base64.b64encode("{}:{}".format(creds[0], creds[1]).encode("utf-8")).decode("ascii")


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
    def __init__(self, host, repo, timeout=60, wait_on_limit=False, log=None, credentials=None):
        self.host, self.repo, self.timeout = host, repo, timeout
        self.credentials = credentials   # host -> (user, password, identity_token) or None; None = anonymous
        self.authorization = None
        self.wait_on_limit = wait_on_limit
        self.log = log or (lambda msg: None)
        self.ratelimit_remaining = None

    def _open(self, url, accept=None, auth=True, authorization=None, data=None):
        headers = {"User-Agent": USER_AGENT}
        if accept:
            headers["Accept"] = accept
        authorization = authorization or (self.authorization if auth else None)
        if authorization:
            headers["Authorization"] = authorization
        req = urllib.request.Request(url, headers=headers, data=data)
        return _OPENER.open(req, timeout=self.timeout)

    def _login_help(self):
        login = "docker login" if self.host == "registry-1.docker.io" else "docker login " + self.host
        return "run `{}` or use --username with --password-stdin".format(login)

    def _authenticate(self, challenge):
        """Credentials go only to this registry, or over https to the token server it names."""
        scheme, _, rest = (challenge or "").strip().partition(" ")
        scheme = scheme.lower()
        creds = self.credentials(self.host) if self.credentials else None
        if scheme == "basic":
            if not creds or creds[1] is None:
                raise CheckError("registry needs a login: " + self._login_help())
            self.authorization = _basic(creds)
            return
        if scheme != "bearer":
            raise CheckError("registry asks for a login method this tool does not handle")
        params = dict(re.findall(r'(\w+)="([^"]*)"', rest))
        realm = params.pop("realm", "")
        if urllib.parse.urlsplit(realm).scheme != "https":
            raise CheckError("refusing non-https token realm")
        params.setdefault("scope", "repository:{}:pull".format(self.repo))
        try:
            if creds and creds[2]:
                form = dict(params, grant_type="refresh_token", refresh_token=creds[2],
                            client_id="nemesiis-image-check")
                resp = self._open(realm, auth=False, data=urllib.parse.urlencode(form).encode("ascii"))
            else:
                resp = self._open(realm + "?" + urllib.parse.urlencode(params), auth=False,
                                  authorization=_basic(creds) if creds else None)
            with resp as r:
                body = json.loads(r.read(MAX_JSON))
        except urllib.error.HTTPError as e:
            if e.code not in (401, 403):
                raise CheckError("registry token server error {}".format(e.code))
            raise CheckError("registry {}: {}".format("refused the login" if creds else "needs a login",
                                                      self._login_help()))
        token = body.get("token") or body.get("access_token")
        if not token:
            raise CheckError("registry gave no token")
        self.authorization = "Bearer " + token

    def get(self, path, accept=None):
        url = "https://{}/v2/{}/{}".format(self.host, self.repo, path)
        authenticated = False
        for attempt in range(6):
            try:
                resp = self._open(url, accept)
                rl = resp.headers.get("ratelimit-remaining")
                if rl:
                    self.ratelimit_remaining = rl
                return resp
            except urllib.error.HTTPError as e:
                if e.code == 401 and _origin(e.filename) != _origin(url):
                    # A redirect target's challenge must never draw the registry's credentials.
                    raise CheckError("a redirect target refused the download")
                if e.code == 401 and not authenticated:
                    authenticated = True
                    self._authenticate(e.headers.get("WWW-Authenticate"))
                    continue
                if e.code == 429 and self.wait_on_limit and attempt < 5:
                    ra = (e.headers.get("Retry-After") or "").strip()
                    wait = int(ra) if ra.isdigit() else 900
                    self.log("rate limited by {}; waiting {}s".format(self.host, wait))
                    time.sleep(min(wait, 3600))
                    continue
                if e.code in (401, 403):
                    raise CheckError("access denied to {}: {}".format(self.repo, self._login_help()))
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
        return os.path.join(self.path, digest.replace(":", "_") + ".v2.json")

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


def check_digest(digest, data, what):
    if digest != "sha256:" + hashlib.sha256(data).hexdigest():
        raise CheckError(what + " digest mismatch")


def read_registry_layer(reg, layer):
    digest = str(layer.get("digest", ""))
    if not digest.startswith("sha256:"):
        raise CheckError("layer has no sha256 digest")
    resp = reg.open_blob(layer)
    try:
        hr = HashingReader(resp, limit=int(layer.get("size") or 0) or MAX_LAYER)
        result = scan_layer_stream(hr, compression_of(layer.get("mediaType")))
        hr.drain()
    finally:
        resp.close()
    if "sha256:" + hr.sha.hexdigest() != digest:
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
    clr = None
    has_v4 = False
    complete = True
    read_layers = 0
    downloaded = 0
    for idx in range(len(layers) - 1, -1, -1):
        layer = layers[idx]
        digest = layer.get("digest")
        result = cache.get(digest) if digest else None
        if result is None:
            if max_layer_bytes and int(layer.get("size") or 0) > max_layer_bytes:
                if has_v4 and not deep:  # report what the upper layers show, as REVIEW
                    complete = False
                    break
                raise CheckError("layer {} is larger than the --max-layer-mb limit".format((digest or "")[:19]))
            log("reading layer {}/{} {} ({} MB)".format(len(layers) - idx, len(layers), (digest or "")[:19],
                                                        int(layer.get("size") or 0) // (1024 * 1024)))
            result = read_layer(layer)
            downloaded += result.get("bytes", 0)
            if digest:
                cache.put(digest, result)
        read_layers += 1
        w3wp = w3wp or result.get("w3wp", False)
        if result.get("clr"):
            clr = max(clr or (0,), tuple(int(x) for x in result["clr"].split(".")))
        # A whiteout hides lower layers only, never a file in its own layer: files first.
        for path, ver in result.get("files", {}).items():
            if path not in resolved:
                resolved.add(path)
                files[path] = tuple(int(x) for x in ver.split(".")) if ver else None
        for wo in result.get("whiteouts", []):
            for t in TARGETS:
                if t not in resolved and (t == wo or (wo.endswith("/") and t.startswith(wo))):
                    resolved.add(t)
        has_v4 = any(TARGETS[p] == 4 for p in files)
        # Stop early only on a settled answer; otherwise a lower layer could still change it.
        if not deep and has_v4 and idx > 0 and judge(files, os_build, False, resolved)[0] != REVIEW:
            complete = False
            break
    verdict, reason = judge(files, os_build, complete, resolved)
    return {
        "verdict": verdict,
        "reason": reason,
        "os_build": os_build,
        "system_web": {p: vstr(v) if v else None for p, v in sorted(files.items())},
        "framework_build": vstr(clr) if clr else None,
        "iis": True if (w3wp or iis_hint(config)) else (False if complete else None),
        "layers_total": len(layers),
        "layers_read": read_layers,
        "bytes_downloaded": downloaded,
        "complete": complete,
    }


def scan_registry_image(ref, deep=False, cache=None, log=None, wait_on_limit=False, timeout=60, max_layer_bytes=None,
                        credentials=None):
    log = log or (lambda m: None)
    cache = cache or LayerCache(None)
    host, repo, reference = parse_ref(ref)
    reg = Registry(host, repo, timeout=timeout, wait_on_limit=wait_on_limit, log=log,
                   credentials=credentials)
    top, ctype, raw = reg.json("manifests/" + reference, MANIFEST_TYPES)
    if ":" in reference:
        check_digest(reference, raw, "manifest")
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
            check_digest(m["digest"], mraw, "manifest")
            manifests.append((m["digest"], man))
    else:
        manifests = [("sha256:" + hashlib.sha256(raw).hexdigest(), top)]
    for digest, man in manifests:
        cfg_desc = man.get("config") or {}
        with reg.get("blobs/" + cfg_desc.get("digest", "")) as r:
            cdata = r.read(MAX_JSON + 1)
        check_digest(cfg_desc.get("digest"), cdata, "config")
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
            head = f.read(4)
            f.seek(0)
            hr = HashingReader(f)
            res = scan_layer_stream(hr, compression_of(layer.get("mediaType"), head))
            hr.drain()
            digest = layer.get("digest", "")
            if digest and "sha256:" + hr.sha.hexdigest() != digest:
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
        fw = r.get("framework")
        if fw:
            if fw["missing"] is None:
                note = "other CVEs not assessed for this Windows version"
            elif fw["missing"]:
                note = "also lacks fixes for {} other CVE(s): {}".format(len(fw["missing"]), ", ".join(fw["missing"]))
            else:
                note = "no other listed CVE fix missing (data through {})".format(fw["through"])
            out.write("              .NET Framework {}: {}\n".format(clean(fw["build"]), clean(note)))
        if "iis" in r:
            out.write("              IIS: {}\n".format({True: "installed", False: "not installed", None: "unknown"}[r["iis"]]))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nemesiis-image-check",
                                 description="Find NemesIIS ({}) in Windows container images by reading "
                                             "System.Web.dll from the image layers.".format(CVE))
    ap.add_argument("images", nargs="*", help="image references, e.g. mcr.microsoft.com/dotnet/framework/aspnet:4.8.1")
    ap.add_argument("--archive", action="append", default=[], help="a `docker save` or OCI layout tarball")
    ap.add_argument("--file", help="read image references from this file, one per line")
    ap.add_argument("--deep", action="store_true", help="read every layer, even once the verdict is settled")
    ap.add_argument("--cache", help="directory for per-layer results, so shared base layers are read once")
    ap.add_argument("--max-layer-mb", type=int, default=0, help="skip (ERROR) any uncached layer larger than this")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--fail-on", choices=["vulnerable", "outdated", "review", "never"], default="vulnerable",
                    help="outdated: also fail on any other listed .NET Framework CVE")
    ap.add_argument("--latest", action="store_true",
                    help="also load CVE data Microsoft published after this release (api.msrc.microsoft.com)")
    ap.add_argument("--username", help="registry user name; otherwise the `docker login` credentials are used")
    ap.add_argument("--password-stdin", action="store_true", help="read the registry password or token from stdin")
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
    credentials = docker_credentials
    if args.username or args.password_stdin:
        try:
            hosts = {parse_ref(ref)[0] for ref in refs}
        except CheckError as e:
            sys.stderr.write("{}\n".format(clean(e)))
            return 3
        if not (args.username and args.password_stdin) or len(hosts) != 1:
            sys.stderr.write("use --username with --password-stdin, for images from one registry\n")
            return 3
        login = (args.username, sys.stdin.readline().rstrip("\r\n"), None)
        if not login[1]:
            sys.stderr.write("--password-stdin: no password on stdin\n")
            return 3

        def credentials(host):
            return login

    advisories, through = built_in_advisories(), ADVISORIES_THROUGH
    if args.latest:
        try:
            advisories, through = latest_advisories(log=log)
        except Exception as e:  # never fall back to old data without saying so
            sys.stderr.write("{}\n".format(clean(e)))
            return 3
    cache = LayerCache(args.cache)
    results = []
    for ref in refs:
        try:
            results += scan_registry_image(ref, deep=args.deep, cache=cache, log=log,
                                           max_layer_bytes=args.max_layer_mb * 1024 * 1024 or None,
                                           credentials=credentials)
        except Exception as e:  # one bad image or hostile registry reply must not hide the rest
            results.append({"image": clean(ref), "verdict": ERROR, "reason": clean(e)})
    for path in args.archive:
        try:
            results += scan_archive(path, deep=True, cache=cache, log=log)
        except Exception as e:
            results.append({"image": clean(path), "verdict": ERROR, "reason": clean(e)})
    for r in results:
        if r.get("framework_build"):
            r["framework"] = framework_status(r["framework_build"], r.get("os_build"), advisories, through)
    if args.json:
        json.dump({"tool": USER_AGENT, "cve": CVE, "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_text(results, sys.stdout)
    return exit_code(results, args.fail_on)


def exit_code(results, fail_on):
    verdicts = {r["verdict"] for r in results}
    frameworks = [r["framework"] for r in results if r.get("framework")]
    if fail_on == "never":
        return 0
    if verdicts & {VULNERABLE, NO_FIX} or (fail_on == "outdated" and any(f["missing"] for f in frameworks)):
        return 1
    unassessed = any(f["missing"] is None for f in frameworks) or \
        any(r.get("system_web") and not r.get("framework") for r in results)
    if (fail_on == "review" and REVIEW in verdicts) or (fail_on == "outdated" and (REVIEW in verdicts or unassessed)):
        return 2
    return 3 if ERROR in verdicts else 0  # a scan that did not run must not pass a CI gate


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(3)
    except Exception as e:  # never let a crash exit 1, which means "vulnerable"
        sys.stderr.write("nemesiis-image-check: {}\n".format(clean(e)))
        sys.exit(3)
