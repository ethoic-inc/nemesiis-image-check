import base64
import gzip
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nemesiis_image_check as n  # noqa: E402

FW64 = "windows/microsoft.net/framework64/v4.0.30319/system.web.dll"
GAC64 = n.GAC4.format("64")
V2_64 = "windows/microsoft.net/framework64/v2.0.50727/system.web.dll"


def fake_dll(version):
    a, b, c, d = version
    fixed = b"\xbd\x04\xef\xfe" + struct.pack("<III", 0x00010000, (a << 16) | b, (c << 16) | d)
    return b"MZ" + b"\x00" * 200 + b"\xbd\x04\xef\xfe" + b"junk" + fixed + b"\x00" * 64


def layer_bytes(files=(), links=(), whiteouts=(), compress=True):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        t.addfile(tarfile.TarInfo("Hives/"))
        for name, data in files:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        for name, target in links:
            ti = tarfile.TarInfo(name)
            ti.type = tarfile.LNKTYPE
            ti.linkname = target
            t.addfile(ti)
        for name in whiteouts:
            t.addfile(tarfile.TarInfo(name))
    raw = buf.getvalue()
    return gzip.compress(raw) if compress else raw


def zstd_frame(data):
    """A valid zstd frame made of raw (stored) blocks, so tests need no compressor."""
    chunks = [data[i:i + 65536] for i in range(0, len(data), 65536)] or [b""]
    out = [b"\x28\xb5\x2f\xfd\xa0", struct.pack("<I", len(data))]
    for i, c in enumerate(chunks):
        out.append(struct.pack("<I", (len(c) << 3) | (i == len(chunks) - 1))[:3])
        out.append(c)
    return b"".join(out)


try:
    from compression import zstd as stdlib_zstd
except ImportError:
    stdlib_zstd = None
CAN_ZSTD = bool(stdlib_zstd or shutil.which("zstd"))


class PEVersion(unittest.TestCase):
    def test_reads_fixed_file_info_skipping_false_signature(self):
        self.assertEqual(n.pe_file_version(fake_dll((4, 8, 9366, 0))), (4, 8, 9366, 0))

    def test_none_without_resource(self):
        self.assertIsNone(n.pe_file_version(b"MZ" + b"\x00" * 100))


class Judge(unittest.TestCase):
    def test_481_patched_and_vulnerable(self):
        self.assertEqual(n.judge({FW64: (4, 8, 9366, 0)}, 20348, True)[0], n.PATCHED)
        self.assertEqual(n.judge({FW64: (4, 8, 9365, 0)}, 20348, True)[0], n.VULNERABLE)

    def test_48_and_47_lines(self):
        self.assertEqual(n.judge({FW64: (4, 8, 4813, 0)}, 17763, True)[0], n.PATCHED)
        self.assertEqual(n.judge({FW64: (4, 8, 4800, 0)}, 17763, True)[0], n.VULNERABLE)
        self.assertEqual(n.judge({FW64: (4, 7, 4152, 0)}, 17763, True)[0], n.PATCHED)
        self.assertEqual(n.judge({FW64: (4, 7, 4100, 0)}, 17763, True)[0], n.VULNERABLE)

    def test_26h2_branch(self):
        self.assertEqual(n.judge({FW64: (4, 8, 10005, 0)}, 26300, True)[0], n.VULNERABLE)
        self.assertEqual(n.judge({FW64: (4, 8, 10011, 0)}, 26300, True)[0], n.PATCHED)

    def test_unsupported_line_is_vulnerable(self):
        self.assertEqual(n.judge({FW64: (4, 6, 1590, 0)}, 14393, True)[0], n.VULNERABLE)

    def test_v2_per_os_branch(self):
        self.assertEqual(n.judge({V2_64: (2, 0, 50727, 8990)}, 14393, True)[0], n.PATCHED)
        self.assertEqual(n.judge({V2_64: (2, 0, 50727, 9076)}, 17763, True)[0], n.VULNERABLE)
        self.assertEqual(n.judge({V2_64: (2, 0, 50727, 9192)}, 20348, True)[0], n.PATCHED)
        self.assertEqual(n.judge({V2_64: (2, 0, 50727, 9192)}, None, True)[0], n.REVIEW)

    def test_worst_copy_wins(self):
        files = {FW64: (4, 8, 9366, 0), GAC64: (4, 8, 9300, 0)}
        self.assertEqual(n.judge(files, 20348, True)[0], n.VULNERABLE)

    def test_never_patched_when_lower_layers_unread(self):
        self.assertEqual(n.judge({FW64: (4, 8, 9366, 0)}, 20348, False)[0], n.REVIEW)
        self.assertEqual(n.judge({}, 20348, False)[0], n.REVIEW)
        every = {p: (2, 0, 50727, 9192) if major == 2 else (4, 8, 9366, 0) for p, major in n.TARGETS.items()}
        self.assertEqual(n.judge(every, 20348, False)[0], n.PATCHED)
        del every[GAC64]
        self.assertEqual(n.judge(every, 20348, False)[0], n.REVIEW)
        self.assertEqual(n.judge({FW64: (4, 8, 9366, 0), V2_64: (2, 0, 50727, 9192)}, 20348, False)[0], n.REVIEW)

    def test_absent_and_no_fix(self):
        self.assertEqual(n.judge({}, 20348, True)[0], n.NOT_AFFECTED)
        self.assertEqual(n.judge({FW64: (4, 8, 4000, 0)}, 9600, True)[0], n.NO_FIX)

    def test_unreadable_is_review(self):
        self.assertEqual(n.judge({FW64: None}, 20348, True)[0], n.REVIEW)


class LayerScan(unittest.TestCase):
    def test_odd_path_spellings_are_found(self):
        for name in ("Files//" + V2_64, "./Files/./" + V2_64, "/Files/x/../" + V2_64):
            r = n.scan_layer_stream(io.BytesIO(layer_bytes(files=[(name, fake_dll((2, 0, 50727, 1)))])), "gzip")
            self.assertEqual(r["files"], {V2_64: "2.0.50727.1"}, name)

    def test_huge_tar_header_is_refused_before_it_is_read(self):
        for kind in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            ti = tarfile.TarInfo("x")
            ti.type, ti.size = kind, 4 * 1024 ** 3
            with self.assertRaisesRegex(n.CheckError, "oversized tar header"):
                n.scan_layer_stream(io.BytesIO(gzip.compress(ti.tobuf(tarfile.GNU_FORMAT))), "gzip")

    def test_finds_files_hardlinks_whiteouts_and_iis(self):
        data = layer_bytes(
            files=[("Files/Windows/WinSxS/amd64_system.web_x/System.Web.dll", fake_dll((4, 8, 9366, 0))),
                   ("Files/Windows/System32/inetsrv/w3wp.exe", b"MZ")],
            links=[("Files/Windows/Microsoft.NET/Framework64/v4.0.30319/System.Web.dll",
                    "Files/Windows/WinSxS/amd64_system.web_x/System.Web.dll")],
            whiteouts=["Files/Windows/Microsoft.NET/Framework/v4.0.30319/.wh.System.Web.dll"])
        r = n.scan_layer_stream(io.BytesIO(data), "gzip")
        self.assertEqual(r["files"], {FW64: "4.8.9366.0"})
        self.assertTrue(r["w3wp"])
        self.assertIn("windows/microsoft.net/framework/v4.0.30319/system.web.dll", r["whiteouts"])

    @unittest.skipUnless(CAN_ZSTD, "no zstd decoder here")
    def test_zstd_layer(self):
        tar = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0))),
                                 ("Files/big.bin", b"x" * 200000)], compress=False)
        data = zstd_frame(tar)
        self.assertEqual(n.compression_of(None, data[:4]), "zstd")
        hr = n.HashingReader(io.BytesIO(data))
        self.assertEqual(n.scan_layer_stream(hr, "zstd")["files"], {FW64: "4.8.9366.0"})
        hr.drain()
        self.assertEqual(hr.sha.hexdigest(), hashlib.sha256(data).hexdigest())
        for bad in (data[:len(data) // 2], b"not zstd" * 100):
            with self.assertRaises(n.CheckError):
                n.scan_layer_stream(io.BytesIO(bad), "zstd")

    @unittest.skipIf(stdlib_zstd, "this Python decodes zstd itself")
    def test_zstd_without_a_decoder_says_what_to_install(self):
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaisesRegex(n.CheckError, "install"):
                n.scan_layer_stream(io.BytesIO(b""), "zstd")

    def test_framework_patch_level_is_the_newest_clr_dll(self):
        data = layer_bytes(files=[
            ("Files/Windows/Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll", fake_dll((4, 8, 9346, 0))),
            ("Files/Windows/Microsoft.NET/Framework/v4.0.30319/System.dll", fake_dll((4, 8, 9363, 0))),
            ("Files/Windows/Microsoft.NET/Framework64/v4.0.30319/other.dll", fake_dll((14, 0, 9999, 0))),
            ("Files/app/bin/mine.dll", fake_dll((4, 8, 9999, 0)))])
        self.assertEqual(n.scan_layer_stream(io.BytesIO(data), "gzip")["clr"], "4.8.9363.0")

    def test_garbage_layer_is_error(self):
        with self.assertRaises(n.CheckError):
            n.scan_layer_stream(io.BytesIO(b"not a tar at all" * 100), "gzip")


class Evaluate(unittest.TestCase):
    def run_eval(self, layer_list, deep=False, config=None, max_layer_bytes=None, sizes=None):
        blobs = [n.scan_layer_stream(io.BytesIO(b), "gzip") for b in layer_list]
        layers = [{"digest": "sha256:" + "%064x" % i, "i": i, "size": sizes[i] if sizes else 1}
                  for i in range(len(blobs))]
        seen = []

        def read(l):
            seen.append(l["i"])
            return blobs[l["i"]]
        cfg = config or {"os": "windows", "os.version": "10.0.20348.6016"}
        return n.evaluate(layers, read, cfg, deep, n.LayerCache(None), lambda m: None, max_layer_bytes), seen

    def test_top_layer_wins_and_stops_early(self):
        old = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9000, 0)))])
        new = layer_bytes(files=[("Files/" + p, fake_dll((2, 0, 50727, 9192) if v == 2 else (4, 8, 9366, 0)))
                                 for p, v in n.TARGETS.items()])
        app = layer_bytes(files=[("Files/inetpub/wwwroot/default.aspx", b"x")])
        r, seen = self.run_eval([old, new, app])
        self.assertEqual(r["verdict"], n.PATCHED)
        self.assertEqual(seen, [2, 1])
        self.assertFalse(r["complete"])

    def test_patched_v4_reads_on_until_35_is_ruled_out(self):
        base = layer_bytes(files=[("Files/inetpub/x", b"x")])
        new = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0)))])
        r, seen = self.run_eval([base, new])
        self.assertEqual((r["verdict"], r["complete"], seen), (n.PATCHED, True, [1, 0]))
        old35 = layer_bytes(files=[("Files/" + V2_64, fake_dll((2, 0, 50727, 9000)))])
        self.assertEqual(self.run_eval([old35, new])[0]["verdict"], n.VULNERABLE)

    def test_one_patched_35_copy_does_not_hide_an_old_one_below(self):
        base = layer_bytes(files=[("Files/Windows/Microsoft.NET/Framework/v2.0.50727/System.Web.dll",
                                   fake_dll((2, 0, 50727, 8000)))])
        middle = layer_bytes(files=[("Files/" + V2_64, fake_dll((2, 0, 50727, 9192)))])
        top = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0)))])
        r, seen = self.run_eval([base, middle, top])
        self.assertEqual((r["verdict"], seen), (n.VULNERABLE, [2, 1, 0]))

    def test_one_patched_v4_copy_does_not_hide_an_old_one_below(self):
        base = layer_bytes(files=[("Files/" + n.GAC4.format("32"), fake_dll((4, 8, 9000, 0)))])
        middle = layer_bytes(files=[("Files/" + p, fake_dll((2, 0, 50727, 9192)))
                                    for p, v in n.TARGETS.items() if v == 2])
        top = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0)))])
        r, seen = self.run_eval([base, middle, top])
        self.assertEqual((r["verdict"], seen), (n.VULNERABLE, [2, 1, 0]))

    def test_vulnerable_stops_early(self):
        base = layer_bytes(files=[("Files/inetpub/x", b"x")])
        old = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9000, 0)))])
        self.assertEqual(self.run_eval([base, old])[1], [1])

    def test_size_limit_keeps_the_answer_it_has(self):
        base = layer_bytes(files=[("Files/inetpub/x", b"x")])
        new = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0)))])
        r, seen = self.run_eval([base, new], max_layer_bytes=10, sizes=[100, 1])
        self.assertEqual((r["verdict"], seen), (n.REVIEW, [1]))
        with self.assertRaises(n.CheckError):
            self.run_eval([new, base], max_layer_bytes=10, sizes=[1, 100])

    def test_old_copy_in_top_layer_is_vulnerable(self):
        new = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0)))])
        old = layer_bytes(files=[("Files/" + GAC64, fake_dll((4, 8, 9100, 0)))])
        r, _ = self.run_eval([new, old])
        self.assertEqual(r["verdict"], n.VULNERABLE)

    def test_whiteout_hides_lower_copy(self):
        base = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9000, 0)))])
        top = layer_bytes(whiteouts=["Files/Windows/Microsoft.NET/Framework64/v4.0.30319/.wh.System.Web.dll"])
        r, _ = self.run_eval([base, top], deep=True)
        self.assertEqual(r["verdict"], n.NOT_AFFECTED)

    def test_whiteout_never_hides_a_file_in_its_own_layer(self):
        good = layer_bytes(files=[("Files/" + p, fake_dll((4, 8, 9366, 0))) for p, v in n.TARGETS.items() if v == 4])
        for wo in (".wh..wh..opq", ".wh.System.Web.dll"):
            top = layer_bytes(files=[("Files/" + V2_64, fake_dll((2, 0, 50727, 1)))],
                              whiteouts=["Files/Windows/Microsoft.NET/Framework64/v2.0.50727/" + wo])
            for deep in (True, False):
                r, _ = self.run_eval([layer_bytes(), good, top], deep=deep)
                self.assertIn(V2_64, r["system_web"])
                self.assertNotEqual(r["verdict"], n.PATCHED)

    def test_iis_from_history(self):
        cfg = {"os": "windows", "os.version": "10.0.20348.1",
               "config": {"Entrypoint": ["C:\\ServiceMonitor.exe", "w3svc"]}}
        r, _ = self.run_eval([layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9000, 0)))])], config=cfg)
        self.assertTrue(r["iis"])
        self.assertEqual(r["verdict"], n.VULNERABLE)


class Refs(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(n.parse_ref("nginx"), ("registry-1.docker.io", "library/nginx", "latest"))
        self.assertEqual(n.parse_ref("mcr.microsoft.com/dotnet/framework/aspnet:4.8.1"),
                         ("mcr.microsoft.com", "dotnet/framework/aspnet", "4.8.1"))
        self.assertEqual(n.parse_ref("localhost:5000/app@sha256:" + "a" * 64)[2], "sha256:" + "a" * 64)

    def test_rejects_junk(self):
        for bad in ("", "a b", "UPPER/case", "x/y:tag;rm"):
            with self.assertRaises(n.CheckError):
                n.parse_ref(bad)


class Archive(unittest.TestCase):
    def test_docker_save_archive(self):
        layer = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9300, 0)))], compress=False)
        cfg = json.dumps({"os": "windows", "os.version": "10.0.20348.1"}).encode()
        manifest = json.dumps([{"Config": "cfg.json", "RepoTags": ["app:1"], "Layers": ["l1/layer.tar"]}]).encode()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "img.tar")
            with tarfile.open(path, "w") as t:
                for name, data in (("manifest.json", manifest), ("cfg.json", cfg), ("l1/layer.tar", layer)):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
            r = n.scan_archive(path)
        self.assertEqual(r[0]["verdict"], n.VULNERABLE)
        self.assertEqual(r[0]["image"], "app:1")

    def test_oci_layer_with_wrong_digest_is_rejected(self):
        layer = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9999, 0)))], compress=False)
        cfg = json.dumps({"os": "windows", "os.version": "10.0.20348.1"}).encode()
        cfg_d = "sha256:" + "c" * 64
        fake_d = "sha256:" + "b" * 64  # claims a digest the layer does not have
        man = json.dumps({"config": {"digest": cfg_d}, "layers": [
            {"digest": fake_d, "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": len(layer)}]}).encode()
        man_d = "sha256:" + "a" * 64
        idx = json.dumps({"manifests": [{"digest": man_d}]}).encode()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "img.tar")
            with tarfile.open(path, "w") as t:
                for name, data in (("index.json", idx), ("blobs/sha256/" + "a" * 64, man),
                                   ("blobs/sha256/" + "c" * 64, cfg), ("blobs/sha256/" + "b" * 64, layer)):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
            cache_dir = os.path.join(d, "cache")
            os.mkdir(cache_dir)
            with self.assertRaises(n.CheckError):
                n.scan_archive(path, cache=n.LayerCache(cache_dir))
            self.assertEqual(os.listdir(cache_dir), [])


class Cache(unittest.TestCase):
    def test_rejects_bad_digest_paths(self):
        with tempfile.TemporaryDirectory() as d:
            c = n.LayerCache(d)
            c.put("../../evil", {"x": 1})
            self.assertEqual(os.listdir(d), [])
            dg = "sha256:" + "b" * 64
            c.put(dg, {"files": {}})
            self.assertEqual(c.get(dg), {"files": {}})


class CLI(unittest.TestCase):
    def test_usage_error_is_3(self):
        self.assertEqual(n.main([]), 3)
        self.assertEqual(n.main(["--bogus"]), 3)

    def test_error_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "not-an-archive.tar")
            with open(bad, "w") as fh:
                fh.write("nope")
            self.assertEqual(n.main(["--quiet", "--archive", bad]), 3)
            self.assertEqual(n.main(["--quiet", "--archive", bad, "--fail-on", "never"]), 0)
            self.assertEqual(n.main(["--file", os.path.join(d, "missing.txt")]), 3)

    def test_clean(self):
        self.assertEqual(n.clean("a\x1b[31mb"), "a?[31mb")


class Advisories(unittest.TestCase):
    TABLE = n.built_in_advisories()

    def test_table_agrees_with_the_fixed_constants(self):
        fixes = self.TABLE[n.CVE]
        self.assertEqual(fixes[("4.7", 17763)], n.FIXED_V4_47[2])
        self.assertEqual(fixes[("4.8", 20348)], n.FIXED_V4_48[2])
        self.assertEqual(fixes[("4.8.1", 26100)], n.FIXED_V4_481[2])

    def test_framework_status(self):
        s = n.framework_status("4.8.9366.0", 20348, self.TABLE, (2026, 12))
        self.assertEqual((s["line"], s["missing"], s["through"]), ("4.8.1", [], "2026-Dec"))
        behind = n.framework_status("4.8.9346.0", 20348, self.TABLE, (2026, 12))["missing"]
        self.assertIn("CVE-2026-69522", behind)
        self.assertNotIn("CVE-2026-62872", behind)
        self.assertNotIn(n.CVE, behind)
        self.assertIsNone(n.framework_status("4.8.9366.0", 19045, self.TABLE, (2026, 12))["missing"])

    def cvrf(self, cve, build):
        return {"ProductTree": {"FullProductName": [
            {"ProductID": "1", "Value": "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"},
            {"ProductID": "2", "Value": "Microsoft .NET Framework 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016"},
            {"ProductID": "3", "Value": "Microsoft .NET Framework 4.8 on Windows 11 Version 25H2"}]},
            "Vulnerability": [{"CVE": cve, "Remediations": [
                {"ProductID": ["1", "2", "3"], "FixedBuild": build},
                {"ProductID": ["1"], "FixedBuild": None}]}]}

    def test_parse_cvrf(self):
        self.assertEqual(n.parse_cvrf(self.cvrf("CVE-2027-1", "4.8.9400.0")),
                         {"CVE-2027-1": {("4.8.1", 20348): 9400}})
        self.assertEqual(n.parse_cvrf(self.cvrf("CVE-2027-1\x1b[31m", "4.8.9400.0")), {})

    def test_latest_adds_published_months_and_skips_missing_ones(self):
        asked = []

        def fetch(url):
            asked.append(url.rsplit("/", 1)[-1])
            return self.cvrf("CVE-2027-1", "4.8.9400.0") if url.endswith("2027-Jan") else None
        table, through = n.latest_advisories(today=(2027, 2), fetch=fetch)
        self.assertEqual(asked, ["2026-Dec", "2027-Jan", "2027-Feb"])
        self.assertEqual(through, (2027, 1))
        self.assertIn("CVE-2027-1", n.framework_status("4.8.9366.0", 20348, table, through)["missing"])

    def test_outdated_gate(self):
        def code(verdict, missing, gate):
            return n.exit_code([{"verdict": verdict, "framework": {"missing": missing}}], gate)
        self.assertEqual(code(n.PATCHED, ["CVE-2027-1"], "vulnerable"), 0)
        self.assertEqual(code(n.PATCHED, ["CVE-2027-1"], "outdated"), 1)
        self.assertEqual(code(n.PATCHED, None, "outdated"), 2)
        self.assertEqual(code(n.REVIEW, [], "outdated"), 2)
        self.assertEqual(code(n.PATCHED, [], "outdated"), 0)
        self.assertEqual(n.exit_code([{"verdict": n.PATCHED, "system_web": {FW64: "4.8.9366.0"}}], "outdated"), 2)
        self.assertEqual(code(n.VULNERABLE, ["CVE-2027-1"], "never"), 0)


class FakeRegistry(object):
    """Stands in for the URL opener: a registry that challenges, and its token server."""

    def __init__(self, challenge):
        self.challenge, self.seen = challenge, []

    def open(self, req, timeout=None):
        auth = req.get_header("Authorization")
        self.seen.append((req.full_url, auth, req.data))
        if req.full_url.startswith("https://auth.example/"):
            return io.BytesIO(b'{"token": "T"}')
        if req.full_url.startswith("https://reg.example/") and not auth:
            raise urllib.error.HTTPError(req.full_url, 401, "no", {"WWW-Authenticate": self.challenge}, None)
        response = io.BytesIO(b"{}")
        response.headers = {}
        return response


class Login(unittest.TestCase):
    BEARER = 'Bearer realm="https://auth.example/token",service="reg.example"'
    BASIC = "Basic " + base64.b64encode(b"u:p").decode()

    def pull(self, challenge, creds):
        fake = FakeRegistry(challenge)
        with mock.patch.object(n, "_OPENER", fake):
            n.Registry("reg.example", "app", credentials=creds and (lambda host: creds)).get("manifests/1")
        return fake.seen

    def test_bearer_login_goes_to_the_token_server(self):
        seen = self.pull(self.BEARER, ("u", "p", None))
        self.assertEqual([a for _, a, _ in seen], [None, self.BASIC, "Bearer T"])
        self.assertEqual([a for _, a, _ in self.pull(self.BEARER, None)], [None, None, "Bearer T"])

    def test_identity_token_is_posted_not_put_in_the_url(self):
        url, auth, data = self.pull(self.BEARER, (None, None, "SECRET"))[1]
        self.assertIn(b"refresh_token=SECRET", data)
        self.assertNotIn("SECRET", url)
        self.assertIsNone(auth)

    def test_basic_login(self):
        self.assertEqual(self.pull('Basic realm="x"', ("u", "p", None))[-1][1], self.BASIC)
        with self.assertRaisesRegex(n.CheckError, "docker login reg.example"):
            self.pull('Basic realm="x"', None)

    def test_never_sends_credentials_in_clear_or_to_foreign_hosts(self):
        with self.assertRaises(n.CheckError):
            self.pull('Bearer realm="http://auth.example/token"', ("u", "p", None))
        reg = n.Registry("reg.example", "app", credentials=lambda host: ("u", "p", None))
        reg.authorization = "Bearer T"
        fake = FakeRegistry("")
        with mock.patch.object(n, "_OPENER", fake), \
                mock.patch.object(n.Registry, "get", side_effect=n.CheckError("gone")):
            reg.open_blob({"digest": "sha256:x", "urls": ["https://mcr.microsoft.com/v2/blob"]})
        self.assertEqual([a for _, a, _ in fake.seen], [None])
        req = urllib.request.Request("https://reg.example/x", headers={"Authorization": "Bearer T"})
        new = n._SafeRedirect().redirect_request(req, None, 307, "", {}, "https://cdn.example/x")
        self.assertIsNone(new.get_header("Authorization"))

    def test_a_redirect_target_cannot_ask_for_the_login(self):
        class Redirected(FakeRegistry):
            def open(self, req, timeout=None):
                self.seen.append((req.full_url, req.get_header("Authorization"), req.data))
                raise urllib.error.HTTPError("https://cdn.example/blob", 401, "no",
                                             {"WWW-Authenticate": 'Bearer realm="https://attacker.example/t"'}, None)
        fake = Redirected("")
        with mock.patch.object(n, "_OPENER", fake):
            reg = n.Registry("reg.example", "app", credentials=lambda host: ("u", "p", None))
            with self.assertRaisesRegex(n.CheckError, "redirect"):
                reg.get("blobs/x")
        self.assertEqual([url for url, _, _ in fake.seen], ["https://reg.example/v2/app/blobs/x"])
        req = urllib.request.Request("https://reg.example:5000/x", headers={"Authorization": "Bearer T"})
        new = n._SafeRedirect().redirect_request(req, None, 307, "", {}, "https://reg.example:6000/x")
        self.assertIsNone(new.get_header("Authorization"))

    def test_layer_downloads_are_bounded_and_verified(self):
        reg = mock.Mock()
        data = layer_bytes(files=[("Files/x", b"x")])
        good = {"digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data), "mediaType": "tar+gzip"}
        for bad in (dict(good, size=10), dict(good, digest="sha512:00"), dict(good, digest="sha256:00")):
            reg.open_blob.return_value = io.BytesIO(data)
            with self.assertRaises(n.CheckError):
                n.read_registry_layer(reg, bad)
        reg.open_blob.return_value = io.BytesIO(data)
        self.assertEqual(n.read_registry_layer(reg, good)["bytes"], len(data))

    def test_docker_config(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"DOCKER_CONFIG": d}):
            self.assertIsNone(n.docker_credentials("reg.example"))
            auth = base64.b64encode(b"u:p:q").decode()
            with open(os.path.join(d, "config.json"), "w") as fh:
                json.dump({"auths": {"https://reg.example/v1/": {"auth": auth},
                                     "https://index.docker.io/v1/": {"auth": auth},
                                     "acr.example": {"identitytoken": "SECRET"}},
                           "credHelpers": {"helped.example": "x"}}, fh)
            self.assertEqual(n.docker_credentials("reg.example"), ("u", "p:q", None))
            self.assertEqual(n.docker_credentials("registry-1.docker.io"), ("u", "p:q", None))
            self.assertEqual(n.docker_credentials("acr.example"), (None, None, "SECRET"))
            self.assertIsNone(n.docker_credentials("other.example"))
            done = mock.Mock(returncode=0, stdout=b'{"Username": "<token>", "Secret": "S"}')
            with mock.patch("subprocess.run", return_value=done) as run:
                self.assertEqual(n.docker_credentials("helped.example"), (None, None, "S"))
            self.assertEqual(run.call_args[0][0], ["docker-credential-x", "get"])

    def test_password_needs_stdin_and_one_registry(self):
        self.assertEqual(n.main(["reg.example/a", "--username", "u"]), 3)
        self.assertEqual(n.main(["reg.example/a", "other.example/b", "--username", "u", "--password-stdin"]), 3)


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "census"))
import classify as cl  # noqa: E402


class CensusClassify(unittest.TestCase):
    def test_classes(self):
        big = 1500 * 1024 * 1024
        self.assertEqual(cl.classify([{"size": big, "instruction": "Apply image"},
                                      {"instruction": "ENTRYPOINT C:\\ServiceMonitor.exe w3svc"}])[0], "web")
        self.assertEqual(cl.classify([{"size": big, "instruction": "Apply image"},
                                      {"instruction": "ENV PYTHON_VERSION=3.15"}])[0], "no-web")
        self.assertEqual(cl.classify([{"size": 120 * 1024 * 1024, "instruction": "Apply image"}])[0], "nano")
        self.assertEqual(cl.classify([{"size": big}])[0], "unknown")
        self.assertEqual(cl.classify([{"size": big, "instruction": "RUN analysis.exe"}])[0], "no-web")


if __name__ == "__main__":
    unittest.main()
