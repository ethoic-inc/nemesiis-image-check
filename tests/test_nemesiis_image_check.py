import gzip
import hashlib
import io
import json
import os
import struct
import sys
import tarfile
import tempfile
import unittest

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

    def test_absent_and_no_fix(self):
        self.assertEqual(n.judge({}, 20348, True)[0], n.NOT_AFFECTED)
        self.assertEqual(n.judge({FW64: (4, 8, 4000, 0)}, 9600, True)[0], n.NO_FIX)

    def test_unreadable_is_review(self):
        self.assertEqual(n.judge({FW64: None}, 20348, True)[0], n.REVIEW)


class LayerScan(unittest.TestCase):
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

    def test_zstd_refused(self):
        with self.assertRaises(n.CheckError):
            n.scan_layer_stream(io.BytesIO(b""), "zstd")

    def test_garbage_layer_is_error(self):
        with self.assertRaises(n.CheckError):
            n.scan_layer_stream(io.BytesIO(b"not a tar at all" * 100), "gzip")


class Evaluate(unittest.TestCase):
    def run_eval(self, layer_list, deep=False, config=None):
        blobs = [n.scan_layer_stream(io.BytesIO(b), "gzip") for b in layer_list]
        layers = [{"digest": "sha256:" + "%064x" % i, "i": i} for i in range(len(blobs))]
        seen = []

        def read(l):
            seen.append(l["i"])
            return blobs[l["i"]]
        cfg = config or {"os": "windows", "os.version": "10.0.20348.6016"}
        return n.evaluate(layers, read, cfg, deep, n.LayerCache(None), lambda m: None), seen

    def test_top_layer_wins_and_stops_early(self):
        old = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9000, 0)))])
        new = layer_bytes(files=[("Files/" + FW64, fake_dll((4, 8, 9366, 0))),
                                 ("Files/" + V2_64, fake_dll((2, 0, 50727, 9192)))])
        app = layer_bytes(files=[("Files/inetpub/wwwroot/default.aspx", b"x")])
        r, seen = self.run_eval([old, new, app])
        self.assertEqual(r["verdict"], n.PATCHED)
        self.assertEqual(seen, [2, 1])
        self.assertFalse(r["complete"])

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
            open(bad, "w").write("nope")
            self.assertEqual(n.main(["--quiet", "--archive", bad]), 3)
            self.assertEqual(n.main(["--quiet", "--archive", bad, "--fail-on", "never"]), 0)
            self.assertEqual(n.main(["--file", os.path.join(d, "missing.txt")]), 3)

    def test_clean(self):
        self.assertEqual(n.clean("a\x1b[31mb"), "a?[31mb")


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
