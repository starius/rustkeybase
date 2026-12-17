"""Offline release checks for notice collection's archive and vendor boundaries."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import sys

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("notices", Path(__file__).with_name("collect-notices.py"))
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)


class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "src/registry/example-1.0.0"
        self.root.mkdir(parents=True)
        self.package = {"name": "example", "manifest_path": str(self.root / "Cargo.toml"), "license_file": None}
        self.archive = self.base / "cache/registry/example-1.0.0.crate"

    def archive_with(self, rows):
        self.archive.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(self.archive, "w:gz") as archive:
            for name, content in rows:
                info = tarfile.TarInfo("example-1.0.0/" + name)
                data = content.encode()
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_published_archive_includes_nested_notices_and_copyrights(self):
        checksum = self.archive_with([
            ("LICENSE", "root terms\r\n"), ("COPYRIGHT", "root attribution"),
            ("vendor/LICENSE-extra", "embedded terms"), ("licenses/custom.txt", "extra attribution"),
            ("src/lib.rs", "not a notice"),
        ])
        self.assertEqual(notices.license_files(self.package, checksum), [
            ("COPYRIGHT", "root attribution\n"), ("LICENSE", "root terms\n"),
            ("licenses/custom.txt", "extra attribution\n"), ("vendor/LICENSE-extra", "embedded terms\n"),
        ])

    def test_archive_checksum_mismatch_is_fatal(self):
        self.archive_with([("LICENSE", "changed terms")])
        with self.assertRaisesRegex(ValueError, "Modified registry archive"):
            notices.license_files(self.package, "0" * 64)

    def test_declared_license_must_be_present(self):
        checksum = self.archive_with([("LICENSE", "other terms")])
        self.package["license_file"] = "legal/custom.txt"
        with self.assertRaisesRegex(ValueError, "Missing declared license"):
            notices.license_files(self.package, checksum)

    def test_declared_license_cannot_escape_the_package(self):
        self.package["license_file"] = "../another-package/LICENSE"
        with self.assertRaisesRegex(ValueError, "Escaping license_file"):
            notices.license_files(self.package, "0" * 64)

    def test_vendor_notice_hash_is_checked(self):
        content = b"vendored terms\n"
        (self.root / "LICENSE").write_bytes(content)
        (self.root / ".cargo-checksum.json").write_text(json.dumps({
            "package": "locked archive hash", "files": {"LICENSE": hashlib.sha256(content).hexdigest()},
        }))
        self.assertEqual(notices.license_files(self.package, "locked archive hash"), [("LICENSE", "vendored terms\n")])
        (self.root / "LICENSE").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Modified registry notice"):
            notices.license_files(self.package, "locked archive hash")

    def test_vendor_package_must_match_the_lock(self):
        (self.root / ".cargo-checksum.json").write_text(json.dumps({"package": "other", "files": {}}))
        with self.assertRaisesRegex(ValueError, "Wrong vendored package checksum"):
            notices.license_files(self.package, "locked")


if __name__ == "__main__":
    unittest.main()
