"""Offline release checks for notice collection's archive and vendor boundaries."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock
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
        self.package = {"name": "example", "version": "1.0.0", "manifest_path": str(self.root / "Cargo.toml"), "license_file": None}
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

    def nix_vendor(self, files=None, checksum="locked archive hash"):
        root = self.base / "nix-store" / ("0" * 32 + "-example-1.0.0")
        root.mkdir(parents=True)
        (root / "LICENSE").write_text("vendored terms\n")
        (root / ".cargo-checksum.json").write_text(json.dumps({
            "package": checksum, "files": {} if files is None else files,
        }))
        package = {**self.package, "manifest_path": str(root / "Cargo.toml")}
        return root, package

    def test_nix_empty_file_map_matches_the_published_notices(self):
        checksum = self.archive_with([("LICENSE", "vendored terms\n")])
        expected = notices.license_files(self.package, checksum)
        root, package = self.nix_vendor(checksum=checksum)
        with mock.patch.object(notices, "NIX_STORE", root.parent):
            self.assertEqual(notices.license_files(package, checksum), expected)

    def test_empty_file_map_is_rejected_outside_the_nix_store(self):
        root, package = self.nix_vendor()
        with mock.patch.object(notices, "NIX_STORE", self.base / "different-store"):
            with self.assertRaisesRegex(ValueError, "Missing vendored file checksums"):
                notices.license_files(package, "locked archive hash")

    def test_nix_package_must_match_the_lock(self):
        root, package = self.nix_vendor(checksum="wrong hash")
        with mock.patch.object(notices, "NIX_STORE", root.parent):
            with self.assertRaisesRegex(ValueError, "Wrong vendored package checksum"):
                notices.license_files(package, "locked archive hash")

    def test_nonempty_file_map_cannot_omit_a_notice_even_in_the_nix_store(self):
        root, package = self.nix_vendor(files={"Cargo.toml": "other file hash"})
        with mock.patch.object(notices, "NIX_STORE", root.parent):
            with self.assertRaisesRegex(ValueError, "Missing vendored notice checksum: example/LICENSE"):
                notices.license_files(package, "locked archive hash")

    def test_nix_notices_check_still_rejects_modified_content(self):
        root, package = self.nix_vendor()
        package.update(license="MIT", repository=None)
        (self.base / "Cargo.lock").write_text('''[[package]]
name = "example"
version = "1.0.0"
checksum = "locked archive hash"
''')
        output = self.base / "notices.txt"
        with (mock.patch.object(notices, "NIX_STORE", root.parent),
              mock.patch.object(notices, "ROOT", self.base),
              mock.patch.object(notices, "OUTPUT", output),
              mock.patch.object(notices, "dependencies", return_value=[package]),
              mock.patch.object(sys, "argv", ["collect-notices.py", "--check"])):
            output.write_text(notices.collect())
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(notices.main(), 0)
            (root / "LICENSE").write_text("modified terms\n")
            with mock.patch("sys.stderr", new_callable=io.StringIO) as error:
                self.assertEqual(notices.main(), 1)
            self.assertIn("Notices are stale", error.getvalue())

    def copied_nix_vendor(self):
        original, _ = self.nix_vendor()
        vendor = original.parent / ("1" * 32 + "-cargo-vendor-dir")
        vendor.mkdir()
        (vendor / "example-1.0.0").symlink_to(original)
        shutil.copytree(original, self.root, dirs_exist_ok=True)
        return original, vendor

    def test_sandbox_copy_is_checked_against_the_immutable_nix_source(self):
        original, vendor = self.copied_nix_vendor()
        with mock.patch.object(notices, "NIX_STORE", original.parent):
            self.assertEqual(notices.license_files(self.package, "locked archive hash", vendor),
                             [("LICENSE", "vendored terms\n")])
            (self.root / "LICENSE").write_text("modified in the sandbox\n")
            with self.assertRaisesRegex(ValueError, "Modified registry notice: example/LICENSE"):
                notices.license_files(self.package, "locked archive hash", vendor)

    def test_sandbox_copy_cannot_drop_a_notice(self):
        original, vendor = self.copied_nix_vendor()
        (self.root / "LICENSE").unlink()
        with mock.patch.object(notices, "NIX_STORE", original.parent):
            with self.assertRaisesRegex(ValueError, "Changed Nix vendor notice inventory"):
                notices.license_files(self.package, "locked archive hash", vendor)

    def test_sandbox_copy_cannot_claim_a_different_original_archive(self):
        original, vendor = self.copied_nix_vendor()
        (original / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": "wrong hash"}))
        with mock.patch.object(notices, "NIX_STORE", original.parent):
            with self.assertRaisesRegex(ValueError, "Wrong Nix source checksum metadata"):
                notices.license_files(self.package, "locked archive hash", vendor)


if __name__ == "__main__":
    unittest.main()
