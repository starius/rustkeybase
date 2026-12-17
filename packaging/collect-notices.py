#!/usr/bin/env python3
"""Collect locked GUI dependency notices from Cargo's offline registry, without building.

The graph conservatively includes normal/build dependencies for both packaged Linux
architectures. No development-only dependency or workspace crate is collected here.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
EXTRAS = ROOT / "packaging/notices"
OUTPUT = ROOT / "packaging/THIRD-PARTY-NOTICES.txt"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
NIX_STORE = Path(os.environ.get("NIX_STORE", "/nix/store")).resolve()
# Published packages which omit their repository-wide license file. Versions are
# explicit: a dependency update must review these exceptions, not silently reuse them.
FALLBACKS = {
    "cx448@0.1.1": ["BSD-3-Clause.txt"],
    "hexf-parse@0.2.1": ["CC0-1.0.txt"],
    "profiling@1.0.18": ["profiling-MIT.txt"],
    "selectors@0.41.0": ["MPL-2.0.txt"],
    "svg_fmt@0.4.5": ["svg_fmt-MIT.txt"],
    **{f"{name}@{version}": ["iced-MIT.txt"] for name, version in (
        ("iced_core", "0.14.0"), ("iced_debug", "0.14.0"),
        ("iced_futures", "0.14.0"), ("iced_graphics", "0.14.0"),
        ("iced_program", "0.14.0"), ("iced_renderer", "0.14.0"),
        ("iced_runtime", "0.14.0"), ("iced_tiny_skia", "0.14.1"),
        ("iced_wgpu", "0.14.0"), ("iced_widget", "0.14.2"),
        ("iced_winit", "0.14.1"),
    )},
}


def dependencies():
    selected = {}
    for target in TARGETS:
        meta = json.loads(subprocess.check_output([
            "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
            "--filter-platform", target,
        ], cwd=ROOT))
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        pending = [p["id"] for p in packages.values() if p["name"] == "kbgui"]
        seen = set()
        while pending:
            package_id = pending.pop()
            if package_id in seen:
                continue
            seen.add(package_id)
            package = packages[package_id]
            if package["source"] is not None:
                if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
                    raise ValueError(f"Review notices for non-registry dependency {package_id}")
                selected[package_id] = package
            pending.extend(d["pkg"] for d in nodes[package_id]["deps"]
                           if any(k["kind"] != "dev" for k in d["dep_kinds"]))
    return sorted(selected.values(), key=lambda p: (p["name"], p["version"]))


def text_file(path):
    return path.read_text(encoding="utf-8-sig").strip() + "\n"


def is_notice(path):
    return (path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE"))
            or any(part.lower() in ("license", "licenses") for part in path.parts[:-1]))


def nix_store_crate(root, package):
    store_hash, separator, name = root.name.partition("-")
    return (root.parent == NIX_STORE and separator == "-" and len(store_hash) == 32
            and all(c in "0123456789abcdfghijklmnpqrsvwxyz" for c in store_hash)
            and name == f"{package['name']}-{package['version']}")


def notice_files(root, explicit):
    files = {p.resolve() for p in root.rglob("*") if p.is_file() and is_notice(p.relative_to(root))}
    if explicit:
        files.add((root / explicit).resolve())
    return {path.relative_to(root).as_posix(): path for path in files}


def license_files(package, checksum, nix_vendor=None):
    root = Path(package["manifest_path"]).parent.resolve()
    explicit = package["license_file"]
    if explicit and (PurePosixPath(explicit).is_absolute() or ".." in PurePosixPath(explicit).parts):
        raise ValueError(f"Escaping license_file for {package['name']}")
    archive = root.parent.parent.parent / "cache" / root.parent.name / f"{root.name}.crate"
    if archive.is_file():
        # Read directly from the locked, hash-verified published archive. Cargo's
        # extracted registry cache need not carry per-file .cargo-checksum.json.
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Modified registry archive: {archive.name}")
        result = []
        with tarfile.open(archive, "r:gz") as crate:
            for member in crate:
                path = PurePosixPath(member.name)
                if not member.isfile() or path.parts[0] != root.name or ".." in path.parts:
                    continue
                relative = PurePosixPath(*path.parts[1:])
                if is_notice(relative) or str(relative) == explicit:
                    content = crate.extractfile(member).read().decode("utf-8-sig")
                    content = content.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
                    result.append((str(relative), content))
        if explicit and all(path != explicit for path, _ in result):
            raise ValueError(f"Missing declared license_file for {package['name']}")
        return sorted(result)
    # Ordinary Cargo vendors supply per-file hashes. Nix's importCargoLock instead
    # verifies the locked archive before unpacking it into an immutable store path,
    # then deliberately writes files: {}. Its setup hook copies those sources into
    # the sandbox. Verify copied notices against their exact immutable origin.
    checksums = json.loads((root / ".cargo-checksum.json").read_text())
    if checksums["package"] != checksum:
        raise ValueError(f"Wrong vendored package checksum: {package['name']}")
    file_hashes = checksums["files"]
    if not isinstance(file_hashes, dict):
        raise ValueError(f"Invalid vendored file checksums: {package['name']}")
    files = notice_files(root, explicit)
    if not file_hashes:
        original = root
        if not nix_store_crate(original, package) and nix_vendor is not None:
            original = (nix_vendor / f"{package['name']}-{package['version']}").resolve()
        if not nix_store_crate(original, package):
            raise ValueError(f"Missing vendored file checksums outside the Nix store: {package['name']}")
        original_checksums = json.loads((original / ".cargo-checksum.json").read_text())
        if original_checksums != {"files": {}, "package": checksum}:
            raise ValueError(f"Wrong Nix source checksum metadata: {package['name']}")
        originals = notice_files(original, explicit)
        if files.keys() != originals.keys():
            raise ValueError(f"Changed Nix vendor notice inventory: {package['name']}")
        file_hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for name, path in originals.items()}
    result = []
    for relative, path in sorted(files.items()):
        if relative not in file_hashes:
            raise ValueError(f"Missing vendored notice checksum: {package['name']}/{relative}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != file_hashes[relative]:
            raise ValueError(f"Modified registry notice: {package['name']}/{relative}")
        result.append((relative, text_file(path)))
    return result


def collect(nix_vendor=None):
    sources = json.loads((EXTRAS / "sources.json").read_text())
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"] if "checksum" in p}
    sections = [
        "Third-party notices for rustkeybase\n\n"
        "Generated by packaging/collect-notices.py from Cargo.lock (offline).\n"
        f"Cargo.lock SHA-256: {hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest()}\n"
        f"Targets: {', '.join(TARGETS)}\n\n"
        "This is a conservative superset of the GUI's normal/build dependencies.\n"
        "Development-only packages are excluded. Dual-license texts and nested notices\n"
        "are retained as published; inclusion does not select every offered license.\n"
        "These registry components are unmodified. For MPL-2.0 components, their\n"
        "Source Code Form is available at each exact-version source archive below,\n"
        "under MPL-2.0; the license permits further copying and modification.\n"
        "Application, Keybase-derived code, fonts, emoji data, Rust standard library\n"
        "and portable unwinder notices accompany this file separately.\n"
    ]
    for package in dependencies():
        name, version = package["name"], package["version"]
        key = f"{name}@{version}"
        notices = license_files(package, checksums[name, version], nix_vendor)
        if not notices:
            for filename in FALLBACKS.get(key, []):
                path = EXTRAS / filename
                source = sources[filename]
                if hashlib.sha256(path.read_bytes()).hexdigest() != source["sha256"]:
                    raise ValueError(f"Modified fallback notice: {path}")
                notices.append((f"{filename}\nNotice source: {source['url']}", text_file(path)))
        if not notices:
            raise ValueError(f"Missing license notices for {key}; review and add a versioned fallback")
        header = (f"{'=' * 78}\n{name} {version}\nLicense: {package['license']}\n"
                  f"Source: https://static.crates.io/crates/{name}/{name}-{version}.crate\n"
                  f"Archive SHA-256: {checksums[name, version]}\n")
        if package["repository"]:
            header += f"Repository: {package['repository']}\n"
        if key == "cx448@0.1.1":
            header += ("The published crate declares BSD-3-Clause but supplies no copyright\n"
                       "line or license file. The standard BSD-3-Clause terms follow.\n"
                       "Its README credits crate-crypto/x448 and RustCrypto/elliptic-curves.\n")
        sections.append(header)
        sections.extend(f"\n--- {filename} ---\n\n{content}" for filename, content in notices)
    return "\n".join(sections)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the checked-in notices are stale")
    parser.add_argument("--nix-vendor-dir", type=Path,
                        help="Nix's original immutable cargoDeps directory, before sandbox copying")
    args = parser.parse_args()
    try:
        result = collect(args.nix_vendor_dir)
        if args.check:
            if not OUTPUT.exists() or OUTPUT.read_text() != result:
                raise ValueError("Notices are stale; run python3 packaging/collect-notices.py and review the diff")
        else:
            OUTPUT.write_text(result)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"Notice collection failed: {error}", file=sys.stderr)
        return 1
    print(f"{'Checked' if args.check else 'Wrote'} {OUTPUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
