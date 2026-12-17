These files supply notices omitted from the published crates, plus the standard
CC0, MPL and BSD license texts declared by crates without a bundled license file.
sources.json records immutable upstream URLs and SHA-256 hashes. The generator
uses only reviewed, exact package versions; it never downloads these files.

Iced's subcrates inherit its repository-wide MIT license. profiling and svg_fmt
also offer MIT, so their repository-wide MIT notices are included here. Other
dual-license files already present in published crates are retained unchanged.

cx448 0.1.1 declares BSD-3-Clause in its published Cargo.toml, but its source
archive and corresponding upstream commit include no license file or copyright
line. BSD-3-Clause.txt is the unmodified SPDX standard form (its angle-bracketed
year/owner are template fields, not an attribution). The generated package header
records this omission and the upstream projects credited in cx448's README.
No missing copyright name or year has been invented.

selectors declares MPL-2.0 in Cargo.toml and in source headers. Its exact source
archive is linked in the generated notices, as are all other registry packages.

Application/assets licenses are installed separately. Rust standard-library
notices come from the build's actual rustc. The portable unwinder's license comes
from the build's actual Zig, avoiding stale manually copied toolchain notices.
