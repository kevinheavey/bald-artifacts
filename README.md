# bald-artifacts

Prebuilt inputs for [Bald](https://github.com/kevinheavey/bald)'s tests and
benchmarks: captured application links and toolchain builds that otherwise
take hours to prepare on each host.

Everything lives in this repository's releases, one per kind and platform
(for example `captures-windows-x64`). Each artifact is a JSON manifest plus
`.tar.zst` parts. Bald's `scripts/artifacts.py` downloads and verifies them;
its `scripts/artifacts.json` pins every manifest by SHA-256. Downloading needs
no credentials:

```
uv run --script scripts/artifacts.py fetch sqlite --platform windows-x64
```

## What is not here

Vendor SDK and runtime libraries (the Windows SDK, the Visual C++ libraries
and the macOS SDK) are never published. A manifest lists each one a capture
needs with its SHA-256; fetching restores them from the host's own toolchain
and stops if the installed version differs.

## Licenses

Each artifact contains object code built from the pinned upstream sources its
manifest names, under those projects' licenses, whose notices are included in
the artifact. The packaging scripts are part of Bald, under its MIT license.

The `captures-any` workloads (Bald's `scripts/publish-linux-cross.py`) also
hold object code from Ubuntu packages: libgcc and the MinGW runtime
(`gcc-mingw-w64`, `mingw-w64`) and Wine's import libraries. The exact Ubuntu
source packages those were built from are in `sources-any`, and each
workload's `licenses/notices/SOURCES.txt` names them.
