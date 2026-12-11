# LLVM MultiSource for Linux x86-64

This bundle carries 38 executable link captures from LLVM's `llvm-test-suite`
at `llvmorg-23.1.1` (`2919e55176a572ee085cb46b291c47b7092c363e`).
It contains SQLite, MiniSat, and TSVC objects, runtime fixtures, and notices.
Replay checks the host toolchain inputs against the recorded hashes. The
capture uses Debian 13.6 with glibc `2.41-12+deb13u4` and GCC 14 libraries
at `14.2.0-19`.

The [manifest](llvm-multisource-884ac352f803d82d.json) records the archive's
SHA-256. Fetch the bundle with Bald's `scripts/artifacts.py` or download both
files and pass the local manifest with `--from`.
