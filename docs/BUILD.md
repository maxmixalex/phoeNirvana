# Public source build and checks

Use Python 3.10 or newer, a C11 compiler with AddressSanitizer and UndefinedBehaviorSanitizer support, a C++ compiler, GNU make, and zlib development headers. On Debian/Ubuntu the usual system packages are `python3`, `build-essential`, and `zlib1g-dev`. The documented host checks use the Python standard library and do not download dependencies.

From the repository root:

```sh
python3 build.py check
python3 build.py model
python3 build.py status
```

`check` runs the explicit `tests/public-suite.json` modules. These exercise protocol bounds, isolated storage, interrupted recovery, transaction integrity, ordinary-file replacement and archive behavior, and synthetic display-memory mappings. Some tests compile the actual C components with sanitizers. Tests create temporary synthetic files; they do not need a calculator, stock firmware, snapshots, or private documents.

`model` builds the retained Firebird interpreter in a temporary directory using `SUPPORT_LINUX=FALSE` and `TRANSLATION_ENABLED=FALSE`. This validates source compilation only. It does not run guest code or establish model accuracy. Existing compiler warnings in the inherited USB implementation need separate review; compilation success is not a warning-free or runtime-safety claim.

The remaining test files and tools retain research interfaces. Unrestricted `unittest discover` is not the public acceptance command: some tests require excluded historical receipts, selected firmware fragments, or private modules. Restoring an authorized private overlay is a separate workflow, described in `PRIVATE-DEPENDENCIES.md`. Never copy those dependencies into a public commit.
