# phoeNirvana

phoeNirvana is an experimental compatibility and storage project. The current SI-3/4 product target is **TI-Nspire CM-C CAS with 32 MiB RAM**, retaining the original 3.1.0.392 system while running CX II CAS 6.4.0.74. Earlier CX and other platform source is preserved, but those platforms are outside the current qualification work. This repository contains the publishable source portion, including host storage components, native adapters, a modified Firebird model, and verification tools.

The design uses native execution on one CPU, a resident original-system storage service, and a separate virtual disk file. It does not require a computer to provide storage during normal use. Nest includes bounded flat-file and whole-directory handoff, UTF-8 names, exclusive staging, no-replace publication and a recoverable cross-volume journal. Protocol 3 permits source cleanup only after the actual target barrier, complete readback and fresh identity checks; uncertain or interrupted work retains its source and queue.

The r11f candidate reaches CAS Home through the ordinary Launcher, retains the 1852 KiB reservation, completes ordinary Calculator/CAS saves and bounded repeated SDK execution, and performs a real Nest outbound transfer followed by independent USB readback. Save interruption recovery, dynamic power handling, application coverage and the successor's affected regressions remain separately qualified. **SI-5 admission remains NO-GO.** See the exact candidate identities and limits in [current status](docs/STATUS.md).

**The public snapshot is not a firmware distribution or an installable calculator release.** Complete native rebuilding and historical run reproduction require privately held inputs that are intentionally absent. Public host tests use synthetic data. Neither those tests nor a model compilation establishes complete OS operation, hardware safety, or physical-device qualification.

```sh
python3 build.py check
python3 build.py model
```

The first command runs the explicitly listed source-only test suite using Python 3 and a host C compiler. The second compiles the retained GPL Firebird interpreter model with a C/C++ toolchain, make, and zlib development headers; it does not boot a guest. See [build instructions](docs/BUILD.md) and [current status](docs/STATUS.md) for exact scope.

| Directory | Contents |
| --- | --- |
| `host/` | Virtual NAND/block storage, protocol, recovery, and platform contracts |
| `src/` | Original native storage, lifecycle, launch, display, and compatibility adapters |
| `tools/` | Retained current build, observation, verification, and maintenance source |
| `tests/` | Synthetic tests and retained research test source; `public-suite.json` defines the public check |
| `models/` | Modified GPL Firebird source and model components |
| `legacy/CM24/source/boot/` | Selected boot-loader source and public-domain LZMA SDK files |

Some retained tools refer to excluded firmware-bound modules or private evidence. They preserve the development interfaces; their presence does not mean they run in a public checkout. Use the documented public commands for reproducible checks. The omitted inputs and source fragments are described in [private dependencies](docs/PRIVATE-DEPENDENCIES.md) and [the exclusion inventory](docs/EXCLUSIONS.md).

The source snapshot is mapped to its private baseline in [UPSTREAM-BASELINE.md](UPSTREAM-BASELINE.md). It deliberately has no private Git ancestry. Existing license notices remain in place; this mixed-source repository is **not uniformly MIT licensed**. Read [LICENSES.md](LICENSES.md) before reuse.
