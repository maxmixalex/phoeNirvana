# phoeNirvana

phoeNirvana is an experimental compatibility and storage project. The current SI-3/4 product target is **TI-Nspire CM-C CAS with 32 MiB RAM**, retaining the original 3.1.0.392 system while running CX II CAS 6.4.0.74. Earlier CX and other platform source is preserved, but those platforms are outside the current qualification work. This repository contains the publishable source portion, including host storage components, native adapters, a modified Firebird model, and verification tools.

The design uses native execution on one CPU, a resident original-system storage service, and a separate virtual disk file. It does not require a computer to provide storage during normal use. Nest includes bounded flat-file and whole-directory handoff, UTF-8 names, exclusive staging, no-replace publication and a recoverable cross-volume journal. Protocol 3 permits source cleanup only after the actual target barrier, complete readback and fresh identity checks; uncertain or interrupted work retains its source and queue.

The current paired candidate is **SI-3/4 R8**, with a 1868 KiB resident reservation. It has reached ordinary Home and completed document USB checks while retaining a live 50,000-item Python list. Ordinary file Copy and Cut reached the actual nested destination with exact independent readback; an independent read of the old source failed as recorded. A committed-NAND Boot1 cold start and ordinary Launcher preserved both complete files byte-for-byte, followed by normal document reopening and return to the original system. The protected NAND prefix also remains byte-identical. The new log-erase helper was not exercised by the measured GET and has no demonstrated benefit for that workload. R6 completed mixed-document save/readback, live Python Off/wake, an identical complete TNS after cold reopen, original-file integrity and a fresh 16 MiB installation workflow. R4 covers unmodified nTxt and 2048 with live Python and directory Copy/Paste; r11e2/r11f recovery evidence remains valid at its exact historical cutpoints.

**SI-5 is NO-GO for physical launch and regular use.** A historically reproduced Lua serialization failure can publish a document without its application state; no repair or exact R8 reproduction is claimed. R8 also still loses early short input during USB storage completion, including a plain numeric key without Ctrl. These are software blockers, not just hardware questions. Larger 32/48/64 MiB capacities have build/component coverage only. See [current status](docs/STATUS.md) for candidate-specific results, retained failures and remaining limits.

The paired-package workflow is described in the [中文使用说明](docs/USER-GUIDE-CM-CAS.zh-CN.md) and [English user guide](docs/USER-GUIDE-CM-CAS.en.md). These instructions accompany the offline candidate; this source repository does not contain its private installation inputs.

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
