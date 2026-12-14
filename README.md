# phoeNirvana

phoeNirvana is an experimental compatibility and storage project. The current SI-3/4 product target is **TI-Nspire CM-C CAS with 32 MiB RAM**, retaining the original 3.1.0.392 system while running CX II CAS 6.4.0.74. Earlier CX and other platform source is preserved, but those platforms are outside the current qualification work. This repository contains the publishable source portion, including host storage components, native adapters, a modified Firebird model, and verification tools.

The design uses native execution on one CPU, a resident original-system storage service, and a separate virtual disk file. It does not require a computer to provide storage during normal use. Nest includes bounded flat-file and whole-directory handoff, UTF-8 names, exclusive staging, no-replace publication and a recoverable cross-volume journal. Protocol 3 permits source cleanup only after the actual target barrier, complete readback and the original uninterrupted source lease. After interruption, an existing source with unproven original identity is retained along with its journal.

The **public base continues R10 at private freeze `202c5bf`**. It adds the fixed-resource Ndless startup integration, unchanged-block write suppression, real boot-stage text through a private local font input, explicit pending-Nest choices, conservative source retention after interruption, and optional reuse of the released 150 KiB boot frame. The last item exposes 153,560 B in a native allocator component test; an ordinary product RAM gain is not established by that component result. The resident reservation remains 1868 KiB. Launcher preflight reuses its existing 4 KiB buffer for sequential reads while retaining complete length, read-status and close checks; a measured startup-speed claim is separate.

The latest public increment selects W9 boot and transaction performance changes: integer-only ARMv4 SHA-256 with an ARM926 streaming adapter, slicing-by-four boot CRC, bounded aligned copy/fill, direct-block Nest hashing, and algebraic CRC advancement over checked reserved-zero metadata. Every reserved byte, complete digest, transaction barrier and readback remains checked. The independent journal-overlay update below is preserved. Source-only SHA/CRC and transaction corruption/recovery checks passed; this partial source export does not include the private W9 Welcome, power service or paired images and does not qualify a complete device candidate.

A separate storage update adds the opt-in `pnst_write_journaled` API. Rebuild all users of `pnst_context` and route every read through `pnst_read` before selecting this policy. The synthetic two-write and sync case uses five strong barriers instead of seven. The public resident still selects the eager policy. This update does not qualify a device build.

**SI-3/4 remains incomplete; SI-5 is NO-GO for physical launch and regular use.** The historical Lua serializer can omit application state while the outer writer reports success. CM charging/control compatibility and USB-busy short-input reliability remain unresolved. Recovery now retains any existing source whose original generation cannot be established after restart; this protects data but leaves complete interrupted-move semantics open. No unified-candidate, four-capacity, browser WebUSB or physical-device qualification is created by this source publication.

The prior R8 qualification ledger is retained with its original candidate boundaries in [status and historical evidence](docs/STATUS.md). Earlier successes and the previous public CI result are not R10 or new-candidate acceptance. The R9/R10 source increment and its publication transformations are mapped in [UPSTREAM-BASELINE.md](UPSTREAM-BASELINE.md).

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
