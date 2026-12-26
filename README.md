# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**W39 Boot Manager** runs the same `launcher.tns` on CM-C CAS 3.1.0.392 and first-generation CX non-CAS 4.5.0.1180. It discovers matching 6.4.0.74 packages under `os/`. Create a record, choose 16, 32, 48, 64 or 80 MiB and press [Enter] to start it. Each record has its own disk, Ndless resources and Nest queue. Press [Menu] for record operations or [Scratchpad] for settings.

W38 failed on a Rev. AC CX at a 23 MiB allocation. W39 decodes directly into guest RAM after leaving the host OS. On CX the compressed input can be split into 256 KiB pieces. Both host configurations reached 6.4 in a model. Physical testing of W39 is pending.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE.zh-CN.md) · [English guide](docs/USER-GUIDE.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Boot Manager requirements and architecture (中文)](docs/development/boot-manager.zh-CN.md) · [Implementation and limitations](docs/development/W39.md) · [Offline PNOS editor](tools/pnos/pnos.html)

[Build and checks](docs/development/quality.md) · [W38 notes](docs/development/W38.md) · [W37 notes](docs/development/W37.md) · [W36 notes](docs/development/W36.md) · [W35 notes](docs/development/W35.md) · [W34 notes](docs/development/W34.md) · [W33 notes](docs/development/W33.md) · [W32 notes](docs/development/W32.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
