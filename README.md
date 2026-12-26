# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**Current test device** — TI-Nspire CM-C CAS, 32 MiB, original 3.1.0.392, guest CX II CAS 6.4.0.74. W33 supports named 16, 32, 48, 64 and 80 MiB disks. Hold [EE] to choose a disk and its paired system image. The launcher remembers the last start. The [offline disk tool](tools/cx_gui/README.md) can also build and expand disks on a computer. Only an explicit selection becomes the default. W33 has been tested offline.

**First-generation CX (non-CAS)** — The W34 [storage check](src/cx_check/README.md) passed on a Rev. AC handheld running 4.5.0.1180. The [W36 model](docs/development/W36.md) reaches the 6.4 Home screen on an initialized disk. A watchdog reset returns the model to 4.5.0.1180. The guest cannot yet keep running on the first-generation CX. There is no CX handheld launcher yet. [中文操作说明](docs/CX-zh-CN.md) · [USB backup](tools/nand/README.md)

## Using an existing private package

[中文使用说明](docs/USER-GUIDE-CM-CAS.zh-CN.md) · [English guide](docs/USER-GUIDE-CM-CAS.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Build and checks](docs/development/quality.md) · [W36 notes](docs/development/W36.md) · [W35 notes](docs/development/W35.md) · [W34 notes](docs/development/W34.md) · [W33 notes](docs/development/W33.md) · [W32 notes](docs/development/W32.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
