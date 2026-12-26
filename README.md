# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**Current test device** — TI-Nspire CM-C CAS, 32 MiB, original 3.1.0.392, guest CX II CAS 6.4.0.74. W33 supports named 16, 32, 48, 64 and 80 MiB disks. Hold [EE] to choose a disk and its paired system image. The launcher remembers the last start. The [offline disk tool](tools/cx_gui/README.md) can also build and expand disks on a computer. Only an explicit selection becomes the default. W33 has been tested offline.

**First-generation CX (non-CAS)** — [实机存储测试、整盘备份和传感器](docs/CX-zh-CN.md). W34 adds an [Ndless storage check](src/cx_check/README.md) for a fresh virtual disk. It runs in the original OS. The [USB reader](tools/nand/README.md) can resume a W30 partial capture and report suspect pages. A first-generation CX NAND capture reached the original Home screen in the 64 MiB model. The CX II non-CAS guest is still in development. Keep the CM launcher on the CM.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE-CM-CAS.zh-CN.md) · [English guide](docs/USER-GUIDE-CM-CAS.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Build and checks](docs/development/quality.md) · [W34 notes](docs/development/W34.md) · [W33 notes](docs/development/W33.md) · [W32 notes](docs/development/W32.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
