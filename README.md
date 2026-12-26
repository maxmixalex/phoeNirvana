# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**Current test device** — TI-Nspire CM-C CAS, 32 MiB, original 3.1.0.392, guest CX II CAS 6.4.0.74. W29 supports 16, 32, 48, 64 and 80 MiB disks with one launcher. Creating a disk returns to the Boot Menu. Hold [EE] on later launches to reopen it. Replace launcher.tns and payload.pncz.tns together. Keep disk.pnsc.tns beside them. This update has offline results only.

**First-generation CX (non-CAS)** — [整盘备份与电源、屏幕读数](docs/CX-zh-CN.md). W31 adds a small stock OS sensor reader and a five-size disk builder. The 64 MiB CX model boots the stock OS to language selection. The CX II non-CAS guest is still in development. Keep the CM launcher on the CM.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE-CM-CAS.zh-CN.md) · [English guide](docs/USER-GUIDE-CM-CAS.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Build and checks](docs/development/quality.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
