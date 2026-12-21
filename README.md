# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**Current test device** — TI-Nspire CM-C CAS, 32 MiB, original 3.1.0.392, guest CX II CAS 6.4.0.74, 16 MiB virtual disk. W21 has run on one device. W22 is an offline-tested update for that configuration. CX, CX CAS and CM have no W22 device package.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE-CM-CAS.zh-CN.md) · [English guide](docs/USER-GUIDE-CM-CAS.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Build and checks](docs/development/quality.md) · [W22 changes and limits](docs/development/W22.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
