# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**One package for two hosts.** W38 uses the same `launcher.tns` and `payload.pncz.tns` on CM-C CAS 3.1.0.392 and first-generation CX non-CAS 4.5.0.1180. Each loads the matching edition of 6.4.0.74. Hold [EE] at launch to create, select or expand a disk. Both systems support named 16, 32, 48, 64 and 80 MiB disks as free space permits. The [offline tool](tools/cx_gui/README.md) is optional.

Earlier CM builds ran on hardware. On a Rev. AC CX, the [storage check](src/cx_check/README.md) passed, but W38 stopped at the launcher's 23 MiB allocation step on the handheld. The guest did not start.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE.zh-CN.md) · [English guide](docs/USER-GUIDE.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Boot Manager requirements and architecture (中文)](docs/development/boot-manager.zh-CN.md) describe the planned replacement for W38. The W38 package still uses the layout above.

[Build and checks](docs/development/quality.md) · [W38 notes](docs/development/W38.md) · [W37 notes](docs/development/W37.md) · [W36 notes](docs/development/W36.md) · [W35 notes](docs/development/W35.md) · [W34 notes](docs/development/W34.md) · [W33 notes](docs/development/W33.md) · [W32 notes](docs/development/W32.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
