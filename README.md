# phoeNirvana

phoeNirvana boots a guest system in RAM and keeps its documents on a separate virtual disk. The original system stays installed. The guest runs on the same CPU and uses a resident storage service.

**W69 Debug is experimental.** One launcher covers CM and CM CAS on 3.1.0.392 and eleven first-generation CX host builds in both editions. A working installation of Ndless on the host is required. The [compatibility notes](docs/development/W64.md) describe the 25 ordinary and CAS guest packages and the limits of desktop simulation. See the [board notes](docs/development/W62-hardware.md) for hardware revisions.

[W69](docs/development/W69.md) fixes a storage fault when the boot menu reads another record after guest shutdown. CM and CX use the same Debug package.

[W68](docs/development/W68.md) compact packages save about 900 KB each without removing samples or Python libraries. Boot Manager reads disk headers first and checks the selected disk in full before use. If a runtime file is missing or mismatched, the list keeps readable record names visible.

When upgrading from W54–W68, keep `boot/` and `os/`. Replace `launcher.tns`, `runtime/host.pnrt.tns` and `runtime/guest.pnrt.tns`. All guest versions now share one file. From the guest, [5] → [9] opens a choice between the boot menu, the original OS and cancel. Press the upper or lower touchpad edge, [Tab], [Shift]+[Tab] or [1]–[9] to select another record. Press the center or [Enter] to boot. [On] and [Esc] restart the host.

On non-CAS CM and CX handhelds you can also choose from twelve CX II-T Exact releases, from 5.0.0.1683 through 6.4.0.74. Copy the desired `-exact.pnos.tns` from `phoe/os/` to your existing `os/` folder. Debug also allows a CAS guest on a non-CAS CX.

Choose fixed or sparse storage with a limit of 16, 32, 48, 64 or 80 MiB. Sparse disks grow in 64 KiB blocks on first write. Use [Menu] → [4] to convert an existing disk or reclaim unused sparse blocks. Reclaiming sparse storage and converting a fixed disk to sparse now work in place. The guest reports virtual, host and effective free space. OS changes reuse the existing disk.

## Using an existing private package

[中文使用说明](docs/USER-GUIDE.zh-CN.md) · [English guide](docs/USER-GUIDE.en.md)

This source repository contains no calculator firmware, keys, bootable image or installation ZIP. Do not transfer repository files to a handheld.

## Development

[Boot Manager requirements and architecture (中文)](docs/development/boot-manager.zh-CN.md) · [W60 storage and file transfers](docs/development/W60.md) · [W59 sparse disks](docs/development/W59.md) · [W58 guest updates, disk allocation and sleep timing](docs/development/W58.md) · [W57 guest updates and disk recovery](docs/development/W57.md) · [W56 guest teardown](docs/development/W56.md) · [W54 host and guest linking](docs/development/W54.md) · [W53 startup, storage and host tests](docs/development/W53.md) · [W52 display, boot and storage](docs/development/W52.md) · [W51 display, sleep and return](docs/development/W51.md) · [W50 stage 11, sleep and Settings](docs/development/W50.md) · [W49 keypad, display and sleep](docs/development/W49.md) · [W48 memory map, identity and LCD](docs/development/W48.md) · [W47 identity, wake and cursor](docs/development/W47.md) · [W46 USB, resume and Home](docs/development/W46.md) · [W45 USB startup](docs/development/W45.md) · [W44 display and CM/CX comparison](docs/development/W44.md) · [W43 shared storage and restart diagnostics](docs/development/W43.md) · [W42 startup and diagnostics](docs/development/W42.md) · [W41 NAND and menu changes](docs/development/W41.md) · [W40 launcher changes](docs/development/W40.md) · [File formats and loading](docs/development/W39.md) · [Offline PNOS editor](tools/pnos/pnos.html)

[Build and checks](docs/development/quality.md) · [W38 notes](docs/development/W38.md) · [W37 notes](docs/development/W37.md) · [W36 notes](docs/development/W36.md) · [W35 notes](docs/development/W35.md) · [W34 notes](docs/development/W34.md) · [W33 notes](docs/development/W33.md) · [W32 notes](docs/development/W32.md) · [W31 CX port](docs/development/W31.md) · [W30 engineering notes](docs/development/W30.md) · [W29 CM changes](docs/development/W29.md) · [Historical results](docs/STATUS.md) · [Private dependencies](docs/PRIVATE-DEPENDENCIES.md)

The public branch includes host tests, the ARM decoder, selected native adapters, the Lua state writer and a Firebird-based model. See [source provenance](UPSTREAM-BASELINE.md), [excluded inputs](docs/EXCLUSIONS.md) and [licenses](LICENSES.md).
