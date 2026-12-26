# CX stock storage

The non-CAS 4.5.0.1180 adapter reuses the REL, FlashFX and PNST v3 stack.
The model exercises two lifetimes. First the stock GUI task owns the open
file. Later a separately linked resident owns the device and mounts its own
filesystem with no stock task or open handle left over.

## Inputs

Use Python 3.11, GNU Arm Embedded and the Firebird headless model. Keep
stock firmware, RAM, NAND, snapshots and generated capsule files private.
All writes below go to the model's disposable copy. Use these local inputs.

- `HARNESS` is the headless binary with snapshot and NAND delta support.
- `SNAPSHOT` is the initialized 4.5 Choose Language snapshot.
- `RAW` is the matching 132 MiB NAND with OOB, still at its original path.
- `COLD` is the 64 MiB RAM dump before the first 4.5 OS instruction.
- `LIVE` is the initialized 4.5 RAM dump from Choose Language.
- `DISK` is the 16 MiB factory PNST image for the non-CAS guest.

## Reproduction

These commands use the real factory disk. Run them from the repository
root in a private workspace with new output paths.

```sh
python3 tools/test_cx_stock.py "$HARNESS" "$SNAPSHOT" --nand "$RAW" --seed "$DISK" --instance pntest/school-2 --output seeded.img
python3 tools/build_cx_resident.py "$COLD" "$LIVE" service --disk "$DISK"
python3 tools/test_cx_resident.py "$HARNESS" service seeded.img --disk "$DISK" --instance pntest/school-2 --extract guest.raw
python3 tools/test_cx_resident.py "$HARNESS" service seeded.img --disk "$DISK" --instance pntest/school-2 --reopen
```

The `--instance` argument supplies the launcher folder and a disk stem.
Keep them the same for seeding, extraction and reopening. The default in
the model is `phoe/main`. These values stand in for a launcher selection.
For the example above stock REL creates or verifies
`A:\documents\pntest\pn-school-2\nest` using slots 12 and 15 of the
registered operation table. The test decodes the queue path and confirms
that it leads back to the selected disk. Stock REL creates
`A:\documents\pntest\school-2.pnsc.tns`, writes the container and
closes it. An existing file cannot be overwritten. The 16 MiB limit comes
from the space for a single test input buffer in this stock GUI snapshot.
The resident obtains its size and UUID from the PNST header. The builder
accepts a different template path via `--native-path`.

For a cross-capacity test, supply the 80 MiB disk only in the build command.
Leave the stock fixture and both resident runs on the 16 MiB disk.
The generated `cx_disk_link.h` contains the offsets of the linked path and
identity in the packed copy. Before enabling the private MMU, the ARM test
passes the selected disk identity, native launcher path and disk filename
to `pn_cx_bind_named_disk`. It selects the sibling disk and changes the
size without relinking the service. Once the private mount is live the
fixture reads the Nest directory attributes through its own REL copy.
The model also checks the packed resident path after shutdown.
The small journal fixture keeps its separate test path.

Extraction reads all 8192 sectors through the resident in four-sector
requests. The host compares the result with the fresh factory image
starting at offset 22528. The output contains only the logical guest
disk. This comparison assumes the factory journal matches the home data.
The write test modifies four sectors on a disposable copy, synchronizes,
reads them back and shuts down. The optional reopen stage then starts a
new model from the delta and checks the changed bytes with a fresh
resident instance.

For a small journal recovery case, use the following independent run.

```sh
python3 tools/test_cx_stock.py "$HARNESS" "$SNAPSHOT" --boot1 "$BOOT1" --nand "$RAW" --output cut.img
python3 tools/build_cx_resident.py "$COLD" "$LIVE" journal
python3 tools/test_cx_resident.py "$HARNESS" journal cut.img --reopen
```

It creates a 32 KiB container with five logical sectors and commits
transaction 2 to the journal. The model captures the flash before home
writeback and file close. The stock check boots from Boot1 and reopens
the existing file. The resident check mounts a separate copy of the same
pre-recovery image.

## Integration

`cx_stock_bindings.py` reads the 27-entry stock REL registration table
and resolves the live controller, mount globals and companion functions.
The builder reads the outer volume geometry from the mounted FX drive.
The service derives it again on mount and compares the sector count.
Only static code, initial data and zeroed storage are included in the
private mapping. BSS and heap start empty. The adapter retains the stock
NAND status check, device completion and REL volume flush. Formatting
the outer volume is disabled. The parity loop reuses the existing ARM
register implementation with the CX table address. Pass `--stock-ecc`
to retain the original loop.

`capsule.json` describes packed 4096-byte pages in `pages.bin` and the
unmodified service request ABI. The resident virtual addresses
`0x13000000`, `0x13100000` and `0x13200000` identify the private arena,
code and shared request area respectively. These overlap the compressed
boot input under identity mapping. Use a separate address space and
reserve physical backing outside the guest. The model uses a dedicated
TTBR, omits the guard below the stack, makes code pages read-only, and
maps the NAND aperture, controller and ASIC page directly. The addresses
of the model transport, backing pages and test stub are test-only.

The tests exercise stock and resident storage separately. They do not
exercise a live handoff to the guest, guarantee coverage of every driver
error path, or establish physical power-loss durability.
