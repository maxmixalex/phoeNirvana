# WebUSB NAND backup

[Handheld instructions in Chinese](../../docs/CX-zh-CN.md) · [Sender ABI and local driver tests](device/README.md)

## Compatibility and resuming an interrupted transfer

Use the W32 sender and the W32.1 receiver. The W32.1 change is entirely in
`nand.html`. Finish or pause a session before switching receivers. Close the
old tab, keep the same browser profile and leave the cache intact.

| Existing data or application | W32.1 behavior |
| --- | --- |
| W30 browser cache | Resumes from the first uncommitted physical page. |
| W30 `*.partial.raw` | Can be imported into an empty cache. The file must contain 2 to 65,535 complete pages starting at page zero, including spare bytes. |
| W30 sender | Ordinary transfers still work. Replace the sender to handle the old `-5` case. |
| W32 cache containing warnings | Migrates metadata on first open and preserves the pages and warning records. |
| `*.partial.suspect.raw` | Keep it with its JSON and resume from the original browser cache. The raw file alone cannot recover warning records. |

The first two main areas and the OS profile supply a resume check. This
detects many accidental mismatches. It cannot authenticate a device or
prove that an imported prefix came from a consistent snapshot. A running
OS can change its own files during a capture.

## Physical page reads

One raw image contains 65,536 pages of 2,048 main bytes and 64 spare bytes
each, totaling 138,412,032 bytes. Page numbers are zero-based. A prefix
of 42,816 complete pages occupies 90,427,392 bytes. Its next read starts
at page 42,816, the first page of block 669.

W30 reported `-5` for a failed request submission **or** any nonzero
device status. The error alone cannot establish that a block is bad.
The two supported stock drivers service request `0x3ec` by copying a
physical page and its spare bytes before polling NAND STATUS bit 0.
The sender preserves the physical address and bad-block markers. It never
fills missing pages, applies ECC corrections, remaps blocks or issues NAND
program or erase commands.

W32 retries only the specific post-copy status `0x80010001` and only from
page 2 onward. The first two pages must read cleanly before the handshake.

| Page terminator | JSON status | Bytes sent |
| --- | --- | --- |
| `ENDP` | No entry | The initial clean read. |
| `END1` | 1 | A warning occurred and the second read matched all 2,112 bytes. |
| `END2` | 2 | The first two reads differed. The sender transmits the third sample, even if it matches one of the earlier reads. |

A hard error on any attempt stops that page before transmission. The
receiver keeps preceding complete pages.

| Sender error | Meaning |
| --- | --- |
| `-1`, `-2` | Unsupported driver layout, inactive device or unexpected geometry. |
| `-3`, `-4` | Invalid page or buffers, or an unexpected device handle. |
| `-5` | In W32, a post-copy warning during the strict initial reads. |
| `-6`, `-7` | Unrecognized manufacturing prefix or invalid transfer request. |
| `-8`, `-9` | Submission failed or the device returned an unrecognized nonzero status. |

## Warning records and data integrity

Keep each `.suspect.raw` and its matching `.suspect.json` together for
diagnosis. Each warning names a physical page and a status. The byte
offset is `page * 2112`. A matching reread can still be wrong. Do not use
a flagged capture for restoration. Keep images, reports and protocol
replays private. Retain the cache until the files have been saved.

The receiver uses legacy NavNet service `0x5d31` and PN30 v2. It checks
fragment order, page number and CRC32 over the main and spare bytes
before acknowledging a page. CRC32 covers transport integrity only.
The last page is held until `DONE` matches the requested range. A W30
receiver rejects `END1` and `END2` on the wire.

IndexedDB commits each extent of up to 128 pages, its warning records
and the next page number in one transaction. A pause or transport error
flushes complete pages where possible. A crash may lose the pending batch.
The database holds one active capture.

Clean metadata stays at `pn30/1`. The first warning switches metadata to
`pn30/2`, which W30 refuses to load. Early W32 used `pn30/1` even for
flagged data. W32.1 upgrades those entries and rotates the writer ID so
a stale tab cannot overwrite them. The existing raw extents stay in place.
An older receiver may have discarded warnings if it already resumed an
early W32 capture. Such records cannot be reconstructed from raw bytes.

## Build and test

Run from the repository root with Python 3, GNU Arm Embedded and Node.js on PATH.

```sh
sh tools/nand/device/build.sh
python3 tools/nand/web/build_receiver.py
node tools/nand/web/test.js --full
```

The handheld programs appear under `tools/nand/device/build/`. The
self-contained receiver at `tools/nand/web/nand.html` embeds the scripts
and logo and runs locally without a server.

The browser test uses Playwright for Python, Chromium, real IndexedDB and
a simulated USB peer. Set `CHROME` to a local executable if needed. Optionally
set `W30_RECEIVER` to an original W30 HTML file to exercise the old receiver
against a migrated cache.

```sh
python3 tools/nand/web/test_browser.py
```

## Inspect a complete capture offline

Run `python3 tools/nand/inspect_raw.py backup.suspect.raw backup.json` from the repository root using the matching report filename. A complete first-generation CX image is 65,536 physical pages of 2,112 bytes. The inspector only reads the files. With a local dump of post-mount stock CX 4.5 model RAM, append `--stock-ram ram.bin` to compare live replacement pairs.

Compare warning pages with the marked blocks, both bad-block table copies and any unstable reads. The reported page and block numbers start at zero. A page with an empty spare area may lack stored error correction data. Keep these pages separate from stored-code mismatches. Never drop a marked block or splice in its replacement. This report does not establish a consistent point-in-time filesystem snapshot.
