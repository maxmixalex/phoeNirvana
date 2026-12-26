# WebUSB NAND backup

From the repository root with Python 3, GNU Arm Embedded and Node.js on PATH, run

```sh
sh tools/nand/device/build.sh
python3 tools/nand/web/build_receiver.py
node tools/nand/web/test.js --full
```

The two handheld programs are under `tools/nand/device/build/`. The receiver is `tools/nand/web/nand.html`. It embeds the project logo and scripts. Open it locally with a WebUSB-capable browser. No server is required. [User guide](../../docs/CX-zh-CN.md) · [Sender ABI and local tests](device/README.md)

The optional browser test requires Playwright for Python and its Chromium browser. Set CHROME to a compatible local executable if needed.

```sh
python3 tools/nand/web/test_browser.py
```

Legacy NavNet service 0x5d31 carries PN30 v2. The sender advertises OS, geometry and a CRC of the first 4096 main-area bytes. This helps detect accidental cross-device resumes. It does not authenticate a device. The receiver asks for a contiguous page range and accepts only in-order DATA fragments. ENDP carries a page CRC over data and OOB. The sender advances on ACK! or returns on STOP. A read failure leaves the page incomplete. The receiver holds the last page until DONE matches the requested range.

IndexedDB commits a batch of up to 128 complete pages with its resume cursor. An orderly pause or transport error also commits a partial batch. A browser crash may lose an uncommitted batch. Only one backup is active per browser store. A live OS can modify its own files between reads. Keep backups private, including partial downloads and protocol replays.
