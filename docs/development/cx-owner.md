# Live CX volume transfer

The original 4.5 GUI task opens the selected sibling file and reads its 2 KiB header. The existing PNST parser checks the size from REL. A busy file leaves both the logger and the resident template untouched, so closing the file and retrying works without restarting. After the CM launcher’s native VFS transaction detaches drive A, the launcher binds the name and size into a private copy of the CX resident and samples media readiness.

The model exercised a 16 MiB volume with a resident template built for 80 MiB. The same CPU entered the resident, read a sector matching the original REL read, flushed and released the drive once. The model stopped at the end of that call. No guest or handheld launcher runs in this test.

## Reproduce privately

Use the paired transfer and separate resident in [W35](W35.md), then the initialized 4.5 boot snapshot in [W36](W36.md). Keep the original paths available. This test compares the existing committed first sector with a stock read, so use a disk with no pending journal replay.

```sh
"$H" --model cx --cx-asic 0x10000101 --snapshot-in "$BOX/stock/stock.snp" \
    --max-guest-us 12000000 --max-instructions 2200000000 --stop-on-bad --stop-on-fault \
    --no-instruction-tail --summary "$BOX/desktop.json" --snapshot-out "$BOX/desktop.snp"
python3 tools/test_cx_owner.py "$H" "$BOX/cap" "$BOX/desktop.snp" --instance "$PAIR"
```

## Integrate

Use `pnl_cx_detach` with an inactive staged copy before the guest takes over. It leaves IRQ and FIQ masked at stage 4. If the launch fails before the resident starts and the stock execution context is still intact, call `pnl_live_restore` and discard the staged copy. Commit to stage 7 before the first resident call. Never remount through the old stock FlashFX objects after that point.

The fixture calls `pnl_cx_take_storage` to commit immediately. Its model-only high RAM locations allow the stock GUI and service to coexist. The [W37 launcher](W37.md) obtains the staging area from the stock allocator, publishes the sector count to both data slots used by the disk and close path, then moves the inactive pages from SRAM code after leaving 4.5. Copying an active resident or borrowing its model addresses on hardware is unsafe.
