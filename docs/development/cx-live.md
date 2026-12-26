# CX 4.5 live volume handoff

The launcher must release the original volume before storage changes owners. The 4.5.0.1180 GUI can leave a debug log open even at Choose Language. An unconditional "all files closed" check then returns `-5309` on an otherwise idle device.

The 4.5 profile traces the native stream through stdio, VFS and REL to the worker sleeping on the stock log queue. When this is the only open stream, the original close helper flushes and closes it. An ordinary open file or a busy worker leaves the volume mounted. No descriptor, queue, scheduler flag or file name is patched.

The caller uses `pnl_live_begin` and `pnl_live_restore`. At successful detach the native volume has zero open files, both interrupt masks are set and task preemption remains disabled. On a reversible return, the original VFS mounts the existing volume. Command 1 lets the stock worker reopen the log in append mode before returning to the launcher. A new volume object may occupy a different address. No old object is reused by pointer.

## Build and reproduce

Use the same local inputs as [CX stock storage](cx-stock.md). Keep generated headers private. Include `cx-live-selected.h` in every launcher translation unit that uses the live context and add its directory to the header search path.

```sh
python3 tools/cx_live_bindings.py "$LIVE" live
python3 tools/test_cx_live.py "$HARNESS" "$SNAPSHOT"
```

The test runs on the stock GUI task in the CX model. A temporary file on the disposable NAND copy first prevents detach. After closing it, the test exercises native log close, unmount, remount and log restart. It reopens that same file and checks the stack pointer, processor mode, interrupt masks and translation state. The fixture replaces only the stage recorder with a RAM trace. This covers the reversible VFS transition. The guest, Ndless entry and physical flash are outside this test.
