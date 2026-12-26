# 虚拟磁盘工具

双击 `phoeNirvana.html`，用新版 Edge、Chrome 或 Firefox 打开。所有文件都在电脑上处理。

- **新建磁盘** 在配套工具中打开通用完整 `payload.pncz.tns`，选择实际机型（CM-C CAS 或一代 CX 非 CAS）。两种机型的磁盘不能互换。也可用 CX II 非 CAS 6.4.0.74 的 `.tco2` 更新包为一代 CX 非 CAS 建盘。输入名称，选 16、32、48、64 或 80 MiB，点击「创建并下载」。
- **精简启动文件** 已有盘时，选择原配完整 payload，点击「导出精简版」。通用精简版保留两套启动数据，不能建新盘。传到计算器时沿用原 payload 的名字。电脑上保留完整包，方便以后建盘。
- **无损扩容** 打开原盘，选择更大的容量，另存为副本。保留原盘，确认副本可用后再替换。如要沿用原配对，将副本改回原名。
- **查看配对** 选择启动器保存的 `boot.pnmi.tns` 查看默认磁盘和配对。可同时选择磁盘和 payload，看容量、剩余空间和内存要求。

虚拟盘存放资源、设置和文档。payload 提供运行系统的代码。用更新包只能生成虚拟盘，启动时还需要匹配的系统 payload。把盘放在启动器和匹配的 payload 旁，在引导菜单中选择磁盘和 payload。选择 Start system 后，启动器会记住配对。

## Development

Build from the repository root with Python 3.11+. No third-party packages are required.

```sh
python tools/cx_gui/build.py out/phoeNirvana.html
node tools/cx_gui/test.mjs
```

Use Node 20+ for the synthetic tests. The optional second command below compares every output byte against the Python builder with your local update. Keep the resulting disks private.

```sh
python tools/build_cx_disks.py /path/to/update.tco2 out/disks
node tools/cx_gui/test.mjs /path/to/update.tco2 out/disks
```

To enable both disk families from a combined setup file, append `--cas-table /path/to/disk_family.h` to the GUI build command. Place the generated header beside its matching complete `payload.pncz.tns`. To support earlier CM-only files as well, repeat `--cas-table` for each compatible setup. The CM dictionary must match across all supplied builds. The CX dictionary must match across combined builds.

The builder embeds only lengths, run tables and digests. The compact export button appears on a full file digest match and retains exactly `PN_BASE_BYTES`, including the CX stream when present. The browser verifies each reconstructed disk against its template digest. A PNCZ header alone cannot establish launcher compatibility. The preferences viewer reads the newest valid PNMI0001 generation without editing it.

The CX factory follows `cx_guest/package.py` and `cx_guest/factory.py`. Disk growth follows `grow_disk.py` and preserves both REL metadata generations. It refuses to copy a pending journal as a clean filesystem. The page exposes only file selection and downloads, with no USB or network integration.
