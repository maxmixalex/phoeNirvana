# 一代 CX 非 CAS

适用于 CX 非 CAS 原厂 4.5.0.1180，已装 Ndless。已有 board.tns 和 Boot1、Boot2 的话，这次只需导出 RAW。无需升级系统或重装 Ndless。

## 用 W31 读取电源和屏幕参数

整盘导出结束后再运行。把 **sense.tns** 传到 CX。拔掉 USB，打开 sense，同一文件夹会多出 **read01.tns**。再接上 USB，等几秒，打开一次 sense，得到 **read02.tns**。把两个新文件传回电脑即可。已有同名文件时会顺延编号。

程序只读原厂系统缓存的电量、充电、背光和面板参数。它会保存一份小报告，里面没有设备编号或个人文档。读完可以删除程序和报告。无需升级、刷机或改动 Ndless。

## 用 W30 导出整盘

1. 在电脑上解压。用 WebTILP 把 **nand.tns** 传到计算器。关掉 WebTILP，拔插一次 USB。
2. 用桌面 Chrome 或 Edge 的普通窗口打开 **nand.html**，点“连接计算器”，选 TI-Nspire。
3. 网页显示“已连接”后，在计算器上打开 **nand**。进度在电脑上看。让电脑保持唤醒。
4. 点“保存 RAW”。整盘为 132 MiB。存好后点“清除本机缓存”。计算器上的 nand 可直接删除。

断线后等计算器程序退出，CX 可能要等约一分钟。拔插 USB，用原浏览器、原页面点“连接并继续”，再打开 nand。若反复停在同一页，保存部分文件，记下页码和提示即可。带 .partial.raw 的文件不完整。

这是运行中读出的原始数据。导出器不写 NAND，原厂系统仍可能更新文件。RAW 包含设备标识、文档和可能尚未被覆盖的已删内容，请私下保管。网页只在本机处理数据。

同包的 **nand-cm.tns** 供 CM-C CAS 原厂 3.1.0.392 使用。两台机器不要混传。CM 的 launcher.tns 不能在 CX 上启动 6.4。

## 第一次收集启动资料时才需要 W29

Boot1 在 NAND 之外。已有启动资料可以跳过本节。

1. 在原厂“我的文档”里建一个空文件夹，例如 cx。把W29 的 boardinfo.tns 和 [PolyDumper 5.0](https://tiplanet.org/forum/archives_voir.php?id=3829&lang=en) 解压后的 polyDumper.tns 放进去。已有可用的 Ndless 就不用重装。
2. 断开 USB，打开 boardinfo。它很快就会退回，文件夹里多出一个 192 字节的 board.tns。它记录主板配置、显示时序、背光和版本信息，不含文档和序列号。已有同名文件时不会覆盖。
3. 打开 polyDumper。等到屏幕显示 “Complete - press any key”，按键退出。导出期间别复位。此程序会覆盖同目录下同名的旧导出。
4. 接回 USB，把 board.tns、boot1.img.tns、boot2.img.tns 复制到电脑。如果还有 boot1alt.img.tns，顺便复制。将这几个文件私下打成一个 ZIP 即可。manuf.img.tns 可能含设备标识，不用发。diags.img.tns 也不用发。

若没有生成 board.tns，仍可先取回两个 boot 文件并告知屏幕提示。如果出现升级或格式化提示，取消并退出。拿到副本后可从计算器删除整个 cx 文件夹。
