# 在一代 CX 上导出启动资料

适用于装有 Ndless 的一代 CX 非 CAS。W29 的 CM 启动器和旧版 cm31-full.tns 都不能用在这台机器上。保留原厂系统，不要传系统更新包。

1. 在原厂“我的文档”里建一个空文件夹，例如 cx。把随本次交付提供的 boardinfo.tns 和 [PolyDumper 5.0](https://tiplanet.org/forum/archives_voir.php?id=3829&lang=en) 解压后的 polyDumper.tns 放进去。已有可用的 Ndless 就不用重装。
2. 断开 USB，打开 boardinfo。它很快就会退回，文件夹里多出一个 192 字节的 board.tns。它记录主板配置、显示时序、背光和版本信息，不含文档和序列号。已有同名文件时不会覆盖。
3. 打开 polyDumper。等到屏幕显示 “Complete - press any key”，按键退出。导出期间别复位。此程序会覆盖同目录下同名的旧导出。
4. 接回 USB，把 board.tns、boot1.img.tns、boot2.img.tns 复制到电脑。如果还有 boot1alt.img.tns，顺便复制。将这几个文件私下打成一个 ZIP 即可。manuf.img.tns 可能含设备标识，不用发。diags.img.tns 也不用发。

若没有生成 board.tns，仍可先取回两个 boot 文件并告知屏幕提示。如果出现升级或格式化提示，取消并退出。拿到副本后可从计算器删除整个 cx 文件夹。
