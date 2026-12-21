# phoeNirvana W23

适用机型为 32 MiB 的 CM-C CAS，原厂 3.1.0.392 已装 Ndless r914。客体为 6.4.0.74。先备份重要文档和游戏存档，充足电。GitHub 只提供源码。

## 日常使用

在原厂“我的文档 → phoeNirvana”打开 **Launcher**。已有盘会直接启动。回原厂时在 6.4 主页按 **5 → 9 → Enter**。

已装 W22 且已有盘，只需把新版 Launcher.tns 传入原目录，旧的 payload.pncz.tns 可以继续用。版本不确定就传新版两个文件。成功一次后可以删掉旧的 launcher-u3-16.tns、si34-promote.tns、我的文档根目录的 phoe-seed.tns 和以 phoe-install- 开头的旧安装记录文件夹。保留 nest 和 ndless。

## 第一次安装

1. 解压主包。用 WebTILP 把 phoeNirvana 文件夹里的 Launcher.tns 和 payload.pncz.tns 放在原厂“我的文档 → phoeNirvana”。传完拔线。
2. 打开 Launcher。先选容量组，再选 16、32、48 或 64 MiB，最后选“创建”。Tab 切换，Enter 确认，Esc 退出。容量越大，占用的原厂空间越多。第一次用建议选 16 MiB。
3. 写盘和读回时会显示进度。不要复位。完成后自动进入 6.4，选语言和字号。若刚才已有存档却出现建盘框，请按 Esc 退出，先检查是否做过归档。
4. 打开 Scratchpad 算一道题，用文档副本试保存、关闭和重开。客体 Ndless 可选，把 r2023 的 ndless_resources.tns 放进原厂 phoeNirvana/ndless，保留原厂根目录的 ndless。不要传系统升级包。

## 移除虚拟盘或换容量

盘在原厂根目录 /phoe-os.pnsc，里面有 6.4 的文档、设置和存档。删除启动器不会删除盘。

1. 先在 6.4 中另存并导出需要的文件，确认能读。回原厂。解压单独的磁盘工具包，按**原来的容量**选文件夹。W22 默认用 16MiB。
2. 把 Archive.tns、Restore.tns 传入原厂 phoeNirvana 文件夹。拔线，只打开 **Archive**。等它明确提示成功。提示 Nest 未完成或归档失败时请保留原文件。
3. “我的文档”里会出现 phoe-archive- 开头的文件夹。保留整个文件夹和配套工具，打开 **Restore** 可以恢复。只复制 container.pnsc.tns 不足以还原。归档仍占空间。
4. 想彻底腾出空间，确认已经备份、放弃整盘恢复后，再删除这次生成的整个归档目录。想换容量，用完整版两个文件重新打开 Launcher。新盘是空白初始系统，不会自动迁移旧文档。有新盘时不能直接覆盖恢复旧盘。

## 出现问题

保存失败时保留当前文档，尝试换名另存。仍失败就停止写入。传输中断请重传配套文件。建盘意外中断，确认是本次未完成的新盘后，仅清理“我的文档”中的 phoe-DiskSetup 再重试。不要删除归档、格式化或恢复出厂。非写入期间黑屏先按 On，持续无反应再用背面 Reset，未保存内容会丢失。
