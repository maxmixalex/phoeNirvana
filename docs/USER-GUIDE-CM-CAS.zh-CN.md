# phoeNirvana W29

仅用于 CM-C CAS（32 MiB，原厂 3.1.0.392，Ndless r914），运行 6.4.0.74。本版待实机复测。

## 从 W28 更新

1. 回到原厂，先把启动器旁的 `disk.pnsc.tns` 复制到电脑。这是你的文档盘。
2. 用 WebTILP 把包里的 **launcher.tns 和 payload.pncz.tns 一起覆盖到原目录**。保留盘、ndless 和 nest。传完拔线，打开 launcher。
3. 应该直接启动。如果看到 Create Disk，按 **[On]** 退出，检查上面三个文件是否在同一个目录。不要建新盘。

旧盘还在根目录的用户，先用 W27 的 [EE] → Manage disk → Move beside launcher 移出来。W29 不会查找或删除根目录旧盘。

## 首次安装

在原厂“我的文档”中新建 phoeNirvana，只传入上面两个程序文件。拔线，打开 launcher。按 [1] 到 [5] 选 16、32、48、64 或 80 MiB，按 [Enter]。确认页默认 Cancel，按 [Tab] 切到 Create，再按 [Enter]。空间不足时选小一档。写盘期间不要复位。

建好后会停在 **Boot Menu**。按 **[Enter]** 启动，选 **Exit** 回原厂。下次打开 launcher 就会直接启动。

进入 6.4 后选择语言和字号。新建一份文档，保存并重开。主页 **[5] → [A]** 查看版本和盘容量，**[5] → [9] → [Enter]** 返回原厂。需要客体 Ndless 时，把 r2023 的 ndless_resources.tns 放进原厂的 phoeNirvana/ndless。保留原厂自己的 Ndless。不要向客体发送系统升级包。

## 引导菜单和扩容

打开 launcher 时按住 **[EE]**，看到 Boot Menu 后松手。[Tab] 切换，[Enter] 确认，[Esc] 返回上一级，在顶层停留。[On] 或 Exit 退出启动器，回到原厂。

选 Grow disk 扩容。新旧盘需要同时放得下。扩容成功后旧盘留作 `backup.pnsc.tns`，先移到电脑再做下一次扩容。想回退时先把新盘移到电脑，再把备份改名为 `disk.pnsc.tns`。扩容后的修改只在新盘里。

空间不够时，在电脑上把原盘副本命名为 old.tns，用 Python 3.10 以上运行 `python grow_disk.py old.tns 80`。把 80 改成目标容量。保留原盘副本，将生成的 disk.pnsc.tns 传回启动器旁。

## 出错时

- 提示 Battery monitor not ready，回原厂稍等再开。Charger busy 就先拔线。Battery low 就先充电。满电仍被拦时记下英文提示，别反复启动。
- 意外重启或盘文件读不出，先留在原厂，保留所有盘文件和 phoe-DiskSetup。若卡死且已确认没有写盘或传输，可按背面 Reset 回原厂。无需恢复出厂设置。
- 卸载时先备份要留的文档、盘和 nest 中的文件，再从原厂删除两个程序文件及不再需要的盘。不要在 6.4 运行时操作这些文件。
