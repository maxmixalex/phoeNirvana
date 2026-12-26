# phoeNirvana W32 · CM-C CAS

适用原厂 3.1.0.392、已装 Ndless 的 CM-C CAS，运行 6.4.0.74 CAS。不要把这套启动文件传给一代 CX。

## 已经有盘

回原厂，把原目录备份到电脑。用 WebTILP 在原目录更新 launcher.tns、payload.pncz.tns，保留 disk.pnsc.tns、nest 和 ndless。拔线后打开 launcher，旧盘会直接启动。如果它进了菜单，先选 Select disk 找原盘。找不到就按 [On] 退出，检查文件位置。

想保留 W29 时，可把旧 payload 在电脑上另存为 w29.pncz.tns，传回同一目录。两版都运行 6.4.0.74 CAS。新盘建议选 W32，尤其是两块同容量盘都要用 Nest 时。

## 第一次用

1. 在原厂“我的文档”新建 phoeNirvana，传入 launcher.tns 和 payload.pncz.tns，拔线后打开 launcher。
2. 选 Create disk，输入盘名，例如 main，按 [Enter]。限 24 个英文字母、数字或短横线。选 payload.pncz.tns 和 16、32、48、64、80 MiB 中的一档。确认页按 [Tab] 选 Create，再按 [Enter]。
3. 建好后会回到 Boot Menu。选 Start system 才启动。进入 6.4 后选择语言，试着保存并重新打开一份文档。回原厂按主页 [5] → [9] → [Enter]。

## 切换和维护

打开 launcher 时按住 [EE]，看到 Boot Menu 后松开。[Tab] 移动，[Enter] 确认，[Esc] 返回，[On] 退出。

- Select disk 切换盘。Select payload 更换配套系统文件。选 Start system 后记住这次选择。建盘后直接退出会沿用原来的默认盘。
- boot.pnmi.tns 保存最近 8 组配对。移走它可以重选，不会删除文档。默认文件名 disk.pnsc.tns 与 payload.pncz.tns 仍可自动匹配。
- Grow disk 扩容时须同时放得下新旧盘。原盘会留作 backup.pnsc.tns。回原厂后把它移到电脑。要回退，先移走新盘，再把备份改回原文件名。
- 空间不足时，在电脑打开制盘工具 phoeNirvana.html，选“无损扩容”，传回新副本。已有盘也可选完整 payload 导出精简版，原名替换，省约 4 MiB。以后建盘需要完整版。

## Nest 和客体 Ndless

以 launcher 所在文件夹为起点。旧盘 disk 用 nest/ 和 ndless/。名为 main 的盘用 pn-main/nest/ 和 pn-main/ndless/。欢迎页仍举旧盘为例。客体内仍用 phoeNirvana/nest。要加载客体 Ndless，将 r2023 的 ndless_resources.tns 放进该盘对应的原厂 ndless 文件夹。不要动原厂 Ndless。

## 出错或卸载

传输、建盘、扩容和保存时不要复位。遇到无法读盘、意外重启或升级提示就留在原厂，保留现有盘和 phoe-DiskSetup。卡死且确定不在写入时可按背面 Reset。不要向 6.4 发送系统升级包。卸载前备份整个目录，确认文档已取回后，在原厂删除专用目录即可。
