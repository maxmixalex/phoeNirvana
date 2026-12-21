# phoeNirvana W27

适用 CM-C CAS，32 MiB RAM，原厂 3.1.0.392，原厂 Ndless r914，客体 6.4.0.74。W27 仅做了离线测试。

## 从 W25 或 W26 更新

只覆盖原目录中的 **launcher.tns**。沿用现有的 payload.pncz.tns 和原盘。

平时打开 launcher 就会自动启动。要进菜单，打开 launcher 后按住 **[EE]**，看到 **Boot Menu** 再松手。选 Start system 继续启动，Manage disk 管理磁盘，Exit to stock OS 或 [Esc] 回原厂。提示只在读镜像期间显示。

## 从 W24 或更早版本更新

1. 回到原厂，充好电。把重要文档和启动器旁的 `disk.pnsc.tns` 复制到电脑。保留原盘、备份和 ndless、nest 文件夹。
2. 用 WebTILP 把包内的 **launcher.tns** 和 **payload.pncz.tns** 一起覆盖到原来的启动器目录，传完拔线。不要多套一层文件夹。
3. 打开 **launcher**，不按 [EE]。若出现 **Create Disk** 或 **Disk Recovery**，按 [Esc] 退出，检查目录和盘文件。不要重建。
4. 看到语言选择页就已过第 14 阶段。进入主页后用 **[5] → [9] → [Enter]** 返回原厂。若又重启，停在原厂，记录画面停在哪一步和 Last Boot 的 S、D、A、B 四行即可。

## 第一次安装，没有旧盘

在原厂“我的文档”中新建 phoeNirvana，传入上面两个文件，拔线后打开 launcher。五档共用这两个文件。

按 **[1]–[5]** 选中 16、32、48、64、80 MiB 中的一档，按 **[Enter]**。确认页默认 Cancel，按 **[Tab]** 选 Create，再按 **[Enter]**。等建盘和检查结束，期间不要复位。首次进入 6.4 选择语言和字号。新建一份文档，保存后重开。用 **[5] → [9] → [Enter]** 返回原厂。

普通启动直接开 launcher。需要客体 Ndless 时，把 r2023 的 ndless_resources.tns 放到原厂 phoeNirvana/ndless，保留原厂自己的 Ndless。不要向客体传系统升级包。

## 管理磁盘

在 Boot Menu 选 **Manage disk**。[Tab] 切换，[Enter] 确认，[Esc] 取消。操作完成后重新打开 launcher。

| 菜单 | 用途 |
| --- | --- |
| Move beside launcher | 把根目录的 /phoe-os.pnsc 移到启动器旁，文件名为 disk.pnsc.tns。可复制到电脑，勿直接打开。Move to root 则移回根目录。 |
| Grow disk | 选择更大容量，原盘保留为 backup.pnsc.tns。需有放下一整张新盘的空闲空间。成功后先核对文档。 |
| Archive disk | 把原盘改名为 backup.pnsc.tns，仍占空间。 |
| Restore backup | 没有活动盘时，启动器会显示此项。撤销扩容前先把新盘移到电脑。旧盘不含扩容后的修改。 |

扩容和归档共用一个备份名。已有备份先移到电脑。W23 的 phoe-archive- 目录要用当时的 Restore 工具。卸载前先将根目录盘移出来，备份到电脑，再删除不需要的盘和两个程序文件。

空间紧张时，可将原盘复制到电脑并命名为 old.tns。用 Python 3.10 或更新版运行 `python grow_disk.py old.tns 80`，会另建 disk.pnsc.tns。可把 80 换成比原盘大的其他档位。保留电脑原件，确认新盘放得下再替换计算器上的盘。大文件传输仍待实机验证。

## 出错时

保存失败先保留当前编辑，尝试换名另存。传输、建盘或扩容中断时不要格式化或删盘，先找回原件。若提示两张盘，保留两份，把启动器旁的盘移到电脑。非写入时黑屏先按 [On]，持续无反应才用背面 [Reset] 回原厂，未保存内容会丢失。
