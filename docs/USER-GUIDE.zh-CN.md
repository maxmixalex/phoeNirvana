# phoeNirvana · CM 和 CX 使用说明

**从 W43 至 W46 更新**　回到原厂，将更新包里的 `launcher.tns` 和 `runtime/guest.pnrt.tns` 覆盖到原目录。保留 `boot/`、`os/` 和 `runtime/host.pnrt.tns`。拔线，打开启动器，选原记录。无需重建磁盘。

**从 W39 至 W42 更新**　使用完整包。把 `phoe/` 里的启动器和 `runtime/` 覆盖到原目录，保留 `boot/` 和 `os/`。

两种机型共用一个安装包，原厂系统需装好 Ndless。

| 计算器和原厂系统 | 启动菜单可选的系统 |
| --- | --- |
| CM-C CAS · 3.1.0.392 | 6.4.0.74 CAS |
| 一代 CX 非 CAS · 4.5.0.1180 | 6.4.0.74 Non-CAS |

## 第一次启动

1. 保存工作，备份重要文档，给计算器充好电。安装文件约 20 MiB，另加虚拟盘和少量工作空间。选 16 MiB 盘时建议留出至少 40 MiB。
2. 解压后把 **整个 `phoe/` 文件夹** 传到原厂“我的文档”，保留 `launcher.tns`、`os/` 和 `runtime/` 的相对位置。若传输工具只能逐个传文件，先建好同名目录。传完拔线，打开 `phoe/launcher.tns`。
3. 在 **Boot Manager** 按 [Enter] 选 **Create New Boot Record...**，输入名称（如 `main`），按 [Enter]。依次选系统、容量（16 / 32 / 48 / 64 / 80 MiB）。确认容量就开始建盘。
4. 建好后回到列表，按 [Enter] 启动选中的新记录，按提示选择语言和字号。想返回原厂，在 6.4 主页按 **[5] → [9]**，确认返回。[5] → [8] 是恢复默认设置。

按下触摸板上、下缘移动选项。[Tab] 下一项，[Shift]+[Tab] 上一项，[Enter] 确认，[Esc] 返回，[On] 退出启动器。下次打开会选中上次启动的记录，默认 5 秒后启动。按键可打断倒计时，[Scratchpad] → **Auto Boot Delay...** 可修改或关闭倒计时。

按 [Scratchpad] 打开设置。选 **Operating Systems** 查看系统列表。按上下键滚动，按 [1] 到 [9] 定位，按 [Esc] 返回。列表只供查看。选 **About phoeNirvana** 查看机型、原厂版本、内存和构建 SHA。选中记录按 [Menu] → **Properties** 可查虚拟盘、目录和 Ndless 资源。属性中的 Last boot 仅表示上次选中的启动记录。

## 传文件和启用客体 Ndless

以下以 `main` 为例。**Nest 会移动文件**。新版保存的文档可能无法在旧版打开，重要文件请保留副本。

| 目的 | 操作 |
| --- | --- |
| 原厂 → 6.4 | 放入原厂的 `phoe/boot/main/nest/`，再启动 main |
| 6.4 → 原厂 | 放入 6.4“我的文档”下的 `phoeNirvana/nest/`，或对已关闭的文档选“移到 Nest”，再用 [5] → [9] 返回 |
| 在 6.4 启用 Ndless | 建盘后，把包里的 `optional/ndless/ndless_resources.tns` 复制到原厂的 `phoe/boot/main/ndless/`，再启动 main。移走这个文件即可停用。保留原厂 Ndless |

## 管理记录

在列表选中记录，按 **[Menu]**。每条记录独占一个目录，虚拟盘是 `phoe/boot/main/disk.pnvd.tns`。备份时先返回原厂，复制整个 `phoe/`。本版不导入 W38 旧盘，请把旧版单独保留。

- **Clone...** 复制磁盘和 Ndless，新的 Nest 目录为空。**Resize Virtual Disk...** 只能扩容。两者都需额外容纳目标盘。
- **Reinstall Operating System...** 用同版本系统包重装资源，需临时容纳一份同容量磁盘。**Upgrade Operating System...** 可选其他兼容版本，包括降级。随包每台机器只有一个可用版本。
- **Delete...** 先确认记录名，再确认要永久删除的目录。两次都选 [Yes] 会连同磁盘、文档、Ndless 和 Nest 中的文件一起删除。按 [Esc] 或 [N] 可在确认时取消。出现 **Deleting Boot Record** 后请等它回到列表。

电脑上的 `phoeNirvana.html` 可选。打开后先选 `phoe/os/` 中对应的 `.pnos.tns`，再选示例和 Python 库。需补回缺失资源时提供同版同类型的原厂更新包。把生成的文件放到 `phoe/os/`。同版只显示资源较多的一份，改用精简版前先移走完整版。已有盘不会自动重装。

## 在 CX 上试 W47

1. 用原来的记录启动，Ndless 可以保留。第 16 步的时钟应留在文字下方。
2. 在主页插线。WebTILP 顶行仍会写 CX II Handheld，括号和 Product Name 应显示 TI-Nspire CX。系统 [5] → [4] → 关于也应显示 CX。
3. 等传输结束，保存文档，拔线。按 [Ctrl] + [On]，松手，等 5 秒，单按 [On]。回到原画面后再做两次。每次都应能操作。结束后用 [5] → [9] 返回原厂。

**如果无法唤醒**，先确认没有在写盘或传文件。一直没有反应再按背面 Reset，未保存的修改会丢失。意外重启后也按下一步读取记录。

**读取 Last Boot**　回到原厂，打开启动器，倒计时内按 **[Scratchpad] → [4] → [Enter]**。拍下整页，按 [On] 退出。别先启动另一条记录，否则这次的信息会被覆盖。若启动时停在错误画面，拍下原画面即可。

## 遇到问题或卸载

- 看不到记录时，先检查 `os/` 和 `runtime/` 是否传齐。换机后只显示匹配的记录。要清除倒计时设置和上次选择，可在原厂移走 `phoe/boot/state.pnbr.tns`。
- 意外重启、出现锁图标或提示升级、格式化时，请停下并保留现场文件。不要用 WebTILP 向客体发送系统更新。能操作就用 [5] → [9] 返回。建盘、传输或保存期间不要复位。持续无响应且已确认写入停止时，才用背面 Reset，未保存的内容可能丢失。
- 维护中断后先备份整个记录目录，保留 `partial.pnvd.tns` 和 `rollback.pnvd.tns`（如有）。重新打开启动器。仍看不到记录时，保留当前目录，用电脑上的完整备份恢复。卸载前取回文档，再从原厂删除专用的 `phoe/` 目录。
