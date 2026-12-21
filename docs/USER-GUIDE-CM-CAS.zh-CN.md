# W22 使用说明

仅适用于 32 MiB 的 CM-C CAS、原厂 3.1.0.392 和原厂 Ndless r914。客体为 6.4.0.74，虚拟盘为 16 MiB。上机前备份重要文档和存档，确认电量充足。GitHub 不提供上机包。

## 已经在用 W21

1. 回原厂，解压 phoeNirvana-W22-CM16.zip。用 WebTILP 打开“我的文档 → phoeNirvana”。
2. 先覆盖 payload.pncz.tns，再覆盖 launcher-u3-16.tns。保留原来的盘和 ndless 目录。中断时补传两个文件。
3. 传完拔线，打开 launcher-u3-16。无需再次运行安装程序。

## 第一次安装

原厂须有超过 28 MiB 可用空间，且没有旧虚拟盘。解压 phoeNirvana-W22-setup.zip。按目录一次传完四个文件。

| 原厂位置 | 文件 |
| --- | --- |
| 我的文档根目录 | phoe-seed.tns |
| 我的文档 → phoeNirvana | si34-promote.tns、payload.pncz.tns、launcher-u3-16.tns |

拔线，打开 si34-promote 一次。提示成功后打开 launcher-u3-16，按提示选语言和字号。安装报错或提示旧盘时停止，保留所有文件。

客体 Ndless 可选。把 r2023 的 ndless_resources.tns 放入原厂 phoeNirvana/ndless。不要替换原厂根目录里的 ndless。

## 试用和退出

先打开 Scratchpad 算一道题，再用文档副本保存、关闭、重开。有需要再试 USB 传文档和 Ctrl+On 休眠，短按 On 唤醒。请勿发送系统升级包。

- 回原厂，在主页按 5 → 9 → Enter。想停用，留在原厂即可。
- 保存失败，保留当前文档，换名另存。仍失败就停止写入。不要恢复出厂或格式化。
- 传输或写盘时不要按 Reset。无操作且持续黑屏时先按 On，等一分钟仍无反应再按一次背面 Reset，未保存的内容会丢失。红屏先拍错误码，出现 RESTART ORIGINAL OS 后再按 Reset。
- 回退时，回原厂成对换回 W21 的两个文件。若原厂也进不去，停止操作。
- 私有包 maintenance 下的工具放到原厂 phoeNirvana 中使用。si34-archive 归档盘，si34-restore 恢复盘。si34-uninstall 撤下本版并留档，si34-reinstate 恢复。留档仍占空间。
