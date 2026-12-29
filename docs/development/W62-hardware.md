# W62 一代 CX 和 CM 的硬件差异

## 先确认三件事

1. 型号和 RAM 来自制造区的产品号及 SDRAM 配置。CM 的 0x11、0x12 和 CX 的 0x0f、0x10 各自区分 CAS 与非 CAS。没有按序列号、产品 ID 或机壳字母查表。
2. 制造区 0x81c 的特征字标识一组硬件。启动时再读取当前 PL111 时序、PWM 参数、ADC 校准和 NAND READID。旧工具把未知位遮掉，会将 0x205 报成 A，现在保留原值并显示 unknown。
3. 宿主系统提供的文件、存储和电量服务入口取决于 OS 版本。能辨认主板，不能据此推断某个原厂系统能在这块板上运行。

| 硬件系列 | 制造区特征 | 实现关心的差异 |
| --- | --- | --- |
| CM / CM-C，含 CAS，Rabbit | 0x005 | 32 MiB，按行扫描。电量及 NAND 使用 CM 原厂服务。 |
| CX A–I，Firebird Color | 0x005 | 64 MiB，按行扫描。ADC 带早期校准，无需读取后期充电 GPIO5。 |
| CX J 附近，CR | 0x085 | 仍按行扫描。部分主板更换 NAND 和内存封装，不能假设 Samsung。 |
| CX CR II / III，含 O、S、T–V 等 | 0x085 组 | 电池、充电电路及主板在这段时间变化。不能凭特征字确定充电芯片、校准值或面板亮度表。 |
| CX W，CR IV | 0x185 | 新面板按列扫描。即使 PL111 的 PPL 是 320，也要同时看每行时钟数和总行数。 |
| CX Y、AA 及后续，CR VI / VII | W 类按实际读值判定 | 存储封装和 ASIC 继续变化。已提供的 AC 板报告为 0x185、64 MiB、240×320 扫描，不能外推到全部批次。 |

板号分段是查资料的线索。不同资料对 CR II / III 的边界有重叠。公开拆机记录提到 J 和 W 分别在原厂 3.2.3、4.0.1 之前存在硬件兼容问题。此处不建议更换宿主系统。

## W61 漏掉了什么

- 旧测试把 A/J/W 三组字段传到了菜单和身份交接，ADC 入口仍要求后期充电监控。早期 CX 到达交接时会被拒绝。现在启动器与客体共用三组 ADC 能力判断，启动器只读一次校准和低电标志。低电、校准缺失、未知能力仍会中止。未更改充电策略。
- CX 常驻 NAND 驱动已有 EC/A1、98/A1 和 C8/A1 三条相同几何描述。启动层漏掉第三条。现只对该驱动接受后两条，继续检查 SLC 和扩展字节 0x15，对应 2048 + 64 字节每页、128 KiB 每擦除块、128 MiB 容量。CM 常驻驱动缺少后两条，继续仅接受 EC/A1。C8 是共用厂商码，不能凭它断言芯片型号。
- Firebird 在 CM 和早期 CX 上按 CX II 的方向画光标，并且漏选非零的 32 像素光标存储区。现按实际扫描方向和 PL111 控制寄存器选择，ARM 测试使用同一套显示代码。

## 离线结果

同一份 CX 4.5.0.1180 在 Firebird 三次原厂启动中，0x005 的 ADC 标称值和参考值均为 89，0x085 和 0x185 均为 73。CX CAS 4.5.0.1180 的 0x185 也为 73。四次 PWM 均为 362。这些值只用于描述模型观察。驱动每次都从当前宿主读取。测试使用各自的原厂 RAM 执行 ARM 交接，再向客体 ADC 服务提供受控转换结果，覆盖低电压、超时和中断状态恢复。0x005 测试未映射 GPIO5。

在 0x005 与 0x085 模型中，PL111 前三个时序字均为 2531004C、110300EF、013F3800。首帧测试在三种板型上分别输入行、列和反向列三种布局，逐像素核对 320×240 画面、局部刷新、光标裁剪及 VCOMP 缓冲区释放。

这些结果验证了组件交接和显示路径。未测得每个 PCB 批次的实体充电、睡眠或 NAND 电气时序。C8/A1 来自驱动描述表及模拟 READID，尚无实机样本。

## 复跑

从仓库根目录执行。HARNESS 指向以本版 Firebird 源码构建的 phoe-harness。第一条无需 ROM。提供构建目录时用实际链接产物复跑，输入目录含 cas 和 noncas 下的 resident.bin。每个可选的 --stock 目录含原厂运行时 RAM 文件 live 及其对应的 disk.raw。

```sh
export PYTHONPATH=tools:host:tests
python tools/check_cx_revisions.py
python tools/check_cx_revisions.py --build "$BUILD" --inputs "$INPUTS" --stock "$EARLY" --stock "$MID" --stock "$LATE"
python tools/test_cx_model.py "$HARNESS"
python tools/cx64_raster_model.py "$HARNESS"
python tools/cx64_raster_handoff.py
```

## 资料

- [Hackspire 制造区字段](https://www.hackspire.org/NAND_Memory_Layout/) 和 [主板及连接器记录](https://www.hackspire.org/Hardware/)
- [Datamath 的 W 拆机与后续 ASIC、内存封装对照](https://www.datamath.org/Graphing/NSpire_CX_CAS_W.htm)
- [TI-Planet 的 J 代存储差异](https://tiplanet.org/forum/viewtopic.php?p=151321&t=13304) 和 [S/T 供电改版](https://tiplanet.org/forum/newspage.php?archive=06_2015&f=43)
- [Arm PL111 DDI0293C](https://documentation-service.arm.com/static/5e8e289afd977155116a666e) 的 CrsrCtrl 位 5–4
- [Linux NAND ESMT 与 GigaDevice 共用厂商码](https://github.com/torvalds/linux/blob/master/drivers/mtd/nand/raw/nand_esmt.c)
- [Ndless 显示转换](https://github.com/ndless-nspire/Ndless/blob/master/ndless-sdk/libndls/lcd_blit.cpp) 与 [Firebird LCD 模型](https://github.com/nspire-emus/firebird/blob/master/core/lcd.c)
