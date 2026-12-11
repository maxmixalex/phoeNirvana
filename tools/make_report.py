#!/usr/bin/env python3
"""Assemble the complete SI-1 report from checked-in decisions and evidence."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    evidence = json.loads((ROOT / 'evidence/root-canonical-resource-comparison.json').read_text())
    interruption = json.loads((ROOT / 'evidence/reliance-interruption-summary.json').read_text())
    assert evidence['pass'] and interruption['pass']
    qualification = json.loads((ROOT / 'qualification.json').read_text())
    assert qualification['hardware_admitted'] is False
    overview = '''# phoeNirvana — CM24事故复盘与安全原生整合检查点 SI-1

本报告属于2026-12-06启动的恢复与安全整合任务。项目继续推进，完整目标没有缩减，但本检查点不是完成版，也不是实机候选。当前能够交付的是已实现源码、真实构建产物的审查、可重复的原始ARM存储栈实验、事故证据和明确的恢复入口。没有要求或执行任何新的实体设备写入、擦除、恢复或实验启动。

## 当前决定

CM24旧架构的关键失效已经证实：新版系统仍有权驱动原厂NAND，四处format拒绝及前4MiB保护没有隔离原厂文件系统；旧验证没有完整观测存储变化。实机事故的具体触发阶段仍未确定，因为现有完整raw来自事故、Reset和重装之后。新的主线采用独立逻辑存储及真实可写后端，同时要求建立客体无法绕过的物理权限边界；两项必须分别验收。

## 本轮实际实现与验收

| 对象 | 已完成的具体工作 | 不能据此宣称 |
|---|---|---|
| 历史恢复 | CM20/CX18与后续CM/CX/J分支来源恢复；CM24 v1、J3/J4 base逐成员校验；唯一缺持久成员的合成SNP单独补存 | 旧模型通过等于当前实机授权 |
| CM24原始机器码与回放 | 17个PNCZ解码、8个组件ELF绑定；150秒模型内717次program、12次erase；首擦除追到VBF后台维护 | 已确定真实事故由哪条指令或哪个阶段造成 |
| 真实NAND | 138,412,032B、65536页main+OOB的SHA和结构独立复核；同机旧manuf/Bootdata main相同 | 事故前完整镜像存在、全部旧文档必定不可恢复 |
| 主机虚拟NAND | 独立UUID、只读种子、AND编程、块擦除、OOB、坏块/配额、严格协议、耐久回执、错误关闭、模型恢复 | 计算器已有原生USB持久后端 |
| 原生ARM组件 | freestanding ARM926协议20项、NTM适配56项、控制接口33项；独立复编译/反汇编发现并修复互别名和失败重绑问题 | 替换NTM已阻断所有其他物理访问 |
| 原始FFX/BBM/VBF/REL | 原始ARM构造器、初始化、格式化、读写、卸载和重开；6001B普通文件闭环 | 应用TNS序列化、所有目录或RTOS并发已通过 |
| 实际资源文件 | 原始REL API写入两文件合计16,272,689B，卸载、持久重开、完整回读；root统一入口另从空卷复跑 | 字体和主界面资源已正确显示 |
| 原生资源挂载/读取 | 原始VFS/REL/ZIPFS注册、A/E/H/J/I链和4个资源成员通过；root新ARM实例独立复跑 | 完整RTOS并发、UI绘制或所有语言已经通过 |
| 中断恢复 | 三个独立进程，在COMMIT之后、ARM应答之前中断；旧6001B文件一致，恢复0program/0erase | 真实NAND擦写脉冲中断和实际断电已经验证 |
| monitor与板级模型 | 32MiB CM模型合成User客体；18CP15+8VIC+12UART用例；独立QEMU对照；FIFO16→32勘误与负对照 | 完整TI内核、全部敏感指令/影子MMU/DMA隔离已成立 |
| 灾难恢复 | 独立COW中断后恢复，全部65536页main+OOB回到固定原SHA，第二次0修复 | 已有真实设备raw恢复能力 |
| 工程保存 | canonical源码、统一入口、Git历史、SHA内容寻址与无损压缩；必要输入单独锁定 | 可删除未核实恢复来源的真实证据 |

主机测试共有25项：17项存储/协议/恢复检查和8项检查点去重与恢复检查。ARM用例、原始固件调用和整机模型是不同证据，不把数量相加当作“安全分数”。

root资源复跑包含4,012次已完成且ABI保持的顶层ARM调用，64,849次PNV请求，其中55,352次read、8,243次program、1,250次erase、3次sync和1次status。所有变化均限于新建虚拟卷；两个文件回读前后generation都为9493。文件读取分别核验272个embed ZIP成员和14个外层ZIP成员。每次guest文件缓冲最多8192B。

进一步原生资源验证执行28次顶层ARM调用，7834次read加1次status，0program/erase；Scratchpad图标1592B、简体中文字符串926B、supportedLocales26B与copysamples657B均逐字节匹配。root核对了完整PNV wire trace、所有call参数/返回/ABI，以及全65536页main/OOB、program count和erase表。原fopen/fread/ZIP解压/getter未被Python替代，host ZIP只提供expected值；单任务allocator高水位520024B。完整调度、timer tick与UI仍未执行。

独立归档恢复还在新historical-root中实际重建当前组件：遮蔽旧历史根和旧构建缓存后，ELF仍精确为 `f74ac96b89a8466d3296f9563893c60b69083b8fb518cf7da06873117d327a08`，随后33项控制检查通过。完整记录包含首次只读临时目录造成的设置失败，没有把它省略成一次无条件成功。

## 当前阻塞与交付边界

完整TI guest的CPU/MMU/设备/DMA权限边界、CM可见RAM与监控器保留页的契约、原生持久传输、完整应用和电源/退出流程仍未完成。真实灾难恢复也没有可操作且已验收的执行链。上述缺口是未完成的实质实现，不包装成“只需再做一次实机测试”。

另外，一项拟议的离线监控器边界反例验证，被环境自动审核以潜在网络安全风险拒绝，范围包括NAND窗口/别名、MMU/TTBR/DACR变化和DMA边界。该项没有执行，也没有绕过审核或把静态说明算成通过。普通原始文件系统功能整合、寄存器组件验证和安全的主机副本工作继续执行；这不消除被阻断项和完整隔离工程本身的缺口。

`qualification.json` 保持 `hardware_admitted=false`，`build.py hardware` 无条件拒绝。没有新实机TNS。用户的全部功能、四系列及不同硬件修订要求保存在下方验收矩阵；没有把进主界面、探针或单个组件成功定义为项目完成。

## 阅读与复核

以下依次收录完整事故报告、架构决定、灾难恢复边界、功能与硬件验收、准入要求和恢复/构建指南。源码包中的 `evidence/`、`research/` 和逐文件manifest提供原始结果、构建产物身份、失败对照与精确复现位置。真实raw及事故资料保留原有独立持久身份，不与合成模型输入混用。

'''
    documents = [
        'docs/POSTMORTEM.zh-CN.md', 'docs/ARCHITECTURE.md', 'docs/RECOVERY.md',
        'docs/ACCEPTANCE.md', 'docs/SAFETY-GATE.md', 'docs/RESUME.md', 'THIRD-PARTY.md'
    ]
    pieces = [overview]
    for name in documents:
        text = (ROOT / name).read_text()
        pieces.append('\n---\n\n' + text)
    pieces.append('\n---\n\n## 报告输入摘要\n\n')
    for name in documents + ['qualification.json', 'evidence/root-canonical-resource-comparison.json',
                              'evidence/reliance-interruption-summary.json']:
        pieces.append('- `' + name + '`：`' + hashlib.sha256((ROOT / name).read_bytes()).hexdigest() + '`\n')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(''.join(pieces))
    print(json.dumps({'path': str(args.output), 'bytes': args.output.stat().st_size,
                      'sha256': hashlib.sha256(args.output.read_bytes()).hexdigest()}))


if __name__ == '__main__':
    main()
