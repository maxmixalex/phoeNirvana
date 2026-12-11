#!/usr/bin/env python3
"""Produce the final report only after both fresh eight-case matrices exist."""
from pathlib import Path
import argparse, json
from history import ROOT, pin, exclusive
from verify_controlled_matrix import VERSIONS


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--index', type=Path, required=True)
    a = ap.parse_args()
    reports = [json.loads((ROOT / n).read_text()) for n in ('RESULTS.json', 'REAL-RESULTS.json')]
    assert all(x['fully_completed_eight_version_matrix'] and not x['incomplete_attempts'] for x in reports)
    synth = {x['run'].removeprefix('matrix-'): x for x in reports[0]['runs']}
    real = {x['run'].removeprefix('real-'): x for x in reports[1]['runs']}
    assert set(synth) == set(real) == set(VERSIONS)
    for x in [*synth.values(), *real.values()]:
        assert x['complete'] and not x['format_entry_calls']
        assert any(m['api'] == 'generic_mount' and m['arguments'][1] == 'A' and m['return'] == 0 for m in x['mounts'])
    for x in synth.values():
        assert x['resource_summary']['success_matches'] == 33
        assert x['resource_summary']['expected_missing'] == 9
        assert not x['resource_summary']['unexpected_failure']
        zip_results = [(m['arguments'][0], m['return']) for m in x['mounts'] if m['api'] == 'ZIPFS_mount']
        assert {drive for drive, result in zip_results if result == 1} == {'E', 'H', 'J', 'I'}
        assert all(result == 1 for drive, result in zip_results)
    for x in real.values():
        assert x['resource_summary']['total'] == x['resource_summary']['package_member_not_read'] == 2
    inputs = json.loads((ROOT / 'INPUTS.json').read_text())['versions']
    control = json.loads((ROOT / 'CONTINUITY-v2.json').read_text())
    assert control['passed_declared_comparisons'] and control['fresh_capture_and_resume_after_tmp_reset']
    resource = json.loads((ROOT / 'RESOURCE-CM20-COMPARISON-v2.json').read_text())
    assert resource['intervention']['complete']
    matrix_proofs = [json.loads((ROOT / n).read_text()) for n in
                     ('SYNTHETIC-CONTROLLED-EIGHT-PROOF.json', 'REAL-CONTROLLED-EIGHT-PROOF-v2.json')]
    assert all(p['all_eight_fresh_complete'] and p['all_initial_65536_page_tables_equal'] for p in matrix_proofs)
    rows = ['| 版本 | 合成介质：页编程 / 擦除 | 3.1 重装后备份：页编程 / 擦除 |',
            '|---|---:|---:|']
    for v in VERSIONS:
        rows.append(f"| {v} | {synth[v]['programs']} / {synth[v]['erases']} | {real[v]['programs']} / {real[v]['erases']} |")
    identities = ['| 历史产物 | 解码 raw 的 SHA-256 |', '|---|---|']
    for v in VERSIONS:
        identities.append(f"| {v} | `{inputs[v]['raw']['sha256']}` |")
    text = '''# SI-2：CM20–CM24 同入口历史比较

本轮已重新取得 16 个完整模型运行的原始证据：8 个历史代码版本 × 2 种初始介质；另有 1 个 CM20 单资源介入运行和 1 个连续性对照。此前 `/tmp` 重置丢失的 14 例只保留为记忆账本，未计入这些结果。所有物理备份与历史输入只读，写入、擦除均发生在各模型进程的私有介质视图。

这组受控结果不支持把“缺图、缺本地化、资源报错”直接当作“文件系统尚未初始化，因此维护不能运行”的证据。在重装后 3.1 备份的同入口实验中，CM20–CM24 均成功挂载 A 盘，并且即使资源卷挂载失败，仍有页编程、擦除和后台压缩线程活动。CM20 单资源介入进一步表明：保持代码和入口不变，正常分配并加入资源包即可恢复资源卷、资源字节和 Home 界面；介入前 CM20 已经维护。因此 CM24 的读协议变化不是这些模型状态中维护活动出现的必要条件。

这不证明原事故的完整因果链。3.1 备份来自重装后，不是事故前 NAND；在 OS 入口替换代码或介质是明确的反事实干预，并不重现各历史 USB 安装过程、冷启动或原机当时的全部状态。其他事故初态中的部分初始化问题仍未由这组实验排除。

''' + '\n'.join(rows) + '''

合成介质 8 例均得到 A 挂载成功、E/H/J/I 资源卷成功，以及 42 次资源 getter：33 次返回缓冲区与冻结资源包成员的 SHA-256 相符，9 项确实不在包内，未观察到未解释的 getter 失败。8 个最终帧字节相同，画面为中文 Home、CAS 标题和七个应用图标。

真实备份 8 例均得到 A 挂载成功、E/I ZIP 挂载失败和两次未读到 `phoenix/components`，最终帧相同，为 Resource missing。资源包成员存在只描述提供的离线资源包，不表示备份上已有其 backing 文件。`VFS_stat` 对相关 backing 路径返回 -1，但未捕获 errno；本实验没有在进入 OS 后执行完整用户文档枚举。

通用 mount 的 0 表示成功，所观察 ZIPFS wrapper 的 1 表示成功、0 表示失败；不能把这两个接口的返回值混为同一种约定。

CM20 的真实备份时序为：A 挂载返回约 1.628 s；首次 NTM 页编程入口约 1.656 s；E 挂载失败约 2.632 s；后台 worker 入口约 2.857 s；I 挂载失败约 3.344 s；首个 NTM 擦除入口约 13.010 s。这是 guest 时间与函数入口/返回事件，不是物理 NAND 总线性能测量。首个写入早于被采样的资源失败返回；更晚的擦除也不能仅凭时间顺序归因为资源失败。

16 例均核对了实际首擦除的 18 帧链：14 个直接 BL 目标验证、3 个间接调用保留目标寄存器未捕获的限制、1 个任务调度点。真实备份首擦除 block 151，合成介质 block 442，均可归入所捕获 FlashFX 后台压缩/VBF/FML/NTM 调用链。只有首擦除保存完整栈上下文，并未把所有擦除逐个归类。

三个选择性格式化入口 `BBM 0x104c6a14`、`FFX 0x104bb550`、`REL 0x104cad58` 在这些运行中均为零命中。这仅约束这三个入口，不能证明所有可能的格式化或重建路径都不存在。

相同计数不代表最终介质相同。每例均独立以只读初始 flat 加 before/after delta 重建全部 65,536 页的 main/OOB 哈希，并与模型记录的完整最终 NAND SHA-256 一致。真实备份中前七版最终内容相同，CM24 不同：和 CM23-r2 相比，操作类型、行、列、块、PC 的顺序相同，但 24 条 intent 内容摘要和 7 条 OOB 变更计数不同，最终差异为 3 块、24 页、210 main 字节和 59 OOB 字节。部分对齐 64 位字段差值呈 1,000,000 或 2,000,000，符合一种时间字段解释，但字段含义和单位尚未证明，未以此作因果定论。合成介质中 CM23-r2/CM24 的操作顺序也不同，最终相差 4 块、79 页、74,500 main 字节和 1,098 OOB 字节；最终内容分组为 CM20、CM21-r1/final、CM22-r1/r2、CM23-r1/r2、CM24 五组，详细结果保存在独立 JSON 中。

单资源介入只新增 `A:/phoe-os.tcc2`（14,544,630 字节，SHA-256 `7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0`），CM20 的 I 卷使用包内 `E:/embedresources.zip`，未额外添加 `A:/phoe-embed.zip`。原有 348 条目属性/尺寸及 62 个文件内容在创建后与 fresh reopen 审计中一致；baseline 内容哈希来自精确相同种子上的冻结 native oracle，当前 pre 检查做了完整枚举，未把它描述成又一次完整 pre 文件读取。正常分配与元数据变化属于此介入，不能声称只改了孤立数据字节。介入使用 OS6.4 REL/FFX 组件操作模型 COW，不是原机 stock 3.1 物理后端。

同入口 CM20 介入运行实际达到中文 Home，E/H/J/I 成功，33 个资源 SHA 匹配、9 个包内不存在；发生 2,782 次页编程和 25 次擦除。与 baseline 的 1,371/5 不同，故资源加入不意味着后续维护量不变。其首擦除有 24 个可解码帧，与 baseline 共享 13 个下层 callsite，然后进入不同上层调用链；20 个直接 BL、3 个间接 BLX，最后 saved FP=2 是明确的停止回溯边界。原来固定后台栈的分析断言不匹配后，改用无预设调用者的实际栈解码，未把后台 worker 归因强套到介入运行。没有在该 full-OS 运行后再次审计全部旧逻辑文件，不能宣称其 post-run 文档内容全部不变。

共同入口来自固定时钟 `1796565600` 的实际 launcher 执行，在 `PC=0x10000000` 停止。实际 NAND RESET FF、随后无命令以及观测到的 address-cycle remainder=0 共同证明待续状态；PN0106 新增的已知状态不是从 PN0105 的缺省字段猜出。PN0106 SHA-256 为 `cd600f5dc1d52cb662058cbcaa8151a0bacd6f8954d3cc7c1604b95321a7dc39`。launcher 对 raw 的唯一 25 个改变字节位于 `0x11536ee0` 的 32 字节绑定区；代码替换保留这些实际入口字节，CM20 比其他产物短的末尾 4 KiB 明确置零。每版实际替换的逐区间字节列表与 load SHA 都有 receipt。

合成初态为 `3ffade78d99d5f13ab1f3a02666fd65842f243b422a5245c5bc9c9dbd250c547`，由实际 621 个 overlay 与其基底完整展平验证。真实备份初态为 `0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c`，在清除仅属于宿主的 overlay 标记/负载后重新绑定全部 65,536 页，其余 CPU/RAM/控制器字节不变。共同制造信息与真实备份的 revision 字段不同（0 与 16），产品/RAM/分区/功能/键盘/LCD 配置相同；这一混合入口假设明确保留在 `REAL-ENTRY.json` 中。

冻结模型 SHA-256 `38c5adc68b3cbedc3b7970de069380bdc06e1e61a41f003a7593a69303eb3977`，无 JIT 翻译；固定时钟库 SHA-256 `4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428`。每例均为独立进程和私有 NAND 映射，相同 observed CM-CAS 配置、150,000,000 guest μs、14,000,000,000 指令上限、240 s 模型 wall 上限、260 s 外部 guard、900,000 KiB RSS guard。实际 argv/env 归一化只去除了输出路径与明确代码输入，逐项一致。宿主用时不用于历史版本硬件性能结论。

新鲜 split/resume 连续性对照与仍持久保存的 SI1 连续运行相比，有序 mutation、全部初末页表/差分及记录的 CPU/MMU/时钟/设备状态一致；切分后总指令为 6,861,446,903、总 guest 时间为 150,000,000,000 ns。宿主 EVENT_WAITING 与终止原因有已说明差别，因此没有声称所有宿主状态位均相同。连续性证据是单独实跑取得，并非仅从快照转换成功推断。

''' + '\n'.join(identities) + '''

历史版本以冻结的产物 SHA、runtime manifest 和源码树清单标识，不把目录名当作不可变版本号。18 个源码根的清单均重新匹配 SI1 的冻结记录。CM24 旧构建缓存不再存在，使用保留的 candidate manifest 中 208 字节 helper 与两处 patch 从 CM23-r2 重建，共 181 字节不同，整体输出精确匹配上表 SHA；未把不存在的旧缓存称为仍可用。

复现入口位于 `tools/si2_history/`：`reconstruct_profile.py`、`reconstruct_inputs.py`、`history.py`、`export_recovered_entry.py`、`reconstruct_effective_base.py`、`prepare_real_entry.py`、`prepare_variant.py`、`run_matrix.py`。分析分别使用 `analyze_runs.py`、`verify_run_endpoints.py`、`verify_controlled_matrix.py`、`audit_first_erase_chains.py`、`compare_pair_effects.py` 和 `compare_final_media.py`；资源介入由单独 `run_resource_intervention.py` 执行，不削弱原历史 harness 的介质断言。路径可经 `PHOE_HISTORY_ROOT/OLD/SI1` 变量指定，精确构建/输入/运行命令另存于 receipt。

`evidence/si2-recovery/history/HISTORY-FRESH-INDEX.json` 是当前汇总索引，绑定以上报告、16 个 fresh run receipt、连续性和资源介入，以及全部 source/entry/reconstruction proof。raw trace、页表和 delta 随各个小增量检查点保存；每包都独立恢复到全新目录，并重新打开全部文件比较 SHA、尺寸和 mode。入口大包和已保存物理备份不在每个增量中重复。

更早 native outage 前的 SIGKILL 和未完成尝试只在恢复记忆账本中保留；没有它们的原始日志就不把它们当作新实验，信号 -9 本身也不能证明 OOM、外部服务或其他特定原因。当前 16 例、单资源介入及连续性模型运行均有完整 footer 和原始证据，没有以延长 guard、改变配置或忽略失败来补足矩阵。
'''
    proofs = ['RESULTS.json', 'REAL-RESULTS.json', 'SYNTHETIC-CONTROLLED-EIGHT-PROOF.json',
              'REAL-CONTROLLED-EIGHT-PROOF-v2.json', 'FIRST-ERASE-CHAINS.json',
              'REAL-FIRST-ERASE-CHAINS.json', 'CONTINUITY-v2.json', 'CONTINUITY-ENDPOINT-PROOF.json',
              'RESOURCE-CM20-COMPARISON-v2.json', 'RESOURCE-CM20-ENDPOINT-PROOF.json',
              'RESOURCE-CM20-FIRST-ERASE.json', 'SOURCE-RECHECK-RECOVERED.json',
              'REAL-CM23r2-CM24-FULL-MEDIA-DIFFERENCE.json', 'SYNTHETIC-CM23r2-CM24-FULL-MEDIA-DIFFERENCE.json',
              'SYNTHETIC-CM23r2-CM24-ORDERED-DIFFERENCE.json', 'SYNTHETIC-CM20-CM21r1-FULL-MEDIA-DIFFERENCE.json',
              'KNOWN-ENTRY.json', 'ENTRY-RUNTIME.json', 'REAL-ENTRY.json', 'REAL-COPY.json',
              'INPUT-RECONSTRUCTION.json', 'BUILD-RECOVERED.json', 'FIXED-CLOCK-RECOVERED.json',
              'EFFECTIVE-BASE-RECIPE.json', 'SNAPSHOT-RECIPES.json']
    index = {'schema': 'si2-complete-fresh-history-index/1', 'fresh_matrix_cases': 16,
             'fresh_control_cases': 1, 'fresh_resource_intervention_cases': 1,
             'old_lost_observations_counted_as_raw': False,
             'raw_inputs': {v: inputs[v]['raw'] for v in VERSIONS},
             'proofs': {n: pin(ROOT / n) for n in proofs},
             'runs': [pin(ROOT / 'runs' / (prefix + v) / 'result.json')
                      for prefix in ('matrix-', 'real-') for v in VERSIONS],
             'resource_run': pin(ROOT / 'runs/resource-CM20/result.json'),
             'continuity_run': pin(ROOT / 'runs/cm24-continuity-r3/result.json'),
             'originals_unchanged': True, 'physical_device_experiments': False,
             'original_incident_causality_proven': False, 'script': pin(__file__)}
    with a.output.open('x') as f:
        f.write(text)
    index['report'] = pin(a.output)
    exclusive(a.index, index)
    print(json.dumps({'report': pin(a.output), 'index': pin(a.index), 'fresh_matrix_cases': 16}))


if __name__ == '__main__':
    main()
