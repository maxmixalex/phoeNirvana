# Baseline mapping

This public repository begins from a clean source snapshot. It must not reference the private history as a Git parent or fetch dependency.

## Current source milestone

The current audited source maps to private commit `a3ee8da6780e976c0361f35c9ead51d7c85f14f7`, tree `9d4536768821075120a0350a5ee76dd92a0df1e1`. The public parent is `c76ec51e708fcdb97312ec4808678d2c74f5adb0`. Changes include native Nest protocol-3 persistence and guarded cleanup, unfinished-save reporting, the user-authored boot wordmark and display ownership, the bounded resident layout, and the Settings notice correction. Exact executed candidate coverage is in [current status](docs/STATUS.md).

Private experiment entry points tied to frozen workspace closures remain private. The public Logo has identical pixels with authoring metadata removed; its encoder retains the original author hash in the generated header. Display-hook preimages are read from the explicitly supplied, full-hash-checked private image, rather than embedded in this source export. The public build/CI entry points and sanitizer defaults are unchanged.

`SOURCE-MANIFEST.json` describes the current public files. The mapping below records the earlier initial publication; it is retained as provenance, not as the current execution candidate.

## Initial clean publication

| Field | Value |
| --- | --- |
| Private baseline commit | `963694cdf8ce077662509b5c829dcac2380bb2ba` |
| Private baseline tree | `974a2f59eadc1b980838deaa0bedd3e731920ce9` |
| Baseline tree | 5,428 files; 114,830,620 bytes |
| History examined | 418 commits; 8,833 reachable objects; 5,429 distinct historical paths |
| Public strategy | Selected text source snapshot with no private ancestry |
| Preparation date | 2026-12-11 |

`SOURCE-MANIFEST.json` maps retained baseline paths to Git blob IDs and final public SHA-256 digests. It also identifies publication-only additions. Blob IDs are provenance identifiers, not public retrieval links. Exclusions are summarized in `docs/EXCLUSIONS.md`; the detailed private audit stays outside this repository.

Machine-specific paths were replaced in these retained source files:

- `tests/test_host_runtime_revision_admission.py`
- `tests/test_si34_chain_metrics.py`
- `tests/test_si34_diagnostic_coprocessor.py`
- `tools/cx64_frozen_probe.py`
- `tools/host_installation_completion.py`
- `tools/host_new_ui_parent_admission.py`
- `tools/prepare_si34_stdio_comparison.py`
- `tools/prepare_si34_tnoc_native_copier.py`
- `tools/report_si34_native_save.py`
- `tools/report_si34_watchdog_window.py`
- `tools/si2_history/history.py`
- `tools/si2_history/reconstruct_inputs.py`
- `tools/si2_history/reconstruct_profile.py`
- `tools/verify_cx64_original_baseline.py`

Two existing C-component test drivers gain the missing `src/virtual_disk` include directory (`test_si3_rel31_io.py` and `test_si3_rel31_cycle.py`). The publication adds a source-only build entry point, explicit test suite, CI, license scope, and scope documentation. Original project code without a file license is not relicensed.
