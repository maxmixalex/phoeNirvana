# Public exclusion inventory

The initial export audit selected 1,101 text source/tool/test files from its 5,428-file private baseline, excluding 4,327 files before adding publication documentation and a public test entry point. The counts below describe that initial audit. Later reviewed increments, including the final R6 source selection, are identified by the current SOURCE-MANIFEST.json rather than being silently added to these historical counts. Selected text files with machine-specific paths replaced by placeholders retain their baseline mapping.

No private Git objects, refs, reflogs, or author history are imported. The private original remains intact. Categories below count baseline files, not unique Git objects.

| Exclusion category | Files |
| --- | ---: |
| derived-native-runtime-fixture | 1 |
| displaced-stock-instructions | 7 |
| embedded-document-container-bytes | 1 |
| embedded-stock-firmware | 1 |
| embedded-stock-firmware-vector | 1 |
| embedded-stock-instruction-guard | 17 |
| historical-private-documentation | 183 |
| legacy-material-provenance-review-pending | 153 |
| model-profile-or-private-provenance | 17 |
| non-source-fixture | 3 |
| non-source-plan-or-provenance | 26 |
| private-experimental-evidence | 3904 |
| private-input-index | 2 |
| private-locator | 1 |
| replaced-public-entry-documentation | 10 |

Explicit embedded-material exclusions:

| Source path | Reason |
| --- | --- |
| `src/boot_display/pn_native_animation.S` | displaced-stock-instructions |
| `src/compat/cm24_font_cache.S` | displaced-stock-instructions |
| `src/compat/cm24_font_scatter.S` | displaced-stock-instructions |
| `src/compat/cm24_save_guard.S` | displaced-stock-instructions |
| `src/lifecycle/cm24_return_menu.S` | displaced-stock-instructions |
| `src/lifecycle/cx64/cx64_return_menu.S` | displaced-stock-instructions |
| `src/power/pn_cm_power_leaf.inc` | embedded-stock-firmware |
| `src/save_service/cm24_namespace_queue.S` | displaced-stock-instructions |
| `tests/model/cm_native_header_vector.inc` | derived-native-runtime-fixture |
| `tools/build_cx64_return_runtime.py` | embedded-stock-instruction-guard |
| `tools/build_cx64_runtime.py` | embedded-stock-instruction-guard |
| `tools/build_si2_runtime.py` | embedded-stock-instruction-guard |
| `tools/build_si34_cm_power_adapter.py` | embedded-stock-instruction-guard |
| `tools/build_si34_log_progress.py` | embedded-stock-instruction-guard |
| `tools/build_si3_runtime.py` | embedded-stock-instruction-guard |
| `tools/cx64_public_abi.py` | embedded-stock-instruction-guard |
| `tools/cx64_stock_observer.py` | embedded-stock-instruction-guard |
| `tools/host_runtime_modules/build_si34_log_progress.py` | embedded-stock-instruction-guard |
| `tools/host_runtime_modules/si34_cm24_return.py` | embedded-stock-instruction-guard |
| `tools/si34_cm24_return.py` | embedded-stock-instruction-guard |
| `tools/si34_diagnostic_coprocessor.py` | embedded-stock-instruction-guard |
| `tools/si34_launcher_handoff/compare_native_tns.py` | embedded-document-container-bytes |
| `tools/test_si34_cm_power_adapter.py` | embedded-stock-firmware-vector |
| `tools/test_si34_cm_power_wake_arm.py` | embedded-stock-instruction-guard |
| `tools/observe_si34_stock_power_reference.py` | embedded-stock-instruction-guard |
| `tools/audit_si34_power_dma_boundary.py` | embedded-stock-instruction-guard |
| `tools/build_si34_save_publish.py` | embedded-stock-instruction-guard |
| `tools/host_runtime_modules/build_si34_save_publish.py` | embedded-stock-instruction-guard |

Entire historical evidence, input locks, qualification records, and private documentation are omitted; their detailed filenames and private locators are deliberately not republished. The excluded legacy compatibility/runtime material needs separate redistribution-provenance review. Ordinary source identifiers containing NAND, firmware, serial, or font are not themselves payloads. Retained arrays are reviewed protocol constants, synthetic data, original project artwork, public-domain codec constants, or open-source model snippets.

Known credential signatures and private locators were screened across all reachable history objects and expanded archives. This bounded screen is not a guarantee that arbitrary secrets can be recognized. No newly rejected serializer repair was imported.

## Product maturation source increment

The original exclusion categories above still apply. The later product source
increment additionally keeps these two new files private:

| Source path | Reason |
| --- | --- |
| `src/browser/pn_browser_trampoline.S` | Two displaced original browser prologues |
| `tools/build_si34_browser.py` | Embedded original prologue guards and the corresponding native build closure |

The project browser engine, native adapters, synthetic component fixtures and
typed-function import verifier are included. Their presence does not supply
the excluded prologues or complete the native build. New private admission
catalog entries, power evidence, model media, source-dependent receipts,
recorded screens and original animation resources remain excluded. Original
animation input may be read privately by an extraction tool; no original
bitmap or generated original-resource header is added to this repository.

## R10 continuation selection

The R8-to-`202c5bf` private delta contains 92 paths. The current increment exports
91 text paths and separately updates publication metadata. The changed
`tools/build_si3_runtime.py` remains excluded for embedded original instruction
guards. All earlier exclusions continue to apply; no excluded path is restored
merely because a new tool imports it.

The new boot-font extractor contains no glyph payload. Its public form retains
the full original-image and font hash checks and omits a redundant literal
vector-word comparison. The existing public display preimage transformation
and richer Nest documentation are preserved. The Lua review's private recovery
link is omitted. The exact resulting file hashes and these transformations are
recorded in `SOURCE-MANIFEST.json`.

No source history, firmware, generated font/header, runtime package, disk,
snapshot, screenshot, user document, credential or private locator is included
in this increment. Its code and documentation are not an installation release
or a new qualification result.

## W22

The public increment omits the original-image instruction checks used to bind the guest layout and suppress InstallOS. The paired service handoff, device firmware, installer inputs, media, traces and test packages remain private. The standalone decoder and Lua fixture use generated inputs. The earlier counts and source manifest remain historical.
