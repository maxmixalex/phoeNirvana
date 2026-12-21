# Baseline mapping

This public repository begins from a clean source snapshot. It must not reference the private history as a Git parent or fetch dependency.

## W22 source selection

Public parent `26dd6bb7899288a9a4d58d0db9e9f2e599b281a6`. The selected source is based on private runtime `f960493418b5d112857d4ce152a6b4ef82a7253b`. Private package pairing `7c32bafd88fb2266bf97451b9172b67036851e2a` and previous private commits remain external. The Git diff from the public parent identifies the selection and public-only formatting, checks, diagnostics and documentation. SOURCE-MANIFEST.json records the earlier export through W9. It is not an inventory of W22.

See [scope](docs/development/W22.md) and [source checks](docs/development/quality.md). The independent public journal code and history are preserved.

## W9 performance source increment

This bounded selection applies 19 source paths from private W9 source `43dbfa803f39ef80286900fc90c4a3f30e6d4ce6` to public parent `0e01df96b5381d812e6e5e7c235b0d88d97b8343`. Only the public parent is Git ancestry. The transaction changes are ported around the independent public journal overlay, whose format, write policy, barriers and recovery behavior are preserved. Builder changes supply the reviewed software hash and retain their existing external-input requirements. OpenSSL 3.0.13 provenance, generator and Apache-2.0 notice accompany the integer-only ARM routine.

Native SHA/CRC component checks, existing decoder linking and the affected strict/corruption/journaled host tests passed. Whole-system, USB and Welcome results belong to the separately paired private candidate; they are not claimed for this public source subset. Private firmware, fonts, images, snapshots, user data and private history are excluded. `SOURCE-MANIFEST.json` records the increment; earlier milestones below retain their historical scope.

## Prior R10 source milestone

The reviewed increment maps to private source `202c5bfbc476889fe4cec447acd154da07a9c29e`, tree `88fcdff44a2da873bf8f5b94e2d003d11a70cad7`. It continues R10 `99af3a040730380b6e79848d55942f43a89dbff4` and R9 `6c9587a7d66fad31b6bca689ffa21a37cc65da28`. The public base for this increment is `55ed8a3b96281d5bb213c5764ac2f8615608a24e`. These identifiers record provenance; they are never private Git parents, imported objects or fetch dependencies.

The prior public selection maps to private R8 `e0f46b478db731651f6c4001b3cb38147f14aa5f`. That private R8 commit is an ancestor of the new source freeze. The public history was deliberately created separately, so the increment is a reviewed file delta on the public branch rather than a merge or cherry-pick of private history. The source-only archive-title correction already present in `55ed8a3` is preserved.

The private R8-to-current delta has 92 paths. This selection contains 91 reviewed text paths; `tools/build_si3_runtime.py` remains excluded under the existing embedded-stock-guard rule. All previously excluded firmware, fonts, images, private documents, snapshots, native wrapper fragments and input/evidence archives remain excluded. The existing license notices and mixed-license scope are unchanged. No Ndless runtime binary or new third-party source bundle is added.

The source adds fixed-path, verified optional Ndless resources and one-per-boot activation; byte-identical logical-write suppression with synchronization retained; boot-stage rendering from an explicitly supplied private font; pending-Nest choices and source-generation refusal after restart; conditional synchronization after real save-cleanup work; optional late reuse of the released boot frame; and 4 KiB sequential Launcher preflight reads using its existing buffer without skipping any file byte or final check. New synthetic tests and private-input verification tools retain their stated boundaries. Their presence does not imply completed ordinary boot, four-capacity, electrical or real-browser qualification.

There are four publication transformations:

- The existing public display builder continues deriving its original hook preimages only from the exact full-hash-pinned private image.
- The richer public Nest documentation is retained and updated with the conservative R10 recovery semantics.
- The boot-font reader keeps its exact complete Boot2 SHA-256 and font SHA-256 checks. The redundant literal vector-word comparison is omitted from this export, so the original words stay in the private input. No glyph bitmap or generated header is included.
- The Lua review omits its private recovery link while retaining the source/API findings and unresolved blocker.

Private sources and build inputs are unchanged by these export transformations. Historical source-pinning contracts must still use their exact private source captures. In particular, public tools that depend on excluded native builders or private closure hashes do not become complete native build or execution entry points.

**SI-3/4 remains incomplete and SI-5 remains NO-GO.** Lua state omission, CM power/charging compatibility, USB-busy input and complete interrupted-Nest semantics remain open. The source increment is not an installable public release. The earlier R8/R6 execution ledger stays at its original scope in [status](docs/STATUS.md). Public CI was not rerun by this bounded export review.

`SOURCE-MANIFEST.json` maps the exact selected file contents and export transformations. The initial-publication account below remains historical provenance.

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
