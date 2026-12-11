# Nest source-only export review

This list covers the Nest agent's new project files. It does not approve or package proprietary firmware, private model state, generated builds or another agent's source changes. Existing SPDX notices must remain intact. Review found no embedded original OS instruction arrays, firmware resources, fonts, applications or device dumps in these listed files. Numeric ABI addresses, structure offsets and input hashes identify required private inputs; they do not include those inputs.

## New project sources

* `src/nest/pn_nest.h`
* `src/nest/pn_nest.c`
* `src/nest/pn_nest_path.c`
* `src/nest/pn_nest_sha256.h`
* `src/nest/pn_nest_sha256.c`
* `src/nest/pn_nest_utf8.h`
* `src/nest/pn_nest_lifecycle.h`
* `src/nest/pn_nest_lifecycle.c`
* `src/nest/pn_nest_rel31.h`
* `src/nest/pn_nest_rel31.c`
* `src/nest/pn_nest_cm24.h`
* `src/nest/pn_nest_cm24.c`
* `src/nest/pn_nest_handoff.h`
* `src/nest/pn_nest_handoff.c`
* `src/nest/pn_nest_native_cm24.h`
* `src/nest/pn_nest_native_cm24.c`
* `src/nest/pn_nest_ui_cm24.c`
* `src/nest/pn_nest_native_cm24.ld`
* `src/nest/pn_nest_tree.h`
* `src/nest/pn_nest_tree.c`
* `src/nest/pn_nest_commit31.c` and `.h`
* `src/nest/pn_nest_journal31.c` and `.h`
* `src/nest/README.md`
* `src/launcher_v2/pn_nest_setup_capacity31.c`
* `src/launcher_v2/pn_nest_setup_capacity31.h`

The stock31 destination/protocol and resident wiring are reviewed together with the native protocol-3 source changes. The native battery source has a separate power review. This list does not publish their generated private inputs or outputs.

## New project tests and builders

* `tests/model/nest_faults.c`
* `tests/model/nest_native_components.c`
* `tests/model/nest_setup_cm24_probe.c`
* `tests/model/nest_tree.c`
* `tests/test_nest.py`
* `tools/build_si34_nest.py`
* `tools/verify_nest_native_names.py`
* `tools/verify_nest_cm24_names.py`
* `tools/verify_nest_handoff_stock31.py`
* `tools/verify_nest_setup_capacity31.py`
* `tools/verify_nest_settings_notice.py`
* `docs/nest-source-export.md`

The host tests use synthetic data. The setup probe contains project code and numeric native ABI references only. The two native-name tools require explicit, hash-pinned private firmware and existing project fixture inputs, create only new synthetic logical volumes and report component-level evidence. They neither contain nor download firmware. The CM24 tool derives a private initialization fixture from the supplied pinned project harness; it must retain the declaration that its RTOS/task/block boundaries are a single-task logical model. The handoff tool requires a strictly verified existing returned-stock endpoint, runs the project producer and actual original lookup APIs on a separate RAM copy, and declares all negative-control mutations; it contains no original code or data. The stock setup31 source and observer-patch builder are separately reviewed by the public-audit agent.

The Launcher-only capacity wrapper reuses that stock setup routine and the common bounded capacity helper. Its new component tool executes the actual original attributes, capacity and mkdir routines in a fresh synthetic REL volume. The mount resolver/current-drive are explicitly declared namespace fixtures; the actual handle1 producer proof remains separate. No firmware or generated fixture bytes are embedded in this tool.

## Narrow changes to existing project files

* `legacy/CM24/source/boot/include/pn_sram_layout.h`
* `legacy/CM24/source/boot/src/compressed_loader.c`
* `legacy/CM24/source/boot/src/compressed_sram.c`
* `legacy/CM24/source/boot/tools/build_compressed_launcher.py`
* `src/save_service/cm24_boot_recover.c`
* `src/lifecycle/cm24_inner_return.c`
* `src/lifecycle/cm24_return_menu.c`
* `tools/build_si34_boot_recovery.py`
* `tools/si34_cm24_inner_return.py`
* `tools/si34_cm24_outer_return.py`
* `tools/si34_cm24_return.py`
* `tools/si34_launcher_handoff/build_candidate_v2.py`

These changes provide conditional context sizing, trusted pre-guest root capture, ordinary lifecycle callers, exact module imports and explicit build admission. They do not implement a serializer change, security-signature bypass, new installer authorization or source deletion on weak barriers.

## Current native contract

The host queue is the actual Launcher's folder plus `nest`; the guest queue is `nest` directly under the original Documents getter. Import moves admitted host queue items to the guest Documents root. Return exports the guest queue to that same captured host queue, without overwriting a same-name destination or introducing a third receive directory.

Protocol 3 adds checked immutable journal phases and a separate native volume-commit path. A normal move requires complete target readback, durable publication evidence and uninterrupted current source ownership before cleanup. An old journal, filename or content hash cannot identify a replacement source after restart. Explicit recovery asks the user for a new authorization and rechecks the complete current target and source under a fresh lease; unpublished copies are recopied. Completed-journal cleanup is a distinct metadata-only path that requires genuine source absence and grants no source-delete permission.

The original REL public file flush retains its writer requirement. The separate volume metadata barrier checks its current retained descriptor, mounted volume, lease and actual lower completion. Neither a generic sync return nor this barrier alone grants unlink authority. The portable engine's backend contract and its synthetic failure oracle remain separate from the native protocol.

The native browser adds a bounded same-volume **Move to Nest** operation while retaining the original Cut/Copy guards. The source also fixes the reproduced r11f behavior where Settings re-armed an old acknowledged notice. The dedicated compiled callback fixtures distinguish consumed results, fresh results and explicit pending recovery; they use declared OS-service fixtures and are not ordinary UI evidence.

## Exclusions

Do not copy `qualification/`, `nest-native-probe/`, `nest-native-names/`, generated `source/` captures, `.elf`, `.bin`, `.raw`, SQLite volumes, snapshots, call journals, private derived fixtures, raw reports or archives into a source publication from this list. Some private reports include original-byte provenance from the existing fixture. Reproducibility is supplied through the source tools and required input hashes, not redistribution of their firmware inputs or generated runtime images.

Native component evidence supports UTF-8/space names, no-replace publication, original REL commits, pending recovery and bounded tree operations. Separately, actual r11f ordinary browser Move/Return reached the original 3.1 system and independently read back three 957-byte documents with full input hashes preserved, including Chinese, spaces and nested paths. The entire same-candidate round trip and whole-system interrupted Nest recovery must be recorded separately; electrical durability has not been measured on hardware. Protocol-1 source-retention limits must not be presented as the current protocol-3 implementation, and portable-oracle success must not be substituted for native or whole-system acceptance.
