# Nest implementation and current native scope

Nest has two distinct implementations. Their guarantees must not be combined in a release claim.

| Component | Implemented behavior | Backend limit |
| --- | --- | --- |
| `pn_nest.c` + `pn_nest_path.c` | Portable, allocation-free, journaled per-file transfer and recovery, conditional object ownership, strong-barrier source removal | Requires actual persistent nonreused identities, transaction allocation, conditional operations and verified lower barriers supplied by a backend |
| `pn_nest_cm24.c` + `pn_nest_native_cm24.c` | Original CM24 mounted-file calls, bounded source-retaining import/export, SHA-256 readback, ordinary startup/Return hooks, visible pending/conflict/skipped results | No native persistent object generation, durable transaction journal, restart deduplication or automatic source/temporary deletion |
| `pn_nest_rel31.c` | Capability-scoped original CM3.1 read-only queue LIST/READ | Immutable pre-guest queue root; one bounded request, real resident lease, no arbitrary physical/file I/O |
| `pn_nest_stock31.c` | Original CM3.1 exclusive temporary creation, bounded writes/readback and no-replace publication | Separate current-session primitive; published copies remain pending durability and source deletion is always disabled |

The portable engine is not bound to the native adapter. Protocol 1 reports `lower_barrier=false`; ordinary native sync success cannot grant permission to remove a source. Repeated native runs leave existing destinations as conflicts. Interrupted staging files remain for review because a name, hash, timestamp or inode is not sufficient evidence of durable ownership after restart.

## Queue roots and lifecycle

The paired Launcher captures its real `argv[0]` parent plus `nest/`, and calls the original stock Documents getter. It converts both through the original stock canonicalizer and checks the actual mounted volume and native open table before producing a versioned record. This is not a root guessed from an `A:` label. The guest resolves its user Documents root with the original CM24 getter.

The canonicalizer's logical A: index and the original REL drive handle are separate values. Capture checks the live drive-head identity and requires its handle to match the resolved mount; an ordinary returned-stock handle of 1 is valid. Capacity queries use the actual leased handle, rather than substituting the A: index.

After payload and resource validation, the ordinary Launcher checks that its queue is inside the captured Documents root and creates only the missing final `nest` directory. The guest prepares only `phoeNirvana/nest` below its actual Documents getter while holding the existing namespace lease. Both use original REL attributes calls that preserve lower error distinctions; the original `first`/POSIX stat wrappers can collapse read errors and are not used to authorize initialization writes. Existing directories require read-only checks, and files or protected/type conflicts are retained. Guest creation is deferred on low or unknown power, then retried at ordinary Return or the existing safe Settings callback. No manual directory creation is required; a safe power result remains necessary for a new guest directory.

The trusted decoder validates and copies the 544-byte capture into an initially zero 528-byte resident-private authority **before guest entry**. Resident initialization can bind only from that private record; no guest operation sets roots. CRC detects corruption and is not an authority mechanism. Exact runtime/module/Launcher identities and the decoder's placement checks are required together.

Startup has two separate lease scopes. Early recovery finishes and releases its lease before the unchanged original Documents, resource and logger initialization. The late hook before the original UI control call then uses the same acknowledged logger pause, fresh namespace lease, transfer, release and logger resume as normal Return. Stage 5 means early recovery complete; stage 8 means the late Nest scope completed before the original UI control call. The observer labels the early Boot lease separately, since it does not represent the later stack-owned Nest lease. The paired r10b ordinary startup reaches visible CAS Home with a completed stage-8 receipt; ordinary bidirectional transfer and Return acceptance remain pending.

The guest caller uses a separate 576-byte retained record owned by Boot at `0x116d3dc0..0x116d4000`, within its existing 8 KiB reservation. The matched decoder installs it before guest entry; the temporary capture is not a valid long-lived guest source. Installation requires an initially zero, nonoverlapping target, the exact epoch and a valid native-mode capture. Rebinding and malformed records fail without modifying the target. The Nest and Boot builders require matching ELF declarations and the Launcher requires that exact zero-filled destination. This adds no resident pages. Component checks cover clearing both the temporary capture and Boot receipt; ordinary startup remains a separate qualification.

The existing context prefix remains exactly 0x4e0 bytes, including the display and power identity data. `PN_LAUNCH_NEST` appends the distinct record to make 0x700 bytes; builds without that flag retain the original 0x4e0-byte context. The build parser and C tests validate both variants and the SRAM/context/boot-record bounds.

Actual callers are present:

* Successful boot recovery invokes `pnnest_cm24_after_mount` while the existing native namespace lease is held. After the bounded directory preparation, it scans the stock Launcher sibling queue and imports admitted files into the guest Documents root. An existing empty queue causes no file writes or redundant sync.
* The existing Return menu calls the fixed Nest entry only after the original unsaved-document close pipeline succeeds. Nest pauses the original logger, acquires the original namespace lease, exports admitted files from guest Documents `/phoeNirvana/nest`, then releases the lease and resumes the logger before showing a modal result.
* The inner Return coordinator consumes the one-time transfer-ready receipt after acquiring its own ordinary teardown lease. It does not repeat transfer or run after either filesystem has been destroyed.
* The ordinary Settings menu can retry deferred directory preparation and display startup results after filesystem/UI readiness. This retry does not scan or transfer queue contents. No modal UI runs during startup recovery or while the storage lease is held.

Low or unverified battery during Return releases the namespace and resumes the logger before showing an explicit original OK/Cancel choice: OK keeps the queue and continues Return; Cancel stays in the current system. The same choice is available after an explicit capacity/memory admission refusal before the rejected operation opens a target or writes; ordinary I/O failures do not qualify. Only the original affirmative result permits continuation. A status acknowledgement is not this choice. The original unsaved-document pipeline still completes before any transfer or choice, and no current document may exist when the return-ready receipt is issued. Explicit transfer cancellation retains sources and returns to a safe normal UI stage. Every file/tree cancellation must prove the destination guard released successfully. Uncertain I/O, lost ownership or failed resource release use the existing terminal stop policy; they do not resume writable UI. Completion remains pending durability even when all source bytes were copied and read back successfully.

The resident source reader preflights real object attributes. Its derived offline resident copy has two exact, build-guarded callsite observers that call the same original lower enumeration functions and preserve their return values. Each first/next call has a fresh private scope; only one matching receipt with actual lower status 18 qualifies as EOF. Missing, stale, duplicate, nested or wrong-kind observations fail closed. Original raw inputs are not patched in place, and the derived patch identity belongs in the private build/component receipts.

## Bounded resources and names

The portable context is 1,592 bytes, with one 1,024-byte stream buffer and one 544-byte journal record buffer. Each file uses four immutable journal slots: copying, ready, published, source removed. Each record binds source and destination volume/root identities, unique transaction, actual source and temporary object/revision/owner, byte length, relative path and SHA-256. Recovery refuses torn/gapped records and changed objects; it never falls back to an older intent to justify a deletion.

Both engines use fixed buffers, synchronous foreground calls and no allocation, thread or background scan. Native queue passes are limited to 128 entries. Each resident request is at most 1,324 bytes with a 1,024-byte chunk. Guest native readback polls between chunks; every resource close rechecks the real lease. An unknown descriptor after lease loss is retained, not closed against a potentially different mount.

Before flat-file creation or a preflighted tree's first destination operation, both mounted filesystems receive genuine read-only capacity queries. The target reserves aggregate payload rounding, three clusters per file, four per directory, and at least 16 clusters or 32 KiB of transaction headroom. The source is queried with zero allocation demand, so a full source volume does not prevent export. The native reserve already removed from the reported free count is never added back. Guest geometry is bounded by the actual matching gateway `pnsi_sectors`/configuration value; resident geometry uses its independently bound outer volume. This is admission headroom, not a proof of write amplification or electrical persistence. The resident also enforces capacity inside BEGIN/TREE_BEGIN, so a caller cannot bypass the preflight.

Portable paths are bounded UTF-8 with at most eight components and 128 bytes per component. Traversal, malformed Unicode, native separators/wildcards, controls, ambiguous trailing spaces/dots, internal/transaction/backup/container/launcher names and protected prefixes are rejected. Native Unicode/case equivalence still belongs to the actual filesystem adapter. The portable nested-path contract requires exclusive ownership of new parent trees and forbids directory merge.

The native runner transfers admitted flat files and complete bounded directory trees. A tree is preflighted before destination creation; unsupported descendants refuse the whole tree. Both native destinations admit strict UTF-8 flat names and interior spaces. Original CM3.1 REL and CM24 POSIX/REL component probes independently verify Chinese, mixed Chinese/ASCII, spaces and accented names through create, publication, enumeration and readback, including case/type conflict preservation. This is component evidence; ordinary file-browser rendering still requires whole-system qualification. Nested transfer uses a uniquely and exclusively created staging directory, exact child counts and two matching inventory digests, followed by the original no-replace directory rename. No existing directory is merged. Any cancellation, unsupported descendant or incomplete traversal leaves the complete source and unpublished staging tree for review. A resident tree remains guarded against container mutation even between closed child file handles. Both destinations use exclusive temporary creation and native no-replace rename. Existing targets, including case-equivalent targets under the real native filesystem rules, remain untouched.

## Build integration

The optional module builder is `tools/build_si34_nest.py`. It requires the exact paired save-service manifest and a gateway ELF containing the real Nest protocol v3 marker, capacity-bound configuration symbols and exchange entry. A stub or v2 gateway cannot pass new capacity-enabled admission. Historical v2 manifests remain readable for inspection. The builder checks the final runtime's marker bytes and exchange code digest, and records source pins, actual ELF load permissions, used bytes, BSS and per-function compiler stack frames. Compiler frame sizes are not proof of maximum call-chain stack use; matched native stack-canary qualification is still required.

The module owns exactly 32 KiB at 0x116fe000..0x11706000 after the unchanged power module. The separate five-page resident bank is 0x11706000..0x1170b000; the complete candidate uses the explicit 1852 KiB reservation admitted jointly by the runtime builder and validator; there is no implied free-memory increase. Old module addresses must not be silently moved or overwritten to make additional resident pages fit.

Required matched options are:

* resident builder `--nest`, runtime gateway `--nest-gateway` and the explicit Nest runtime layout;
* Return module `--inner-detach-probe --nest`;
* Nest module `--save-module ... --gateway-elf ...`;
* boot-recovery and inner-Return builders `--nest-module ...`;
* paired Launcher `--nest`, the exact new runtime authority metadata and new decoder/context ABI.

`--native-battery` links the separately reviewed exact CM24 native battery command adapter. It is off by default and does not grant execution qualification. Without it the transfer poll reports unverified battery and refuses writes. With it, each admitted operation still requires the adapter's fresh original-driver sample; VBUS never overrides refusal. Battery source qualification and full normal-flow runtime qualification remain separate evidence.

## Verification

Run the source-only host suites with:

```sh
python3 -m unittest discover -s tests -p 'test_nest*.py' -v
```

The portable oracle keeps independent volatile and durable source/destination stores. It injects failures/resets before and after every callback, allows spontaneous whole and partial-prefix persistence, verifies that at least one identifiable complete durable copy survives, and checks that unrelated state is unchanged. Coverage includes empty and multi-chunk files, Unicode/nested paths, multiple files, conflicts, replacement identity, malformed journals, repeated recovery and weak barriers. A deliberately lying strong-barrier backend is a negative control and must fail the preservation oracle.

The injectable native tests exercise exclusive create/no-replace behavior, exact lengths/readback, short writes, failed closes, corrupted data, low battery, every lease-loss boundary, every readback power-poll boundary, directory setup/retry/type conflicts, explicit Return outcomes, precise enumeration errors, missing/invalid/overlapping handoffs, all 544 capture-byte corruption positions, and both context ABI variants. These are host tests and do not claim native OS execution.

`tools/verify_nest_stock31_component.py` separately executes the original stock ARM file routines with explicitly supplied private inputs. It tests actual open flags, source reads, readback and publication conflicts; it does not establish complete ordinary boot/Return behavior or electrical persistence. No proprietary payload is needed for the portable tests, and no proprietary payload belongs in the public source export.

The independent name/tree probes `tools/verify_nest_native_names.py` and `tools/verify_nest_cm24_names.py` require explicit private inputs and create fresh synthetic logical volumes. They execute original ARM file APIs for UTF-8/space roundtrips, case/type conflicts and directory publication. The CM24 probe reuses the pinned existing single-task logical fixture; its private derived fixture and reports may contain original-byte provenance and must not be included in a public source export.

The optional CM24 setup probe compiles the same project directory-preparation algorithm and runs actual original attributes/mkdir calls, including injected lower read errors. Its lease, power and sync-count callbacks are declared component fixtures, not full native lifecycle qualification. `tools/verify_nest_setup31.py` independently checks the ordinary stock-side preparation, including protected types and zero writes on repeated runs. The Launcher adds a separate capacity wrapper before a missing host queue can be created: it verifies the captured roots still resolve to the same native mount, table and actual REL handle, queries one-directory headroom, then rechecks that identity. The 59,008-sector physical volume ceiling bounds the native geometry independently of the inner container. Existing queues use only type/identity reads, without a capacity query; disappearance during these checks fails without creating anything. `tools/verify_nest_setup_capacity31.py` exercises the compiled wrapper and original REL attributes/capacity/mkdir, with explicit namespace fixtures and insufficient-space, query-error, replacement and repeat-run controls.

`tools/verify_nest_handoff_stock31.py` executes the actual original lookup APIs and project producer on a separate copy of a strictly verified returned-stock RAM endpoint. It checks real handle1 success, mismatched/replaced mount and drive identities, unchanged negative outputs and preserved ARM call ABI. It attaches no media backend and does not replace ordinary Launcher qualification.
