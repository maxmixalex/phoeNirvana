# CM-C CAS qualification status

**SI-5 physical-device admission: NO-GO.** This is a source milestone during SI-3/4 closure, not an installable release or authorization to run on a calculator. The target is CM-C CAS, 32 MiB RAM, host 3.1.0.392 and guest CX II CAS 6.4.0.74. No other hardware revision is qualified.

## Exact scope and identity

This source milestone maps to private commit `a3ee8da6780e976c0361f35c9ead51d7c85f14f7`. It contains the r11f protocol-3 implementation plus the Settings notice correction. The public history has no private Git ancestry. Firmware-bound helpers, private media, experiments and build products remain excluded.

The executed candidate **SI34-r11f-protocol3-pending-error** predates that notice correction, at private source `b804f686154ff5c34f874f69464633f2c953db07`. Its candidate manifest SHA-256 is `60b3c0e1b541f85a1c8af90e17029be8af2e78f75aa7addd6adfb2506fa6915c`.

| Private r11f artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Runtime image | 24,162,304 | `fa07a7792409edb376b1097080e094c9236bcb16b410575960bef5525dfb5d1c` |
| Runtime manifest | 225,185 | `5745369da786159c180033ae9e9b06cec8d1a9ec47413d9bc48ad6abdd890d37` |
| Shared payload | 7,211,502 | `3f7df9d86b98565c50adfc2f678bb4292c1f82586cf9f780a473c654d27b51d1` |

These identities are not public downloads. Launcher, resource disk and runtime must be paired by their build manifest; filenames are insufficient. The notice correction requires a new paired candidate and an affected ordinary-UI regression. Results below remain attached to r11f unless explicitly labelled otherwise.

## Actual evidence and limits

| Area | Evidence and remaining limit |
| --- | --- |
| Ordinary startup and return | r11f was transferred by ordinary host USB PUT and independent GET, then selected in the original browser. It reached CAS Home without Reset. Its Nest return later reached original Chinese Home. |
| Memory | Quiescent r11f Home: 5,397,176 bytes total free and 1,603,824 bytes maximum contiguous, matching the r10b reference. Total reservation remains 1852 KiB. These are endpoint measurements, not active-application guarantees. |
| Normal documents | Ordinary Calculator/CAS evaluates 24/6, factors x*x-1, saves a two-row document, then overwrites it with a third row 7*8=56. Independent USB GETs were fully decoded with ZIP/CRC checks and all XML retained. |
| Save interruption | The passive r11f overwrite replay matches complete serialized state, NAND, frame and summary. An exact intent-synced cut completed committed-NAND-only cold Boot1 to original Home. Strict reopening, recovery re-interruption and final content qualification are separate open steps; boot success alone is insufficient. |
| Earlier interrupted serializer | On separate r11e2, an unfinished temporary document survived cold boot and ordinary Launcher recovery. The UI warned; ordinary Save As and reopening recovered all content. Two GETs matched complete decoded streams/XML. The original whole-TNS hash assertion failed due to envelope/timestamp differences and remains preserved. This reference is not a final-candidate pass. |
| Nest outbound | A real native browser Move placed a Chinese file and nested directory into the guest queue. Ordinary return moved two top-level objects; three host USB GETs each exactly matched their 957-byte originals. Source cleanup and return-import are checked separately from counters. |
| Original Cut/Copy | These remain disabled. An original ARM clipboard path requests a contiguous 4 MiB block, exceeding the observed largest extent; part of the full menu predicate remains guarded and unexecuted. The native same-volume Move was actually used through the browser. No menu was forcibly enabled. |
| Notices | Home notices appeared once and were acknowledged. Settings was found to re-arm an acknowledged notice. The successor removes only that re-arm: nine Settings and seven Home ARM/Thumb fixtures pass, while r11f reproduces the failure. Successor ordinary verification remains separate. |
| Native SDK | The bounded probe ran twice by ordinary opening and exit. Each independent 7690-byte report has 131 PASS, 9 OBSERVED, 3 SKIP and 0 FAIL rows; owned allocations/files return to zero. This covers that workload, not arbitrary binaries, C++ or physical Ndless compatibility. |
| Ndless | Inspected upstream r2023 source recognizes CX II CAS 6.4.0.74. CM-C CAS still requires this project's hardware adaptation. Host 3.1 Ndless is not substituted for the guest version. |
| ADC and power | An independently identified PN0506 model reached real r11f Home through cold host startup and the ordinary Launcher. Actual conversions and the native battery poll were read without snapshot-format conversion. Another modeled channel still produces fixed 5999 mV and bypasses the original critical-low branch; critical shutdown/source semantics remain unqualified. |
| Sleep and USB | Earlier r5/r10b real Off, short/long ON, repeated sleep and post-wake save/USB evidence remains reference. Final-candidate USB focus, Off/wake, active-save and low/critical combinations require their own evidence. Model zero-instruction sleep is not physical current measurement. |
| Lua, Python, other apps | Existing workloads are retained. Final-candidate save/reopen, independent Lua GET, serializer-failure and Python-pressure coverage cannot be replaced by SDK or isolated allocator results. |
| Capacities and uninstall | Fixed family: 16/32/48/64 MiB; current whole-system focus: 16 MiB. Reversible archive/restore source and paired build checks exist. Final-candidate ordinary uninstall/restore and other capacities' whole-system loops are not yet passed. |
| Hardware | No deployment or destructive physical power-loss test occurred. Host-file integrity, boot-chain preservation, recovery, source safety and actionable rollback must be established before separate user-approved SI-5 work. |

## Public checks

The unchanged suite ran 159 tests: 157 passed; two capacity modes stopped because LeakSanitizer cannot run under this host's ptrace. Those two then passed with address/undefined-behavior checks retained and leak detection explicitly disabled for that local retry. Six new source-copy admission cases also passed. Leak detection remains untested locally; original failure logs are retained. Public sanitizer defaults and CI were not weakened or expanded.

The metadata-stripped public Logo has exactly the author's pixels and reproduces the same generated 1750-byte run stream/header. Public display-hook metadata is read only from the caller-supplied exact-hash private firmware and matches the frozen private builder; altered input is rejected. These source checks execute no guest.

See [BUILD](BUILD.md), [PRIVATE-DEPENDENCIES](PRIVATE-DEPENDENCIES.md) and [EXCLUSIONS](EXCLUSIONS.md) for supported source-only commands and omitted dependencies. Historical successes and failures are never relabelled as final-candidate all-pass evidence.
