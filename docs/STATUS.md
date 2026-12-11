# CM-C CAS qualification status

Updated 2026-12-11. **SI-5 hardware admission: NO-GO.** There is no approved physical-device candidate. Public CI success covers only the explicit synthetic suite and does not establish full-system operation or hardware safety.

## Candidate identities

The private source baseline is commit `963694cdf8ce077662509b5c829dcac2380bb2ba`, tree `974a2f59eadc1b980838deaa0bedd3e731920ce9`. This public snapshot has a separate clean Git history; see [the mapping](../UPSTREAM-BASELINE.md). Its current source identity is the checked-out public Git commit.

The first candidate to qualify uses power component r5, resource configuration v5, and the existing runtime built from `20d0598f348fd4af463116133222f5bf74bcf6f9`:

| Private artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| CM runtime image | 24,109,056 | `4c583fb9b6450f5ac4ba6c0d7d85237e2ba85c446c0e01993cbc56c89833bda9` |
| Shared PNCZ | 7,181,379 | `f9d72be79d9e970b267ccfb999f93e33de5d7f1009ddccf0d0359a3a77f5eaef` |
| 16 MiB container | 16,799,744 | `0001bf3f8f96736cc527f32157f92d5a03164704bb0d7176a6fcf8e4269164b0` |

These hashes identify private inputs, not public downloads or redistribution permission. Launcher, container identity, runtime and snapshot must be paired through the controlled recovery manifest; a matching filename alone is insufficient.

## Qualification matrix

| Scope | State and limit |
| --- | --- |
| Private source recovery | Complete bundle and tree verified; original private history preserved outside this repository. |
| Public source tests | The prior 20 selected synthetic modules passed 114 local tests. Four read-only endpoint-observer tests, three retained-handoff tests with UndefinedBehaviorSanitizer, and the prior Launcher argument test pass; the complete suite was not repeated for these additions. GitHub run 48718123868 completed successfully on public commit `33c6ae4ce54753502e8d43440521890c80a1c31e`. No private guest is booted by CI. |
| Public host model | Compiles; three inherited warnings remain, including USB bounds warnings. No runtime qualification follows from compilation. |
| Restored stock endpoint | Exact current stock 3.1 endpoint recovered and resumed through normal keys. Stock Home, Settings and Status respond. Fresh Status displays 26.7 MB available; this rounded UI value is not the exact capacity API result. |
| r5/v5 ordinary installation | 16 MiB ordinary USB PUT/full GET identities verified; normal installer completed, paired Launcher booted through animation, language/font selection and modern Home. Old backup retained. The normal Settings return subsequently reached stock 3.1 Chinese Home without external Reset or memory injection. Uninstall and repeated full startup remain open. |
| Other fixed capacities | 32/48/64 MiB construction and filesystem measurements have historical evidence; current ordinary installation/boot/return regressions remain unexecuted. |
| Deep sleep and wake | Current r5 ordinary Off enters sleep. Two separate 6-second sleeping holds, including one after USB use, have zero CPU instructions and zero NAND writes with unchanged RAM, SRAM, CPU state and PC. Short ON, a 3-second ON, and another 90 ms ON resume without immediately sleeping again. Post-wake Calculator, ordinary Save, browser close/reopen and exact NNSE GET/paired PUT-GET pass. The reopened document contains both 2+3=5 and 7*6=42. This is a bounded ordinary loop, not all application/power scenarios or final Nest-runtime qualification. The earlier wrong-host-protocol USB failure was not resumed. |
| Battery and VBUS | A separately identified ADC input model and source-only controls are implemented. Stock normal/low/critical observations exist; the r10b normal-input native Nest battery poll is observed, while dynamic low/critical transaction gates remain unqualified. Existing fixed-ADC endpoints do not prove physical battery accuracy or charging safety. |
| Memory and applications | At current r5 Home, copied-heap original ARM libc and actual public SDK allocation components each pass 256/512/768 KiB and 1 MiB full read/write/free with exact pool restoration (8 cases). Explicit SVC fixture; this is not installed Ndless. At r10b Home the same isolated component passes eight default allocations and 28 recovery outcomes described below. Full application and live task-contention qualification remain open. |
| Ndless | Full installation and real third-party application execution on the current candidate remain unqualified. Public SDK allocation results are not Ndless evidence. |
| Document safety | A historical Lua serializer out-of-memory case can lose saved state while reporting success. It remains an unresolved release blocker. No rejected repair has been imported. |
| Reset and persistence | Historical idle CPU-only Reset retained stock files. It does not cover in-flight saves, whole-device Reset, sudden power loss or the new candidate. The optional PN0306 v3 Save cut-admission tool passes 21 synthetic checks and a static final-r10b Boot/Nest ELF identity/ABI check. The executed passive replay control matches complete normalized state, NAND, frame and summary. One payload-boundary cut reached cold Boot1, but its original observer rejected a scheduler profile; a separate read-only addendum revalidates that cold-only state and still keeps passed=false. Descriptor-boundary cutting, strict reopen and semantic recovery remain pending. Protocol 1 with `lower_barrier=false` does not prove physical-media persistence. |
| Nest | Portable engine and bounded source-retaining native flat/tree publication source are present. Synthetic host fault tests and separate original ARM/controller component runs pass, including UTF-8 names, no-replace conflicts, two file readbacks, tree cancellation and storage lease guards. The new 1852 KiB candidate uses a 388-page resident capsule and fixed 32 KiB Nest module. Ordinary r10b startup now reaches CAS Home; Return and bidirectional browser handoff remain unqualified. Automatic queue initialization, capacity admission before creation, precise filesystem errors and a continue-without-transfer choice during low battery are implemented in source. Separate component checks cover the bounded guards; their ordinary Launcher and UI integration remain unqualified. Native lower_barrier is false; source deletion is unavailable. |
| Normal return and switching | The unchanged r5 runtime returned through the normal Settings menu and its confirmation to stock 3.1 Chinese Home. The final paired endpoint has the exact original 3.1 code identity. Final Nest-candidate cancellation, transfer handling and repeated switching remain to be tested. |
| Physical hardware | Not run or authorized in this phase. Actual power consumption, battery accuracy and hardware sudden-power-loss safety are not inferred from a model. |

## Current execution order

1. Use the preserved r5 ordinary install, document/USB, repeated wake and stock-return endpoints as exact recovery inputs.
2. Validate the paired Launcher admission, bounded Nest lifecycle, real capacity checks, queue setup and precise original-filesystem error handling in ordinary execution, keeping source deletion disabled where persistence proof is unavailable.
3. Build one paired Nest runtime/Launcher candidate and run ordinary startup, bidirectional browser handoff, return and focused regressions on it.
4. Bind remaining application, power, persistence and memory results to that same candidate before considering separate SI-5 admission.

The current platform is CM-C CAS only. Untested CX revisions and non-CAS platforms are not part of this qualification gate. Historical successes are not inherited automatically by new runtime or resource bytes.

The optional Nest endpoint observer is read-only. It verifies exact runtime and
ELF identities, fixed receipt layouts and split-bank mappings before reporting
last-call counters and project queue roots. Its synthetic checks grant no ordinary
startup, transfer, battery-freshness or hardware qualification.

The first ordinary r7 Launcher attempt refused trusted path capture and recorded
zero NAND mutation intents. That failed stage remains evidence and is not an
accepted startup. The Launcher-only fix recognizes exactly two leading slashes
only within the genuine Documents namespace, then invokes the unchanged strict
handoff producer. Seventeen original ARM argument component cases pass. The subsequent ordinary
launch passed payload decode, then hit the stale C capacity-identity extent
guard (-5911) and reset before guest entry. The C guard now matches the fixed
Nest banks admitted by the Python builder while preserving the original scalar
and non-Nest limits. That Launcher subsequently entered 6.4 without a reset, then stopped during
filesystem preparation with -6106. The temporary 544-byte Nest record was all
zero at that point. This was normal entry, not a successful Home startup. The
failed stage remains preserved as evidence.

| Launcher identity | Bytes | SHA-256 |
| --- | ---: | --- |
| Earlier r7, ordinary path-capture refusal | 65,924 | `07c852de1977aa5b4775d74ce4074d66170b15aee0620df0116972146bb3db53` |
| Argument fix, decode passed then capacity guard refused | 66,372 | `c893888fece6e86ff2a798726c94e0f7cdca215d7a400c2ad9eab9ed8e0ec064` |
| Fixed capacity extent, entered 6.4 then handoff lifetime failure | 66,436 | `e3aae0ee5e4dd8c1570da11a56e6c022e773e1cf0e4192f5089941eeacdde7e1` |

These identities describe private artifacts; the artifacts and original firmware
are not included in this source repository.

The capacity fix passes 37 ARM component cases using the actual paired SRAM
ELF, with complete image comparisons, exact permitted writes, and preserved
AAPCS and control state. Both synthetic host modes pass ASan address checking
and UBSan. Local LeakSanitizer was unavailable under ptrace, so leaks remain
untested; no sanitizer default was changed in the public tests or CI. These
checks do not qualify the new ordinary Launcher or guest runtime.


The r8 fix gives Boot a separate 576-byte retained handoff at
`0x116d3dc0..0x116d4000` inside its existing 8 KiB reservation. The matched
decoder installs the validated capture before guest entry, and the native
Nest caller validates that retained record instead of reading the temporary
boot context. The 528-byte resident authority, resident ELF, 388-page capsule,
module locations and total 1852 KiB reservation remain unchanged. CRC checks
detect corruption; authority still comes from the exact pre-entry producer,
module ownership and paired build identity.

| Retained-handoff r8 private artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Runtime image | 24,162,304 | `9ba61e0fa94f4a1d01685cce0cc1ea9ba285c5cadc0f9d3682205dc601b27a1a` |
| Shared PNCZ | 7,195,778 | `4a3132257ca3e99c916856b2176221adf566e27cd2c7c27c15dac6ff17e32306` |
| Paired 16 MiB Launcher | 66,820 | `a8e378d37bb6837fda946a95a0a9b93a6eae3aec27727e66f165b24ff60c0b54` |
| Final SRAM decoder ELF | 31,540 | `d6e6afaf94df07f2854e8b8be2e6d4fe54d96210ad3438de09b600922ba8c9e3` |

The exact r8 runtime audit, payload generation and capacity-family verification
pass. Sixteen ARM component cases using the final decoder and paired Nest/Boot
ELFs pass, including source-context destruction, Boot receipt clearing,
unchanged rejection targets, corruption and generation refusal, and preserved
call ABI. Thirteen malformed-layout controls are rejected. These checks start
no OS or model and attach no media backend. The paired r8 ordinary attempt kept its retained record valid, but stopped
with -6101 because the Documents root was still empty at the early Nest call.
The observer recorded zero visited/copied items and zero host source opens.
That failed r8 endpoint remains evidence, not a Home acceptance. Browser
handoff, Return, persistence and physical hardware remain unqualified for the new candidate.


The frozen r10b source keeps early storage recovery at `0x1002f524`, releases
that lease, and leaves the original Documents/resource/logger initialization
order intact. A separate hook at `0x1002f6f0`, before the original UI control
call, pauses the initialized logger, acquires a fresh namespace lease, runs
inbound Nest, releases the lease and resumes the logger. The original UI call
is then forwarded with its arguments and return value. Task, CPU mode,
interrupt, ready-state, authority, path, capacity and battery guards remain.
Uncertain pause, I/O, release or resume failures stop the storage flow.

The candidate passes 27 startup and 7 Return component cases, 10 malformed
build-metadata controls, and 48 directory/63 file ABI fixtures. These compiled
hook tests declare their OS and transfer substitutes. A separate read-only
check executes 618 actual original Documents-initializer instructions on a
copy of the failed endpoint and observes the expected root, with zero native
filesystem calls. It does not produce an accepted endpoint or run the OS.

Boot remains within its existing 8 KiB reservation: 3,872 bytes of RX, the
2,744-byte receipt, and the separate 576-byte retained slot. Only the portable
traversal is compiled as Thumb-1 with checked ARM interworking; native wrappers
remain ARM. Nest stays within 32 KiB, the resident capsule is unchanged, and
the total reservation remains 1852 KiB. The shared paused-transfer helper adds
a conservative 168-byte nested compiler-frame budget on Return; full native
stack-peak qualification is still open. The intermediate r9 experiment is not
the selected candidate. Ordinary r10b observations are recorded below.


The paired r10b candidate now passes the bounded ordinary startup sequence:
normal Launcher selection, continued boot, and two further 20-second ordinary
segments reach visible CAS Home with no machine or scheduler reset. The actual
Boot receipt is stage 8, completed and inactive. Calculator evaluates 24/6=4
and CAS factors x*x-1 as (x-1)*(x+1). Normal Save As creates `r10bcalc`; its
title has no modified marker. The strict native receipt records attempt 1,
stage 7 and publication complete, with result, logger pause/resume and namespace
lease/release status all zero. This is a completed ordinary Save, not a Save
interruption or post-restart persistence result. The fault-preparation record
is plan-only; neither passive control nor either Save cut has executed.

| Executed r10b private artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Runtime image | 24,162,304 | `7d503d432f67766f0df7456055222f7afe9e751c07e6e1bd9e77115924bb8676` |
| Shared PNCZ | 7,193,362 | `9dec1320d038083ab96bc444ab260a1b02c3f52ddf48837b712e256e3c6dfaff` |
| Paired 16 MiB Launcher | 66,948 | `729b6b249c664c8f56d9137f67d4ee508b7bc76b56dded698dc2aebc4089d9e9` |

At this accepted Home, the measured general pools have 5,397,176 free bytes;
the PSMEM subset has 3,119,656 free bytes and a largest extent of 1,603,824
bytes. Total free space is not one contiguous allocation. The optional
`--exercise-recovery` component runs on four isolated heap copies. For each
of native libc and public SDK, an actual 2 MiB request returns NULL, then a
256 KiB fallback succeeds on that same heap. A second copied heap per API
runs three successive 256/768/512/1024 KiB allocate/write/read/free cycles.
All 28 expected outcomes pass, with every original pool extent restored after
each operation. The explicit component stack and SDK SVC dispatcher remain
fixtures; this is not installed Ndless, live contention, application OOM
recovery or a statistical success-rate measurement.

The native battery receipt records the ordinary normal-input poll, including
ten completed conversions and a 3981 mV result. This snapshot observation does
not grant fresh transaction authorization or qualify dynamic low/critical
behavior. Current-candidate browser transfer, normal Return, sleep/wake,
broader applications, Save fault recovery and physical hardware remain open.


The current r10b ordinary saved-document Off path has a strict six-second
sleeping hold with zero CPU instructions and zero NAND commits. RAM, SRAM,
CPU, PC, control state, CPU events, DMC state and NAND match the preceding
sleep endpoint. This bounded hold does not qualify physical power consumption
or the later wake/application/Return loop.

The separate `revalidate_si34_save_cut_v3.py` observer preserves the original
Save wrapper and failed cut report. It verifies the distinct cold-frontend
scheduler profile against all five exact frozen-model ELF callbacks at one
load bias, only after a NAND-only cold Boot1 invocation with zero resets.
It recomputes the original passive control and transaction boundary, and
retains complete cold SNP/NAND/delta/Boot/RAM/SRAM checks. The actual addendum
records cold Boot1 completion while explicitly retaining `passed=false`,
strict reopen pending and semantic file comparison pending. Twelve
standard-library synthetic tests cover profile corruption and cold-entry
refusal. No model or runtime changes follow from this source addition.


The independent current-cut UI continuation now has 14 synthetic admission
checks and a plan-only check against the exact revalidated cold-cut evidence.
It preserves the original failed cut report, uses a separate ancestry schema,
and retains the existing capture, disk, RSS and wall limits. Normal keys, touch
and separate VBUS segments are supported; USB file queues are explicitly
unsupported. No recovery UI model run or strict reopen has been performed by
this tool, and semantic recovery remains pending.

The separate PN0506 Nest receipt observer has eight synthetic checks and a
stock-endpoint rejection check. It binds the frozen ADC reader and existing
runtime/ELF receipt decoder without converting ADC state into an ordinary v3
endpoint. These checks do not qualify modern startup, fresh low-battery refusal,
Nest transfers or hardware operation; the ongoing ADC guest work is reported
separately only when its actual evidence is reviewed. No runtime bytes changed
in this host-tool increment.
