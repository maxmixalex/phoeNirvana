# Current PN0306 v3 Save cut admission

Public export dependency note: the synthetic tests require `pyelftools` and run
without the private overlay. Actual model/launcher inspection imports reach the
excluded `build_si3_runtime.py`; actual execution also binds excluded stock-byte
guard helpers. Those commands require the authorized private source overlay.
Do not copy excluded firmware or helpers into public history to make execution
imports succeed. See [private dependencies](PRIVATE-DEPENDENCIES.md).

`tools/si34_reset_save_v3.py` is a new, separate host-side wrapper. It does
not edit the historical reset tools, ordinary v3 runner, model, runtime or
snapshots. Its production guest execution is unqualified until a real final
Home and Save are supplied. The synthetic tests execute no guest or model.

The reviewed resident ELF is exactly
`581ee2c730dbcb2d353eb4676d64ca063ab3c0111cf06be2a1c5501870f0b257`.
The tool verifies the captured source closure and resolves `pnst_write` from
the actual ELF. It decodes the two unique successful sync-return paths and
checks their actual BL targets, `encode_record` and `replay.part.0`.
In this ELF the function starts at `0x11e03590`, with success hooks at
`0x11e03814` and `0x11e0385c`. Historical hook addresses are not accepted.

Inspect the actual ELF without executing it:

```sh
python3 tools/si34_reset_save_v3.py inspect \
  --resident-build /absolute/reviewed-resident-r7/BUILD.json \
  --output /absolute/new-hooks.json
```

Before control execution, the operator supplies:

1. `--home`: an actual **idle modern Home** RESULT from the frozen ordinary
   v3 runner. Its segment must have no key/touch/VBUS/USB inputs. The screen
   is selected by the operator; this tool does not recognize Home images.
   It independently checks the final late startup boundary (Boot stage 8 and
   the derived `boot_startup_complete` predicate), the actual private page
   table, runtime container identity, resident/boot/Nest/save RX and Save hooks.
   Early recovery `completed=1` at stage 5 is insufficient for Home admission.
2. `--save`: a clean ordinary v3 RESULT descending from that Home within
   64 segments. The actual pre-Save parent is taken from its pinned inputs.
   The Save segment must be key-only, without samples, MMIO trace, touch,
   cable or USB actions, and must contain exactly one new completed native
   Save attempt with released queue/temporary ownership. This requirement
   describes a small normal Save, not a memory-pressure or serializer repair.
3. `--runtime`: the newly frozen final runtime manifest. The final handoff
   lifetime fix may change this manifest; the unchanged resident ELF pin
   above remains mandatory.
4. `--confirm-us`: the actual Enter key-down time, in microseconds, from that
   Save plan. This is not a fixed historical 19-second assumption.

The actual ordinary Save PLAN is followed through `RESULT.plan`; the caller
cannot supply a different key list. Its direct parent pair and every current
pin are verified. Use a new output directory for every invocation.

Home admission follows the exact Boot/Nest manifest references in the supplied
final runtime, and verifies their ELF and complete source pins. The current
r10b validation records its concrete identities; those build hashes are not
permanent constants in this reusable gate. Every rebuilt candidate needs a
fresh control. Receipt addresses come from exact typed, sized symbols within
each verified ELF's owned writable segment, rather than assumed addresses.
There is no ELF object named `boot_startup_complete`. The predicate reads the
actual Boot 104-byte receipt header, the 80-byte Nest report and the 4-byte
`active_lease` object, without following that pointer. Boot must have stage 8,
completed 1 and no active/result/lease/release/cursor failure; Nest must have
inactive inbound direction and a zero active lease. Normal, absent, pending,
cancelled, low-power, conflict and limit outcomes can continue to UI. Capacity
or memory refusal requires a nonzero `admission_refused` receipt. Unknown I/O,
ownership failures and stage 5/6 are rejected. This checks completed startup
control flow; it does not prove queue-copy success or clear a power refusal.

```sh
python3 tools/si34_reset_save_v3.py control \
  --home /absolute/final-idle-home/RESULT.json \
  --save /absolute/final-normal-save/RESULT.json \
  --runtime /absolute/final-runtime/runtime.json \
  --resident-build /absolute/reviewed-resident-r7/BUILD.json \
  --confirm-us ACTUAL_ENTER_DOWN_US \
  --layout-compiler /absolute/toolchain/bin/arm-none-eabi-gcc \
  --output /absolute/new-control-r1 --execute
```

Without `--execute`, this validates prerequisites and writes a plan-only
record with `passed=false`. Such a record cannot authorize a cut. Use a
different new directory for the later execution.

The control starts from an independent exact copy of the pre-Save media and
replays the original keys with the same frozen `fc837b93…` PN0306 model and
host USB-protocol selection. It adds only passive phase/PC observation.
Acceptance requires full serialized state, complete NAND, final frame and
normalized summary equality with the completed ordinary Save. Only verified
host media-path bytes and five actual ELF scheduler ASLR pointers are
normalized in the state. The summary excludes only `host_elapsed_ns` and
`pc_watches`; no guest/device state is omitted. Both transaction watches and
the single original native Save entry must be present and untruncated.

After an executed control passes, run only these two separate cases:

```sh
python3 tools/si34_reset_save_v3.py cut \
  --control /absolute/new-control-r1/RESULT.json \
  --boundary payload_synced_before_descriptor \
  --output /absolute/new-payload-cut-r1 --execute

python3 tools/si34_reset_save_v3.py cut \
  --control /absolute/new-control-r1/RESULT.json \
  --boundary descriptor_synced_before_replay \
  --output /absolute/new-descriptor-cut-r1 --execute
```

Each cut rechecks the actual control artifacts and recomputes its complete
equality; a JSON success bit is insufficient. It uses the captured PC and
occurrence from the current control, then verifies every register, instruction
step, TTBR, the actual active instruction bytes and the next-transaction
context/record invariants. The complete cut NAND command sequence must match
the corresponding prefix of the equal passive control.

The existing `power-cycle-model` hook exports completed atomic NAND commands
and exits with code 86. A new model process then starts Boot1 with only that
media and no snapshot, replacement payload, key events or CPU state. The
wrapper checks clean stock entry, complete NAND audit/delta, and exact
snapshot/media content. It retains the interrupted SNP as evidence only.
This is distinct from CPU-only reset, in-process whole-model reset or SIGKILL.

Every model segment requires at least 2200 MiB free before capture, retains
the 1050 MiB running disk guard, and uses 768 MiB RSS / bounded wall time.
The two cases are serial. No guard is relaxed for this wrapper.

The cut RESULT deliberately keeps `passed=false`,
`strict_reopen_pending=true`, `semantic_file_comparison_pending=true`, and
`source_deletion_allowed=false`. A clean cold stock boot is not the ordinary
relaunch/strict-container-reopen/file-readback proof. Its experimental schema
is not converted into a v3 ordinary endpoint. A separately reviewed restart
continuation is still needed for that last stage. No electrical partial-page
programming or physical power-loss claim is made.

Source-only negative checks:

```sh
python3 -m unittest discover -s tests -p test_si34_reset_save_v3.py -v
```
