# Read-only revalidation of a cold Save cut endpoint

`tools/revalidate_si34_save_cut_v3.py` produces a separate addendum for the
reviewed Save wrapper's `unverified host scheduler pointers` rejection after a
completed cold Boot1 segment. It does not change the wrapper, model, runtime,
control, cut request, original failure receipt, or captured snapshot/media.
There is no model execution option.

The frozen PN0306 model has two distinct scheduler initialization paths:

| Slot | Resumed process | Cold frontend process |
| --- | --- | --- |
| 0 | `throttle_interval_event` | `io_timer_event` |
| 1 | `keypad_scan_event` | Same |
| 2 | `lcd_event` | Same |
| 3 | `timer_cx_event` | Same |
| 4 | `watchdog_event` | Same |

The exact 152-byte scheduler record contains five 24-byte items, each with its
64-bit callback pointer at offset 16. The original resumed-control comparison
continues to require its original profile. The addendum admits the cold
frontend profile only after verifying the exact cold Boot1 invocation, absence
of inherited snapshot and raw payload, and zero machine/scheduler resets.

The model ELF, original wrapper and recovered source evidence are pinned.
Every callback must be an exact function symbol wholly within an executable
ELF segment and match one positive, page-aligned ASLR load bias. The four
common callbacks establish that bias independently of slot 0. The profiles
cannot substitute for one another and are never normalized into one proof.

```sh
python3 tools/revalidate_si34_save_cut_v3.py \
  --cut /absolute/completed-payload-cut \
  --source-recovery /absolute/reviewed-functional-v2/SOURCE-RESTORED.json \
  --output /absolute/new-addendum.json
```

The addendum recomputes the original full passive control before and after
validation, including current runtime/Home/Save provenance. It reuses the
original segment, transaction-state and NAND-prefix checks. The independent
cold parser retains the full serialized NAND/base comparison, complete
cumulative delta comparison, Boot1 hash, RAM/SRAM hashes, CPU registers,
device suffix checks and Boot1/Boot2/stock entry observations. No unknown
pointer or missing state is skipped.

An accepted addendum records `model_cut_and_clean_cold_Boot1_completed=true`
but deliberately keeps `passed=false`, `strict_reopen_pending=true`,
`semantic_file_comparison_pending=true`, and
`whole_system_durability_qualified=false`. Ordinary relaunch, strict reopen and
semantic file readback remain separate work. It grants no physical power-loss
equivalence or source deletion permission.

`tests/test_revalidate_si34_save_cut_v3.py` is a standard-library synthetic
suite. It checks cold/resume cross-rejection, corruption of every pointer,
mixed and unaligned biases, zero bias, NULL callbacks, missing symbols,
wrong scheduler geometry, forbidden inherited inputs and reset metadata.
These tests do not supply proprietary firmware or claim actual execution.
The actual read-only command additionally needs the authorized private
dependencies of the original Save wrapper and the exact historical source
closure; public tests alone cannot produce a qualified addendum.
