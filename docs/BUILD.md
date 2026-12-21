# Public source build and checks

Current CI and standalone ARM checks are in [development/quality.md](development/quality.md). The notes below describe optional components.

The optional Save cut-admission wrapper has 21 synthetic refusal and identity
tests. They need the separately provisioned `pyelftools` package in addition
to Python; they execute no model, original code or guest:

```sh
python3 -m unittest discover -s tests -p test_si34_reset_save_v3.py -v
```

These tests are outside the default standard-library public suite. Actual
`control` and `cut` execution additionally requires the exact authorized private
overlay and final ordinary Home/Save inputs described in
[the Save tool documentation](SI34-SAVE-RESET-V3.md) and
[private dependencies](PRIVATE-DEPENDENCIES.md). No actual Save fault run has
been qualified for this wrapper.

Use Python 3.10 or newer, a C11 compiler with AddressSanitizer and UndefinedBehaviorSanitizer support, a C++ compiler, GNU make, and zlib development headers. On Debian/Ubuntu the usual system packages are `python3`, `build-essential`, and `zlib1g-dev`. The documented host checks use the Python standard library and do not download dependencies.

From the repository root:

```sh
python3 build.py check
python3 build.py model
python3 build.py status
```

`check` runs the explicit `tests/public-suite.json` modules. These exercise protocol bounds, isolated storage, interrupted recovery, transaction integrity, ordinary-file replacement and archive behavior, and synthetic display-memory mappings. Some tests compile the actual C components with sanitizers. Tests create temporary synthetic files; they do not need a calculator, stock firmware, snapshots, or private documents.

The suite also includes Nest engine fault cuts, bounded lifecycle and tree
inventory, UTF-8 path and root handoff validation, native-adapter fixtures,
27 destination gateway scenarios, 74 capacity-policy boundaries, three
synthetic observer-branch derivation checks, and the exact 388-page split-bank layout
with overlap and malformed-layout negative controls. The battery check runs
the existing fourteen classification boundaries under UndefinedBehaviorSanitizer;
it never calls the firmware driver or accesses native MMIO. Portable engine
strong-barrier tests do not grant that capability to the native adapter.

Four additional capacity-span tests keep the three sector-count words within
their established range and admit the 24-byte identity only inside the fixed
resident banks. They reject module gaps, cross-page identity data, overlaps,
foreign scalar locations and incorrect image extents.

To run just this increment:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v \
  test_nest test_nest_stock31 test_nest_capacity test_nest_observer_patch \
  test_nest_layout test_capacity_spans test_cm24_battery_policy
```

The optional native builders and probes are outside this command. Their source
is retained where eligible, while excluded firmware and stock-byte guard
dependencies remain explicit in [private dependencies](PRIVATE-DEPENDENCIES.md).

`model` builds the retained Firebird interpreter in a temporary directory using `SUPPORT_LINUX=FALSE` and `TRANSLATION_ENABLED=FALSE`. This validates source compilation only. It does not run guest code or establish model accuracy. Existing compiler warnings in the inherited USB implementation need separate review; compilation success is not a warning-free or runtime-safety claim.

The remaining test files and tools retain research interfaces. Unrestricted `unittest discover` is not the public acceptance command: some tests require excluded historical receipts, selected firmware fragments, or private modules. Restoring an authorized private overlay is a separate workflow, described in `PRIVATE-DEPENDENCIES.md`. Never copy those dependencies into a public commit.

The read-only Nest endpoint observer has four standard-library tests for signed
receipt fields, bounded roots and split-page reads. Run them independently with:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v test_nest_endpoint_observer
```

Actual endpoint observation is optional private-input tooling. It requires Python
3.11 or newer, pyelftools, an authorized strict v3 endpoint, and the exact runtime,
ELF and source identities named in that endpoint's manifests. It reads fixed
project receipts without guest calls, file enumeration or RAM writes. Snapshot
state does not prove transfer history, fresh battery authorization or whole-system
acceptance. The public tests do not need those private inputs or pyelftools.

The Launcher-only argument test compiles the bounded normalization helper and
unchanged shared handoff producer with UndefinedBehaviorSanitizer. It covers the
original double-slash refusal, the accepted local Documents spelling, and rejected
network/device, lookalike-root, traversal, oversized and empty-component paths:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v test_nest_launcher_arguments
```

The optional `verify_nest_handoff_stock31.py --launcher-arguments` component adds
the same argument boundary cases to the existing original ARM identity checks.
It requires the pinned private inputs described above and does not qualify an
ordinary Launcher restart.

The capacity binder has separate original and `PN_LAUNCH_NEST` synthetic tests:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v test_capacity_bind_modes
```

Both modes compile with AddressSanitizer and UndefinedBehaviorSanitizer. The
recorded local run passed address and undefined-behavior checks with
`ASAN_OPTIONS=detect_leaks=0` because LeakSanitizer terminated under the local
ptrace environment. Leak checking was not performed. The test runner and CI
keep their default sanitizer environment; this local exception is not built
into either one.

The optional `tools/test_si34_capacity_sram_arm.py` requires pyelftools, Unicorn
and exact private build/family inputs. It loads the actual paired Launcher SRAM
ELF and checks four capacity identities, malformed layouts, complete image
writes, AAPCS, IRQ/FIQ and CP15 preservation. It does not compile a substitute
binder, resume the model or access NAND. Its 37 component cases are separate
from the public synthetic suite and do not qualify ordinary boot.


The retained-handoff increment adds three synthetic tests which compile the
actual handoff and retained-record C helpers with UndefinedBehaviorSanitizer:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v \
  test_nest_retained test_nest_endpoint_observer
```

They check survival after the temporary source is cleared, unchanged targets
on refusal, overlap/rebind guards, both CRCs and epoch rejection. These seven
tests need only the host compiler and Python standard library. The optional
`tools/verify_nest_retained_component.py` additionally requires pyelftools,
Unicorn, the exact private decoder checkpoint and paired Nest/Boot/Launcher
manifests. Its final-decoder mode executes the supplied actual ELF; it does
not start an OS or attach storage. The native builders still require the
excluded inputs listed in [private dependencies](PRIVATE-DEPENDENCIES.md).
No private checkpoint, captured record or generated native artifact is
distributed with this source.


The optional `tools/verify_nest_documents_order.py` checks the later startup
ordering in paired private Boot/Nest modules. Its 27 startup and 7 Return
cases execute the compiled project hooks with explicitly substituted OS and
transfer callbacks. They include pause/acquire/release/resume errors, task and
ready-state refusal, soft admission outcomes, repeat calls, and ARM/Thumb
interworking. An optional separately declared native-initializer check needs
the exact failed endpoint, raw input and namespace component ELF; it reads a
copy and produces no accepted endpoint. The directory and file ABI tools also
support the exact Nest imports while retaining their declared service fixtures.
These optional tools are outside the public synthetic suite and retain all
private dependency requirements. Component counts do not qualify normal boot,
storage persistence or maximum native stack use.


The optional `tools/check_si34_power_native_allocations_v3.py --exercise-recovery`
mode requires an exact authorized private endpoint/runtime and pinned public-SDK
ELF/build/syscall inputs, plus pyelftools and Unicorn. It adds a genuine failed
contiguous request and smaller retry, then repeated mixed allocations on the
same isolated heap. The original default eight independent-request cases remain.
It neither resumes an endpoint nor changes runtime, scheduler or allocator code;
its 28 component outcomes are outside the public synthetic suite.


The explicit public suite includes twelve standard-library checks for the
separate cold Save-cut revalidation observer:

```sh
python3 -m unittest discover -s tests -p test_revalidate_si34_save_cut_v3.py -v
```

Actual read-only revalidation retains the original Save wrapper hash and its
private execution dependencies. The public wrapper currently matches that
pin; a changed wrapper must be restored from the exact reviewed private source,
not accepted by altering the hash. The original cut failure remains immutable.

The current-cut UI continuation and separate PN0506 Nest observer add 14 and 8
standard-library synthetic tests respectively. Run them without private inputs:

```sh
PYTHONPATH=host:tools:tests python3 -m unittest -v test_si34_current_cut_ui test_nest_adc_observer
```

Actual recovery UI execution requires the exact private cold-cut addendum,
control and source/artifact closure; the default operation only generates a plan.
The optional ADC observer additionally requires the authorized frozen
`read_si34_cm_adc_endpoint.py` helper, SHA-256
`3b852afd3d639a0e8bfc20168bf9ec042fcee0ab50b244de124907461bab9623`,
which remains outside this public export, plus the exact private ADC model,
endpoint and runtime/ELF/source manifests. These private-input paths are not
public CI or standalone native-build reproducibility claims. No fixture, model
or firmware is supplied by the synthetic tests.
