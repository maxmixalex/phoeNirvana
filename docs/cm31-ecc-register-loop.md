# CM-C CAS stock31 ECC loop

This optional offline transform changes one 160-byte instruction extent in the
resident **private RAM capsule**. It does not modify the supplied stock image,
physical firmware, NAND access range, retained page selection, permissions or
memory reservation. It is specific to the reviewed stock OS 3.1.0.392 image.

The original leaf reads 256 source bytes and the original 256-byte parity table,
then stores three ECC bytes. Its accumulator loop repeatedly spills to the
stack. The project-owned ARM loop keeps these XOR accumulators in registers.
The original table, 256-byte grouping, interleave helper, output epilogue,
caller, error handling and return convention remain byte-for-byte unchanged.
The temporary register saves fit within the original maximum 64-byte stack use.

## Boundaries and provenance

| Item | Address or scope |
| --- | --- |
| Original leaf entry | `0x1036f8ac` |
| Only replaced extent | `0x1036f8e8..0x1036f988` |
| Containing private RX page | `0x1036f000..0x10370000` |
| Unchanged interleave helper | `0x1036fa08..0x1036fba8` |
| Unchanged table | `0x108aacc0..0x108aadc0` |
| Original caller | `0x1038dab4` |

`tools/si34_cm31_ecc_loop.py` first invokes the unchanged
`publish_si3_resident_physical.checked_basis()` on the **original** capsule.
Every initial page must match its pinned stock profile, explicit original
patches and initial resident ELF. A separate exact derivation then changes the
one extent and labels its page `transformed-original-code-ecc-loop`. The source
capsule, original input, table/helper/caller hashes, own source and compiled
patch, compiler commands and reviewed component evidence are pinned.

The runtime builder and strict runtime verifier validate this derivation. After
gateway binding, they permit only the existing two 4-byte request/payload
pointer assignments in the resident configuration. Removing provenance cannot
make the changed loop eligible for the legacy path. The unchanged original
capsule verifier continues to reject transformed pages.

The new capsule also changes the OuterReturn prefix identity. Rebuild its
diagnostic gateway prefix and paired OuterReturn manifest. Reusing the old
OuterReturn binding is correctly rejected. Native module addresses, page banks,
initial resident ELF and capacity identity remain unchanged.

## Build

The component report and stock inputs are private qualification materials;
they are not distributed as project source. A restored qualification workspace
can create the derived capsule with:

```sh
python3 tools/si34_cm31_ecc_loop.py \
  --source-capsule /absolute/path/to/original/capsule.json \
  --component-evidence /absolute/path/to/ecc-study/RESULT.json \
  --compiler-prefix /absolute/path/to/arm-none-eabi- \
  --output /absolute/path/to/new-derived-capsule
```

The output directory must be new. The command neither executes the model nor
changes an existing candidate. Pass its `capsule.json` to the normal runtime
builder, including the rebuilt matching return dependency.

## Evidence and limits

The pinned ARM926 component report has SHA-256
`0e6decdfeb0e4a90fc562871ea51f259fe3443d85619fac9a170d1fc805d657b`.
Its 2,513 comparisons cover all 2,048 byte-position/single-bit basis vectors,
128 seeded random inputs, 261 alias displacements, 64 alignment cases, eight
edge cases and four caller-stack buffers. They compare all R0–R14 registers,
full CPSR, exact source/table byte-read order, three output byte stores,
independent parity results and canaries outside the output/private stack.
The original table's linearity was checked over all 256 entries.

Actual ARM instruction counts fall from 6,962–10,290 to 2,877 for the edge
profiles, and from 8,502–8,749 to 2,909 in the eight random profiles. These are
component instruction counts. They do not establish whole-system speed,
physical timing, electrical safety or final candidate qualification.

The initial study's first performance sample was rejected because a cached
Unicorn translation could omit a subsequently installed instruction hook.
The accepted report repeats all comparisons and uses fresh explicit ARM926
instances for each timed profile; each count must be positive.

Caller-visible memory and registers are identical. Padding inside the callee's
private stack frame may differ. Valid 256-byte input and 3-byte output buffers
may be unaligned or overlap each other; they must not overlap that private
frame, matching the original valid-call contract. Final acceptance still needs
ordinary Launcher, write/readback, USB and committed-media cold-reopen checks.
