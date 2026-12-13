# Late reuse of the temporary boot frame

Date: 2026-12-13 (Asia/Shanghai). This change continues R10 `99af3a` and adds no
new permanent reservation. **Component evidence is separate from ordinary
startup, sleep/wake, return, and product RAM measurements.**

## Implementation

The already existing native supplemental allocator can optionally register one
additional dynamic pool over `0x116d6800..0x116fc000` (153,600 bytes). It waits for
the exact paired boot-display owner to report both `PNDA_RELEASED` and
`temporary_cleared == 1`, with no live display frame. It does not run native pool
creation from the IRQ-masked display cleanup. The first subsequent eligible
PSMEM malloc in an ordinary unprotected native task claims registration once,
restores the caller's interrupt state, and invokes the original native CREATE.
Requests seeing registration in progress or failed continue using the existing
allocator. Registration is never retried within that boot.

The pool control and a 16-byte receipt fit inside the existing 16 KiB font
module. Its final compiled used extent is 13,988 bytes. The temporary frame is
outside every continuing resident module, and the reservation boundary stays
unchanged. The 764 KiB resident storage heap is untouched.

The original native allocator owns splitting, allocation, and coalescing. The
existing smallest-suitable supplemental policy includes the new pool; only
native NO_MEMORY permits trying another pool. Other native allocation errors
retain their meaning. Normal free is unchanged and follows the allocation's
original native owner. A full pool falls back to the remaining existing pools.

The display owner is one-shot: `pnna_take` rejects any non-COLD phase;
`clear_temporary` is reached only from its TEMPORARY transition; RELEASED tick
and error paths return without touching the old extent. Released ordinary
copies retain their original arguments. No later reuse of this extent as a
fixed boot framebuffer was added. Guest restart reloads a fresh module; actual
sleep/wake and return still require ordinary whole-system validation.

## Exact pairing

The feature is off unless the font build explicitly receives both
`--enable-pools` and `--boot-display <BUILD.json>`. It binds the display manifest,
its actual `pnna_state` symbol, the reviewed release-source/header identities,
and an immutable compiled ABI record. The runtime builder requires the same
display manifest; final image verification checks its exact module bytes.
Changing or omitting that paired display cannot silently enable reclamation.

Example:

```sh
python3 tools/build_si34_font_pages.py \
  --raw /path/to/CM24.raw \
  --compiler /path/to/arm-none-eabi-gcc \
  --output /path/to/font-pages-boot-pool \
  --enable-pools \
  --boot-display /path/to/exact/display/BUILD.json
```

Use that `MODULE.json` as the ordinary candidate's `--font-pages` input, paired
with that same display build through `--boot-display`. Existing builds without
the new option retain the original 74-pool behavior.

## Component evidence and remaining scope

`tools/verify_si34_boot_frame_pool.py` uses an admitted R10 endpoint only as the
source of a private RAM copy. It explicitly installs the candidate component in
that copy and exercises actual native CREATE, ALLOCATE, malloc and free bodies;
it does not resume or rewrite the source snapshot or media. Calls use the native
current task's actual stack bounds with its stack checker unmodified.

The component checks delayed registration, live/overlapping display rejection,
IRQ-masked rejection, reentry/failed-state fallback, normal malloc selecting the
new pool, actual full-pool fallback, written payload preservation, interleaved
free/coalescing, 64 repeated malloc/free cycles, and no second CREATE. Released
display tick/error/copy/take paths leave allocated donor contents intact.
Negative ownership states are explicit fixture inputs. No native CREATE error
return was forced; that error-return branch is not claimed as dynamically
exercised. A fresh component copy is not a whole-system reboot test.

Actual native pool creation exposes **153,560 bytes** of free payload, after
40 bytes of native pool metadata. This is a measured component capacity, not an
accepted product net gain or an increase in the largest existing free block.
The ordinary candidate must still show useful allocation, restored free lists,
and retained behavior through startup, applications, sleep/wake and return.

The R9 residual 291,372-byte general-pool difference remains unclassified. The
retained RAM review states that both Python backing arenas were freed but does
not identify the remaining objects or their lifetimes. This change neither
frees those objects nor labels them a cache or leak.

Lua's distinct state-serialization publication blocker remains open; see
[the bounded Lua review](R10-LUA-SAVE-REVIEW.md). This memory change does not
relax SI-5 admission.
