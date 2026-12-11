# Bounded native Nest file gateway

The optional CM3.1 resident Nest gateway supports source-retaining copies of
ordinary files. It does not implement the durable transfer engine's persistent
object identities, transaction ownership, conditional deletion, or crash recovery.
Protocol 1 has no qualified lower durability barrier. A completed copy reports
`PNNEST_PENDING_DURABILITY` and never authorizes deleting its source.

The resident build option is `tools/build_si3_resident.py --nest`, with the
existing CM format-3 inputs. It adds operation 7 for the read-only launcher queue
and operation 8 for the bounded destination service. Both records occupy 1,324
bytes inside the existing fixed 8,192-byte gateway payload. Request addresses,
extents, epoch, sequence and serialization are checked by the resident transport.
The guest cannot bind a root, supply a native descriptor, select an API address,
or perform a physical operation.

Roots are disabled by default. Trusted setup must populate the resident-private
`pnr_nest_authority` record before guest entry, using the original launcher's
captured directories and its verified mounted-volume mapping. The record is
528 bytes; the resident binds private copies once during initialization. A CRC
in a guest-visible boot record alone is not authority to access the host.
Invalid, absent or foreign-platform authority leaves the service unavailable.

`pn_nest_stock31` permits one current-session destination at a time. Standalone
files use validated UTF-8 leaves beneath the bound Documents directory. Interior
spaces are supported. Traversal, directory
separators, system names, reserved temporary names, and trailing dot/space aliases
are rejected. Each write or readback chunk is at most 1 KiB:

1. Check the target with the original REL attributes operation; only its
   verified absence result permits continuing. Check actual mounted-volume
   free space and conservative admission headroom before exclusive creation.
2. Stream bytes while maintaining SHA-256 in the resident context.
3. Flush and read back exact length and SHA-256 through the same descriptor.
4. Close once and request the original no-replace rename.
5. Open the published target read-only and repeat exact-length SHA-256 readback.

An existing destination is a conflict, including the tested case-equivalent
name. The service does not replace it or remove the temporary file. Cancellation
closes once and retains the temporary file. An uncertain close is never retried;
the instance faults and retains its storage guard. There is no automatic cleanup
or claim that a name identifies the same object after a restart.

Trees use a separate bounded sequence: TREE_BEGIN claims an exclusive temporary
directory after proving the top-level target absent with original attributes;
TREE_MKDIR creates child directories, and the same file-copy operations populate
only that owned staging tree. The declared child-directory plus file count is
limited to 127 (128 including the staging root). Its complete file-byte and
file-count inventory is checked against actual free space before any creation.
Each completed directory and fully verified file counts once.
TREE_PUBLISH requires the exact count, no unfinished file, no live cursor and no
previous failed child operation, then uses original no-replace directory rename.
No existing directory is merged. TREE_CANCEL retains the complete staging tree
without deleting any source. Relative paths remain bounded by the existing
UTF-8/depth/component validator and the 256-byte native absolute path buffer.

The resident rejects container WRITE, SYNC and SHUTDOWN while a destination
stream, verification or publication is active, including all gaps between files
in an active tree. This prevents the logical
container commit path from closing/unmounting the filesystem beneath the native
handle. READ is allowed because the pinned `pnr3_read` path does not perform those
transitions. Each native call checks the same live resident epoch, mounted state,
serialization and fault status before and after execution. Read-only queue
requests close their cursor or descriptor before returning. Expected BUSY results
do not poison the transport. Lower filesystem faults remain fatal.

The new resident state costs 5,128 bytes on ARM: 528 bytes of authority, 1,892
bytes for the queue reader, 2,672 bytes for the file/tree destination, and a
36-byte private directory-result observer. It adds no thread,
retained heap allocation, or shared transfer buffer. The exact build exports
`pnr_nest_layout` and records it in `BUILD.json`; compiler stack reports and full
capsule limits must be checked for the final candidate.

Feature marker version 3 requires read-only CAPACITY admission in the existing
request record. Standalone BEGIN and TREE_BEGIN independently repeat the check;
omitting a separate preflight request cannot bypass it. The original query
returns available clusters after its own reserve adjustment. The adapter never
adds that reserve back. The conservative budget covers payload rounding,
per-entry metadata and transaction headroom; it does not claim a bound on flash
write amplification. Only a valid insufficient-capacity result is a soft refusal
before creation. Unknown query errors, invalid geometry and lost leases fail
closed. The resident's private REL drive is bound by its actual initialization
and configuration; a stock UI drive alias is not used to infer that identity.

Original directory enumeration collapses multiple lower errors into one public
status. The reader therefore requires an exact scoped receipt from the original
lower first/next calls. A new private derived image changes only two guarded
branch words to project wrappers which preserve all arguments and return values.
The original input file is never edited. A genuine end requires both the public
end status and lower EOF; missing, duplicate, nested, stale or wrong-kind receipts
are errors. The build checks the complete original digest and each decoded
branch target before deriving these words. Instruction bytes are confined to
private build receipts; this source contains addresses and the derivation rule.

## Evidence and limits

`python3 -m unittest discover -s tests -p test_nest_stock31.py` runs source-only
synthetic callback tests for multi-chunk and empty copies, destination conflict,
exclusive-create conflict, short writes, corrupt readback, uncertain close,
lease loss, cancellation, unsafe paths, sequence replay, complete and incomplete
trees, directory conflicts, precise preflight errors, capacity refusal and
staging retention. `tests/test_nest_observer_patch.py` checks branch derivation
and refusal rules using synthetic instructions only.

`tools/verify_nest_native_names.py` separately checks original-API UTF-8 and
space-name enumeration, readback, and no-replace case/type conflicts. Supporting
directory operations in that ABI test is separate from testing the bounded
tree protocol and its lifecycle caller.

`tools/verify_nest_stock31_component.py` is a separate original-ARM component
check. It requires privately supplied, hash-pinned CM3.1 firmware, the existing
hash-pinned stock service ELF, an ARM compiler, Unicorn and pyelftools. It formats
only a newly created synthetic logical namespace. Its 2,301-byte fixture covers
the compiled source queue and destination services, preserves the source, checks
both readbacks, and rejects a case-equivalent existing target. It also checks
precise preflight failures, capacity refusal before creation, actual lower EOF,
observer ABI, and scoped-receipt negative controls. Reports record
original code/read/write pages for subsequent capsule closure work. Original
firmware, generated images, model media, traces and reports are not source-release
contents.

This component test does not boot the complete guest, exercise a physical NAND
controller, prove a whole-system return, or qualify power-loss durability. The
trusted launcher-to-resident root freeze and the final capsule's page closure
need their own integration evidence. No firmware instructions are embedded in
this source module; original entry addresses are profile-specific ABI references.

`tools/verify_nest_resident_physical.py` provides a separate controller-model
test of the compiled resident file/tree dispatch, with immutable NAND input and a fresh
COW delta. It checks a UTF-8 destination with an interior space, both readbacks,
case-equivalent conflict, source retention, container-read interleaving, and
WRITE/SYNC/SHUTDOWN refusal during the active copy and between closed tree files.
It also reads the nested file through its final path after whole-tree publication,
rejects an existing target directory, and retains an incomplete cancelled tree.
It records actual page
observations and complete NAND audit evidence for capsule construction. It does
not establish a whole-system launch/return, power-loss durability, or complete
unobserved error-path closure.
