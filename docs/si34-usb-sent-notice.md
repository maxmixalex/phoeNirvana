# Successful USB send notification

The CM24 native event handler can present **Document Sent** after the host GET
has already completed. In the observed R4 endpoint the GUI task is suspended
inside this ordinary modal. This is distinct from the finite storage stalls
also observed during disconnect; omitting the modal does not prove those stalls
or short-key loss are fixed.

The live event has operation `1`, status `1`, and name `r14work.tns`. Its GUI
stack links the original `1002fc34` status handler through `1002fb78`, the
`1002fb74` tail veneer, and text builder `102f2ec8` to modal `10041648`.
The saved return addresses and original frame sizes agree. Negative status
uses a different path. Operation `4` selects File Deleted.

Optional runtime builder flag `--quiet-usb-sent` changes only the conditional
branch at `102f2f64`: `BEQ 102f2fb4` becomes `BEQ 102f2f70`. The latter is the
existing builder cleanup. Exactly one byte differs in the four-byte ARM
instruction. Original success updates, text creation, both builder deallocations,
event state, other operations, errors and cancellation remain.

The helper validates the complete original input and the exact status handler,
operation dispatcher, builder, modal and destructor code before changing a
derived image. It refuses changed prerequisites and reapplication. It adds no
guest code, RAM reservation, task, input injection or transfer-state override.

`verify_si34_usb_sent_notice.py` executes original ARM status/operation dispatch,
the changed branch, the complete original builder destructor, and the return
epilogues. UI, formatting, allocator and transfer-update services are explicit
fixtures. Cases cover successful sends, other operations, negative status,
progress/status values, filtering, notification mode and allocation failure.
This is component evidence. The normally launched R6 candidate subsequently
completed independent document GETs without the late successful-send modal.
Its first short Off input during the USB disconnect/storage window still failed
and left a modifier state; a later stable Home Off/wake succeeded. Those are
separate outcomes, and this branch change does not close the input-timing defect.
See [the candidate status](STATUS.md) for the ordinary-run evidence and the
scope of the later R8 storage/file-manager impact checks.
