# phoeNirvana: CM-C CAS user guide

This guide accompanies SI-3/4 R8 (source `e0f46b4`): CM-C CAS with 32 MiB RAM,
original OS 3.1.0.392 and target CX II CAS OS 6.4.0.74. **SI-5 is NO-GO for
physical launch and regular use.** A historical Lua serialization failure can
lose saved state, with no verified repair; R8 USB completion can still miss
short input. These steps describe the offline candidate materials and do not
authorize physical execution. R8 committed-media cold startup, complete-file
readback, normal document reopening and return to the original system have
passed; those results do not resolve the blockers above. Read the
[current qualification status](STATUS.md).
This candidate is not for other models.

## First installation

Choose one fixed-capacity package: 16, 32, 48 or 64 MiB. Use its Launcher,
runtime files, installer and virtual disk together. The 16 MiB evidence includes
R6 fresh installation and setup, plus R8 ordinary update, startup, the stated
application workflows, complete-file readback after cold startup, normal
document reopening and return. The R6 installation is not relabelled as a
repeated R8 fresh installation. The
32/48/64 MiB packages have build, pairing and component coverage only, with
no whole-system installation or startup result.

1. In the original system, put the package's `phoe-os.pnsc.tns` in the root of
   My Documents. Put the Launcher and `payload.pncz.tns` together in the
   `phoeNirvana` folder.
2. Open the matching installer once. It checks the complete files and places
   the virtual disk. It refuses to overwrite an existing user disk. Incomplete
   files or a capacity mismatch leave the original files intact and return to
   the original system.
3. After installation, open the Launcher. On later starts, open the Launcher
   directly; do not run the installer again.

Keep the package README, pairing manifest and checksums together. Do not mix
capacities or files from different candidates. The original system must
already be able to run the ordinary Launcher program. Installation does not
update the original OS or modify the bootloader. Keep the matching old package
so that you can restore it if needed.

## Daily use and file transfer

Documents in the newer system are stored inside the virtual disk. Use its
built-in Return to original system menu to switch back; neither system needs
to be reinstalled.

In the original system, the `nest` folder beside the Launcher is the send
queue. The next Launcher start moves its files to the newer system's My
Documents root. To send files back, put them in the newer system's
`phoeNirvana/nest` folder and return normally. They arrive in the original
system's My Documents root. Successful transfers do not show another
confirmation. Same-name conflicts preserve the source and do not overwrite.

The older guest `nest` folder remains supported. Do not overwrite existing
files just to change the folder convention. If a conflict or interruption
leaves files in their original location, keep them and follow the recovery
message.

After a USB transfer finishes, storage work may continue. Actual R8 runs failed
to complete both a short Off chord and a plain numeric-key action in this
window. The successful-transfer modal has been removed, but the input problem
is not repaired. Waiting for a stable interface is only a temporary workaround;
it does not turn the failed short presses into passing results.

Normal small Lua states have been saved successfully, but a historical larger
state suffered internal serialization failure and a document without that state
was still published. There is no verified current repair or repeated R8 failure
run. A writable file, normal reopen or successful USB check alone does not
establish protection for every Lua state.

## Updating

Return to the original system first. Replace the Launcher and
`payload.pncz.tns` with a matching pair for the same capacity and virtual-disk
identity. **Keep the existing virtual disk and do not rerun first installation.**
The next start keeps your documents.

If there is not enough space for both runtime versions, back up the old runtime
files, remove only the old `payload.pncz.tns` through the original file browser,
and transfer the new matching pair. Do not delete the virtual disk. After an
interrupted transfer or pairing error, complete the matching runtime files or
restore the old pair before trying again. Ordinary updates do not change
capacity; export your documents before starting with a separate disk of a
different capacity.

## Stopping use or uninstalling

Return normally to the original system. To stop using phoeNirvana temporarily,
simply leave the Launcher unopened; the virtual disk keeps your documents.

Before removing the project files, use the matching Archive program to move
the current virtual disk into a new `phoe-archive-…` folder in My Documents.
This preserves all documents in the disk and does not delete it. Check and back
up the data you need, then use the original file browser to remove the Launcher
folder and this installation's `phoe-install-…` folder.

You choose whether to retain the archive folder. Keep it and its matching
Restore program to resume when no other virtual disk occupies the destination.
Deleting that folder deletes the newer-system documents stored inside it.
If Archive or Restore stops partway through, retain all related files and retry
the same matching program; do not manually overwrite another disk.

Older candidates' internal installation records and backups are not moved or
deleted automatically. New first-installation records reside in My Documents
and can be removed with the corresponding installation.

After restoring and changing documents, the old completion record can make
the same Archive program safely refuse another archive. First confirm that
the old archive folder no longer contains `container.pnsc.tns`; only then
remove that completed folder through the original browser and retry. Keep any
folder that still contains a disk. Re-archiving after later document changes
has not completed this round's whole-system qualification.
