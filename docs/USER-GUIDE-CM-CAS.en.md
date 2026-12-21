# phoeNirvana W24

For CM-C CAS with 32 MiB, original 3.1.0.392 and Ndless r914. Guest 6.4.0.74. This release has offline results only. Charge first and export important documents and saves.

## Start

Copy both launcher.tns and payload.pncz.tns from the private package to My Documents → phoeNirvana on the original OS. Keep existing disks, nest and ndless. Disconnect USB. Open launcher. If you expected an existing disk and see a new disk prompt, press Esc and locate your disk.

For a new installation, press Tab to select Next and Enter to cycle through 16, 32, 48, 64 and 80 MiB. Select the size, then Create. Wait for both passes without resetting. Select language and font size. Save and reopen a document copy. To return from guest Home, press 5 → 9 → Enter. Avoid OS update transfers.

## Manage

Hold M while the image loads and release when the disk size appears. Use Tab and Enter. Esc cancels.

- **Manage → Move here** moves /phoe-os.pnsc into the launcher directory as disk.pnsc.tns. An existing disk can stay at the root. If both exist, move the local copy aside first.
- **Grow** needs space for the entire new disk. The old disk becomes backup.pnsc.tns. Reopen the launcher and check your documents before removing the backup.
- **Manage → Archive** renames the disk to backup.pnsc.tns. Open the launcher with no active disk and choose Restore. To roll back a growth, first move the newer disk to your computer. Older multi-file W23 archives require their matching restore tool.
- To uninstall, export the disk and other files you need, then remove the launcher, payload and any unwanted disk files. Archiving alone frees no space.

If the disks cannot coexist, copy disk.pnsc.tns to your computer as old.tns. From an empty working directory containing the script and old.tns, run `python grow_disk.py old.tns 80` using Python 3.10 or newer. Keep both copies on your computer. Check the new disk fits before replacing the handheld copy. Large transfers still need device testing.

If interrupted, preserve the original and backup files. Only clear phoe-DiskSetup after locating your disk. Keep unsaved edits open and try Save As if a save fails. Avoid factory reset.
