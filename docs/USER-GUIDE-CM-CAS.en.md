# phoeNirvana W27

For CM-C CAS with 32 MiB of RAM, stock 3.1.0.392, host Ndless r914 and guest 6.4.0.74. W27 has offline results only.

## From W25 or W26

Replace only **launcher.tns**. Keep the existing payload and disk.

For a normal start, open launcher. To open the boot menu, hold **[EE]** during image loading. Release when Boot Menu appears. Choose Start system to continue, Manage disk for maintenance, or Exit to stock OS to leave. [Esc] also exits.

## From W24 or earlier

1. Charge the handheld. Back up important documents and disk.pnsc.tns to your computer. Keep the original disk, backups, ndless and nest folders.
2. From the stock OS, transfer **both launcher.tns and payload.pncz.tns** into the existing launcher folder with WebTILP. Disconnect USB.
3. Open launcher without holding [EE]. If Create Disk or Disk Recovery appears unexpectedly, press [Esc] and check the folder. Keep your existing disk, even if the first start reset at stage 14.
4. Language selection means the guest has passed stage 14. From guest Home use **[5] → [9] → [Enter]** to return to stock. If the device resets again, stay in stock and note the last screen and the S, D, A and B lines of Last Boot.

## Fresh installation

Create phoeNirvana under My Documents in stock and copy the two files above. Disconnect USB and open launcher. Keys **[1]–[5]** highlight 16, 32, 48, 64 or 80 MiB. Press **[Enter]**, then **[Tab]** to move from Cancel to Create, then **[Enter]**. Leave the handheld on until writing and checking finish. Select language and font size. Save and reopen a sample document, then return to stock with **[5] → [9] → [Enter]**.

For guest Ndless, place r2023 ndless_resources.tns in phoeNirvana/ndless. Keep the stock Ndless installation. Do not send OS updates to the guest.

## Disk manager

Select **Manage disk** in the boot menu. Use [Tab] to move, [Enter] to select and [Esc] to cancel. Reopen launcher after maintenance.

- **Move beside launcher** moves /phoe-os.pnsc from the stock root to disk.pnsc.tns beside the launcher. Copy this file for backup. Move to root reverses the move.
- **Grow disk** keeps the old disk as backup.pnsc.tns. You need room for the entire new disk. Check your documents afterward.
- **Archive disk** renames the disk to backup.pnsc.tns. Move any existing backup to your computer before archiving or growing.
- **Restore backup** appears when only the backup remains. To roll back growth, move the newer disk to your computer first. Newer edits stay on that disk. W23 archive directories require the matching Restore tool.

If space is tight, copy the disk to your computer as old.tns. With Python 3.10 or later run `python grow_disk.py old.tns 80` to create disk.pnsc.tns separately. Choose a larger supported size. Keep the original on your computer. Large transfers still need device testing.

Before uninstalling, move any root disk beside the launcher and back it up. Remove only the two program files and disks you no longer need. If saving fails, keep the editor open and try Save As. After an interrupted operation preserve both disk files. If the screen stays dark outside a write, try [On] before using rear [Reset]. [Reset] loses unsaved work.
