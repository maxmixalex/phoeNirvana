# phoeNirvana W33 for CM-C CAS

Use the CM package on a CM-C CAS running 3.1.0.392 with Ndless. The guest is CX II CAS 6.4.0.74. Keep this package off first-generation CX devices.

## Install or update

Back up the whole folder on the original OS. Replace launcher.tns and payload.pncz.tns together. Keep your disk files and preferences. Disconnect USB and open launcher. If you have no saved start, use Select disk to choose a disk, then choose its payload and Start system. This also applies to a disk called disk.pnsc.tns.

For a new install, create a phoeNirvana folder under My Documents and transfer the same two files. Choose Create disk, type a name such as main (up to 24 letters, digits or hyphens), press [Enter] and select the full payload. Choose 16, 32, 48, 64 or 80 MiB. Press [Tab] to select Create and confirm with [Enter]. The menu returns. Select Start system. Try saving and reopening a document. To return to the original OS, press [5] → [9] → [Enter] at Home.

## Switching disks

Hold [EE] while opening launcher. Use [Tab] to move, [Enter] to confirm, [Esc] to go back and [On] to exit. Select disk and Select payload change the pending choice. Start system makes it the default. Creation alone preserves the previous default. The file boot.pnmi.tns caches eight associations. Moving it aside resets preferences.

W33 accepts W32 and W33 payloads for the same 6.4.0.74 CAS release. Update older payloads using the included file. All disks have their own folders beside launcher. For main.pnsc.tns use pn-main/nest/ and pn-main/ndless/. The guest folder stays phoeNirvana/nest. Place the guest r2023 ndless_resources.tns in that disk’s original-side ndless folder.

For disk.pnsc.tns the corresponding folder is pn-disk. Complete pending transfers before updating. Move your own files from the previous shared folders to the corresponding new folders. The launcher leaves old folders alone. Keep the original system’s own Ndless installed.

## Maintenance

Grow disk needs space for both copies. Move backup.pnsc.tns to your computer afterwards. To revert, move the new disk away and restore the backup under the previous name. Alternatively expand a copy using the offline disk tool. Keep a full payload on the computer for future disk creation if using a compact copy.

Avoid resets during writes and transfers. Never send OS updates to the guest. If the disk cannot be read, preserve the folder and phoe-DiskSetup on the original OS. Only use the rear Reset for an unresponsive device after writing has stopped. To uninstall, recover your documents and back up the folder before deleting it from the original OS.
