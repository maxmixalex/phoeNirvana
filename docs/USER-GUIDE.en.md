# phoeNirvana on CM and CX

Place the same two files, `launcher.tns` and `payload.pncz.tns`, together in a folder under Documents on either host. Keep the optional HTML tool on the computer. Each host needs its own working installation of Ndless.

| Original OS | Guest selected at launch |
| --- | --- |
| CM-C CAS 3.1.0.392 | CX II CAS 6.4.0.74 |
| First-generation CX non-CAS 4.5.0.1180 | CX II non-CAS 6.4.0.74 |

## First use

1. Save your work, back up important files and charge the battery. Allow about 45 MiB plus working space for a full installation with a 16 MiB disk. Transfer the pair, disconnect USB and open launcher.
2. Choose **Create disk**, type a short name such as `main`, choose the payload and select 16, 32, 48, 64 or 80 MiB as space permits. Select **Create** with [Tab] and press [Enter].
3. The menu reappears. Choose **Start system**. After setup, try Scratchpad, save and reopen a disposable document. Return via Home → [5] → [9] and confirm. [5] → [8] restores default settings.
4. The next launch uses the last disk started. Hold [EE] at launch for Boot Menu. [Tab] moves, [Enter] selects, [Esc] backs up and [On] exits.

## Updating and moving

Back up the entire folder on the original OS. Replace the two boot files together. Keep the disks and their companion directories. Use **Select disk**, **Select payload** and **Start system** to change the pairing. The host checks the disk edition. When copying an entire directory to the other host, select a compatible disk or create a new one under a different name. The launcher stores up to eight pairings in `boot.pnmi.tns`. Moving that file aside resets the selection.

**Grow disk** needs space for the new disk alongside the old one. Save `backup.pnsc.tns` on the computer after checking the replacement. To revert, first move the new disk aside and restore the original name of the backup. The offline tool can also grow a copy or remove the creation templates from a full payload, saving about 9.6 MiB. Restore the full payload to create more disks.

## Per-disk folders

For `main.pnsc.tns`, both host paths are relative to launcher. Change `main` with the disk name.

- Send to the guest through `pn-main/nest/` on the host. Launch main.
- Send back through `Documents/phoeNirvana/nest/` inside 6.4. You can also choose **Move to Nest** on a closed document. Return with [5] → [9]. Nest moves files. Try a copy first. The original OS may be unable to open documents saved with a newer OS.
- To enable guest Ndless, put the r2023 resource at `pn-main/ndless/ndless_resources.tns` on the host. Create the ndless subfolder if necessary. Remove that resource to disable guest startup. Keep the host installation in place.

## Recovery and removal

If memory is fragmented, save your work and restart the original OS. Stop on unexpected reboot, a lock icon, or update or format prompts. Preserve the files. Do not transfer system updates to the guest. Return normally when possible. Use the rear Reset only for an unresponsive unit after writes and transfers have stopped. Unsaved work may be lost. To remove a disk, back up its file and companion directory on the host. To uninstall, retrieve your documents and remove the dedicated folder.
