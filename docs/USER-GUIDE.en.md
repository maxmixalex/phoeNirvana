# phoeNirvana on CM and CX

**Updating from W43–W45?** On the original OS, replace `launcher.tns` and `runtime/guest.pnrt.tns` in the existing folder. Keep `boot/`, `os/` and `runtime/host.pnrt.tns`. Disconnect USB, open the launcher and choose your existing record.

**Updating from W39 through W42?** Use the full package. Replace the launcher and both files under `runtime/`. Keep your existing `boot/` and `os/` folders.

W46 USB and resume changes have passed simulator tests and still need confirmation on a physical CX. Both handhelds use the same package and require working Ndless on the original OS.

| Handheld and original OS | Available guest |
| --- | --- |
| CM-C CAS 3.1.0.392 | 6.4.0.74 CAS |
| First-generation CX non-CAS 4.5.0.1180 | 6.4.0.74 Non-CAS |

## First boot

1. Save your work, back up important documents and charge the battery. Allow about 20 MiB for the files plus disk space and working room. For a 16 MiB disk, start with at least 40 MiB free.
2. Unzip the package. Transfer the **whole `phoe/` folder** into Documents on the original OS. Keep `launcher.tns`, `os/` and `runtime/` together. If your transfer tool sends individual files, create the same folders first. Disconnect USB and open `phoe/launcher.tns`.
3. In **Boot Manager**, press [Enter] on **Create New Boot Record...**. Type a name such as `main`, press [Enter], then choose an OS and a size (16, 32, 48, 64 or 80 MiB). Confirming the size starts disk creation.
4. The list returns with the new record selected. Press [Enter] to boot, then choose your language and font size. **Return to the original OS** from the 6.4 Home screen with **[5] → [9]** and confirm. [5] → [8] restores defaults.

Press the upper or lower edge of the touchpad to move. Use [Tab] for next, [Shift]+[Tab] for previous, [Enter] to select, [Esc] to go back and [On] to exit the launcher. The last record launched boots after five seconds by default. A key press stops the countdown. Change or disable it under [Scratchpad] → **Auto Boot Delay...**.

Press [Scratchpad] and open **Operating Systems** to see the compatible systems. Use [Up] and [Down] to scroll, [1] to [9] to jump to a row and [Esc] to return. Rows have no submenus. **About phoeNirvana** shows the model, original OS, RAM and build SHA. Select a record and press [Menu] → **Properties** for the disk, folder and Ndless file status. Last boot identifies the most recent attempt, including one that failed.

## Files and optional guest Ndless

Replace `main` with your record name. **Nest moves files.** Keep copies of important documents. Older systems may be unable to open files saved on newer versions.

| Direction | What to do |
| --- | --- |
| Original OS → 6.4 | Place files in `phoe/boot/main/nest/` on the original OS, then boot main. |
| 6.4 → original OS | Use `phoeNirvana/nest/` in guest Documents or choose **Move to Nest** on a closed document. Return with [5] → [9]. |
| Enable guest Ndless | After creating the disk, copy `optional/ndless/ndless_resources.tns` from the package to `phoe/boot/main/ndless/` on the original OS. Boot main. Remove that resource to disable guest startup. Keep the original OS installation of Ndless. |

## Managing records

Select a record and press **[Menu]**. Each record owns a folder. Its disk is `phoe/boot/main/disk.pnvd.tns`. To back up, return to the original OS and copy all of `phoe/`. Keep W38 separate. This version cannot import old disks.

- **Clone...** copies the disk and Ndless, with an empty Nest folder. **Resize Virtual Disk...** only expands disks. Both require room for the entire new disk.
- **Reinstall Operating System...** refreshes resources from the same version and needs temporary room for another disk of the same size. **Upgrade Operating System...** selects another supported version, including an older one. The package provides one version per host.
- **Delete...** asks you to confirm the name, then the folder. Confirming twice permanently removes the folder and its disk, documents, Ndless and Nest files. Press [Esc] or [N] at either prompt to cancel. Once **Deleting Boot Record** appears, wait for the list to return.

The optional desktop tool `phoeNirvana.html` takes a matching `.pnos.tns` from `phoe/os/` as input. Select the examples and Python libraries to include. To restore missing resources, add the original update for the same edition and version. Put the output into `phoe/os/`. The most complete copy of each version wins, so move the full copy aside to use a smaller one. Existing disks stay unchanged until you reinstall.

## Trying W46 on CX

1. Disconnect USB and start your existing record. Guest Ndless can stay in place. Steps 15 and 16 should lead straight into the system. At Home, press [5] → [A] for the full-screen About view. Open [5] → [4] → About to check that the handheld type reads TI-Nspire™ CX.
2. Connect USB at Home. Check the charge icon and whether the computer detects the handheld. List files in WebTILP. Wait for transfers to finish before unplugging.
3. Save your work and unplug USB. Press [Ctrl] + [On], release both keys, wait five seconds and press [On] alone. Check that the previous screen returns and accepts input. Use [5] → [9] to return to the original OS.

**If the screen stays off**, check that no file or disk operation is in progress before using the rear Reset. Unsaved work may be lost.

**After an unexpected restart**, open the launcher on the original OS. Press **[Scratchpad] → [4] → [Enter]** during the countdown and photograph Last Boot. Press [On] to exit. Another boot may overwrite the record. If the launcher shows an error instead, photograph that screen.

## Recovery and removal

- Missing record? Check that `os/` and `runtime/` transferred correctly. Only compatible records appear. Move `phoe/boot/state.pnbr.tns` aside on the original OS to reset the delay and last selection.
- Stop on an unexpected reboot, lock icon, update or format prompt. Preserve the files. Avoid sending OS updates to the guest over WebTILP. Return with [5] → [9] when possible. Never reset during disk creation, transfers or saves. Use the rear Reset only if the handheld remains unresponsive and all writes have stopped. Unsaved work may be lost.
- After interrupted maintenance, back up the record folder, including any `partial.pnvd.tns` and `rollback.pnvd.tns`, then reopen the launcher. If the record stays missing, keep the current files aside and restore a complete backup from the computer. To uninstall, retrieve your documents, then delete the dedicated `phoe/` folder on the original OS.
