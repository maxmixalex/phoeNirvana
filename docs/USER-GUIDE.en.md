# phoeNirvana on CM and CX

**Updating from W39–W52?** Back up important documents or the whole record to your computer. On the original OS, replace these three files together from the update package.

- `launcher.tns`
- `runtime/host.pnrt.tns`
- `runtime/guest.pnrt.tns`

Keep `boot/` and `os/`. Disconnect USB, open the launcher and choose your existing record.

Both handhelds use the same package and require working Ndless on the original OS.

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

## After updating to W53

Boot your existing record. To compare startup times, keep your usual Ndless setup and time the interval from the start of stage 14 to the start of stage 15. Open a document, save a copy and reopen it. Return to the original system with [5] → [9]. The HTML file in the update runs on your computer.

This package contains 6.4.0.74 only. A stock OS update cannot boot as a PNOS file. Switching versions requires space for another disk of the same size. Back up documents before downgrading. Older systems may be unable to read documents saved on newer versions.

**If return stalls** and you see `RETURN STOPPED`, photograph the code and press the rear Reset once. If only the clock appears, try [Esc] once. If the screen stays stuck for several minutes and no save or transfer is in progress, press Reset once. Recent edits may be lost. Cancel any repair or format prompts and keep the disk.

To roll back, restore the launcher and both runtime files from one working release. Keep the disk.

**If the screen stays off**, check that no file or disk operation is in progress before using the rear Reset. Unsaved work may be lost.

**After an unexpected restart**, open the launcher on the original OS. Press **[Scratchpad] → [4] → [Enter]** during the countdown and photograph Last Boot. Press [On] to exit. Another boot may overwrite the record. If the launcher shows an error instead, photograph that screen.

## Recovery and removal

- Missing record? Check that `os/` and `runtime/` transferred correctly. Only compatible records appear. Move `phoe/boot/state.pnbr.tns` aside on the original OS to reset the delay and last selection.
- Stop on an unexpected reboot, lock icon, update or format prompt. Preserve the files. Avoid sending OS updates to the guest over WebTILP. Return with [5] → [9] when possible. Never reset during disk creation, transfers or saves. Use the rear Reset only if the handheld remains unresponsive and all writes have stopped. Unsaved work may be lost.
- After interrupted maintenance, back up the record folder, including any `partial.pnvd.tns` and `rollback.pnvd.tns`, then reopen the launcher. If the record stays missing, keep the current files aside and restore a complete backup from the computer. To uninstall, retrieve your documents, then delete the dedicated `phoe/` folder on the original OS.
