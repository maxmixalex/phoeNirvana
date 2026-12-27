# phoeNirvana on CM and CX

**Updating from W43?** On the original OS, replace `launcher.tns` and `runtime/guest.pnrt.tns` in the existing folder. Keep `boot/`, `os/` and `runtime/host.pnrt.tns`. Disconnect USB, open the launcher and choose your existing record.

**Updating from W39 through W42?** Use the full package. Replace the launcher and both files under `runtime/`. Keep your existing `boot/` and `os/` folders.

W44 is a CX hardware test build. Both handhelds use the same package and require working Ndless on the original OS.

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

## Slow startup or unexpected restart

At step 14 the 6.4 background and clock should leave the caption and progress bar visible. The first language screen or Home should fully replace the splash. If the handheld restarts, read Last Boot before another attempt.

If a line starting with `S62` appears below step 12 on CX, note the whole line or photograph it. Changing numbers indicate activity. If the system starts normally, skip Last Boot.

After an unexpected restart, reopen `launcher.tns` in the original OS and press **[Scratchpad] → [4] → [Enter]** before the countdown ends. Photograph the **Last Boot** screen and press [On] to exit. Starting the guest again may replace the record.

If Last Boot has no record, report the message and any `S62` line you saw earlier. No need to retry. If the screen says `STARTUP STOPPED`, photograph the E code first.

## Recovery and removal

- Missing record? Check that `os/` and `runtime/` transferred correctly. Only compatible records appear. Move `phoe/boot/state.pnbr.tns` aside on the original OS to reset the delay and last selection.
- Stop on an unexpected reboot, lock icon, update or format prompt. Preserve the files. Avoid sending OS updates to the guest over WebTILP. Return with [5] → [9] when possible. Never reset during disk creation, transfers or saves. Use the rear Reset only if the handheld remains unresponsive and all writes have stopped. Unsaved work may be lost.
- After interrupted maintenance, back up the record folder, including any `partial.pnvd.tns` and `rollback.pnvd.tns`, then reopen the launcher. If the record stays missing, keep the current files aside and restore a complete backup from the computer. To uninstall, retrieve your documents, then delete the dedicated `phoe/` folder on the original OS.
