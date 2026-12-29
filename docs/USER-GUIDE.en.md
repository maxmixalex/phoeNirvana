# phoeNirvana W62 on CM and CX

This is a development build. Back up your records and keep the previous release.

**Only Create New Boot Record appears after updating** — Keep `boot/` intact. Check the launcher SHA under [Scratchpad] → About phoeNirvana. If the old launcher is still running, exit and replace just `launcher.tns` in the original folder. Keep both `host.pnrt.tns` and the matching `guest.pnrt.tns` in `runtime/`. Records reappear automatically when their OS packages are recognized.

Back up important documents on your computer. From W61, replace only `launcher.tns` and `runtime/guest.pnrt.tns`. From W54 through W60, replace `launcher.tns`, `runtime/host.pnrt.tns` and `runtime/guest.pnrt.tns`. Keep `boot/` and `os/`. Choose either the standard or debug set. A new guest using the same catalog format and host interface needs only a new PNOS and guest runtime.

Replace any 6.4 CAS PNOS from W39–W53 with `os/6.4.0.74-cas.pnos.tns`. Keep your 6.4 non-CAS PNOS and existing disks. To test CAS on a first-generation non-CAS CX, use the debug update. Look for **Debug SHA** under [Scratchpad] → **About phoeNirvana**.

Start with working Ndless on the original OS. Keep the installed system if it already works. CM and CM CAS use 3.1.0.392. The new CX and CX CAS adapters have been tested in emulation.

- Original firmware builds tested include 3.1.0.392, 3.6.0.550, 3.9.0.463 (.461 for CAS), 3.9.1.38, 4.0.3.29, 4.2.0.532, 4.4.0.532, 4.5.0.1180, 4.5.3.14, 4.5.4.48 and 4.5.5.79.
- Three additional adapters (4.0.0.235, 4.3.0.702 and 4.5.1.12) passed the original OS service tests. Upstream Ndless does not list a native installer for these builds.
- Build numbers come from the running OS and can differ from Ndless website labels. You do not need to change firmware to match a label.

The catalog offers 6.2.0.333, 6.3.0.119 and 6.4.0.74. The standard launcher matches your handheld edition. The development launcher also accepts CAS on non-CAS CX.

## First boot

1. Charge the handheld. Budget about 12 MiB for the program and one OS, plus the virtual disk and space for the original OS.
2. Keep only the desired OS packages in `phoe/os/`. Transfer `phoe/` to My Documents on the original OS. Disconnect USB and open `launcher.tns`.
3. In **Boot Manager**, press [Enter] on **Create New Boot Record...**. Type a name such as `main`, press [Enter], then choose an OS. For a sparse disk select **Sparse Disk...** and choose a limit. For fixed allocation choose a size directly (16, 32, 48, 64 or 80 MiB). Creation starts immediately.
4. The list returns with the new record selected. Press [Enter] to boot, then choose your language and font size. **Return to the original OS** from the guest Home screen with **[5] → [9]** and confirm. [5] → [8] restores defaults.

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

- **Clone...** copies the disk and Ndless, with an empty Nest folder. **Expand to** or **Raise limit to** under [4] only expands disks. Cloning needs space for the actual file and Ndless. Fixed disks allocate the full increase. Sparse disks only need the new filesystem metadata to raise their limit. W57 auto-grow disks keep their current size. Growth is manual.
- **Reinstall Operating System...** refreshes resources from the same version. **Upgrade Operating System...** selects another supported version, including an older one.
- **Delete...** asks you to confirm the name, then the folder. Confirming twice permanently removes the folder and its disk, documents, Ndless and Nest files. Press [Esc] or [N] at either prompt to cancel. Once **Deleting Boot Record** appears, wait for the list to return.

The optional desktop tool `phoeNirvana.html` takes a matching `.pnos.tns` from `phoe/os/` as input. Select the examples and Python libraries to include. To restore missing resources, add the original update for the same edition and version. Put the output into `phoe/os/`. The most complete copy of each version wins, so move the full copy aside to use a smaller one. Existing disks stay unchanged until you reinstall.

## Sparse disks

Select item 6 during creation. The progress bar counts the actual system and filesystem data written. A sparse file grows in 64 KiB blocks. Deleting a document frees guest space. Reclaim space manually to shrink the host file.

- **[Menu] → Properties → Disk size** shows the actual file size and limit.
- **[Menu] → [4]** opens **Virtual Disk...** or **Sparse Disk...**. Select **Convert to Sparse...** or **Convert to Fixed...** to keep the same OS, limit and files. **Reclaim Free Space...** releases whole unused blocks.
- **Reclaim Free Space** moves only live blocks beyond the new end of the file. Allow about 12 KiB for the journal. Deleting a small file may leave no whole 64 KiB block to release.
- **Convert to Sparse** works in place with a 144 KiB journal. A nearly full disk may also need up to 10 KiB for maps and alignment. Allow additional space for the host filesystem.
- **Convert to Fixed** still needs room for a second full-size disk until the conversion finishes.
- Wait for the menu to return. If power fails, leave all files in the record directory and reopen the same launcher. It uses the files beginning with `pack`, `packing` and `trimming` to resume.

Check **[5] → [4] Status** or **[5] → [A] About phoeNirvana**. Sparse Disk Available is the smaller of Storage Available and Host Disk Available. For example, a guest with 25.9 MB free on a host with 3 MB free will show 3 MB on that line. Fixed disks omit the line.

WebTILP sees how much the guest can currently accept. Sparse disks reserve 1 MiB of host space for metadata and final writes when growth is constrained. A file that exceeds the current budget is refused before it opens. Earlier files from a batch remain on disk. The TI low-storage notice uses the same budget. Other warnings may take priority.

**If documents disappear or storage errors appear**, stop writing and decline format prompts. Back up the entire record from the original OS. Free space elsewhere on the host and update all three files. Reopen the same record and retrieve important documents first. Stop if it still appears empty. Reclaiming space cannot repair damaged data. W58 and earlier cannot read sparse disks.

## Changing the guest OS

Back up the record on your PC. Copy the target PNOS into `os/`. If space is tight, move the previous PNOS to the PC first. Select the record and choose **[Menu] → Upgrade Operating System...**. A supported record whose package is missing is marked `!`. Use [Enter] to access the same upgrade option. Restore the previous PNOS to boot other records that need it.

Wait for the menu before booting. Allow about 8 MiB of host workspace when changing the OS on a sparse disk. The temporary log protects the system files being replaced. A fixed disk with unused space can stage most of the resources in place. After an interruption keep all files and reopen the launcher. Stop if recovery fails. Older systems may not open newer documents.

The supplied Ndless r2023 resource has been used on hardware with guest OS 6.4. OS 6.2 uses the same resource but app startup still needs a hardware test. On 6.3, Ndless shows **N/A** and stays inactive. Leave the resource in place for a later return to 6.2 or 6.4.

**If return stalls** and you see `RETURN STOPPED`, photograph the code and press the rear Reset once. If only the clock appears, try [Esc] once. If the screen stays stuck for several minutes and no save or transfer is in progress, press Reset once. Recent edits may be lost. Cancel any repair or format prompts and keep the disk.

To roll back, restore the launcher and both runtime files from one working release. Keep the disk.

**If the screen stays off**, check that no file or disk operation is in progress before using the rear Reset. Unsaved work may be lost.

**After an unexpected restart**, open the launcher on the original OS. Press **[Scratchpad] → [4] → [Enter]** during the countdown and photograph Last Boot Diags. Press [On] to exit. Another boot may overwrite the record. If the launcher shows an error instead, photograph that screen.

## Recovery and removal

- Missing record? Check that `os/` and `runtime/` transferred correctly. Only compatible records appear. Move `phoe/boot/state.pnbr.tns` aside on the original OS to reset the delay and last selection.
- Stop on an unexpected reboot, lock icon, update or format prompt. Preserve the files. Avoid sending OS updates to the guest over WebTILP. Return with [5] → [9] when possible. Never reset during disk creation, transfers or saves. Use the rear Reset only if the handheld remains unresponsive and all writes have stopped. Unsaved work may be lost.
- After interrupted maintenance, back up the record folder, including any `partial.pnvd.tns` and `rollback.pnvd.tns`, then reopen the launcher. If the record stays missing, keep the current files aside and restore a complete backup from the computer. To uninstall, retrieve your documents, then delete the dedicated `phoe/` folder on the original OS.
