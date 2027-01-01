# phoeNirvana W68 on CM and CX

Back up important records before updating. Use [5] → [9] to return to the original OS. Keep `boot/` and `os/` in place. Copy `launcher.tns` and `runtime/` from one W68 package into the existing launcher directory. Use the CX-debug package to test a CAS guest on a non-CAS CX. Use the standard package otherwise.

Keep both `runtime/host.pnrt.tns` and `runtime/guest.pnrt.tns`. You can remove the old `runtime/guests/` directory and `runtime/links.pnrt.tns`. Existing W54–W67 PNOS packages and disks still work.

Keep the original folder. Do not create a second `phoe/` inside it. W63 disks work in place. For W67 within the same edition, replacing the launcher alone is sufficient.

- **NO RUNTIME** keeps readable disk names visible. Press [Enter] for details and replace the launcher and both runtime files from one package.
- **OS MISSING** identifies the PNOS to put back in `os/`.
- **CAS disks need CX-debug here** means the standard build on this non-CAS CX cannot open the CAS record. Use the CX-debug set.

To save space, replace a PNOS with the compact package for the same release and edition. You can also open the old file in the new offline editor and save a compact copy. Back it up first. No disk reinstall is needed. Update the launcher before creating or upgrading disks from compact packages.

Replace any 6.4 CAS PNOS from W39–W53 with `os/6.4.0.74-cas.pnos.tns`. Keep your 6.4 non-CAS PNOS and existing disks. To test CAS on a first-generation non-CAS CX, use the debug update. Look for **Debug SHA** under [Scratchpad] → **About phoeNirvana**.

Start with working Ndless on the original OS. Keep the installed system if it already works. CM and CM CAS use 3.1.0.392. The new CX and CX CAS adapters have been tested in emulation.

- Original firmware builds tested include 3.1.0.392, 3.6.0.550, 3.9.0.463 (.461 for CAS), 3.9.1.38, 4.0.3.29, 4.2.0.532, 4.4.0.532, 4.5.0.1180, 4.5.3.14, 4.5.4.48 and 4.5.5.79.
- Build numbers come from the running OS and can differ from Ndless website labels. You do not need to change firmware to match a label.

Keep your current 6.2, 6.3 or 6.4 installation. The 5.x and 6.0 guests are experimental and tested offline only. To try one, copy just the desired file from `phoe/os/` in the full archive and create a separate record. The whole catalog will not fit on the handheld. On a non-CAS CM or CX, choose an ordinary or Exact guest. A CAS host runs CAS guests. The debug build also accepts CAS on a non-CAS CX.

For CX II-T Exact, the full archive includes compact copies of the W67 systems under `optional/w67-exact/`. Copy just one file such as `6.4.0.74-exact.pnos.tns` into `phoe/os/` and create a record for **6.4.0.74 Exact**. The available Exact releases are 6.2.0.333, 6.3.0.119 and 6.4.0.74. Guest Ndless r2023 covers 6.2 and 6.4. It shows **N/A** on 6.3. There is no need to transfer Flash or manufacturing data.

## Exit or switch operating systems

From the guest Home screen press **[5] → [9]**. **Boot Menu** is selected by default. Save your documents and let Nest finish. **Host OS** restarts the original system directly. **Cancel** or [Esc] keeps the guest running.

The switch menu shows other available records found at cold boot. Press the upper or lower edge of the touchpad to move and the center or [Enter] to boot. [Tab], [Shift]+[Tab] and [1]–[9] also move the highlight. Once you reach this menu the previous guest has closed. Both [Esc] and [On] now restart the host. To create or maintain records or change settings, launch from the host. Switching leaves the cold-boot default unchanged.

Try two test records on a CX first. Disconnect USB, save a document, switch to the other record and back, and reopen the document. If you see **Switch stopped**, restart the host and launch the target from there.

## First boot

1. Charge the handheld. Budget the combined size of the launcher, the selected runtime files and one OS, plus the virtual disk and space for the original OS.
2. Keep only the desired OS packages in `phoe/os/`. Transfer `phoe/` to My Documents on the original OS. Disconnect USB and open `launcher.tns`.
3. In **Boot Manager**, press [Enter] on **Create New Boot Record...**. Type a name such as `main`, press [Enter], then choose an OS. For a sparse disk select **Sparse Disk...** and choose a limit. For fixed allocation choose a size directly (16, 32, 48, 64 or 80 MiB). Creation starts immediately.
4. The list returns with the new record selected. Press [Enter] to boot, then choose your language and font size. **Return to the original OS** from the guest Home screen with **[5] → [9]** and choose **Host OS**. [5] → [8] restores defaults.

Press the upper or lower edge of the touchpad to move. Use [Tab] for next, [Shift]+[Tab] for previous, [Enter] to select, [Esc] to go back and [On] to exit the launcher. The last record launched boots after five seconds by default. A key press stops the countdown. Change or disable it under [Scratchpad] → **Auto Boot Delay...**.

Press [Scratchpad] and open **Operating Systems** to see the compatible systems. Use [Up] and [Down] to scroll, [1] to [9] to jump to a row and [Esc] to return. Rows have no submenus. **About phoeNirvana** shows the model, original OS, RAM and build SHA. Select a record and press [Menu] → **Properties** for the disk, folder and Ndless file status. Last boot identifies the most recent attempt, including one that failed.

## Files and optional guest Ndless

Replace `main` with your record name. **Nest moves files.** Keep copies of important documents. Older systems may be unable to open files saved on newer versions.

| Direction | What to do |
| --- | --- |
| Original OS → 6.4 | Place files in `phoe/boot/main/nest/` on the original OS, then boot main. |
| 6.4 → original OS | Use `phoeNirvana/nest/` in guest Documents or choose **Move to Nest** on a closed document. Return with [5] → [9] → Host OS. |
| Enable guest Ndless | After creating the disk, copy `optional/ndless/ndless_resources.tns` from the package to `phoe/boot/main/ndless/` on the original OS. Boot main. Remove that resource to disable guest startup. Keep the original OS installation of Ndless. |

## Managing records

Select a record and press **[Menu]**. Each record owns a folder. Its disk is `phoe/boot/main/disk.pnvd.tns`. To back up, return to the original OS and copy all of `phoe/`. Keep W38 separate. This version cannot import old disks.

- **Clone...** copies the disk and Ndless, with an empty Nest folder. **Expand to** or **Raise limit to** under [4] only expands disks. Cloning needs space for the actual file and Ndless. Fixed disks allocate the full increase. Sparse disks only need the new filesystem metadata to raise their limit. W57 auto-grow disks keep their current size. Growth is manual.
- **Reinstall Operating System...** refreshes resources from the same version. **Upgrade Operating System...** selects another supported version, including an older one.
- **Delete...** asks you to confirm the name, then the folder. Confirming twice permanently removes the folder and its disk, documents, Ndless and Nest files. Press [Esc] or [N] at either prompt to cancel. Once **Deleting Boot Record** appears, wait for the list to return.

W68 ships all available stock samples and Python libraries by default. The optional desktop tool `phoeNirvana.html` takes a matching `.pnos.tns` from `phoe/os/` as input. Select the examples and Python libraries to include. To restore missing resources, add the original update for the same edition and version. Put the output into `phoe/os/`. The most complete copy of each version wins, so move the full copy aside to use a smaller one. Existing disks stay unchanged until you reinstall.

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

Back up the record on your PC. Copy the target PNOS into `os/`. If space is tight, move the previous PNOS to the PC first. Select the record and choose **[Menu] → Upgrade Operating System...**. A supported record whose package is missing is marked **OS MISSING**. Use [Enter] to access the same upgrade option. Restore the previous PNOS to boot other records that need it.

Wait for the menu before booting. Allow about 8 MiB of host workspace when changing the OS on a sparse disk. The temporary log protects the system files being replaced. A fixed disk with unused space can stage most of the resources in place. After an interruption keep all files and reopen the launcher. Stop if recovery fails. Older systems may not open newer documents.

Guest Ndless r2023 targets 5.2.0.771, 5.3.0.564, 6.2.0.333 and 6.4.0.74. Guest applications have run on hardware on 6.2 and 6.4. Other versions show **N/A** and leave Ndless inactive. Leave the resource in place for a later return to 6.2 or 6.4.

**If return stalls** and you see `RETURN STOPPED`, photograph the code and press the rear Reset once. If only the clock appears, try [Esc] once. If the screen stays stuck for several minutes and no save or transfer is in progress, press Reset once. Recent edits may be lost. Cancel any repair or format prompts and keep the disk.

To roll back, restore the launcher and the complete `runtime/` folder from one working release. Keep the disk.

**If the screen stays off**, check that no file or disk operation is in progress before using the rear Reset. Unsaved work may be lost.

**After an unexpected restart**, open the launcher on the original OS. Press **[Scratchpad] → [4] → [Enter]** during the countdown and photograph Last Boot Diags. Press [On] to exit. Another boot may overwrite the record. If the launcher shows an error instead, photograph that screen.

## Recovery and removal

- Missing record? Check that `os/` and `runtime/` transferred correctly. Only compatible records appear. Move `phoe/boot/state.pnbr.tns` aside on the original OS to reset the delay and last selection.
- Stop on an unexpected reboot, lock icon, update or format prompt. Preserve the files. Avoid sending OS updates to the guest over WebTILP. Return with [5] → [9] → Host OS when possible. Never reset during disk creation, transfers or saves. Use the rear Reset only if the handheld remains unresponsive and all writes have stopped. Unsaved work may be lost.
- After interrupted maintenance, back up the record folder, including any `partial.pnvd.tns` and `rollback.pnvd.tns`, then reopen the launcher. If the record stays missing, keep the current files aside and restore a complete backup from the computer. To uninstall, retrieve your documents, then delete the dedicated `phoe/` folder on the original OS.
