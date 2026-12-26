# phoeNirvana W29

For the CM-C CAS with 32 MiB of RAM, stock OS 3.1.0.392, Ndless r914 and guest OS 6.4.0.74. This build awaits hardware testing.

## Update from W28

Return to the original OS. Back up **disk.pnsc.tns** from the launcher directory to your computer. Replace **both launcher.tns and payload.pncz.tns** in the same directory using WebTILP. Keep your disk, ndless and nest directories. Unplug USB and open launcher.

If you see Create Disk unexpectedly, press [On] to exit and check the three files are together. For an old root disk, use W27 → [EE] → Manage disk → Move beside launcher before updating. W29 ignores root disks.

## First installation

Create phoeNirvana in My Documents on the original OS. Transfer just the two program files above. Disconnect USB and open launcher. Press [1] through [5] to highlight 16, 32, 48, 64 or 80 MiB. Press [Enter], then [Tab] to select Create and [Enter] to confirm. Let disk creation finish without resetting the handheld.

Creation returns to the Boot Menu. Press [Enter] on Start system to boot, or select Exit to stay in the original OS. The next ordinary launch starts the system directly.

Choose the language and font size. Save and reopen a test document. Use Home → [5] → [A] for system details and Home → [5] → [9] → [Enter] to return to the original OS. Optional guest Ndless r2023 uses ndless_resources.tns in the stock phoeNirvana/ndless directory. Keep the original Ndless installation. Do not send system updates to the guest.

## Boot menu

Hold [EE] while opening launcher. Release it when Boot Menu appears. [Tab] changes the selection and [Enter] confirms. [Esc] goes up one level and stays at the top menu. [On] or Exit closes the launcher.

Grow disk needs room for the entire new disk alongside the old one. Move backup.pnsc.tns to your computer after growth. To roll back, move the new disk to your computer first, then rename the backup to disk.pnsc.tns. Later edits stay on the newer disk. If space is tight, run `python grow_disk.py old.tns 80` on a computer with Python 3.10 or later. Use a copy named old.tns and substitute the desired larger size for 80. Keep the original before transferring the generated disk.pnsc.tns.

## Recovery and removal

If the battery monitor is starting, wait in the original OS. If the charger is busy, disconnect USB. Charge a low battery. If a full battery is still refused, record the exact message. After an unexpected reboot or disk error, keep all disk files and phoe-DiskSetup. Use the rear Reset only if frozen with no writes or transfers in progress. To uninstall, back up documents, disk files and pending nest files before removing the two programs and unwanted disks in the original OS.
