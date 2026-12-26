# First-generation CX storage check

This Ndless application tests the stock filesystem. Tested target is the first-generation CX with OS 4.5.0.1180. Hardware type and supported Ndless calls are queried at runtime. No OS addresses, boot code, mount operations or physical NAND commands are used.

- The optional `cxcheck.pnsc.tns` beside `cxcheck.tns` is opened read-only. The file names use the same stem, so `learn.tns` checks `learn.pnsc.tns`. Use a fresh non-CAS disk. The program samples the PNST header, REL master, last byte, three root entries, inode and indirect mappings, ZIP signatures and initial log marker. It does not load the OS or validate every byte.
- The program creates a new `pn-cx-test` directory beside the program. If creation fails, including when the name is occupied, it stops before opening any file there. The 8 KiB pattern goes into `probe.tns` inside that directory. The program calls fflush and fclose, reopens the file, compares all 8192 bytes, then removes the scratch file and directory. This exercises the stock file API through reopen. Power-loss durability cannot be inferred from it.
- The result appears in a single dialog. If the file test fails, steps 1–4 mean create, write, flush and close. Steps 5–8 mean reopen, read, compare and close. A separate cleanup message means the temporary directory may remain. No report file is saved.

Build with GNU Arm Embedded and Python 3. The optional test uses Python Unicorn 2.1 with an existing non-CAS disk.

```sh
sh src/cx_check/build.sh cxcheck.tns
python3 src/cx_check/test_device.py cxcheck.tns /path/to/16.pnsc
```

The test runs the packaged ARM program and simulates Ndless calls. It covers existing folders, missing and truncated disks, an invalid REL index, CAS input, short writes, failed flush and mismatched readback.
