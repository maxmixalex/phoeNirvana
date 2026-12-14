# ARM software SHA-256 compression routine

This directory contains the OpenSSL 3.0.13 ARM SHA-256 generator, architecture
header, and assembler output generated with:

```
perl sha256-armv4.pl void sha256-armv4.S
```

Copyright and attribution remain in the source files. `LICENSE.txt` supplies
the Apache License 2.0. `SOURCE-PROVENANCE.json` records official upstream URLs,
upstream git blob/SHA-256/byte counts, and imported git blob/SHA-256/byte counts.
Each of the three imported upstream files contains exactly one additional
terminal LF byte; all preceding bytes equal upstream. The generator algorithm
is unchanged. The generated assembler has its own byte count and SHA-256.

The builders select ARM926EJ-S with both `__ARM_ARCH__` and `__ARM_MAX_ARCH__`
equal to 5. Only the integer ARMv4-compatible implementation is compiled.
There is no NEON, ARMv8 crypto instruction, CPU probing or external OpenSSL
runtime. The upstream relative constant-table addressing is retained.

`src/boot_hash/pn_sha256_armv5.c` adapts the existing public-domain 7-Zip
streaming ABI without modifying the original vendor files. Standard padding,
digest bytes and reset-after-final behavior are retained. A zero-block guard
precedes the upstream assembler. The adapter is used by the ordinary Launcher,
SRAM decoder and ordinary maintenance executables; resident modules retain
their existing implementation. All existing full-input validation remains.

Upstream benchmark comments describe other processors. These sources alone
establish no calculator timing or physical-device qualification.
