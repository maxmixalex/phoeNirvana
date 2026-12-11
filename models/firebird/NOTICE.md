# Modified Firebird source

This directory contains a phoeNirvana research fork of [Firebird](https://github.com/nspire-emus/firebird), based on upstream commit `f75e590fd43365654ea2bbe6683f15b54e57abfb`. It is distributed under GNU GPL version 3; the license is retained in `LICENSE`. This is not an unmodified upstream release.

The imported fork includes modifications for a headless CLI, observation callbacks, USB transport, PMU/PL022 behavior, scheduler phase and snapshot state, and host-side limits. The source snapshot was prepared on 2026-12-11 from the baseline identified in the repository's `UPSTREAM-BASELINE.md`. The exact historical per-change dates are retained privately rather than publishing unsafe history. Existing authorship and license notices remain.

The small `armcode_bin.h` array is generated from the retained open-source `armsnippets.S`; it is not stock calculator firmware. The short default boot-data structures in `flash.cpp` are model-created format metadata, not a device dump. No guest firmware image or device serial is supplied.

`gif-h/gif.h` retains Charlie Tangora's public-domain notice. Its recorded upstream repository is `jacobly0/gif-h`, commit `8cb648fb02d3f18fb7f325cbe71bbb0a56a0bbe7`.
