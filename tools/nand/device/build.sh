#!/bin/sh
# SPDX-License-Identifier: MIT
# Build from unmodified ARM GNU EABI toolchain. ELF is for offline tests.
set -eu
cd "$(dirname "$0")"
out=${OUT:-build}
mkdir -p "$out"
targets=${1:-"cx cm"}
for target in $targets; do
    case "$target" in
        cm) name=nand-cm; define=-DPN_CM ;;
        cx) name=nand;    define=-DPN_CX ;;
        *) echo "expected cx or cm" >&2; exit 2 ;;
    esac
    arm-none-eabi-gcc -mcpu=arm926ej-s -marm -fpie -ffreestanding -fno-builtin \
        -Os -ffunction-sections -fdata-sections -Wall -Wextra -Werror -nostdlib \
        "$define" -I. -Wl,-T,prg.ld -Wl,--gc-sections -o "$out/$name.elf" \
        capture.c sdk.S "link_$target.c" ../page/cx_raw_read.c mem.c
    arm-none-eabi-objcopy -O binary "$out/$name.elf" "$out/$name.bin"
    python3 - "$target" "$out/$name" <<'PY'
import struct
import sys
from pathlib import Path

target, prefix = sys.argv[1:]
body = Path(prefix + ".bin").read_bytes()
if target == "cx":
    # Zehn v1, no relocations. RUNS_ON_HWW avoids legacy LCD emulation.
    n = 36 + len(body)
    header = struct.pack("<4s8I", b"Zehn", 1, n, 0, 1, 0, n, 0, 12 | (1 << 8))
else:
    header = b"PRG\0"
image = Path(prefix + ".tns")
image.write_bytes(header + body)
print(image, image.stat().st_size)
PY
done
