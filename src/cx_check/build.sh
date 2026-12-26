#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:-cxcheck.tns}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arm-none-eabi-gcc -mcpu=arm926ej-s -marm -Os -ffreestanding -nostdlib -fpie -fno-builtin \
    -Wall -Wextra -Werror -Wl,-T,"$src/../cx_power/layout.ld" -o "$tmp/info.elf" -I"$src/../boot_storage" "$src/check.c" "$src/guest.c" "$src/io.S" "$src/../cx_power/sdk.S"
arm-none-eabi-objcopy -O binary "$tmp/info.elf" "$tmp/info.bin"
python3 - "$tmp/info.bin" "$out" <<'PY'
# Position-independent, no relocations. Ndless Zehn v1, RUNS_ON_HWW = true.
import struct, sys
from pathlib import Path
body = Path(sys.argv[1]).read_bytes()
n = 36 + len(body)
header = struct.pack("<4s8I", b"Zehn", 1, n, 0, 1, 0, n, 0, 12 | (1 << 8))
with Path(sys.argv[2]).open("xb") as f:
    f.write(header + body)
PY
