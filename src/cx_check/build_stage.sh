#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dst=${1:-cxstage.tns}
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
arm-none-eabi-gcc -mcpu=arm926ej-s -marm -Os -ffreestanding -nostdlib -fpie -fno-builtin \
    -Wall -Wextra -Werror -Wl,-z,noexecstack,-T,"$src/../cx_power/layout.ld" -o "$temp/stage.elf" \
    -I"$src/../boot_storage" -I"$src/../launcher_v2" "$src/stage.c" "$src/stage.S" \
    "$src/../launcher_v2/cx_stage.c"
arm-none-eabi-objcopy -O binary "$temp/stage.elf" "$temp/stage.bin"
python3 - "$temp/stage.bin" "$dst" <<'PY'
import struct,sys
from pathlib import Path
body=Path(sys.argv[1]).read_bytes()
size=36+len(body)
with Path(sys.argv[2]).open("xb") as f:
    f.write(struct.pack("<4s8I",b"Zehn",1,size,0,1,0,size,0,12|(1<<8))+body)
PY
