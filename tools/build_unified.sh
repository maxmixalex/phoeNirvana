#!/bin/sh
# Build once and transfer the same pair to either supported first-generation host.
set -eu
umask 077
if [ "$#" -ne 6 ]; then
    echo 'Usage: build_unified.sh entry.bin cold.ram live.ram CXII.tco2 CM_PAIR NEW_DIRECTORY' >&2
    exit 2
fi
entry=$(realpath "$1")
cold=$(realpath "$2")
live=$(realpath "$3")
update=$(realpath "$4")
cm=$(realpath "$5")
mkdir "$6"
dst=$(realpath "$6")
cd "$(dirname "$0")/.."
export PYTHONPATH="tools:host${PYTHONPATH:+:$PYTHONPATH}"
mkdir "$dst/guest"
python3 tools/build_cx_disks.py "$update" "$dst/seed"
disk="$dst/seed/16.pnsc"
cp "$entry" "$dst/guest/entry.bin"
python3 tools/build_cx_gate.py "$cold" "$live" "$disk" "$dst/gate" --animation
python3 - "$dst/guest" <<'PY'
from pathlib import Path
import sys
from cx_guest.boot import build_log
build_log(Path(sys.argv[1]))
PY
python3 -m cx_guest.stage "$dst/guest" "$dst/gate" - "$live" "$disk" "$dst/stage" --device --font "$cm/pn_boot_font.private.h"
python3 -m cx_guest.launcher "$dst/gate" "$live" "$dst/stage/guest.tns" "$dst/launcher" "$cm" "$dst/seed/disk.pages"
python3 tools/cx_gui/build.py "$dst/phoeNirvana.html" --cas-table "$dst/launcher/disk_family.h" --cas-table "$cm/disk_family.h"
mkdir "$dst/files"
cp "$dst/launcher/launcher.tns" "$dst/launcher/payload.pncz.tns" "$dst/files/"
echo "$dst/files"
