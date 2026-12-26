#!/bin/sh
# Assemble the private CX candidate using the OS entry and stock driver inputs.
# Intermediate files, including all OS images, stay out of the source tree.
set -eu
umask 077
if [ "$#" -ne 5 ]; then
    echo 'Usage: build_cx_candidate.sh entry.bin cold.ram live.ram CXII.tco2 NEW_DIRECTORY' >&2
    exit 2
fi
entry=$(realpath "$1")
cold=$(realpath "$2")
live=$(realpath "$3")
update=$(realpath "$4")
mkdir "$5"
dst=$(realpath "$5")
cd "$(dirname "$0")/.."
export PYTHONPATH="tools:host${PYTHONPATH:+:$PYTHONPATH}"
mkdir "$dst/files" "$dst/guest"
python3 tools/build_cx_disks.py --cx-check "$update" "$dst/seed"
disk="$dst/files/learn.pnsc.tns"
mv "$dst/seed/cxcheck.pnsc.tns" "$disk"
rmdir "$dst/seed"
cp "$entry" "$dst/guest/entry.bin"
python3 tools/build_cx_gate.py "$cold" "$live" "$disk" "$dst/gate" --instance phoenw33/learn
python3 - "$dst/guest" <<'PY'
from pathlib import Path
import sys
from cx_guest.boot import build_log
build_log(Path(sys.argv[1]))
PY
python3 -m cx_guest.stage "$dst/guest" "$dst/gate" - "$live" "$disk" "$dst/stage" --device
cp "$dst/stage/guest.tns" "$dst/files/"
python3 -m cx_guest.launcher "$dst/gate" "$live" "$dst/files/guest.tns" "$dst/launcher" --instance phoenw33/learn --model
cp "$dst/launcher/launcher.tns" "$dst/files/"
echo "$dst/files"
