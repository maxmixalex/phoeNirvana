#!/bin/sh
# Build a single installation folder from a private input kit.
set -eu
umask 077
debug=
if [ "${1-}" = "--debug-allow-cas" ]; then
    debug=--debug-allow-cas
    shift
fi
if [ "$#" -ne 2 ]; then
    echo 'Usage: build_unified.sh [--debug-allow-cas] INPUTS NEW_DIRECTORY' >&2
    exit 2
fi
inputs=$(realpath "$1")
mkdir "$2"
out=$(realpath "$2")
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/tools:$PWD/host${PYTHONPATH:+:$PYTHONPATH}"
python3 tools/boot_package.py ${debug:+"$debug"} "$inputs" "$out"
cp tools/pnos/pnos.html "$out/phoeNirvana.html"
echo "$out/files"
