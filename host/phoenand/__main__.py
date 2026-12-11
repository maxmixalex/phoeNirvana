"""Host-only virtual NAND control. No USB or physical NAND writes."""
import argparse
import json
from pathlib import Path
import struct
import sys
from .store import Geometry, NandError, VirtualNand


def read_exact(stream, n):
    parts = bytearray()
    while len(parts) < n:
        p = stream.read(n - len(parts))
        if not p:
            raise EOFError("transport ended inside a frame")
        parts.extend(p)
    return bytes(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["create", "describe", "serve", "export"])
    ap.add_argument("database", type=Path)
    ap.add_argument("--base", type=Path)
    ap.add_argument("--sha256")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--ticket", help="explicit 16-byte hex session; required by serve")
    a = ap.parse_args()
    if a.command == "serve" and (not a.ticket or len(a.ticket) != 32):
        ap.error("serve requires --ticket containing exactly 32 hex digits")
    if a.command == "export" and not a.output:
        ap.error("export requires --output; destination must not exist")
    with VirtualNand(a.database, base=a.base, base_sha256=a.sha256,
                     create=a.command == "create") as disk:
        if a.command in ("create", "describe"):
            print(json.dumps(disk.descriptor(), indent=2))
        elif a.command == "export":
            print(json.dumps(disk.export(a.output), indent=2))
        elif a.command == "serve":
            ticket = bytes.fromhex(a.ticket)
            print(json.dumps(disk.descriptor()), file=sys.stderr, flush=True)
            while True:
                prefix = sys.stdin.buffer.read(4)
                if not prefix:
                    break
                if len(prefix) != 4:
                    raise NandError("truncated transport length")
                size, = struct.unpack("<I", prefix)
                if not 80 <= size <= 2192:
                    raise NandError("transport length out of bounds")
                request = read_exact(sys.stdin.buffer, size)
                reply = disk.exchange(request, ticket=ticket)
                sys.stdout.buffer.write(struct.pack("<I", len(reply)) + reply)
                sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        main()
    except (NandError, EOFError, OSError, ValueError) as e:
        print(f"virtual NAND stopped: {e}", file=sys.stderr)
        raise SystemExit(1)
