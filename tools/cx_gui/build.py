"""Bundle the desktop disk utility as a standalone local HTML file."""

import argparse
import base64
import hashlib
import itertools
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read_table(path: Path) -> tuple[dict[str, object], int, int]:
    """Import run positions and disk digests only, never resource bytes."""
    header = path.read_text(encoding="ascii")

    def numbers(key: str) -> list[int]:
        body = header.split(key + "=", 1)[1].split(";", 1)[0]
        return [int(x) for x in re.findall(r"\d+", body)]

    def length(key: str) -> int:
        return int(header.split("#define " + key + " ", 1)[1].split("u", 1)[0])

    offsets = numbers("pn_first[]")
    raw = numbers("pn_runs[]")
    sums = bytes(numbers("pn_disk_hash[][32]"))
    base = length("PN_BASE_BYTES")
    size = length("PN_SETUP_BYTES") - base
    if (
        offsets[0] != 0
        or len(offsets) != 6
        or offsets[-1] * 2 != len(raw)
        or len(sums) != 160
        or size <= 0
        or size % 2048
    ):
        raise ValueError("Expected a five-size dictionary table")
    runs = [raw[i : i + 2] for i in range(0, len(raw), 2)]
    groups = [runs[a:b] for a, b in itertools.pairwise(offsets)]
    for i, group in enumerate(groups, 1):
        if sum(n for _, n in group) != i * 8192 + 11 or any(
            not n or (pos >= 2 and pos + n > size // 2048 + 2) for pos, n in group
        ):
            raise ValueError("Invalid sector extent")
    return (
        {
            "length": size,
            "hashes": [sums[i : i + 32].hex() for i in range(0, len(sums), 32)],
            "runs": groups,
        },
        base,
        size,
    )


def cas_metadata(path: Path, *more: Path) -> dict[str, object]:
    """Allow distinct CM startup images only when their disk data is identical."""
    expected: dict[str, object] = {}
    reference: bytes | None = None
    setups: dict[str, int] = {}
    for current in (path, *more):
        table, base, size = read_table(current)
        if expected and table != expected:
            raise ValueError("CM disk tables differ")
        expected = table
        payload = current.with_name("payload.pncz.tns")
        # A single standalone header can provide just the sector run table.
        if not more and not payload.exists():
            continue
        with payload.open("rb") as stream:
            head = stream.read(128)
            if (
                len(head) != 128
                or head[:4] != b"PNCZ"
                or int.from_bytes(head[108:112], "little") != 2
                or int.from_bytes(head[12:16], "little") + 128 != base
                or payload.stat().st_size != base + size
            ):
                raise ValueError("Complete CM payload does not match disk_family.h")
            stream.seek(0)
            startup = stream.read(base)
            pages = stream.read()
            if reference is not None and pages != reference:
                raise ValueError("CM sector dictionaries differ")
            reference = pages
            digest = hashlib.sha256(startup)
            digest.update(pages)
            setups[digest.hexdigest()] = base
    expected["setups"] = dict(sorted(setups.items())) or None
    return expected


def bundle(table: Path | None = None, *more: Path) -> str:
    logo = (HERE.parents[1] / "assets/branding/logo.png").read_bytes()
    metadata = cas_metadata(table, *more) if table else None
    engine = "\n".join(
        (HERE / f"{part}.js").read_text(encoding="utf-8")
        for part in ("disk", "package", "factory", "profiles")
    )
    return (
        (HERE / "index.html")
        .read_text(encoding="utf-8")
        .replace("/*STYLE*/", (HERE / "style.css").read_text(encoding="utf-8"))
        .replace("@LOGO@", base64.b64encode(logo).decode())
        .replace("/*TABLE*/", json.dumps(metadata, separators=(",", ":")))
        .replace("/*ENGINE*/", engine)
        .replace("/*APP*/", (HERE / "app.js").read_text(encoding="utf-8"))
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("html", type=Path)
    parser.add_argument(
        "--cas-table",
        type=Path,
        action="append",
        default=[],
        help="Private CM disk_family.h, repeat for compatible complete setup packages",
    )
    opts = parser.parse_args()
    output = bundle(*opts.cas_table)
    opts.html.parent.mkdir(parents=True, exist_ok=True)
    opts.html.write_text(output, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
