from pathlib import Path

def derive(
    cm_cas: bytes,
    original_cas: bytes,
    original_nc: bytes,
    out: Path,
    inputs: Path,
    *,
    stem: str,
    symbols: dict[int, int],
) -> bytes: ...
