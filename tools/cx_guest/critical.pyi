"""The terminal notification binding is supplied by the private guest linker."""

from pathlib import Path

def critical(work: Path, out: Path, gate: Path) -> list[str]: ...
