"""The native linker requires private firmware guards for document and application entry."""

from pathlib import Path

def nest(work: Path, out: Path, gate: Path, close: Path) -> list[str]: ...
