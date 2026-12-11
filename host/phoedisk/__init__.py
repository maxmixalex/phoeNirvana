"""Independent logical sectors for host/model execution; no device access."""
from .store import DiskError, LogicalBlock, VirtualDisk

__all__ = ["DiskError", "LogicalBlock", "VirtualDisk"]
