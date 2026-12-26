"""Compare the 6.4 guest service entries against a local Ndless SDK tree."""

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYMBOLS = (
    "stat",
    "open",
    "read",
    "write",
    "close",
    "rename",
    "unlink",
    "errno_addr",
    "TCC_Current_Task_Pointer",
    "fflush",
    "fclose",
    "ferror",
    "fwrite",
    "opendir",
    "readdir",
    "closedir",
    "mkdir",
    "rmdir",
    "fopen",
    "fread",
    "fseek",
    "ftell",
    "fopen_vararg",
    "file_exists",
    "NU_Done",
    "NU_Get_Next",
    "NU_Get_First",
    "NU_Current_Dir",
    "NU_Set_Current_Dir",
    "NU_Truncate",
    "NU_Seek",
    "NU_Read",
    "NU_Delete",
    "NU_Close",
    "TCC_Create_Task",
    "TCC_Terminate_Task",
    "TCC_Resume_Task",
    "TCT_Local_Control_Interrupts",
    "TCT_Check_Stack",
    "TCT_Protect",
    "TCT_Unprotect",
    "DMC_Allocate_Memory",
    "DMC_Deallocate_Memory",
    "DMC_Create_Memory_Pool",
    "IOC_Request_Driver",
    "show_dialog_box2_",
    "TI_DM_PopupMenu_add",
    "refresh_docbrowser",
    "log_system_vaarg",
    "TI_SR_NewArchive",
    "TI_SR_deleteArchive",
    "open_document",
    "get_documents_dir",
    "getcwd",
    "malloc",
    "free",
    "realloc",
)

# Each range denotes the same subsystem as the actual CAS caller. IDC repeats
# names across libraries. Source order (last occurrence) selects other APIs.
SUBSYSTEM = {
    "get_documents_dir": 0x1002,  # GUI documents helper
    "getcwd": 0x1049,  # VFS, not the document-relative wrapper
    "unlink": 0x1049,
    "malloc": 0x1042,  # C runtime allocator family
    "free": 0x1042,
    "realloc": 0x1042,
}


def read_idc(path: Path) -> dict[str, set[int]]:
    """Read labels as data. Some SDK names have multiple unrelated entries."""
    by_name: dict[str, set[int]] = {}
    for address, name in re.findall(
        r'^\s*MakeName\s*\(\s*(0x[\da-fA-F]+)\s*,\s*"([^"]+)"\s*\)\s*;',
        path.read_text(),
        re.MULTILINE,
    ):
        by_name.setdefault(name, set()).add(int(address, 16))
    return by_name


def macro(symbol: str) -> str:
    return "PNG_" + symbol.removeprefix("TCC_").removesuffix("_Pointer").upper().rstrip("_")


def entries(records: dict[str, set[int]], origin: str) -> dict[str, int]:
    addresses: dict[str, int] = {}
    for symbol in SYMBOLS:
        sites = records.get(symbol, set())
        if symbol in SUBSYSTEM:
            sites = {a for a in sites if a >> 16 == SUBSYSTEM[symbol]}
        if len(sites) != 1:
            raise ValueError(f"{origin}: missing or ambiguous {symbol}")
        addresses[symbol] = next(iter(sites))
    return addresses


def verify(idc: Path, cas: bool) -> dict[str, int]:
    table = subprocess.check_output(
        [
            "cc",
            "-dM",
            "-E",
            f"-DPN_GUEST_CAS={int(cas)}",
            "-x",
            "c",
            ROOT / "src/save_service/pn_guest_64.h",
        ],
        text=True,
    )
    macros = dict(re.findall(r"^#define (PNG_\w+) (0x\w+)u$", table, re.MULTILINE))
    expected = entries(read_idc(idc), idc.name)
    if set(macros) != {macro(k) for k in expected} | {"PNG_OS_WORD"}:
        raise ValueError("guest header and checked symbol list differ")
    for symbol, site in expected.items():
        if int(macros[macro(symbol)], 16) != site:
            raise ValueError(f"{idc.name}: mismatched {symbol}")
    # In a full SDK checkout the OS word is recorded separately from the IDC labels.
    version_source = idc.resolve().parent / "../../../resources/utils.c"
    if version_source.is_file():
        family = "CAS" if cas else "non-CAS"
        pattern = rf"case\s+(0x\w+):\s*//\s*6\.4\.0\.74 {family} CX II\s*$"
        words = re.findall(pattern, version_source.read_text(), re.MULTILINE)
        if len(words) != 1 or int(words[0], 16) != int(macros["PNG_OS_WORD"], 16):
            raise ValueError(f"{version_source.name}: mismatched {family} OS word")
    print(f"{idc.name}: {len(expected)} guest symbols agree")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("idc", type=Path)
    parser.add_argument(
        "--compare", action="store_true", help="show individually bound guest entries"
    )
    args = parser.parse_args()
    noncas = verify(args.idc.resolve() / "OS_ncascx2-6.4.0.74.idc", False)
    cas = verify(args.idc.resolve() / "OS_cascx2-6.4.0.74.idc", True)
    if args.compare:
        print("non-CAS    CAS        symbol")
        for name in SYMBOLS:
            print(f"{noncas[name]:08x}   {cas[name]:08x}   {name}")
