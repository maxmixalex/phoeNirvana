"""Shared 6.4 Settings page and Welcome catalog for both product profiles."""
# ruff: noqa: RUF001  (catalog text preserves native punctuation)

import json
import struct
from collections.abc import Callable

from guest_ndless import R2023
from si34_memory_fontbanks import lz4_functions, require

check: Callable[[object, str], None] = require
codecs: Callable[[], tuple[Callable[[bytes], bytes], Callable[[bytes, int], bytes]]] = lz4_functions

# Settings -> 9 keeps the ordinary switch action. The final row uses the About
# term of the guest locale; translated strings are product text, not OS assets.
TEXT = {
    "en": (
        "Return to Original OS",
        "Return to the original system?",
        "About phoeNirvana",
        "On",
        "Off",
    ),
    "da": (
        "Tilbage til originalt OS",
        "Vil du tilbage til det oprindelige system?",
        "Om phoeNirvana",
        "Til",
        "Fra",
    ),
    "de": (
        "Zum Originalsystem",
        "Zum ursprünglichen System zurückkehren?",
        "Info zu phoeNirvana",
        "Ein",
        "Aus",
    ),
    "es": (
        "Volver al sistema original",
        "¿Quieres volver al sistema original?",
        "Acerca de phoeNirvana",
        "Activado",
        "Desactivado",
    ),
    "fi": (
        "Alkuperäiseen järjestelmään",
        "Palataanko alkuperäiseen järjestelmään?",
        "Tietoja: phoeNirvana",
        "Käytössä",
        "Ei käytössä",
    ),
    "fr": (
        "Retour au système initial",
        "Revenir au système d’origine ?",
        "À propos de phoeNirvana",
        "Activé",
        "Désactivé",
    ),
    "it": (
        "Torna al sistema originale",
        "Vuoi tornare al sistema originale?",
        "Info su phoeNirvana",
        "Attivo",
        "Disattivato",
    ),
    "nl": (
        "Naar oorspronkelijk OS",
        "Terug naar het oorspronkelijke systeem?",
        "Info over phoeNirvana",
        "Aan",
        "Uit",
    ),
    "no": (
        "Til opprinnelig OS",
        "Gå tilbake til det opprinnelige systemet?",
        "Om phoeNirvana",
        "På",
        "Av",
    ),
    "pt": (
        "Voltar ao sistema original",
        "Voltar ao sistema original?",
        "Acerca de phoeNirvana",
        "Ativado",
        "Desativado",
    ),
    "sv": (
        "Till ursprungligt OS",
        "Vill du gå tillbaka till det ursprungliga systemet?",
        "Om phoeNirvana",
        "På",
        "Av",
    ),
    "zh_CN": ("返回原厂系统", "要返回原厂系统吗？", "关于 phoeNirvana", "已启用", "未启用"),
    "zh_TW": ("返回原廠系統", "要返回原廠系統嗎？", "關於 phoeNirvana", "已啟用", "未啟用"),
}
ALIASES = {"en_GB": "en", "nl_BE": "nl"}
# Rows are native device, original OS, guest OS, RAM, mounted virtual
# volume, Ndless and build. RAM and Ndless are common labels, not IDs.
FIELDS = {
    "en": "Handheld|Original OS|Guest OS|Disk|Build",
    "da": "Enhed|Originalt OS|Gæste-OS|Disk|Build",
    "de": "Handheld|Original-OS|Gast-OS|Datenträger|Build",
    "es": "Unidad|SO original|SO invitado|Disco|Versión",
    "fi": "Kämmenlaite|Alkup. OS|Vieras-OS|Levy|Versio",
    "fr": "Unité|OS initial|OS invité|Disque|Version",
    "it": "Palmare|SO originale|SO ospite|Disco|Versione",
    "nl": "Rekenmachine|Origineel OS|Gast-OS|Schijf|Versie",
    "no": "Håndholdt|Opprinnelig OS|Gjeste-OS|Disk|Versjon",
    "pt": "Unidade|SO original|SO convidado|Disco|Versão",
    "sv": "Enhet|Original-OS|Gäst-OS|Disk|Version",
    "zh_CN": "设备型号|原厂系统|当前系统|虚拟磁盘|构建版本",
    "zh_TW": "裝置型號|原廠系統|目前系統|虛擬磁碟|組建版本",
}
FOOTER = "github.com/zyf722/phoeNirvana"


def settings_page(phase: int, revision: str, sectors: int, model: list[str]) -> tuple[bytes, int]:
    if len(model) != 4:
        raise ValueError("expected model, host OS, guest OS and RAM")
    if not revision or len(revision) > 40:
        raise ValueError("invalid build label")
    page = bytearray(42 + 18 * len(TEXT))

    def append(text: str) -> int:
        if len(text) > 100:
            raise ValueError("invalid dialog length")
        start = len(page)
        page.extend((text + "\0").encode("utf-16-le"))
        return start

    # These are the fixed inputs of this build profile. Bind live fields
    # to their ELF symbols so one menu works for all disk capacities.
    shared = [*model, revision[:9], "RAM", "Ndless", "—", FOOTER]
    shared.extend([" MiB", "", "", ""])
    struct.pack_into("<4sIII13H", page, 0, b"PNUI", 2, phase, sectors, *map(append, shared))
    for i, (locale, (label, confirm, about, on, off)) in enumerate(TEXT.items()):
        fields = FIELDS[locale].split("|")
        labels = "".join(fields) + shared[5] + shared[6]
        values = "".join(shared[:5]) + "999 MiB" + max((on, off), key=len)
        # Seven rows with up to 18 padding spaces each, one extra newline,
        # the project URL, and a terminator. All lengths are in UTF-16 units.
        if (
            len(fields) != 5
            or len(about) > 31
            or len((labels + values + FOOTER).encode("utf-16-le")) // 2 + 7 * 19 + 2 > 320
        ):
            raise ValueError("About text buffer for " + locale)
        offsets = [append(s) for s in (label + "...", confirm, about + "...", on, off)]
        offsets.append(append("\0".join(fields)))
        struct.pack_into("<6s6H", page, 42 + 18 * i, locale.encode("ascii"), *offsets)
    size = len(page)
    if size > 4096 or len(TEXT) != 13:
        raise ValueError(f"page bounds {size}")
    return bytes(page).ljust(4096, b"\0"), size


def welcome_imports(symbols: dict[int, int] | None) -> str:
    """Resolve calls before ARM optimization can synthesize pointer constants."""
    if symbols is None:
        return ""
    return "#define PNW_LINKED 1\n" + "".join(
        f"#define PNW_EXPORT_{key:#x} {address:#x}u\n" for key, address in sorted(symbols.items())
    )


# Keep the same four-page layout on guests without an SDK row.
_NO_NDLESS = {
    "en": "Ndless r2023 does not support this OS.\n\nYour startup files are kept.\n\nYou can still use Nest.",
    "da": "Ndless r2023 understøtter ikke dette system.\n\nDine startfiler bevares.\n\nDu kan stadig bruge Nest.",
    "de": "Ndless r2023 unterstützt dieses System nicht.\n\nDie Autostartdateien bleiben erhalten.\n\nNest bleibt verfügbar.",
    "es": "Ndless r2023 no admite este sistema.\n\nSe conservan los archivos de inicio.\n\nPuedes seguir usando Nest.",
    "fi": "Ndless r2023 ei tue tätä järjestelmää.\n\nKäynnistystiedostot säilyvät.\n\nVoit yhä käyttää Nestiä.",
    "fr": "Ndless r2023 ne prend pas en charge ce système.\n\nVos fichiers de démarrage sont conservés.\n\nNest reste disponible.",
    "it": "Ndless r2023 non supporta questo sistema.\n\nI file di avvio vengono conservati.\n\nPuoi ancora usare Nest.",
    "nl": "Ndless r2023 ondersteunt dit systeem niet.\n\nDe opstartbestanden blijven behouden.\n\nNest blijft beschikbaar.",
    "no": "Ndless r2023 støtter ikke dette systemet.\n\nOppstartsfilene beholdes.\n\nDu kan fortsatt bruke Nest.",
    "pt": "O Ndless r2023 não suporta este sistema.\n\nOs ficheiros de arranque são mantidos.\n\nPode continuar a usar o Nest.",
    "sv": "Ndless r2023 stöder inte det här systemet.\n\nStartfilerna sparas.\n\nDu kan fortfarande använda Nest.",
    "zh_CN": "Ndless r2023 不支持此系统。\n\n已有的启动文件会保留。\n\n你仍可使用 Nest。",
    "zh_TW": "Ndless r2023 不支援此系統。\n\n既有的啟動檔案會保留。\n\n你仍可使用 Nest。",
}


def catalog(
    raw: str,
    *,
    labels: bool = True,
    measured: bool = False,
    decoder: int | None = None,
    version: str = "6.4.0.74",
) -> str:
    # Keep the four-page locale and the linked ARM literal pool in their original
    # frame on builds with a three-digit revision. The full edition stays visible.
    if len(version) > len("6.4.0.74"):
        raw = raw.replace("OS 6.4.0.74", "6.4.0.74")
    short_version = ".".join(version.split(".")[:2])
    strings = json.loads(raw.replace("6.4.0.74", version).replace("6.4", short_version))
    check(set(strings) == set(TEXT) | set(ALIASES), "locale coverage")
    for k, base in ALIASES.items():
        check(strings[k] == strings[base], "alias locale differs")
    data = bytearray()
    unique: dict[str, int] = {}

    def at(text: str, limit: int) -> str:
        check(
            text and len(text) < limit and all(0 < ord(c) < 65536 for c in text),
            "welcome buffer bound",
        )
        if text not in unique:
            unique[text] = len(data)
            data.extend(text.encode("utf-8") + bytes(1))
        return str(unique[text])

    rows = []
    for lang in TEXT:
        entry = strings[lang]
        if version not in R2023:
            entry["pages"][2] = _NO_NDLESS[lang]
        check(len(entry["pages"]) == 4, "page count")
        pages = []
        for i, body in enumerate(entry["pages"], 1):
            title = entry["title"].format(page=i)
            check("phoeNirvana" in title and f"({i}/4)" in title, "page numbering")
            if i == 1:
                check(version in body, "version")
            if i == 3 and version in R2023:
                check(
                    "ndless_resources.tns" in body and "boot/<name>/ndless" in body,
                    "resource location",
                )
            if i == 4:
                check("boot/<name>/nest" in body and "phoeNirvana/nest" in body, "Nest location")
            pages.append(
                "{"
                + ",".join(
                    (at(title, 60), at(body, 320), at(entry["ok" if i == 4 else "next"], 18))
                )
                + "}"
            )
            if measured:
                paragraphs = body.split("\n\n")
                check(
                    len(paragraphs) == (2 if i == 1 else 3)
                    and all(p and p.isprintable() for p in paragraphs),
                    f"welcome paragraphs {lang} p{i}",
                )
                continue
            if not labels:
                continue
            # A line is one native label. Blank separators add a paragraph
            # gap, not a second label. Validate before building the module.
            cjk = lang.startswith("zh")
            paragraphs = body.split("\n\n")
            lines = [s for p in paragraphs for s in p.split("\n")]
            pitch = (23 if cjk else 20) if i == 1 else (20 if cjk else 17)
            gap = 19 if i == 1 else (6 if cjk else 8)
            check(
                all(s and s.isprintable() for s in lines)
                and len(paragraphs) == (2 if i == 1 else 3)
                and len(lines) * pitch + (len(paragraphs) - 1) * gap <= 155,
                f"welcome geometry {lang} p{i}",
            )
        rows.append("{" + ",".join(pages) + "}")
    if decoder is not None:
        encode, expand = codecs()
        packed = bytearray()
        offsets = []
        maximum = 0
        for lang in TEXT:
            entry = strings[lang]
            local = bytearray(24)
            unique = {}
            for i, body in enumerate(entry["pages"]):
                page = (entry["title"].format(page=i + 1), body, entry["ok" if i == 3 else "next"])
                for j, text in enumerate(page):
                    if text not in unique:
                        unique[text] = len(local)
                        local.extend(text.encode("utf-8") + bytes(1))
                    struct.pack_into("<H", local, 6 * i + 2 * j, unique[text])
            encoded = encode(bytes(local))
            check(expand(encoded, len(local)) == local, "welcome locale lossless round trip")
            check(
                24 < len(local) <= 2048 and len(encoded) < 65536 and len(packed) < 65536,
                "welcome locale compressed bounds",
            )
            offsets.append(len(packed))
            maximum = max(maximum, len(local))
            packed.extend(struct.pack("<HH", len(local), len(encoded)))
            packed.extend(encoded)
        return (
            "#define PNW_LZ4 "
            + hex(decoder)
            + "u\n#define PNW_LOCALE_BYTES "
            + str(maximum)
            + "u\n"
            "static const char pnw_tags[13][6]={" + ",".join(map(json.dumps, TEXT)) + "};\n"
            "static const uint16_t pnw_index[13]={" + ",".join(map(str, offsets)) + "};\n"
            "static const uint8_t pnw_data[]={" + ",".join(map(str, packed)) + "};\n"
        )
    return (
        "static const char pnw_tags[13][6]={" + ",".join(map(json.dumps, TEXT)) + "};\n"
        "static const uint16_t pnw_index[13][4][3]={" + ",".join(rows) + "};\n"
        "static const uint8_t pnw_data[]={" + ",".join(map(str, data)) + "};\n"
    )
