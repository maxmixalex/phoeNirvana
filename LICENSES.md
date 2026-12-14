# Source licenses and provenance

This repository aggregates code with different terms. There is no blanket MIT grant over the repository.

| Scope | Existing terms and attribution |
| --- | --- |
| Files bearing `SPDX-License-Identifier: MIT` | Their existing MIT notices are preserved; standard license text is in `LICENSES/MIT.txt` |
| `models/firebird/` and derivative Firebird model modifications | GPL version 3, with its original license text in `models/firebird/LICENSE`; see `models/firebird/NOTICE.md` |
| `models/firebird/core-usb-pmu-pl022-v2/gif-h/gif.h` | Charlie Tangora's public-domain notice is retained in the file |
| `legacy/CM24/source/boot/compressed/vendor/7zip/` | Selected LZMA SDK files individually marked public domain; exact provenance is retained in `SOURCE-PROVENANCE.json` and `LICENSES.md` beside that component |
| `legacy/CM24/source/boot/compressed/vendor/openssl/` | OpenSSL 3.0.13 ARM SHA-256 generator, architecture header and generated assembler; Apache-2.0 text, source notices and exact import provenance are retained in that directory |
| Other original project files without an explicit license notice | Published as source under the owner's authorization; this export does not add an open-source license or silently relicense them |

The Firebird fork is based on upstream commit `f75e590fd43365654ea2bbe6683f15b54e57abfb`. The selected 7-Zip files are pinned to commit `d3296e39e1f1f92c7b41c0c3848e65640428d42d`; this limited public-domain scope must not be generalized to the entire upstream repository. No Xvisor, Ndless source bundle, stock firmware, TI font/graphics payload, or calculator document is included.

Preserve existing license and attribution notices when redistributing eligible files. Do not infer firmware redistribution permission from the license of a surrounding adapter or tool. Source with unresolved third-party provenance is excluded rather than assigned a new license.
