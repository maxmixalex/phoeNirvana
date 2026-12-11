# Third-party provenance and license scope

The files in `vendor/7zip/` are unmodified files fetched through the GitHub
plugin from the official repository at the commit recorded in
`SOURCE-PROVENANCE.json`. Every selected file has an individual public-domain
notice by Igor Pavlov. `Sha256.c` additionally acknowledges public-domain code
from Wei Dai's Crypto++ library.

The official LZMA SDK license statement is at
<https://www.7-zip.org/sdk.html>. It places the SDK in the public domain. This
statement is limited to the selected SDK files; it is not a claim that the full
7-Zip repository is public domain. No GPL/LGPL or unRAR source was selected for
this component. No surrounding project or Ndless source has been relicensed.

`pn_compressed.c`, `pn_compressed.h`, `crc32.c`, `memory.c`, the freestanding
headers, linker script, Makefile, host packaging tool and component tests are
new phoeNirvana integration code, kept separate from the unmodified vendor
files. The provenance manifest records hashes rather than relying on filenames
or a general repository license label.
