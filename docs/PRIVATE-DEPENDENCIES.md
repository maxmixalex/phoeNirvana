# Private dependencies and incomplete native rebuild

The public repository cannot produce a complete native system by itself. The original research workspace binds inputs by exact sizes and hashes; this publication does not replace them with approximations.

| Dependency | Why it is absent | Effect |
| --- | --- | --- |
| Stock OS, Boot1/Boot2, extracted storage/runtime code | Proprietary firmware or derivatives | Full firmware composition and firmware-specific ARM tests are unavailable |
| NAND/manufacturing dumps, RAM captures, paired snapshots | Device state and potentially personal data | Historical native execution and recovery receipts cannot be replayed from this checkout |
| TNS documents, samples, screenshots, fonts and graphics | User content or proprietary assets | UI/document/resource regressions need privately authorized fixtures |
| Firmware-derived power leaf, native header vector, displaced-instruction wrappers and byte guards | Embedded stock or derived instruction/data material | Some native build and observation modules intentionally remain incomplete |
| Legacy compatibility/runtime fragments with incomplete redistribution provenance | Licensing has not been established for public export | Those portions must remain outside public history |
| Historical input locks, qualification files and full evidence | Private locations, dependencies, and run identity | Old source interfaces remain, but their claims need the original private evidence |
| ARM toolchain and optional emulation/disassembly packages | External build environment | Native tooling may additionally need the exact independently provisioned toolchain |

Use only lawfully held inputs and preserve their identities in a private workspace. Do not commit firmware bytes, firmware-derived generated headers, device serials, private paths, credentials, document contents, or private recovery links. No external license is accepted or granted by this source export.

A private build must also restore the exact excluded source fragments listed in `EXCLUSIONS.md`; public source hashes differ where machine-specific paths were replaced. Historical byte-pinning contracts must be checked against their private baseline, not weakened to accept this public export.
