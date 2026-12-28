"""Sign the project's guest bindings. The private seed never enters the output tree."""

import argparse
import hashlib
import json
import os
from pathlib import Path


def create(path: Path) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(os.urandom(32))


class Signer:
    """An owner key signs new guests. A detached catalog can reproduce an existing build."""

    def __init__(self, inputs: Path, debug: bool) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )

        self.private: Ed25519PrivateKey | None
        self.name = "debug" if debug else "standard"
        key = inputs / "runtime.seed"
        self.proofs: dict[str, str] = {}
        if key.is_file():
            self.private = Ed25519PrivateKey.from_private_bytes(key.read_bytes())
            self.public = self.private.public_key()
        else:
            file = inputs / f"{self.name}.signatures.json"
            if not file.is_file():
                raise ValueError(
                    "Missing signatures. To start your own series run runtime_sign.py INPUTS"
                )
            catalog = json.loads(file.read_bytes())
            self.private = None
            self.public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(catalog["public"]))
            self.proofs = catalog["signatures"]
        self.key = self.public.public_bytes_raw()
        self.marker = hashlib.sha256(self.key + self.name.encode()).digest()[:8]

    def sign(self, message: bytes) -> bytes:
        name = hashlib.sha256(message).hexdigest()
        if self.private:
            signature: bytes = self.private.sign(message)
            self.proofs[name] = signature.hex()
        elif name in self.proofs:
            signature = bytes.fromhex(self.proofs[name])
        else:
            raise ValueError("This guest needs a new signature from the series owner")
        self.public.verify(signature, message)
        return signature

    def save(self, out: Path) -> None:
        (out / f"{self.name}.signatures.json").write_text(
            json.dumps({"public": self.key.hex(), "signatures": self.proofs}, sort_keys=True)
        )
        with (out / "cm/runtime_key.h").open("w") as header:
            for name, data in (("key", self.key), ("marker", self.marker)):
                values = ",".join(map(str, data))
                header.write(f"static const unsigned char pn_runtime_{name}[]={{" + values + "};\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    create(parser.parse_args().inputs / "runtime.seed")
