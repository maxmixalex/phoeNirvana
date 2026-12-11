"""Model-only raw block recovery into VirtualNand, never into a device.

The recovery executor is outside the simulated guest and survives loss of its
OS/Boot2. That prerequisite is NOT established on any physical calculator.
Restart compares blocks against an immutable preimage; an incomplete block is
erased again, then programmed and fully read back. No physical writer exists.
"""
from dataclasses import asdict
import hashlib
import os
import uuid

from .store import NandError, VirtualNand, _digest_fd, _regular
from .protocol import ERASE, PROGRAM, SYNC, request, decode_reply


def restore_virtual_model(store, backup, *, backup_sha256, image_id, event=None):
    """Restore only an explicitly identified, exclusively opened COW database.

    Unknown bad-marker state in a block needing repair is rejected; no automatic
    relocation, ECC correction, BBM regeneration, physical write, or fake ACK.
    Multiple blocks are not atomically restored; interruption requires rerunning
    this outside-the-guest recovery executor against the SAME pinned preimage.
    """
    if type(store) is not VirtualNand or store.image_uuid != image_id:
        raise NandError("model database and explicit image identity required")
    if not isinstance(backup_sha256, str) or len(backup_sha256) != 64:
        raise NandError("recovery preimage SHA-256 required")
    event = event or (lambda kind, block, page: None)
    g = store.geometry
    fd = os.open(os.fspath(backup), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        _regular(fd)
        if os.fstat(fd).st_size != g.raw_bytes or _digest_fd(fd) != backup_sha256:
            raise NandError("recovery preimage geometry/hash mismatch")
        # Hash all blocks before any operation; every subsequent block read must
        # still match this preflight index, including on an explicit restart.
        block_bytes = g.page_bytes * g.pages_per_block
        hashes = [hashlib.sha256(os.pread(fd, block_bytes, b * block_bytes)).digest()
                  for b in range(g.blocks)]
        if _digest_fd(fd) != backup_sha256:
            raise NandError("recovery preimage changed during preflight")
        ticket = uuid.uuid4().bytes
        sequence = 1
        mutations = 0

        def transact(op, page=0, payload=b""):
            nonlocal sequence, mutations
            raw = request(op, sequence, ticket, image_id=bytes.fromhex(image_id),
                          page=page, length=len(payload), payload=payload)
            answer = decode_reply(store.exchange(raw, ticket=ticket), raw)
            sequence += 1
            if answer.result:
                raise NandError("model recovery operation failed; incomplete target retained")
            if op in (ERASE, PROGRAM):
                mutations += 1

        plan = []
        for block in range(g.blocks):
            first = block * g.pages_per_block
            wanted = os.pread(fd, block_bytes, block * block_bytes)
            if len(wanted) != block_bytes or hashlib.sha256(wanted).digest() != hashes[block]:
                raise NandError("recovery preimage block changed")
            observed = b"".join(store.read(first + i) for i in range(g.pages_per_block))
            if observed == wanted:
                continue
            # Marker format is deliberately bounded to the legacy test profile.
            # A changed bad/reserved block requires a separately proven BBM plan.
            marker_offsets = [i * g.page_bytes + g.data_bytes for i in (0, 1, 63)]
            if any(wanted[i] != 255 or observed[i] != 255 for i in marker_offsets):
                raise NandError("changed block has unknown/bad marker; raw relocation refused")
            if block in store.bad_blocks:
                raise NandError("known virtual bad block cannot be restored by raw copy")
            plan.append((block, hashlib.sha256(observed).digest()))
        # Finish unknown-state preflight for the ENTIRE target before changing
        # any block. A bad block late in the scan cannot partially admit a plan.
        repaired = []
        for block, before_hash in plan:
            first = block * g.pages_per_block
            wanted = os.pread(fd, block_bytes, block * block_bytes)
            if len(wanted) != block_bytes or hashlib.sha256(wanted).digest() != hashes[block]:
                raise NandError("recovery preimage changed after planning")
            observed = b"".join(store.read(first + i) for i in range(g.pages_per_block))
            if hashlib.sha256(observed).digest() != before_hash:
                raise NandError("model target changed after exclusive preflight")
            event("before_erase", block, first)
            transact(ERASE, first)
            event("after_erase", block, first)
            for i in range(g.pages_per_block):
                raw_page = wanted[i * g.page_bytes:(i + 1) * g.page_bytes]
                if raw_page != store.ff:
                    transact(PROGRAM, first + i, raw_page)
                    event("after_program", block, first + i)
            if b"".join(store.read(first + i) for i in range(g.pages_per_block)) != wanted:
                raise NandError("model recovery full block readback failed")
            event("block_verified", block, first)
            repaired.append(block)
        transact(SYNC)
        final = hashlib.sha256()
        for page in range(g.pages):
            final.update(store.read(page))
        if final.hexdigest() != backup_sha256 or _digest_fd(fd) != backup_sha256:
            raise NandError("model recovery whole image/main+OOB verification failed")
        return {"schema": "virtual-model-raw-recovery/1", "status": "PASS",
                "image_id": image_id, "geometry": asdict(g), "blocks_repaired": repaired,
                "successful_mutations": mutations, "pages_compared": g.pages,
                "final_sha256": final.hexdigest(), "backup_unchanged": True,
                "physical_restore_capability": False,
                "scope": "external host executor and modeled completed-command semantics only"}
    finally:
        os.close(fd)
