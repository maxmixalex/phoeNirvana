"""Read and write resources on throwaway 6.4 REL devices only."""

from .rel import mount

PAGE = 2048


class MemoryDisk:
    def __init__(self, image, writable):
        self.writable = writable
        self.data = bytearray(image)
        if len(self.data) not in {m << 20 for m in (16, 32, 48, 64, 80)}:
            raise ValueError("invalid volume size")
        self.sectors = len(self.data) // PAGE

    def region(self, lba, count):
        if not (0 <= lba < lba + count <= self.sectors):
            raise ValueError("invalid sector range")
        return memoryview(self.data)[PAGE * lba : PAGE * (lba + count)]

    def read(self, lba, count):
        return bytes(self.region(lba, count))

    def write(self, lba, data):
        if not self.writable:
            raise ValueError("attempted write to a read-only volume")
        self.region(lba, len(data) // PAGE)[:] = data

    def discard(self, lba, count):
        self.write(lba, bytes(PAGE * count))


class Volume:
    def __init__(self, raw, adapter):
        self.raw = raw
        self.adapter = adapter

    def run(self, files, image, *, write=False):
        disk = MemoryDisk(image, write)

        def transact(cpu, call):
            def invoke(pc, *args):
                r = call(pc, *args)
                if r >= 1 << 31:
                    raise ValueError(f"REL {pc} {r}")
                return r

            name, buf = 0x30007A00, 0x30200000
            output = {}
            for key, data in files.items():
                filename = ("A:/" + key).encode("utf-8")
                if b"\0" in filename or len(filename) > 90:
                    raise ValueError(key)
                cpu.mem_write(name, filename + b"\0")
                fd = invoke("open", name, 0x32 if write else 0, 0o600)
                result = bytearray()
                size = len(data) if write else data
                for pos in range(0, size, 32768):
                    n = min(32768, size - pos)
                    if write:
                        cpu.mem_write(buf, data[pos : pos + n])
                        transferred = invoke("write", fd, buf, n)
                    else:
                        transferred = invoke("read", fd, buf, n)
                        result.extend(cpu.mem_read(buf, n))
                    if transferred != n:
                        raise ValueError(f"short transfer for {key} at {pos}")
                if not write and invoke("read", fd, buf, 1) != 0:
                    raise ValueError(f"unexpected file size for {key}")
                if invoke("close", fd) != 0:
                    raise ValueError(f"close failed for {key}")
                output[key] = bytes(result)
            return output

        out = mount(disk, self.raw, self.adapter, transact)
        return disk.data if write else out

    def list(self, image, directory=""):
        """Return regular file names and byte lengths from a native REL directory."""
        return {
            name: size for name, size in self.entries(image, directory).items() if size is not None
        }

    def entries(self, image, directory=""):
        """Use the guest's native directory iterator. Directories have size None."""
        path = directory.strip("/")
        if any(part in (".", "..") for part in path.split("/")) or any(
            c in path for c in "\x00\\:*?"
        ):
            raise ValueError("invalid directory")
        pattern = ("A:\\" + (path.replace("/", "\\") + "\\" if path else "") + "*.*").encode(
            "utf-8"
        )
        if len(pattern) >= 256:
            raise ValueError("directory name too long")

        def enumerate_files(cpu, call):
            cursor, name = 0x30008000, 0x30007A00
            cpu.mem_write(name, pattern + b"\0")
            cpu.mem_write(cursor, bytes(0x134))
            result = {}
            rc = call("nu_first", cursor, name)
            # The mount fixture checks the lower REL end status for each call.
            if rc:
                return result
            while not rc:
                record = cpu.mem_read(cursor, 0x134)
                leaf, terminator, _ = record[13:0x10D].partition(b"\0")
                if not terminator or not leaf:
                    raise ValueError("invalid directory record")
                key = leaf.decode("utf-8")
                if key not in (".", "..") and not record[0x10D] & 0x08:
                    if key in result or any(c in key for c in "/\\:*?"):
                        raise ValueError("invalid or duplicate directory entry")
                    result[key] = (
                        None
                        if record[0x10D] & 0x10
                        else int.from_bytes(record[0x120:0x124], "little")
                    )
                rc = call("nu_next", cursor)
            if call("nu_done", cursor):
                raise ValueError("directory close failed")
            return result

        return mount(MemoryDisk(image, False), self.raw, self.adapter, enumerate_files)


def main():
    import argparse
    from pathlib import Path

    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("fixture", type=Path)
    args.add_argument("adapter", type=Path)
    args.add_argument("disk", type=Path)
    args.add_argument("--exercise", action="store_true", help="test a 256 KiB file in memory")
    args.add_argument("--directory", default="", help="guest directory, defaults to root")
    args.add_argument(
        "--match",
        nargs=2,
        metavar=("NAME", "ORIGINAL"),
        help="compare a regular file with a local copy",
    )
    opts = args.parse_args()
    image = opts.disk.read_bytes()
    if image[:8] == b"PNSTX03\0":
        image = image[11 * PAGE :]
    volume = Volume(opts.fixture.read_bytes(), opts.adapter.read_bytes())
    directory = opts.directory.strip("/")
    prefix = directory + "/" if directory else ""
    entries = volume.entries(image, directory)
    files = {}
    for name, size in entries.items():
        if size is None:
            print(f"{name}/", flush=True)
        else:
            print(f"{name}  {size}", flush=True)
            files[prefix + name] = size
    original = volume.run(files, image)
    print(f"Read {sum(files.values())} bytes across {len(files)} files", flush=True)
    if opts.match:
        name, source = opts.match
        if prefix + name not in original or original[prefix + name] != Path(source).read_bytes():
            raise ValueError(f"{name} absent or differs from local copy")
        print(f"{name} matched the local copy")
    if opts.exercise:
        if "scratch.dat" in {name.lower() for name in entries}:
            raise ValueError("scratch.dat already exists")
        pattern = bytes(range(256)) * 1024
        target = prefix + "scratch.dat"
        changed = volume.run({target: pattern}, image, write=True)
        if volume.entries(changed, directory) != {**entries, "scratch.dat": len(pattern)}:
            raise ValueError("unexpected directory after remount")
        sizes = {**files, target: len(pattern)}
        if volume.run(sizes, changed) != {**original, target: pattern}:
            raise ValueError("file contents changed after remount")
        print("256 KiB and all original files matched after remount")


if __name__ == "__main__":
    main()
