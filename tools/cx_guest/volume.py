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
                    raise ValueError(f"REL {pc:#x} {r}")
                return r

            name, buf = 0x30007A00, 0x30200000
            output = {}
            for key, data in files.items():
                filename = ("A:/" + key).encode("ascii")
                if len(filename) > 90:
                    raise ValueError(key)
                cpu.mem_write(name, filename + b"\0")
                fd = invoke(0x10492C18, name, 0x32 if write else 0, 0o600)
                result = bytearray()
                size = len(data) if write else data
                for pos in range(0, size, 32768):
                    n = min(32768, size - pos)
                    if write:
                        cpu.mem_write(buf, data[pos : pos + n])
                        transferred = invoke(0x10494B54, fd, buf, n)
                    else:
                        transferred = invoke(0x10493DF0, fd, buf, n)
                        result.extend(cpu.mem_read(buf, n))
                    if transferred != n:
                        raise ValueError(f"short transfer for {key} at {pos}")
                if not write and invoke(0x10493DF0, fd, buf, 1) != 0:
                    raise ValueError(f"unexpected file size for {key}")
                if invoke(0x10491CA8, fd) != 0:
                    raise ValueError(f"close failed for {key}")
                output[key] = bytes(result)
            return output

        out = mount(disk, self.raw, self.adapter, transact)
        return disk.data if write else out
