/* Model-only boundary below original REL/FX wrapper; no hardware output. */
typedef unsigned int u32;
typedef int (*transport)(u32 op, u32 lba, u32 count, void* buffer);
static transport exchange;
static u32 sector_count, expected_disk, ram_start, ram_end;
int plb_init(transport fn, u32 disk, u32 sectors, u32 low, u32 high) {
    if (!fn || !disk || !sectors || low >= high)
        return -1;
    exchange = fn;
    expected_disk = disk;
    sector_count = sectors;
    ram_start = low;
    ram_end = high;
    return 0;
}
static u32 io(u32 op, void* disk, u32 lba, u32 count, void* buffer) {
    u32 p = (u32)buffer, done = 0;
    if (!exchange || (u32)disk != expected_disk || !count || lba >= sector_count ||
        count > sector_count - lba || count > 0x1fffff || p < ram_start || p >= ram_end ||
        (count << 11) > ram_end - p)
        return 0;
    while (done < count) {
        u32 n = count - done;
        if (n > 4)
            n = 4;
        if (exchange(op, lba + done, n, (void*)(p + (done << 11))))
            return 0;
        done += n;
    }
    return done;
}
u32 plb_read(void* disk, u32 lba, u32 count, void* buffer) {
    return io(1, disk, lba, count, buffer);
}
u32 plb_write(void* disk, u32 lba, u32 count, void* buffer) {
    return io(2, disk, lba, count, buffer);
}
int plb_sync(void) {
    return exchange ? exchange(3, 0, 0, (void*)0) : -1;
}
int plb_discard(void* disk, u32 lba, u32 count) {
    if (!exchange || (u32)disk != expected_disk || !count || lba >= sector_count ||
        count > sector_count - lba)
        return -1;
    return exchange(4, lba, count, (void*)0);
}
