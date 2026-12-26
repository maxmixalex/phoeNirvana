// Binary primitives shared by the REL factory, PNST grower and ZIP reader.
// All pages are Uint8Array views. Only newly allocated output pages may be changed.
const MiB = 1024 * 1024, B = 2048, headerPages = 11;
const sizes = [16, 32, 48, 64, 80];
const textEncoder = new TextEncoder();
const utf8 = new TextDecoder("utf-8", {fatal: true});
const bytes = s => textEncoder.encode(s);
const u16 = (p, i) => p[i] | (p[i+1] << 8);
const u32 = (p, i) => (u16(p, i) | (u16(p, i+2) << 16)) >>> 0;
function put16(p, i, v) { p[i] = v; p[i+1] = v >>> 8; }
function put(p, i, v) { put16(p, i, v); put16(p, i+2, v >>> 16); }
function words(p, i, ...values) { values.forEach((v, n) => put(p, i+4*n, v)); }
const page = (p, i) => p.subarray(i * B, (i+1) * B);
const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const magic = (p, s, i = 0) => equal(p.subarray(i, i+s.length), bytes(s));
const hex = p => Array.from(p, n => n.toString(16).padStart(2, "0")).join("");
function requireOK(condition, message = "虚拟盘结构不完整。请保留原件，重新导出后再试。") {
    if (!condition) throw new Error(message);
}

const crcTable = Uint32Array.from({length: 256}, (_, x) => {
    for (let n = 0; n < 8; n++) x = (x >>> 1) ^ (x & 1 ? 0xedb88320 : 0);
    return x;
});
function crc(p) {
    let c = 0xffffffff;
    for (let i = 0; i < p.length; i++) c = (c >>> 8) ^ crcTable[(c ^ p[i]) & 255];
    return (~c) >>> 0;
}

// PNST header, journal, and PNCZ use CRC. REL master and metadata use their own sum.
function checksum(p, pos, verify = false) {
    const copy = verify ? p.slice() : p;
    put(copy, pos, 0);
    let value;
    if (pos === 108 || pos === 60) {
        value = u32(copy, pos === 108 ? 64 : 0);
        for (let i = 0; i < copy.length; i += 4) value += u32(copy, i);
        value >>>= 0;
    } else {
        value = crc(copy);
    }
    if (verify) requireOK(value === u32(p, pos), "文件头或磁盘元数据损坏。请重新导出原件。");
    else put(p, pos, value);
}

// Mirrors tools/grow_disk.py. Validate both generations before any copy is exposed.
function inspectDisk(src) {
    const head = page(src, 0), n = u32(head, 20);
    const size = n / 512, family = head[46];
    requireOK(magic(head, "PNSTX03\0") && u32(head, 8) === 3 && sizes.includes(size)
        && u32(head, 12) === B && u32(head, 16) === B && u32(head, 24) === 4
        && u32(head, 28) === B * headerPages && src.length === (headerPages + n) * B);
    const uid = head.subarray(32, 48);
    requireOK(hex(uid.subarray(0,14)) === "2026121000000000000000000000"
        && [1, 2].includes(family) && uid[15] === size, "暂不支持此磁盘系列。");
    checksum(head, 52, true);
    const sector = i => page(src, headerPages+i);
    const master = sector(0), old = n / 8192 + 1;
    requireOK(magic(master, "MAST", 64) && u32(master,68) === 0x010d047e
        && u32(master,72) === B && u32(master,76) === n && u32(master,96) === old);
    checksum(master, 108, true);
    const first = u32(master,80) - old, end = u32(master,84);
    requireOK(first > 0 && end === first+2*old+1 && end < n);
    const banks = [0, 1].map(k => {
        const start = first+k*(old+1);
        const meta = sector(start+old);
        checksum(meta, 60, true);
        requireOK(magic(meta, "META") && u32(meta,16) === first && u32(meta,20) === first+old+1
            && u32(meta,24) + u32(meta,28) === n && u32(meta,8) < n && u32(meta,12) < n);
        const maps = Array.from({length: old}, (_, i) => sector(start+i));
        requireOK(maps.every((p, i) => magic(p,"IMAP") && ((u32(meta,64) >>> (2*i)) & 3) < 2));
        return {maps, meta};
    });
    const latest = u32(banks[1].meta, 4) > u32(banks[0].meta, 4) ? 1 : 0;
    const free = u32(banks[latest].meta, 24) * B;
    const generations = [1,6].map(i => u32(page(src,i), 16));
    requireOK(Math.abs(generations[0] - generations[1]) === 1);
    const records = [1,6].map((i,k) => {
        const rec = page(src,i);
        checksum(rec,64,true);
        requireOK(magic(rec,"PNSTJR03") && u32(rec,8) === 1 && u32(rec,20) === 1
            && generations[k] % 2 === k && equal(rec.subarray(48,64),uid));
        const at = u32(rec,32), count = u32(rec,36);
        requireOK(count >= 1 && count <= 4 && at+count <= n && u32(rec,40) === count*B);
        const data = src.subarray((i+1)*B,(i+1+count)*B);
        requireOK(crc(data) === u32(rec,44));
        if (generations[k] === Math.max(...generations)) {
            requireOK(equal(data, src.subarray((headerPages+at)*B,(headerPages+at+count)*B)),
                "有尚未写回的更改。请先用原配启动器正常启动并退出，再导出虚拟盘。");
        }
        return {i, at, count};
    });
    return {n, size, family, free, old, first, end, banks, records};
}

function grow(src, target) {
    const {n, size, old, first, end, banks, records} = inspectDisk(src);
    requireOK(sizes.includes(target) && target > size, "请选择更大的容量。");
    const m = target * 512, next = m / 8192 + 1;
    const out = new Uint8Array((headerPages + m)*B);
    out.set(src);
    const head = page(out,0);
    put(head,20,m);
    head[47] = target;
    checksum(head,52);
    const sector = i => page(out,headerPages+i);
    const master = sector(0);
    banks.forEach(({maps,meta},k) => {
        const dest = n+k*(next+1);
        const copied = Array.from({length: next}, (_,i) => {
            const map = sector(dest+i);
            map.set(i < old ? maps[i] : bytes("IMAP"));
            return map;
        });
        function mark(start, stop, state) {
            for (let lba=start; lba<stop; lba++) {
                const map = copied[Math.floor(lba/8160)], idx = 8 + Math.floor(lba%8160/4);
                const shift = 2*(lba%4);
                map[idx] = (map[idx] & ~(3 << shift)) | (state << shift);
            }
        }
        mark(first,end+1,0);
        mark(n,n+2*(next+1),2);
        const copy = sector(dest+next), used = u32(meta,28) + 2*(next-old);
        copy.set(meta);
        words(copy,16,n,n+next+1,m-used,used);
        checksum(copy,60);
        put(master,80+4*k,dest+next);
    });
    put(master,76,m);
    put(master,96,next);
    checksum(master,108);
    for (const {i, at, count} of records) {
        const rec = page(out,i);
        if (!at) {
            page(out,i+1).set(master);
            put(rec,44,crc(out.subarray((i+1)*B,(i+1+count)*B)));
        }
        rec[63] = target;
        checksum(rec,64);
    }
    return out;
}

function inspectPayload(src) {
    const bad = "系统 payload 不完整或格式不受支持。";
    const head = src.subarray(0,128);
    requireOK(magic(head,"PNCZ") && u32(head,4) === 0x800001 && src.length >= 146, bad);
    checksum(head,104,true);
    const packed = u32(head,12), raw = u32(head,16), model = u32(head,108);
    const ram = u32(head,120), cm = packed+128;
    requireOK([1,2].includes(model) && ram === (model === 1 ? 64 : 32)*MiB
        && raw > 0 && raw < (model === 1 ? 40 : 24)*MiB && packed >= 18
        && cm <= src.length && crc(src.subarray(128,cm)) === u32(head,36), bad);
    // A combined file adds a length-prefixed LZ4 stream. Walk its frame
    // boundaries without decompressing or executing either system image.
    const cx = magic(src,"PNL4",cm);
    let base = cm;
    if (cx) {
        const expanded = u32(src,cm+4), block = 65536;
        requireOK(model === 2 && expanded === 23*MiB,bad);
        base += 8;
        for (let done=0; done<expanded; done+=block) {
            const length = u32(src,base);
            base += 4+length;
            requireOK(length && length <= block+Math.floor(block/255)+16 && base <= src.length,bad);
        }
    }
    const pages = src.length-base;
    requireOK(pages % B === 0,bad);
    return {model, packed, raw, ram, base, pages, cx};
}
