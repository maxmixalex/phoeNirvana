// Construct the same new, unmounted 16 MiB REL volume as cx_guest/factory.py.
// Larger CX volumes use the ordinary grow path. No pre-existing image is modified.
function freshCX([os, embed], target) {
    const n = 8192, countPerPage = (B-64)/4;
    const out = new Uint8Array((headerPages+n)*B);
    const volume = out.subarray(headerPages*B), sector = i => page(volume,i);
    const master = sector(0);
    master.set(bytes("MAST"),64);
    words(master,68,0x010d047e,B,n,3,6,0xb4758000,0x11ef9,2);
    checksum(master,108);

    function inode(lba, id, length, flags) {
        const block = sector(lba);
        block.set(bytes("INOD"));
        words(block,4,id,length,0);
        for (const at of [16,24,32]) words(block,at,0xb4758000,0x11ef9);
        put(block,40,flags);
        return block;
    }
    function pointers(block, first, count) {
        block.fill(255,64);
        for (let i=0; i<count; i++) put(block,64+4*i,first+i);
    }
    const items = [
        ["phoe-os.tco2",0xa5a0,os],
        ["phoe-embed.zip",0x973c,embed],
        ["phoe-log.bin",0xa63c,new Uint8Array(2*MiB).fill(255)]
    ];
    const root = inode(8,2,48*items.length,0x11040);
    const index = [0x58444e49,7,8,0,0];
    let cursor = 9;
    items.forEach(([name,key,data],pos) => {
        const count = Math.ceil(data.length/B), groups = Math.ceil(count/countPerPage);
        const id = index.length, start = cursor + 1 + groups;
        requireOK(groups > 1 && groups <= countPerPage && start+count <= n, "更新包过大。");
        pointers(inode(cursor,id,data.length,0x10102),id+1,groups);
        index.push(cursor++);
        const entry = root.subarray(64+48*pos,112+48*pos);
        entry[0] = 0x80;
        put16(entry,1,key);
        entry[3] = 48;
        entry[7] = name.length*2;
        entry[9] = 1;
        entry[11] = id;
        entry[16] = 2;
        entry[32] = 1;
        for (let i=0; i<name.length; i++) entry[18+i*2+(i>=7 ? 2 : 0)] = name.charCodeAt(i);
        for (let group=0; group<groups; group++) {
            const block = sector(cursor), at = group*countPerPage;
            block.set(bytes("INDI"));
            put(block,4,index.length);
            pointers(block,start+at,Math.min(countPerPage,count-at));
            index.push(cursor++);
        }
        volume.set(data,start*B);
        cursor = start+count;
    });
    words(inode(7,1,index.length*4,0x10140),64,...index);
    for (const bank of [0,1]) {
        for (const segment of [0,1]) {
            const map = sector(1+bank*3+segment);
            map.set(bytes("IMAP"));
            for (let i=0; i<Math.min(cursor-8160*segment,8160); i++)
                map[8+(i>>2)] |= 2 << (2*(i%4));
        }
        const meta = sector(3+bank*3);
        meta.set(bytes("META"));
        words(meta,4,2+bank,7,cursor,1,4,n-cursor,cursor,0,4);
        meta[64] = bank*5;
        checksum(meta,60);
    }
    const head = page(out,0);
    head.set(bytes("PNSTX03"));
    words(head,8,3,B,B,n,4,headerPages*B);
    head.set([0x20,0x26,0x12,0x10],32);
    head.set([2,16,1],46);
    checksum(head,52);
    for (const slot of [0,1]) {
        const i = 1+slot*5, rec = page(out,i);
        const at = n-8+slot*4, gen = n/4+slot;
        const data = volume.subarray(at*B,(at+4)*B);
        rec.set(bytes("PNSTJR03"));
        words(rec,8,1,B,gen,1,gen,0,at,4,data.length,crc(data));
        rec.set(head.subarray(32,48),48);
        checksum(rec,64);
        out.set(data,(i+1)*B);
    }
    return target === 16 ? out : grow(out,target);
}

// A full setup payload includes a sector dictionary. Its run table lives in
// the paired launcher's disk_family.h, not in the PNCZ header.
function fits(info, table) {
    return table && info.model === 2 && (!info.cx || table.cx)
        && info.pages === table.length + (info.cx ? table.cx.length : 0);
}
async function freshPayload(src, target, metadata, cx) {
    const info = inspectPayload(src);
    requireOK(fits(info,metadata) && (!cx || info.cx), "此 payload 缺少所选机型的建盘数据。");
    if (metadata.setups) {
        requireOK(await compactCM(src,info,metadata), "完整 payload 校验失败。请重新选择原文件。");
    }
    const table = cx ? metadata.cx : metadata;
    const base = info.base + (cx ? metadata.length : 0);
    const i = sizes.indexOf(target);
    requireOK(i >= 0 && table.runs[i], "模板不包含此容量。");
    const out = new Uint8Array(target*MiB + headerPages*B);
    let cursor = 0;
    for (const [pos, count] of table.runs[i]) {
        const length = count*B;
        if (pos === 1) out.fill(255,cursor,cursor+length);
        else if (pos > 1) {
            const start = base+(pos-2)*B;
            out.set(src.subarray(start,start+length),cursor);
        }
        cursor += length;
    }
    requireOK(cursor === out.length && hex(new Uint8Array(await crypto.subtle.digest("SHA-256",out)))
        === table.hashes[i], "建盘数据与模板不符。请检查是否选用了完整的原配 payload。");
    return out;
}

function freshCM(src, target, table) {
    return freshPayload(src, target, table, false);
}

// Preserve every startup stream verbatim. Drop only complete dictionaries
// from files whose complete build-time digest and prefix length both match.
async function compactCM(src, info, table) {
    if (!table?.setups || !fits(info,table)
        || src.length !== info.base + info.pages) return null;
    const digest = hex(new Uint8Array(await crypto.subtle.digest("SHA-256",src)));
    const base = table.setups[digest];
    return base === info.base ? src.subarray(0,base) : null;
}
