// Only the three resource archives and the small sample list are read.
// No OS executable is extracted or evaluated. See tools/cx_guest/package.py.
function zip(data) {
    const bad = "资源包损坏或格式不符。请使用 CX II 非 CAS 的原始 .tco2。";
    let end = data.length-22;
    for (; end >= Math.max(0, data.length-65557); end--) {
        if (u32(data,end) === 0x06054b50 && end+22+u16(data,end+20) === data.length) break;
    }
    requireOK(end >= 0 && end >= data.length-65557 && !u32(data,end+4),bad);
    let pos = u32(data,end+16);
    const count = u16(data,end+10), entries = new Map();
    requireOK(count > 0 && count <= 8192 && pos + u32(data,end+12) === end,bad);
    for (let i=0; i<count; i++) {
        requireOK(pos+46 <= end && u32(data,pos) === 0x02014b50,bad);
        const len = u16(data,pos+28);
        const name = utf8.decode(data.subarray(pos+46,pos+46+len));
        requireOK(!entries.has(name),bad);
        entries.set(name,pos);
        pos += 46 + len + u16(data,pos+30) + u16(data,pos+32);
    }
    requireOK(pos === end,bad);
    async function read(name, limit) {
        const p = entries.get(name);
        requireOK(p !== undefined,bad);
        const start = u32(data,p+42), method = u16(data,p+10);
        const size = u32(data,p+24), packed = u32(data,p+20);
        const from = start+30+u16(data,start+26)+u16(data,start+28);
        requireOK(size > 0 && size <= limit && u32(data,start) === 0x04034b50
            && from+packed <= u32(data,end+16) && !(u16(data,p+8)&1)
            && method === u16(data,start+8) && [0,8].includes(method)
            && utf8.decode(data.subarray(start+30,start+30+u16(data,start+26))) === name,bad);
        let result = data.subarray(from,from+packed);
        if (method === 8) {
            let unzip;
            try { unzip = new DecompressionStream("deflate-raw"); }
            catch { throw new Error("当前浏览器不支持本地解压。请用新版 Edge、Chrome 或 Firefox 打开。"); }
            const reader = new Blob([result]).stream().pipeThrough(unzip).getReader();
            result = new Uint8Array(size);
            let total = 0;
            try {
                while (true) {
                    const {value,done} = await reader.read();
                    if (done) break;
                    requireOK(total + value.length <= size,bad);
                    result.set(value,total);
                    total += value.length;
                }
            } finally { await reader.cancel().catch(() => {}); }
            requireOK(total === size,bad);
        }
        requireOK(result.length === size && crc(result) === u32(data,p+16),bad);
        return result;
    }
    return {entries, read};
}

// Match the deterministic ZIP_STORED layout of Python's ZipInfo.
function resourceZip(items) {
    const local = [], central = [];
    let offset = 0, length = 0;
    for (const [key,value] of items) {
        const name = bytes(key), file = new Uint8Array(30+name.length);
        const index = new Uint8Array(46+name.length);
        put(file,0,0x04034b50);
        put16(file,4,20);
        put16(file,12,33);
        words(file,14,crc(value),value.length,value.length);
        put16(file,26,name.length);
        file.set(name,30);
        put(index,0,0x02014b50);
        put16(index,4,0x314);
        index.set(file.subarray(4,30),6);
        put16(index,40,0o100444);
        put(index,42,offset);
        index.set(name,46);
        local.push(file,value);
        central.push(index);
        offset += file.length + value.length;
        length += index.length;
    }
    const out = new Uint8Array(offset+length+22);
    let cursor = 0;
    for (const blob of [...local,...central]) {
        out.set(blob,cursor);
        cursor += blob.length;
    }
    words(out,cursor,0x06054b50,0,items.length * 65537,length,offset);
    return out;
}

async function resources(src) {
    const pkg = zip(src);
    const bad = "请选用 CX II 非 CAS 6.4.0.74 的 .tco2 更新文件。";
    requireOK(pkg.entries.keys().next().value === "manifest.txt",bad);
    const header = utf8.decode(await pkg.read("manifest.txt",16384)).split(/\r?\n/);
    requireOK(/^#\s*TI-Nspire\.tco2\s*$/.test(header[0]) && header[1]?.trim() === "6.40.74",bad);
    const items = [];
    for (const key of ["samples.zip","resources.zip","embedresources.zip"]) {
        const data = await pkg.read(key,8*MiB), nested = zip(data);
        if (key === "samples.zip") {
            const rows = utf8.decode(await nested.read("copysamples",128*1024))
                .replace(/\r?\n$/,"").split(/\r?\n/);
            requireOK(rows.length > 0 && !(rows.length%2)
                && rows.every((s,i) => i%2 || nested.entries.has("locales/"+s)), "示例文档不完整。");
        }
        items.push([key,data]);
    }
    return [resourceZip(items),items[2][1]];
}
