// boot.pnmi.tns belongs to the launcher. Only display existing associations.
function validStem(name) {
    return /^[a-z0-9_. -]{1,24}$/i.test(name) && !/^[. ]|[. ]$/.test(name);
}
function validFile(name, ext) {
    return name.toLowerCase().endsWith(ext) && validStem(name.slice(0,-ext.length))
        && name.toLowerCase() !== "backup.pnsc.tns";
}
function inspectProfiles(data) {
    const length = 696, width = 40;
    const bad = "没有可读取的启动记录。请检查 boot.pnmi.tns 是否完整。";
    requireOK(data.length >= length && data.length <= 2*length,bad);
    const result = [];
    for (let at=0; at+length <= data.length; at+=length) {
        const rec = data.subarray(at,at+length), generation = u32(rec,8);
        if (!generation || !magic(rec,"PNMI0001") || crc(rec.subarray(0,692)) !== u32(rec,692)) continue;
        function field(i) {
            const raw = rec.subarray(i,i+width);
            const end = raw.indexOf(0);
            return end === -1 ? "?" : String.fromCharCode(...raw.subarray(0,end));
        }
        const pairs = [], last = field(12);
        for (let i=52; i<692; i+=80) {
            const disk = field(i), payload = field(i+width);
            if (disk || payload) pairs.push({disk,payload});
        }
        if (!pairs.every(p => validFile(p.disk,".pnsc.tns") && validFile(p.payload,".pncz.tns"))) continue;
        if (last && !pairs.some(p => p.disk.toLowerCase() === last.toLowerCase())) continue;
        result.push({generation, last, pairs});
    }
    requireOK(result.length,bad);
    return result.length === 2 && ((result[1].generation-result[0].generation)|0) > 0
        ? result[1] : result[0];
}

function diskName(str) {
    const name = str.trim().replace(/\.pnsc(\.tns)?$/i,"").trim().toLowerCase();
    requireOK(validStem(name), "名称限 1–24 个英文字母、数字、短横线、下划线，内部可有空格或点。");
    requireOK(!/^(backup$|(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$))/.test(name),
        "此名称已保留，请换一个。");
    return name + ".pnsc.tns";
}
