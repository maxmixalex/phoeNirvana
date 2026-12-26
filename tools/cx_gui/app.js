const $ = id => document.getElementById(id);
const {MiB, sizes} = DiskTool;
const format = n => (n/MiB).toFixed(1)+" MiB";
const family = n => n === 1 ? "CAS" : "非 CAS";
const modes = {
    create:{
        title:"将更新包"+(casTable ? "或完整 payload " : "")+"拖到这里",
        hint:casTable?.cx ? "CM-C CAS 和一代 CX 非 CAS 通用 .pncz.tns，或 .tco2 更新包"
            : casTable ? "CX II 非 CAS .tco2 或 CM-C CAS .pncz.tns" : "CX II 非 CAS 6.4.0.74 的 .tco2",
        action:"创建并下载", note:"仅生成虚拟盘，启动还需匹配的系统 payload。",
        accept:casTable ? ".tco2,.pncz,.tns" : ".tco2"
    },
    grow:{
        title:"将原虚拟盘拖到这里", hint:"支持 CAS 和非 CAS 的 .pnsc.tns 文件",
        action:"下载扩容副本", note:"保留原文件，另存一份更大的虚拟盘。",
        accept:".pnsc,.tns"
    },
    view:{
        title:"将启动记录或文件拖到这里", hint:"可多选 boot.pnmi.tns、磁盘和 payload",
        note:"配对关系来自启动记录。仅凭文件名无法判断能否启动。",
        accept:".pnsc,.pncz,.tns"
    }
};
let mode, current, busy = false, target = 16;
const nav = document.querySelectorAll("nav button");
$("cmHelp").hidden = !casTable;
if (casTable?.cx) $("cmHelp").textContent = "通用完整 payload 可以为两种机型建盘。建盘时选择实际机型，两种磁盘不能互换。";
$("liteHelp").hidden = !casTable?.setups;
function report(message = "", error = false) {
    $("message").hidden = !message;
    $("message").textContent = message;
    $("message").classList.toggle("error",error);
}
function render() {
    for (const button of nav) {
        button.setAttribute("aria-pressed",String(button.dataset.mode === mode));
        button.disabled = busy;
    }
    const view = mode === "view", min = current?.size || 0;
    $("pick").disabled = $("name").disabled = busy;
    $("slim").hidden = busy || !current?.lite;
    if (current?.lite) $("saving").textContent = "已有磁盘？精简后可省 "+format(current.saving)+"。";
    $("hosts").hidden = !current?.unified;
    for (const button of $("models").children) {
        button.disabled = busy;
        button.setAttribute("aria-pressed", String(current?.host === button.value));
    }
    $("browse").textContent = current ? "重新选择" : "选择文件";
    $("settings").hidden = $("save").hidden = view || min === 80;
    $("action").textContent = busy ? "处理中…" : modes[mode].action;
    $("save").disabled = busy || !current || (current.unified && !current.host);
    for (const item of $("sizes").children) {
        item.setAttribute("aria-pressed",String(Number(item.value) === target));
        item.disabled = busy || Number(item.value) <= min;
    }
}
function switchMode(next) {
    if (busy) return;
    mode = next;
    const info = modes[mode];
    current = null;
    target = mode === "grow" ? 32 : 16;
    $("file").multiple = mode === "view";
    $("file").accept = info.accept;
    $("source").textContent = info.title;
    $("hint").textContent = info.hint;
    $("note").textContent = info.note;
    $("info").replaceChildren();
    $("name").value = mode === "grow" ? "disk-larger" : "main";
    report();
    render();
}
function details(tag,parent,value) {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.append(node);
    return node;
}
function row(table,left,right) {
    const line = details("div",table,"");
    details("dt",line,left);
    details("dd",line,right);
}
function inspectResult(items) {
    const profiles = items.find(f => f.type === "pnmi");
    const files = items.filter(f => f.type !== "pnmi");
    const area = $("info");
    if (profiles) {
        const {last,pairs} = profiles.info;
        details("h2",area,last ? "默认磁盘 · "+last : "尚未指定默认磁盘");
        const table = details("dl",area,"");
        for (const pair of pairs) row(table,pair.disk,"→ "+pair.payload);
        if (!pairs.length) details("p",area,"记录中还没有配对。");
    }
    if (files.length) {
        details("h2",area,"所选文件");
        const table = details("dl",area,"");
        for (const {name,type,info} of files) {
            if (type === "pnsc") {
                row(table,name,family(info.family)+" · "+info.size+" MiB · 剩余 "+format(info.free));
            } else {
                const summary = info.cx ? "通用 · CM-C CAS / 一代 CX 非 CAS"
                    : info.ram/MiB+" MiB RAM · 展开 "+format(info.raw);
                row(table,name,summary+(info.pages ? " · 带建盘数据" : " · 仅供启动"));
            }
        }
        if (!profiles) details("p",area,"同时选择 boot.pnmi.tns 即可查看默认磁盘和已保存的配对。");
    }
}
async function readFile(file) {
    const ext = file.name.toLowerCase().match(/\.(pnmi|pnsc|pncz|tco2)(?:\.tns)?$/)?.[1];
    const max = {pnmi:1392,pnsc:80*MiB+22528,pncz:40*MiB,tco2:48*MiB};
    if (!ext || file.size > max[ext] || !file.size) throw new Error("不支持此文件或文件大小不符。");
    const src = new Uint8Array(await file.arrayBuffer());
    return {src, type:ext, name:file.name};
}
async function select(files) {
    if (!files.length || busy) return;
    if (files.length > 1 && mode !== "view") switchMode("view");
    if (files.length === 1) {
        const name = files[0].name;
        if (/\.pnmi(\.tns)?$/i.test(name)) switchMode("view");
        if (/\.pnsc(\.tns)?$/i.test(name) && mode === "create") switchMode("grow");
        if (/\.tco2$/i.test(name) && mode !== "create") switchMode("create");
    }
    const oldName = $("name").value, oldTarget = target;
    switchMode(mode);
    if (mode === "create") {
        $("name").value = oldName;
        target = oldTarget;
    }
    busy = true;
    render();
    $("source").textContent = "正在读取…";
    try {
        if (mode === "view") {
            if (files.length > 17) throw new Error("一次最多选择 17 个文件。");
            const items = [];
            let lite = null;
            for (const file of files) {
                const {type,src,name} = await readFile(file);
                if (type === "tco2") throw new Error("请在新建磁盘中打开更新文件。");
                if (type === "pnmi" && items.some(f => f.type === type))
                    throw new Error("请只选择一份启动记录。");
                const inspect = {pnmi:DiskTool.inspectProfiles,pnsc:DiskTool.inspectDisk,pncz:DiskTool.inspectPayload};
                const info = inspect[type](src);
                if (type === "pncz" && files.length === 1)
                    lite = await DiskTool.compactCM(src,info,casTable);
                // Do not retain views of the disk when inspecting multiple images.
                items.push({type,name,info:type === "pnsc"
                    ? {size:info.size,free:info.free,family:info.family} : info});
            }
            inspectResult(items);
            $("source").textContent = "已读取 "+files.length+" 个文件";
            current = {type:"view",lite,saving:lite ? files[0].size-lite.length : 0};
        } else {
            const {src,type,name} = await readFile(files[0]);
            let hint;
            if (mode === "grow") {
                if (type !== "pnsc") throw new Error("请选择原虚拟盘 .pnsc.tns。");
                const {size,free,family:id} = DiskTool.inspectDisk(src);
                hint = family(id)+" · "+size+" MiB · 剩余 "+format(free);
                const stem = name.split(/\.pnsc(\.tns)?$/i)[0].slice(0,17).trim().toLowerCase();
                $("name").value = stem+"-larger";
                target = sizes.find(n => n > size);
                if (!target) report("这块盘已达到 80 MiB，无需扩容。");
                current = {src,type,size,name};
            } else if (type === "tco2") {
                const {data,declared} = await DiskTool.loadUpdate(src);
                hint = "CX II 非 CAS · 6.4.0.74 · 系统映像展开后 "+format(declared);
                $("note").textContent = "适用于一代 CX 非 CAS。虚拟盘只包含系统资源。";
                current = {type,data};
            } else if (type === "pncz" && casTable) {
                const payload = DiskTool.inspectPayload(src);
                const unified = payload.cx;
                if (payload.model !== 2 || (unified && !casTable.cx) ||
                    payload.pages !== casTable.length + (unified ? casTable.cx.length : 0))
                    throw new Error("请选择原配完整 payload。精简版不含建盘数据。");
                hint = unified ? "通用完整包 · 可为两种机型建盘"
                    : "CM-C CAS · 完整 payload · "+format(payload.ram)+" RAM";
                const lite = await DiskTool.compactCM(src,payload,casTable);
                if (casTable.setups && !lite)
                    throw new Error("所选文件与原配完整 payload 不符。请检查文件是否完整。");
                if (unified) $("note").textContent = "请选择实际机型。两种磁盘不能互换。";
                current = {type,src,lite,unified,saving:payload.pages};
            } else throw new Error("请选用"+modes.create.hint+"。");
            $("source").textContent = name;
            $("hint").textContent = hint;
        }
    } catch (error) {
        $("source").textContent = modes[mode].title;
        report(error.message,true);
    } finally {
        busy = false;
        render();
    }
}
function saveBlob(disk,filename) {
    const a = document.createElement("a");
    const url = URL.createObjectURL(new Blob([disk],{type:"application/octet-stream"}));
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url),30000);
}
$("compact").onclick = () => {
    if (busy || !current?.lite) return;
    saveBlob(current.lite,"payload-lite.pncz.tns");
    report("已生成 payload-lite.pncz.tns。在计算器上替换时沿用原 payload 文件名，保留电脑上的完整包。");
};
async function download() {
    if (busy || !current || mode === "view" || $("save").disabled) return;
    busy = true;
    report();
    render();
    try {
        const filename = DiskTool.diskName($("name").value);
        if (current.name?.toLowerCase() === filename)
            throw new Error("请给扩容副本取另一个名字，以便保留原盘。");
        $("name").value = filename.slice(0,-9);
        const disk = mode === "grow" ? DiskTool.grow(current.src,target)
            : current.type === "tco2" ? DiskTool.freshCX(current.data,target)
            : await DiskTool.freshPayload(current.src,target,casTable,current.host === "cx");
        saveBlob(disk,filename);
        report("已生成 "+filename+"（"+target+" MiB）。请在浏览器下载列表中查看。");
    } catch (error) {
        report(error.message,true);
    } finally {
        busy = false;
        render();
    }
}
for (const button of $("models").children) button.onclick = () => {
    if (busy || !current?.unified) return;
    current.host = button.value;
    report();
    render();
};
for (const size of sizes) {
    const button = document.createElement("button");
    button.value = size;
    button.textContent = size;
    details("small",button,"MiB");
    button.onclick = () => { target = size; report(); render(); };
    $("sizes").append(button);
}
for (const button of nav) button.onclick = () => {
    if (button.dataset.mode !== mode) switchMode(button.dataset.mode);
};
$("name").oninput = () => report();
$("name").onkeydown = event => {
    if (event.key === "Enter" && !event.isComposing) download();
};
$("pick").onclick = () => $("file").click();
$("save").onclick = download;
$("file").onchange = event => {
    const files = Array.from(event.target.files);
    event.target.value = "";
    select(files);
};
window.ondragover = event => {
    event.preventDefault();
    document.body.classList.add("drag");
};
window.ondragleave = event => {
    if (!event.relatedTarget) document.body.classList.remove("drag");
};
window.ondrop = event => {
    event.preventDefault();
    document.body.classList.remove("drag");
    select(Array.from(event.dataTransfer.files));
};
switchMode("create");
