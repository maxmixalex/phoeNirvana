"""Offline file:// Chromium check with real IndexedDB and a synthetic USB device."""

import json
import os
import struct
import tempfile
import zlib
from pathlib import Path

from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent
cable = r"""
({fingerprint=123, until, pauseAt, warnAt, osWord=0x103b1860})=>{
 const {encode,decode,HOST,CALC,PAGE,TOTAL,SERVICE,be16,bytes,app,view,crc32}=PN;
 const peer=0x8050;
 let q=[encode(0,0x4003,0,0x4003,1,0,bytes(0x0f,0xec))],sn=1,at=0,crc;
 const reply=data=>{q.push(encode(CALC,peer,HOST,SERVICE,sn,0,data));sn=sn===255?1:sn+1;};
 const next=()=>{
   if(at===TOTAL){
    reply(app('DONE',window.readFrom,TOTAL-window.readFrom));return;
   }
   if(at===until)return;
   const d=new Uint8Array(PAGE).fill(at%251);crc=crc32(d);
   for(let i=0;i<PAGE;){
     const n=Math.min(242,PAGE-i),row=new Uint8Array(12+n);
     row.set(app('DATA',at,i|(n<<16)));row.set(d.subarray(i,i+n),12);
     reply(row);i+=n;
   }
   reply(app(at===warnAt?'END1':at===warnAt+1?'END2':'ENDP',at,crc));
 };
 const dev={
  opened:false,configuration:{configurationValue:1,interfaces:[{interfaceNumber:1,alternate:{alternateSetting:0,interfaceClass:255,
  endpoints:[{type:'bulk',direction:'in',endpointNumber:1,packetSize:64},{type:'bulk',direction:'out',endpointNumber:2,packetSize:64}]}}]},
  async open(){this.opened=true},async close(){this.opened=false;window.closedDevice=true},
  async claimInterface(n){if(n!==1)throw Error('interface');},
  async transferIn(ep,n){
    if(ep!==1)throw Error('unexpected input');
    if(!q.length)throw new DOMException('Disconnected','NetworkError');
    const data=q[0].slice(0,n);
    if(data.length===q[0].length)q.shift();else q[0]=q[0].subarray(n);
    return {status:'ok',data:view(data)};
  },
  async transferOut(ep,buf){
    if(ep!==2)throw Error('unexpected output');
    const p=decode(buf);
    if(!p.ack){
     const d=p.data,tag=String.fromCharCode(...d.slice(0,4)),v=view(d);
     if(p.ds===0x4003)reply(app('PN30',2,1,TOTAL,PAGE,254,osWord,fingerprint));
     else {
       q.push(encode(CALC,255,HOST,SERVICE,p.seq,10,be16(peer)));
       if(tag==='READ'){
         window.readFrom=at=v.getUint32(4,true);
         if(v.getUint32(8,true)!==TOTAL-at)throw Error('bad range');
         next();
       }else if(tag==='ACK!'){
         if(v.getUint32(4,true)!==at||v.getUint32(8,true)!==crc)throw Error('wrong page ack');
         at++;
         if(at===pauseAt)document.querySelector('#pause').click();
         next();
       }else if(tag==='STOP')window.stopped=true;
       else throw Error('unexpected tag '+tag);
     }
    }
    return {status:'ok',bytesWritten:buf.length};
  }
 };
 window.closedDevice=false;window.readFrom=null;window.stopped=false;
 Object.defineProperty(navigator,'usb',{configurable:true,value:{requestDevice:async()=>dev}});
}
"""
writer = """()=>{
 window.saved=0;window.written=false;
 window.showSaveFilePicker=async({suggestedName})=>{window.outName=suggestedName;return {createWritable:async()=>({
  async write(data){
   for(let i=0;i<data.length;i++){
    if(data[i]!==Math.floor(window.saved/PN.PAGE)%251)throw Error('unexpected bytes at '+window.saved);
    window.saved++;
   }
  },async close(){window.written=true},async abort(){}
 })}};
}"""
with sync_playwright() as p:
    opt = {"executable_path": os.environ["CHROME"]} if "CHROME" in os.environ else {}
    b = p.chromium.launch(**opt, args=["--disable-gpu"])
    context = b.new_context(viewport={"width": 900, "height": 740}, accept_downloads=True)
    pg = context.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("request", lambda r: errors.append(r.url) if r.url.startswith("http") else None)
    pg.goto((root / "nand.html").as_uri())
    pg.wait_for_selector("#start:enabled")

    def run(options):
        pg.evaluate(cable, options)
        pg.click("#start")
        pg.wait_for_selector("#pause[hidden]", state="attached")
        assert pg.evaluate("window.closedDevice")
        print(pg.inner_text("#status"), pg.inner_text("#count"), flush=True)

    def save(size):
        pg.evaluate(writer)
        pg.click("#save")
        pg.wait_for_selector("#save:enabled")
        assert pg.evaluate("window.written"), pg.inner_text("#status")
        assert pg.evaluate("window.saved") == size * 2112
        assert (".partial" in pg.evaluate("window.outName")) == (size < 65536)

    if os.environ.get("REVIEW"):
        pg.screenshot(path=str(root / ".deps/start.png"))
    run({"until": 135})
    assert pg.evaluate("window.readFrom") == 0
    save(135)
    pg.reload()
    pg.wait_for_selector("#start:enabled")
    assert "135 /" in pg.inner_text("#count")
    run({"fingerprint": 124})
    assert pg.evaluate("window.stopped && window.readFrom===null")
    run({"pauseAt": 145})
    assert pg.evaluate("window.stopped && window.readFrom===135")
    save(146)

    # Reuse the normal append code to fill the middle. This avoids constructing
    # three million synthetic USB transfers just for the download test.
    pg.evaluate("""async()=>{
      const db=await Backup.open();let s=await Backup.load(db);
      const stale=s;
      while(s.pages<65534){
       const rows=Math.min(128,65534-s.pages),d=new Uint8Array(rows*PN.PAGE);
       for(let i=0;i<rows;i++)d.fill((s.pages+i)%251,i*PN.PAGE,(i+1)*PN.PAGE);
       s=await Backup.append(db,s,s.pages,d,s.identity);
      }
      let refused=false;
      try{await Backup.clear(db,stale)}catch{refused=true}
      if(!refused)throw Error("stale tab cleared new backup");
      db.close()
    }""")
    pg.reload()
    pg.wait_for_selector("#start:enabled")
    run({})
    assert pg.evaluate("window.readFrom===65534")
    assert "65,536 /" in pg.inner_text("#count")
    save(65536)
    pg.reload()
    pg.wait_for_selector("#save:enabled")
    pg.on("dialog", lambda d: d.accept())
    pg.click("#clear")
    pg.wait_for_selector("#start:enabled")
    pg.reload()
    pg.wait_for_selector("#start:enabled")
    assert pg.locator("#save").is_hidden()
    # Reproduce a W30 interruption using a sparse, synthetic two-page
    # manufacturing prefix and the same resume point as the affected CX.
    prefix = bytearray(b"\x52" * (2112 * 2))
    struct.pack_into("<I", prefix, 0, 0x796EB03C)
    struct.pack_into("<H", prefix, 2112 + 4, 0x10)
    struct.pack_into("<I", prefix, 2112 + 0x18, 0x4C9E5F91)
    fingerprint = zlib.crc32(prefix[:2048] + prefix[2112:4160])
    with tempfile.TemporaryDirectory() as tmp:
        partial = Path(tmp) / "nspire-42816.partial.raw"
        with partial.open("wb") as f:
            f.write(prefix)
            f.truncate(42816 * 2112)
        pg.set_input_files("#partial", partial)
        pg.wait_for_selector("#start:enabled")
        assert "42,816 /" in pg.inner_text("#count")
    pg.reload()
    pg.wait_for_selector("#start:enabled")
    assert pg.locator("#import").is_hidden()
    run({"fingerprint": fingerprint, "osWord": 0x102DC6B0})
    assert pg.evaluate("window.stopped && window.readFrom===null")
    run({"fingerprint": fingerprint, "until": 42819, "warnAt": 42816})
    assert pg.evaluate("window.readFrom===42816")
    pg.evaluate("""async()=>{
      const db=await Backup.open(),s=await Backup.load(db);
      if(s.format!=='pn30/2'||s.warnings.length!==2)throw Error("unsafe warning schema");
      const store=state=>new Promise((resolve,reject)=>{
        const tx=db.transaction('meta','readwrite');
        tx.objectStore('meta').put(state,'active');
        tx.oncomplete=resolve;tx.onabort=()=>reject(tx.error);
      });
      for(const bad of [[],[{page:2,status:0}],[{page:s.pages,status:1}]]){
        await store({...s,warnings:bad});
        let blocked=false;
        try{await Backup.load(db)}catch{blocked=true}
        if(!blocked)throw Error("silently discarded malformed warnings");
      }
      // Recreate the initial W32 cache and exercise its in-place migration.
      const early={...s,format:'pn30/1'};
      await store(early);
      const upgraded=await Backup.load(db);
      if(upgraded.format!=='pn30/2'||upgraded.id===early.id||upgraded.pages!==early.pages)
        throw Error("failed to migrate old warned prefix");
      let refused=false;
      try{await Backup.clear(db,early)}catch{refused=true}
      if(!refused)throw Error("stale writer still owns the cache");
      db.close()
    }""")
    if old := os.environ.get("W30_RECEIVER"):
        # An old receiver must refuse warned backups, leaving all bytes intact.
        pg.goto(Path(old).resolve().as_uri())
        pg.wait_for_function("document.getElementById('status').textContent.includes('无法使用')")
        assert pg.locator("#save").is_hidden()
        pg.goto((root / "nand.html").as_uri())
    pg.reload()
    pg.wait_for_selector("#issues:enabled")
    run({"fingerprint": fingerprint, "until": 42820})
    assert pg.evaluate("window.readFrom===42819")
    pg.reload()
    pg.wait_for_selector("#issues:enabled")
    with pg.expect_download() as event:
        pg.click("#issues")
    report = json.loads(event.value.path().read_bytes())
    assert report["warnings"] == [{"page": 42816, "status": 1}, {"page": 42817, "status": 2}]
    assert report["pages"] == 42820 and report["raw"].endswith(".partial.suspect.raw")
    pg.evaluate("window.showSaveFilePicker=undefined")
    with pg.expect_download() as event:
        pg.click("#save")
    raw = event.value
    assert raw.suggested_filename == report["raw"]
    assert raw.path().stat().st_size == 42820 * 2112
    with raw.path().open("rb") as f:
        assert f.read(len(prefix)) == prefix
        f.seek(42816 * 2112)
        for i in range(42816, 42820):
            assert f.read(2112) == bytes([i % 251]) * 2112
    print("PASS W30 partial import, early W32 migration, resumed raw and warning report")
    assert not errors, errors
    b.close()
    print(
        "PASS file URL, USB framing, pause, device mismatch, real IndexedDB, full stream and clear"
    )
