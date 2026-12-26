"""Offline file:// Chromium check with real IndexedDB and a synthetic USB device."""

import os
from pathlib import Path

from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent
cable = r"""
({fingerprint=123, until, pauseAt})=>{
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
   reply(app('ENDP',at,crc));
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
     if(p.ds===0x4003)reply(app('PN30',2,1,TOTAL,PAGE,254,0x103b1860,fingerprint));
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
    context = b.new_context(viewport={"width": 900, "height": 740}, accept_downloads=False)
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
    assert not errors, errors
    b.close()
    print(
        "PASS file URL, USB framing, pause, device mismatch, real IndexedDB, full stream and clear"
    )
