// SPDX-License-Identifier: MIT
"use strict";
const A = require("node:assert/strict");
const N = require("./protocol.js");
const {
  bytes,
  encode,
  decode,
  Framer,
  app,
  Session,
  HOST,
  CALC,
  SERVICE,
  PAGE,
  TOTAL,
  view,
  be16,
  checksum,
  crc32,
} = N;
const peer = 0x8050,
  identity = { os: 0x103b1860, manuf: 0xc1234567 };
function make(opts = {}) {
  const sent = [],
    chunks = [],
    f = new Framer();
  let seq = 1;
  const s = new Session({
    send: async (p) => {
      sent.push(decode(p));
      if (sent.length > 16) sent.shift();
    },
    append: async (at, data, id) => {
      chunks.push({ at, data, id });
    },
    ...opts,
  });
  const inc = () => {
    const v = seq;
    seq = seq === 255 ? 1 : seq + 1;
    return v;
  };
  const rx = async (ss, ds, sn, ack, data, src = CALC, dst = HOST) => {
    const buffer = encode(src, ss, dst, ds, sn, ack, data);
    // Match USB full-speed 64 B framing and the receiver's second transfer.
    for (let offset = 0; offset < buffer.length; ) {
      const size = f.readSize(64);
      A.ok(size > 0 && size <= 320 && size % 64 === 0);
      for (const p of f.push(buffer.subarray(offset, offset + size))) await s.receive(p);
      offset += size;
    }
  };
  const addr = () => rx(0x4003, 0x4003, 1, 0, bytes(0x0f, 0xec), 0, 0);
  const payload = (data, sn = inc()) => rx(peer, SERVICE, sn, 0, data);
  const hostAck = () => rx(0xff, SERVICE, s.pending, 0x0a, be16(peer));
  const hello = (mode = 1) => payload(app("PN30", 2, mode, TOTAL, PAGE, 254, identity.os, identity.manuf));
  const pageData = async (page, data, duplicate = false) => {
    for (let off = 0; off < PAGE; ) {
      const n = Math.min(242, PAGE - off),
        packet = new Uint8Array(12 + n);
      packet.set([68, 65, 84, 65]);
      view(packet).setUint32(4, page, true);
      view(packet).setUint16(8, off, true);
      view(packet).setUint16(10, n, true);
      packet.set(data.subarray(off, off + n), 12);
      const sn = inc();
      await payload(packet, sn);
      if (duplicate && off === 0) {
        await payload(packet, sn);
        A.equal(s.offset, n);
      }
      off += n;
    }
  };
  const finish = async (page, data, bad = false) => {
    const c = crc32(data);
    await payload(app("ENDP", page, bad ? (c ^ 1) >>> 0 : c));
    A.deepEqual(sent.at(-1).data, app(s.stopped ? "STOP" : "ACK!", page, c));
    if (!s.stopped) await hostAck();
  };
  return { s, sent, chunks, addr, hello, hostAck, payload, pageData, finish, rx };
}
function pattern(page) {
  const d = new Uint8Array(PAGE);
  for (let j = 0; j < d.length; j++) d[j] = (page * 29 + j * 13 + (page >>> 8)) & 255;
  return d;
}
async function run(opts) {
  const x = make(opts);
  await x.addr();
  await x.hello();
  A.deepEqual(x.sent.at(-1).data, app("READ", x.s.start, TOTAL - x.s.start, 1));
  await x.hostAck();
  return x;
}
async function main() {
  A.equal(checksum(bytes(0, 255)), 0xff00);
  A.equal(checksum(bytes(5, 0, 0)), 0x57ad);
  A.equal(checksum(bytes(0x20, 0, 0, 0, 0, 0, 0, 0, 5, 1, 0)), 0xa095);
  A.equal(crc32(Buffer.from("123456789")), 0xcbf43926);
  A.equal(
    Buffer.from(encode(HOST, 0x4003, CALC, 0x4003, 1, 0, bytes(0x64, 1, 0xff, 0))).toString("hex"),
    "54fd64004003640140031343040001fb6401ff00",
  );
  const p = encode(
      CALC,
      peer,
      HOST,
      SERVICE,
      1,
      0,
      app("PN30", 2, 1, TOTAL, PAGE, 254, identity.os, identity.manuf),
    ),
    f = new Framer();
  A.equal(f.push(p.slice(0, 7)).length, 0);
  A.equal(f.push(p.slice(7, 18)).length, 0);
  A.deepEqual(f.push(p.slice(18)), [decode(p)]);
  A.equal(new Framer().push(Buffer.concat([p, p])).length, 2);
  const bad = p.slice();
  bad[20] ^= 1;
  A.throws(() => decode(bad));
  console.log("PASS address reply, checksums, fragmented/coalesced/corrupt frames");
  A.throws(() => make({ start: 1 }));
  A.throws(() => make({ start: TOTAL, identity }));
  const wrong = make({ start: 1, identity: { ...identity, os: 1 } });
  await wrong.addr();
  await A.rejects(() => wrong.hello(), /系统/);
  A.deepEqual(wrong.sent.at(-1).data, app("STOP", 0, 0, 0));
  A.equal(wrong.s.identity, null);
  const other = make({ start: 7, identity: { ...identity, manuf: 0 } });
  await other.addr();
  await A.rejects(() => other.hello(), /系统/);
  const wrongVersion = make();
  await wrongVersion.addr();
  await A.rejects(() => wrongVersion.hello(0));
  const failure = make();
  await failure.addr();
  await A.rejects(() => failure.payload(app("FAIL", 0xffffffff, -8)), /返回码 -8/);
  console.log("PASS wrong OS, device, protocol and failure before HELLO");
  const logged = [];
  const recovery = await run({
    start: 42816, identity,
    append: async (at, data, id, warnings) => logged.push({ at, data, id, warnings }),
  });
  for (const [page, tag] of [[42816, "END1"], [42817, "END2"], [42818, "ENDP"]]) {
    const data = pattern(page);
    await recovery.pageData(page, data);
    await recovery.payload(app(tag, page, crc32(data)));
    A.deepEqual(recovery.sent.at(-1).data, app("ACK!", page, crc32(data)));
    await recovery.hostAck();
  }
  await recovery.s.flush();
  A.equal(logged.length, 1);
  A.deepEqual(logged[0].warnings, [{ page: 42816, status: 1 }, { page: 42817, status: 2 }]);
  A.equal(logged[0].at, 42816);
  A.deepEqual(logged[0].data, new Uint8Array(Buffer.concat([42816, 42817, 42818].map(pattern))));
  await recovery.pageData(42819, pattern(42819));
  await A.rejects(() => recovery.payload(app("END1", 42819, crc32(pattern(42819)) ^ 1)), /校验/);
  await recovery.s.flush();
  A.equal(recovery.s.saved, 42819);
  A.equal(logged.length, 1);
  console.log("PASS resume at page 42816, repeated and unstable data retained with warnings");
  const pause = await run({});
  pause.s.cancel = () => true;
  await pause.pageData(0, pattern(0), true);
  await pause.finish(0, pattern(0));
  await pause.s.flush();
  A.equal(pause.s.saved, 1);
  A.deepEqual(pause.chunks, [{ at: 0, data: pattern(0), id: identity }]);
  A.equal(pause.s.stopped, true);
  const resume = await run({ start: 1, identity });
  await resume.pageData(1, pattern(1));
  await resume.finish(1, pattern(1));
  await resume.pageData(2, pattern(2));
  await A.rejects(() => resume.finish(2, pattern(2), true), /校验/);
  await resume.s.flush();
  A.deepEqual(resume.chunks, [{ at: 1, data: pattern(1), id: identity }]);
  console.log("PASS duplicate packet, pause/resume, rejection of bad page and prefix preservation");
  const interrupted = await run({ start: TOTAL - 2, identity });
  for (let n = TOTAL - 2; n < TOTAL; n++) {
    await interrupted.pageData(n, pattern(n));
    await interrupted.finish(n, pattern(n));
  }
  await A.rejects(() => interrupted.payload(app("DONE", 0, 1)));
  await interrupted.s.flush();
  A.equal(interrupted.s.saved, TOTAL - 1);
  const end = await run({ start: TOTAL - 1, identity });
  await end.pageData(TOTAL - 1, pattern(TOTAL - 1));
  await end.finish(TOTAL - 1, pattern(TOTAL - 1));
  await end.payload(app("DONE", TOTAL - 1, 1));
  await end.s.flush();
  A.equal(end.s.saved, TOTAL);
  A.deepEqual(end.chunks, [{ at: TOTAL - 1, data: pattern(TOTAL - 1), id: identity }]);
  console.log("PASS no full image without DONE; final-page resume");
  let commits = 0;
  const racing = await run({
    append: async () => {
      commits++;
      await new Promise((r) => setTimeout(r, 10));
    },
  });
  await racing.pageData(0, pattern(0));
  await racing.finish(0, pattern(0));
  await Promise.all([racing.s.flush(), racing.s.flush()]);
  A.equal(commits, 1);
  A.equal(racing.s.saved, 1);
  const skipped = await run({});
  await A.rejects(() => skipped.pageData(1, pattern(1)));
  await skipped.s.flush();
  A.equal(skipped.s.saved, 0);
  console.log("PASS timeout joining a pending append and out-of-order USB pages");
  if (!process.argv.includes("--full")) return;
  let cursor = 0,
    writes = 0;
  const all = await run({
    append: async (at, data, id) => {
      A.equal(cursor, at);
      A.deepEqual(id, identity);
      A.equal(data.length, N.BATCH * N.PAGE);
      writes++;
      for (let j = 0; j < data.length; j += N.PAGE)
        A.deepEqual(data.subarray(j, j + PAGE), pattern(cursor++));
    },
  });
  for (let i = 0; i < TOTAL; i++) {
    const data = pattern(i);
    await all.pageData(i, data);
    await all.finish(i, data);
  }
  await all.payload(app("DONE", 0, TOTAL));
  await all.s.flush();
  A.equal(all.s.saved, TOTAL);
  A.equal(cursor, TOTAL);
  A.equal(writes, 512);
  console.log("PASS all 65,536 synthetic pages and OOB, 138,412,032 bytes, 512 bounded writes");
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
