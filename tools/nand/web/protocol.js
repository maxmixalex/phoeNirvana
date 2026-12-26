// SPDX-License-Identifier: MIT
// Legacy TI-Nspire NavNet. All app-level fields are LE; transport fields are BE.
"use strict";
const PN = (() => {
  const HOST = 0x6400,
    CALC = 0x6401,
    SERVICE = 0x5d31,
    PAGE = 2112,
    TOTAL = 65536,
    BATCH = 128;
  const assert = (condition, message) => {
    if (!condition) throw Error(message);
  };
  const bytes = (...values) => Uint8Array.from(values);
  const view = (a) => new DataView(a.buffer, a.byteOffset, a.byteLength);
  const be16 = (n) => bytes(n >>> 8, n);
  const text = (data) => String.fromCharCode(...data);
  function checksum(data) {
    let c = 0;
    for (const b of data) {
      const t = ((c << 12) ^ (c << 8)) & 65535;
      c = ((b << 8) | (c >>> 8)) ^ t ^ (t >>> 5) ^ (t >>> 12);
    }
    return c & 65535;
  }
  const table = Uint32Array.from({ length: 256 }, (_, c) => {
    for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    return c;
  });
  function crc32(data) {
    let c = 0xffffffff;
    for (let i = 0; i < data.length; i++) c = table[(c ^ data[i]) & 255] ^ (c >>> 8);
    return ~c >>> 0;
  }
  function headerSum(a) {
    let c = 0;
    for (let i = 0; i < 15; i++) c += a[i];
    return c & 255;
  }
  function encode(src, ss, dst, ds, seq, ack, data) {
    assert(data.length <= 254, "NavNet 数据包过长");
    const p = new Uint8Array(16 + data.length),
      v = view(p);
    v.setUint16(0, 0x54fd);
    v.setUint16(2, src);
    v.setUint16(4, ss);
    v.setUint16(6, dst);
    v.setUint16(8, ds);
    v.setUint16(10, checksum(data));
    p[12] = data.length;
    p[13] = ack;
    p[14] = seq;
    p[15] = headerSum(p);
    p.set(data, 16);
    return p;
  }
  function decode(p) {
    assert(p.length >= 16, "NavNet 包头不完整");
    const v = view(p);
    assert(v.getUint16(0) === 0x54fd && p[12] < 255 && p.length === 16 + p[12], "NavNet 长度或包头异常");
    assert(p[15] === headerSum(p), "NavNet 包头校验失败");
    const data = p.subarray(16);
    assert(v.getUint16(10) === checksum(data), "NavNet 数据校验失败");
    return {
      src: v.getUint16(2),
      ss: v.getUint16(4),
      dst: v.getUint16(6),
      ds: v.getUint16(8),
      seq: p[14],
      ack: p[13],
      data,
    };
  }
  class Framer {
    buffer = new Uint8Array();
    readSize(maxPacket) {
      // The next frame can have any length, including a multiple of the USB packet size.
      // Take the first packet separately; batch only the rest of a known frame.
      const b = this.buffer;
      return b.length < 16 ? maxPacket : Math.ceil((16 + b[12] - b.length) / maxPacket) * maxPacket;
    }
    push(input) {
      let b = input;
      if (this.buffer.length) {
        b = new Uint8Array(this.buffer.length + input.length);
        b.set(this.buffer);
        b.set(input, this.buffer.length);
      }
      const packets = [];
      while (b.length >= 16) {
        assert(b[0] === 0x54 && b[1] === 0xfd && b[12] < 255, "无法识别 NavNet 包头");
        const size = 16 + b[12];
        if (b.length < size) break;
        packets.push(decode(b.subarray(0, size)));
        b = b.subarray(size);
      }
      this.buffer = b;
      return packets;
    }
  }
  function app(tag, ...values) {
    const a = new Uint8Array(4 + values.length * 4);
    a.set(Array.from(tag, (s) => s.charCodeAt(0)));
    values.forEach((x, i) => view(a).setUint32(4 + 4 * i, x, true));
    return a;
  }
  class Session {
    assigned = false;
    seq = 1;
    peer = null;
    pending = null;
    last = null;
    phase = "address";
    offset = 0;
    done = false;
    stopped = false;
    identity = null;
    warnings = [];
    batch = new Uint8Array(BATCH * PAGE);
    constructor({
      send,
      status = () => {},
      append,
      progress = () => {},
      start = 0,
      identity = null,
      cancel = () => false,
    }) {
      assert(Number.isInteger(start) && start >= 0 && start < TOTAL, "续传页码超出范围");
      assert(!start || identity, "续传记录缺少设备信息");
      Object.assign(this, { send, status, append, progress, cancel, start, expected: identity });
      this.page = this.saved = start;
    }
    async tx(ss, ds, seq, ack, data) {
      await this.send(encode(HOST, ss, CALC, ds, seq, ack, data));
    }
    async ack(p, code = p.seq === 0 ? 0xfe : 0xff, remote = p.ss) {
      await this.tx(code, remote, p.seq, 0x0a, be16(p.ds));
    }
    async request(data) {
      assert(this.peer !== null && !this.pending, "上一个请求未得到计算器确认");
      const seq = this.seq;
      this.seq = seq === 255 ? 1 : seq + 1;
      this.pending = seq;
      await this.tx(SERVICE, this.peer, seq, 0, data);
    }
    async flush() {
      // Timeout or cancellation can reach the finalizer during an IndexedDB commit.
      // Join the outstanding write rather than racing the progress cursor.
      if (this.writing) return this.writing;
      // Hold back the final page until DONE. Interrupted output can never look complete.
      const end = this.done ? this.page : Math.min(this.page, TOTAL - 1);
      if (end <= this.saved) return;
      const data = this.batch.slice(0, (end - this.saved) * PAGE);
      const warnings = this.warnings.filter((w) => w.page < end);
      this.writing = Promise.resolve()
        .then(() => this.append(this.saved, data, this.identity, warnings))
        .then(() => {
          this.saved = end;
          this.warnings = this.warnings.filter((w) => w.page >= end);
        })
        .finally(() => {
          this.writing = null;
        });
      return this.writing;
    }
    async receive(p) {
      if (p.src === 0 && p.dst === 0 && p.ss === 0x4003 && p.ds === 0x4003 && !p.ack) {
        assert(!this.assigned, "设备重新申请了 USB 地址，请断开后再继续");
        await this.tx(0x4003, 0x4003, 1, 0, bytes(0x64, 1, 0xff, 0));
        this.assigned = true;
        this.phase = "hello";
        this.status("已连接。现在请在计算器上打开导出程序。");
        return;
      }
      assert(this.assigned, "未收到地址请求。请重新插拔 USB 后再连接。");
      assert(p.src === CALC && p.dst === HOST, "NavNet 地址异常");
      const d = p.data,
        v = view(d);
      if (p.ack === 0x0a) {
        if (p.ds !== SERVICE) return;
        assert(
          this.pending !== null && p.seq === this.pending && d.length === 2 && v.getUint16(0) === this.peer,
          "收到意外的请求确认",
        );
        assert(p.ss === 0xff || p.ss === 0xfe, "计算器拒绝了请求");
        this.pending = null;
        return;
      }
      assert(!p.ack, "NavNet 应答标志异常");
      if (p.ss === 0x40de) {
        assert(d.length === 2, "无效的断开通知");
        await this.ack(p, 0xff, v.getUint16(0));
        assert(p.ds !== SERVICE || this.done, "计算器已断开");
        return;
      }
      if (p.ds !== SERVICE) {
        await this.ack(p, 0xd3);
        return;
      }
      // A transport retransmission is ACKed but never advances the application twice.
      if (
        this.last &&
        this.last.ss === p.ss &&
        this.last.seq === p.seq &&
        this.last.data.length === d.length &&
        d.every((b, i) => b === this.last.data[i])
      ) {
        await this.ack(p);
        return;
      }
      const tag = text(d.subarray(0, 4));
      if (this.peer !== null) assert(p.ss === this.peer, "传输中的服务端口发生变化");
      if (tag === "FAIL") {
        assert(d.length === 12, "设备错误包长度异常");
        await this.ack(p);
        const i = v.getUint32(4, true),
          rc = v.getInt32(8, true);
        throw Error(
          i === 0xffffffff ? "设备或系统暂不支持，返回码 " + rc : "读取第 " + i + " 页失败，返回码 " + rc,
        );
      }
      if (this.phase === "hello") {
        assert(
          d.length === 32 && tag === "PN30" && v.getUint32(4, true) === 2 && v.getUint32(8, true) === 1,
          "请在计算器上运行本包的导出程序",
        );
        assert(v.getUint32(12, true) === TOTAL && v.getUint32(16, true) === PAGE, "NAND 页数或页长不一致");
        this.max = v.getUint32(20, true);
        assert(this.max >= 32 && this.max <= 254, "设备报告的包长无效");
        this.peer = p.ss;
        this.last = p;
        await this.ack(p);
        const identity = { os: v.getUint32(24, true), manuf: v.getUint32(28, true) };
        const mismatch =
          this.expected && (this.expected.os !== identity.os || this.expected.manuf !== identity.manuf);
        if (mismatch || this.cancel()) {
          await this.request(app("STOP", 0, 0, 0));
          this.stopped = true;
          assert(!mismatch, "计算器或系统与上次不同，已保留原进度。请换回原机，或另建备份。");
          return;
        }
        this.identity = identity;
        this.phase = "data";
        this.status("正在读取 NAND，完成前请保持 USB 连接。");
        await this.request(app("READ", this.start, TOTAL - this.start, 1));
        return;
      }
      if (this.phase === "data") {
        assert(tag === "DATA" && d.length > 12 && d.length <= this.max, "未收到预期的数据包");
        const i = v.getUint32(4, true),
          off = v.getUint16(8, true),
          n = v.getUint16(10, true);
        assert(
          i === this.page && off === this.offset && n === d.length - 12 && off + n <= PAGE,
          "页号或分段偏移不连续",
        );
        this.batch.set(d.subarray(12), (i - this.saved) * PAGE + off);
        this.offset += n;
        this.last = p;
        await this.ack(p);
        if (this.offset === PAGE) this.phase = "end";
        return;
      }
      if (this.phase === "end") {
        const quality = tag === "END1" ? 1 : tag === "END2" ? 2 : 0;
        assert(
          (tag === "ENDP" || (quality && this.page >= 2)) &&
            d.length === 12 && v.getUint32(4, true) === this.page,
          "页结束标记异常",
        );
        const pos = (this.page - this.saved) * PAGE,
          crc = crc32(this.batch.subarray(pos, pos + PAGE));
        assert(v.getUint32(8, true) === crc, "第 " + this.page + " 页传输校验失败");
        if (quality) {
          this.warnings.push({ page: this.page, status: quality });
          this.status("第 " + this.page + " 页硬件状态异常，已标记并继续读取。");
        }
        const page = this.page++;
        this.offset = 0;
        this.phase = this.page === TOTAL ? "done" : "data";
        this.last = p;
        await this.ack(p);
        if (this.page - this.saved === BATCH && this.page < TOTAL) await this.flush();
        this.progress(this.page, this.saved);
        if (this.cancel() && this.page < TOTAL) {
          await this.request(app("STOP", page, crc));
          this.stopped = true;
          return;
        }
        await this.request(app("ACK!", page, crc));
        return;
      }
      if (this.phase === "done") {
        assert(
          !this.pending &&
            tag === "DONE" &&
            d.length === 12 &&
            v.getUint32(4, true) === this.start &&
            v.getUint32(8, true) === TOTAL - this.start,
          "完成信息与请求范围不符",
        );
        await this.ack(p);
        this.done = true;
        this.phase = "complete";
        return;
      }
      throw Error("收到意外的服务消息");
    }
  }
  return {
    HOST,
    CALC,
    SERVICE,
    PAGE,
    TOTAL,
    BATCH,
    assert,
    bytes,
    view,
    be16,
    checksum,
    crc32,
    encode,
    decode,
    Framer,
    app,
    Session,
  };
})();
if (typeof module !== "undefined") module.exports = PN;
