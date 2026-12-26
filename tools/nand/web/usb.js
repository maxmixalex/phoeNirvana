// SPDX-License-Identifier: MIT
"use strict";
const Cable = (() => {
  const { assert, Framer, Session } = PN;
  const config = { filters: [{ vendorId: 0x0451, productId: 0xe012 }] };
  function endpoints(d) {
    assert(d.configuration?.configurationValue === 1, "请使用一代 TI-Nspire CX 或 CM 的原厂系统");
    const options = [];
    for (const iface of d.configuration.interfaces) {
      const a = iface.alternate;
      if (!a || a.interfaceClass !== 0xff) continue;
      const input = a.endpoints.filter(
        (e) => e.type === "bulk" && e.direction === "in" && e.endpointNumber !== 3,
      );
      const output = a.endpoints.filter((e) => e.type === "bulk" && e.direction === "out");
      if (input.length && output.length)
        options.push({ iface, input: input.at(-1), output: output.at(-1) });
    }
    assert(options.length === 1, "无法确定 NavNet USB 接口");
    return options[0];
  }
  class Link {
    paused = false;
    device = null;
    timer = null;
    reason = "";
    session = null;
    deadline = Infinity;
    lastAction = "连接";
    constructor(options) {
      this.options = options;
    }
    async close() {
      const d = this.device;
      if (!d?.opened) return;
      let timer;
      try {
        await Promise.race([
          d.close(),
          new Promise((resolve) => {
            timer = setTimeout(resolve, 3000);
          }),
        ]);
      } catch {
        /* already detached */
      } finally {
        clearTimeout(timer);
      }
    }
    pause() {
      this.paused = true;
      if (!this.session?.identity) void this.close();
      else this.deadline = Math.min(this.deadline, performance.now() + 4000);
    }
    wait(label, ms) {
      this.lastAction = label;
      if (!this.paused) this.deadline = performance.now() + ms;
    }
    async run() {
      const d = (this.device = await navigator.usb.requestDevice(config));
      let rejectTimeout;
      const timeout = new Promise((resolve, reject) => {
        rejectTimeout = reject;
      });
      this.timer = setInterval(() => {
        if (performance.now() >= this.deadline) {
          this.reason = this.lastAction + "超时。等计算器程序退出后重新插拔 USB。CX 掉线后可能要等约 1 分钟。";
          rejectTimeout(Error(this.reason));
          void this.close();
        }
      }, 500);
      let error;
      try {
        await Promise.race([this.read(d), timeout]);
      } catch (e) {
        if (!this.paused || this.session?.stopped) error = e;
      } finally {
        clearInterval(this.timer);
        this.expired = true;
        try {
          // Persist the last whole pages on either a clean pause or an error.
          if (this.session) await this.session.flush();
        } finally {
          await this.close();
        }
      }
      if (error) throw error;
    }
    async read(d) {
      const opts = this.options;
      const active = () => assert(!this.expired, "连接已关闭");
      this.wait("打开 USB", 6000);
      await d.open();
      active();
      if (!d.configuration) await d.selectConfiguration(1);
      active();
      const { iface, input, output } = endpoints(d);
      this.wait("占用 USB 接口", 6000);
      await d.claimInterface(iface.interfaceNumber);
      active();
      this.options.claimed?.();
      const framer = new Framer();
      const session = (this.session = new Session({
        ...opts,
        cancel: () => this.paused,
        send: async (data) => {
          active();
          this.wait("发送", 7000);
          const result = await d.transferOut(output.endpointNumber, data);
          active();
          assert(result.status === "ok" && result.bytesWritten === data.length, "USB 发送不完整");
        },
      }));
      opts.status("等待计算器分配 USB 地址…");
      this.wait("等待地址请求", 15000);
      while (!session.done && !session.stopped) {
        if (this.paused && !session.identity) break;
        const r = await d.transferIn(input.endpointNumber, framer.readSize(input.packetSize));
        active();
        assert(r.status === "ok" && r.data, "USB 接收失败");
        if (!r.data.byteLength) continue;
        const chunk = new Uint8Array(r.data.buffer, r.data.byteOffset, r.data.byteLength);
        for (const p of framer.push(chunk)) {
          active();
          await session.receive(p);
          if (session.done || session.stopped) break;
          if (session.assigned && !session.identity) this.wait("等待计算器程序", 120000);
          else this.wait("读取 NAND", 25000);
        }
      }
    }
  }
  return { Link, config, endpoints };
})();
