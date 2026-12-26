// SPDX-License-Identifier: MIT
"use strict";
// Keep only one active backup in this browser profile, never on a server.
// An extent and its cursor commit together. A stale tab cannot overwrite a newer extent.
const Backup = (() => {
  const { PAGE, BATCH, TOTAL, assert } = PN;
  function open() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open("phoe-nirvana-pn30", 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore("parts");
        request.result.createObjectStore("meta");
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }
  function get(db, store, key) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store),
        request = tx.objectStore(store).get(key);
      tx.oncomplete = () => resolve(request.result);
      tx.onabort = () => reject(tx.error);
    });
  }
  function validWarnings(warnings, start, end) {
    return Array.isArray(warnings) && warnings.every((w, i) =>
      Number.isInteger(w?.page) && w.page >= Math.max(2, start) && w.page < end &&
      (!i || w.page > warnings[i - 1].page) && (w.status === 1 || w.status === 2));
  }
  async function load(db) {
    const state = await get(db, "meta", "active");
    if (!state) return null;
    const issues = state.warnings === undefined ? [] : state.warnings;
    assert(
      (state.format === "pn30/1" || state.format === "pn30/2") &&
        Number.isInteger(state.pages) &&
        state.pages > 0 &&
        state.pages <= TOTAL &&
        state.id &&
        state.identity &&
        validWarnings(issues, 0, state.pages) &&
        (state.format === "pn30/1" || issues.length > 0),
      "本机缓存信息异常，无法继续。",
    );
    // Early W32 used the W30 schema even after recording warnings. W30
    // would omit those records on its next append. Keep all extents in
    // place and rotate the writer ID to exclude an already open old tab.
    if (state.format === "pn30/1" && issues.length) {
      return mutate(db, state, (meta) => {
        const next = { ...state, format: "pn30/2", partsId: state.id, id: crypto.randomUUID() };
        meta.put(next, "active");
        return next;
      });
    }
    return state;
  }
  function mutate(db, old, fn, requireEmpty = false) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(["meta", "parts"], "readwrite", { durability: "strict" });
      const meta = tx.objectStore("meta"),
        parts = tx.objectStore("parts");
      let error, result;
      const entries = requireEmpty ? [meta.count(), parts.count()] : [];
      const r = meta.get("active");
      r.onsuccess = () => {
        try {
          assert(entries.every((r) => !r.result), "已有备份，不能覆盖本机缓存。");
          const live = r.result;
          assert(
            live?.id === old?.id && live?.pages === old?.pages,
            "另一个窗口已更新备份。请关闭其他窗口并刷新。",
          );
          result = fn(meta, parts);
        } catch (e) {
          error = e;
          tx.abort();
        }
      };
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(error || tx.error || Error("本机缓存写入失败"));
    });
  }
  const clear = (db, old) =>
    mutate(db, old, (meta, parts) => {
      meta.clear();
      parts.clear();
      return null;
    });
  function append(db, old, at, data, identity, warnings = []) {
    assert(
      at === (old?.pages || 0) &&
        data.length % PAGE === 0 &&
        data.length > 0 &&
        data.length <= PAGE * BATCH,
      "写入范围不连续",
    );
    assert(
      !old || (old.identity.os === identity.os && old.identity.manuf === identity.manuf),
      "设备不匹配，已保留原进度",
    );
    const end = at + data.length / PAGE;
    assert(end <= TOTAL, "备份大小异常");
    assert(validWarnings(warnings, at, end), "异常页记录与备份范围不符");
    const issues = [...(old?.warnings || []), ...warnings];
    const now = new Date().toISOString();
    const next = {
      format: issues.length ? "pn30/2" : "pn30/1",
      id: old?.id || crypto.randomUUID(),
      ...(old?.partsId ? { partsId: old.partsId } : {}),
      identity,
      warnings: issues,
      pages: end,
      started: old?.started || now,
      updated: now,
    };
    return mutate(db, old, (meta, parts) => {
      parts.add({ id: next.partsId || next.id, data }, at);
      meta.put(next, "active");
      return next;
    });
  }
  async function output(db, state, write) {
    let at = 0;
    while (at < state.pages) {
      const part = await get(db, "parts", at),
        n = part?.data?.length;
      assert(
        part?.id === (state.partsId || state.id) &&
          n > 0 &&
          n <= PAGE * BATCH &&
          n % PAGE === 0 &&
          at + n / PAGE <= state.pages,
        "本地备份不连续，未生成文件",
      );
      await write(part.data);
      at += n / PAGE;
    }
  }
  // W30 exports contain only raw pages. Reconstruct the exact PN30 hello
  // identity from the two main areas (exclude spare bytes) and the sender
  // profile for that product. The live handshake checks both before READ.
  async function importPartial(db, file) {
    const pages = file.size / PAGE;
    assert(
      /\.partial(?: \(\d+\))?\.raw$/i.test(file.name) && Number.isInteger(pages) &&
        pages >= 2 && pages < TOTAL,
      "请选择 W30 保存的 .partial.raw 文件，至少两页且包含 OOB。",
    );
    const named = /-(\d+)\.partial/i.exec(file.name);
    assert(!named || Number(named[1]) === pages, "文件长度与文件名中的页数不符。");
    const raw = new Uint8Array(await file.arrayBuffer());
    const view = PN.view(raw);
    assert(
      raw.length === pages * PAGE && view.getUint32(0, true) === 0x796eb03c &&
        view.getUint32(PAGE + 0x18, true) === 0x4c9e5f91,
      "无法识别这份备份的制造区。",
    );
    const product = view.getUint16(PAGE + 4, true);
    const os = product === 0x10 ? 0x103b1860 : product === 0x11 ? 0x102dc6b0 : 0;
    assert(os, "只支持 W30 的 CX 非 CAS 4.5.0 和 CM-C CAS 3.1.0 备份。");
    const prefix = new Uint8Array(4096);
    prefix.set(raw.subarray(0, 2048));
    prefix.set(raw.subarray(PAGE, PAGE + 2048), 2048);
    const identity = { os, manuf: PN.crc32(prefix) };
    const now = new Date().toISOString();
    const next = {
      format: "pn30/1", id: crypto.randomUUID(), identity, pages,
      started: now, updated: now, warnings: [],
    };
    // One transaction prevents a cancelled import from becoming an apparent
    // resume point. Queue one extent at a time to limit transient copies.
    return mutate(db, null, (meta, parts) => {
      let at = 0;
      function write() {
        if (at === pages) {
          meta.add(next, "active");
          return;
        }
        const end = Math.min(at + BATCH, pages);
        const data = raw.slice(at * PAGE, end * PAGE);
        parts.add({ id: next.id, data }, at).onsuccess = write;
        at = end;
      }
      write();
      return next;
    }, true);
  }
  return { open, load, clear, append, output, importPartial };
})();
