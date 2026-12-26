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
  async function load(db) {
    const state = await get(db, "meta", "active");
    if (!state) return null;
    assert(
      state.format === "pn30/1" &&
        Number.isInteger(state.pages) &&
        state.pages > 0 &&
        state.pages <= TOTAL &&
        state.id &&
        state.identity,
      "本机缓存信息异常，无法继续。",
    );
    return state;
  }
  function mutate(db, old, fn) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(["meta", "parts"], "readwrite", { durability: "strict" });
      const meta = tx.objectStore("meta"),
        parts = tx.objectStore("parts");
      let error, result;
      const r = meta.get("active");
      r.onsuccess = () => {
        try {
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
  function append(db, old, at, data, identity) {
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
    const now = new Date().toISOString();
    const next = {
      format: "pn30/1",
      id: old?.id || crypto.randomUUID(),
      identity,
      pages: at + data.length / PAGE,
      started: old?.started || now,
      updated: now,
    };
    assert(next.pages <= TOTAL, "备份大小异常");
    return mutate(db, old, (meta, parts) => {
      parts.add({ id: next.id, data }, at);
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
        part?.id === state.id &&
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
  return { open, load, clear, append, output };
})();
