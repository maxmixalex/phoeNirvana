// SPDX-License-Identifier: MIT
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const { PAGE, TOTAL } = PN;
  const fmt = (n) => n.toLocaleString("en-US");
  let db,
    state = null,
    link = null,
    busy = true,
    usable = false;
  const count = () => state?.pages || 0;
  function message(s, error = false) {
    $("status").textContent = s;
    $("status").classList.toggle("error", error);
  }
  function progress(n) {
    $("progress").value = n;
    $("percent").textContent =
      n === TOTAL ? "100%" : !n ? "0%" : (Math.floor((n * 10000) / TOTAL) / 100).toFixed(2) + "%";
    $("count").textContent = fmt(n) + " / " + fmt(TOTAL) + " 页";
  }
  const warnings = () => state?.warnings || [];
  function warningText() {
    $("warnings").hidden = !warnings().length;
    if (!warnings().length) return;
    const last = warnings().at(-1);
    $("warnings").textContent =
      "有 " + warnings().length + " 页需要复核，最近一页为 " + last.page +
      "。请保留 RAW 和异常页 JSON，暂勿用于还原。";
  }
  function controls() {
    const complete = count() === TOTAL;
    $("start").hidden = !!link || complete;
    $("start").disabled = busy || !usable;
    $("start").textContent = count() ? "连接并继续" : "连接计算器";
    $("pause").hidden = !link;
    $("save").hidden = !!link || !count();
    $("save").disabled = busy;
    $("save").className = complete ? "primary" : "";
    $("save").textContent = warnings().length ? "保存待复核 RAW" : complete ? "保存 RAW" : "保存部分数据";
    $("issues").hidden = !!link || !warnings().length;
    $("issues").disabled = busy;
    $("import").hidden = !!link || !!count();
    $("import").disabled = busy;
    warningText();
    $("clear").hidden = !!link || !count();
    $("clear").disabled = busy;
    $("clear").textContent = complete ? "清除本机缓存" : "放弃进度并新建";
  }
  function idle() {
    progress(count());
    $("speed").textContent = state
      ? "本机已缓存 " + fmt(count()) + " 页，更新于 " + new Date(state.updated).toLocaleString("zh-CN")
      : "当前没有未完成的备份。";
  }
  function ready() {
    message(
      count() === TOTAL
        ? "已收齐全部数据，请保存 RAW 文件。"
        : count()
          ? "发现未完成的备份。请连接同一台计算器继续。"
          : "准备就绪。请先连接计算器。",
    );
    if (!usable && count() < TOTAL) message("请用桌面版 Chrome 或 Edge 打开这个本地文件。", true);
    idle();
    controls();
  }
  function errorText(e) {
    switch (e?.name) {
      case "NotFoundError":
        return "未选择设备。";
      case "QuotaExceededError":
        return "浏览器缓存空间不足。请先保存部分数据，再腾出空间。";
      case "NetworkError":
      case "InvalidStateError":
        return "请关闭 WebTILP，等计算器程序退出后重新插拔 USB。CX 掉线后可能要等约 1 分钟。";
      case "SecurityError":
        return "浏览器阻止了设备访问，请检查 USB 权限。";
      default:
        return e?.message || "操作失败，请检查本地存储和 USB。";
    }
  }
  async function start() {
    if (busy || !usable || count() === TOTAL) return;
    busy = true;
    const initial = count();
    let t = 0,
      paint = 0;
    link = new Cable.Link({
      start: initial,
      identity: state?.identity,
      claimed() {
        $("pause").disabled = false;
      },
      status(s) {
        message(s);
        t = performance.now();
      },
      append: async (at, chunk, id, issues) => {
        state = await Backup.append(db, state, at, chunk, id, issues);
        if (issues?.length) warningText();
      },
      progress(n, saved) {
        const now = performance.now();
        if (now - paint < 170 && n < TOTAL) return;
        paint = now;
        progress(n);
        const rate = (n - initial) / Math.max(0.001, (now - t) / 1000);
        const eta = Math.round((TOTAL - n) / rate);
        const speed =
          now - t >= 2000 && n < TOTAL
            ? " · " +
              ((rate * PAGE) / 1024).toFixed(1) +
              " KiB/s · 预计还需 " +
              Math.floor(eta / 60) +
              " 分 " +
              (eta % 60) +
              " 秒"
            : "";
        $("speed").textContent = "已缓存 " + fmt(saved) + " 页" + speed;
      },
    });
    $("pause").disabled = true;
    controls();
    message("请在浏览器中选择 TI-Nspire…");
    try {
      await link.run();
      message(
        count() === TOTAL
          ? warnings().length ? "接收完毕，有异常页待复核。" : "备份完成。请将 RAW 文件保存到电脑。"
          : count()
            ? "已暂停。请等待程序退出，再重新插拔 USB 继续。"
            : "已取消。",
      );
    } catch (e) {
      message(errorText(e), true);
    } finally {
      link = null;
      busy = false;
      idle();
      controls();
    }
  }
  $("start").onclick = start;
  $("pause").onclick = () => {
    if (link) {
      $("pause").disabled = true;
      message("正在暂停，保存已接收的完整页…");
      link.pause();
    }
  };
  $("import").onclick = () => {
    if (!busy && !count()) $("partial").click();
  };
  $("partial").onchange = async () => {
    const file = $("partial").files[0];
    $("partial").value = "";
    if (busy || count() || !file) return;
    busy = true;
    controls();
    message("正在导入部分备份…");
    try {
      state = await Backup.importPartial(db, file);
      message("已导入 " + fmt(count()) + " 页。请连接原机继续。");
    } catch (e) {
      message(errorText(e), true);
    } finally {
      busy = false;
      idle();
      controls();
    }
  };
  function basename() {
    const stamp = state.started.slice(0, 19).replace(/[:T]/g, "-");
    return "nspire-" + stamp + (count() === TOTAL ? "" : "-" + count() + ".partial") +
      (warnings().length ? ".suspect" : "");
  }
  $("issues").onclick = () => {
    if (busy || !warnings().length) return;
    const report = {
      raw: basename() + ".raw", pages: count(), pageBytes: PAGE, firstPage: 0,
      status: { 1: "STATUS 异常，重读相同", 2: "三次读取结果不一致" },
      warnings: warnings(),
    };
    const a = document.createElement("a");
    a.download = basename() + ".json";
    a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 120000);
  };
  $("save").onclick = async () => {
    if (busy || !count()) return;
    busy = true;
    controls();
    const name = basename() + ".raw";
    let writer;
    try {
      if (window.showSaveFilePicker) {
        const target = await window.showSaveFilePicker({ suggestedName: name });
        writer = await target.createWritable();
        message("正在写入文件…");
        await Backup.output(db, state, (data) => writer.write(data));
        await writer.close();
        writer = null;
        message(
          warnings().length
            ? "已保存待复核的 RAW。请同时保存异常页 JSON。"
            : count() === TOTAL
              ? "RAW 已保存。确认文件后可以清除本机缓存。"
            : "已保存部分数据。原进度仍可继续。",
        );
      } else {
        const parts = [];
        await Backup.output(db, state, (data) => {
          parts.push(new Blob([data]));
        });
        const a = document.createElement("a");
        a.download = name;
        a.href = URL.createObjectURL(new Blob(parts, { type: "application/octet-stream" }));
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 120000);
        message(warnings().length ? "请同时保存异常页 JSON。" : "已请求下载。确认文件保存成功后再清除本机缓存。");
      }
    } catch (e) {
      if (writer)
        try {
          await writer.abort();
        } catch {}
      if (e.name === "AbortError") message("已取消保存，数据仍在本机缓存。");
      else message("保存失败。" + errorText(e), true);
    } finally {
      busy = false;
      controls();
    }
  };
  $("clear").onclick = async () => {
    if (
      busy ||
      !state ||
      !confirm("清除本机缓存后不能继续这份备份。已经保存的文件不会受到影响。确定清除吗？")
    )
      return;
    busy = true;
    controls();
    try {
      state = await Backup.clear(db, state);
      ready();
    } catch (e) {
      message(errorText(e), true);
    } finally {
      busy = false;
      controls();
    }
  };
  window.addEventListener("beforeunload", (e) => {
    if (link || (busy && state)) {
      e.preventDefault();
      e.returnValue = "";
    }
  });
  async function init() {
    try {
      db = await Backup.open();
      state = await Backup.load(db);
      usable = !!navigator.usb && isSecureContext;
      busy = false;
      ready();
    } catch (e) {
      message("无法使用浏览器的本地缓存。" + errorText(e), true);
    }
  }
  init();
})();
