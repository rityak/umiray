import { chromium } from "playwright";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";

const css = (await readFile(new URL("../src/styles.css", import.meta.url), "utf8"))
  .replace(/^@import.*$/gm, "");
const browser = await chromium.launch();
const protocols = ["vless", "socks", "vmess", "trojan", "hysteria2"];
const cases = [[14], [13.5, 14.5, 13], [13.5, 14.5, 13, 13.5, 14.5]];
try {
  const page = await browser.newPage();
  for (const width of [320, 360, 411]) for (const scale of [1, 1.5]) for (const icons of cases) {
    await page.setViewportSize({width, height: 1400});
    // Увеличиваем именно размеры текста, включая заданные в px, без масштабирования экрана.
    const scaled = css.replace(/font-size: ([^;{}]+);/g, (_, value) =>
      'font-size: ' + value.replace(/([\d.]+)(px|vw)/g, (_, n, unit) => n * scale + unit) + ';');
    const list = smart => protocols.map((p, i) => `
      <button class="${smart ? 'umm-anim-row' : 'umm-srv-row'}"
        style="${smart ? 'transform:translateY(' + i * 4.25 + 'em)' : ''}">
        <div class="umm-sr-left">
          ${i % 2 ? '<svg width="15" height="15"></svg>' : '<span class="umm-flag"></span>'}
          <div class="umm-sr-copy">
            <div class="umm-sr-heading"><span class="umm-sr-name">${i === 0 ? 'Sweden 0' : i === 1 ? 'A' : 'Very long server name with details '.repeat(i * 5)}</span><span class="umm-sr-proto">${p}</span></div>
            <div class="umm-sr-meta"><span class="umm-svc-icons">
              ${icons.map(w => `<span class="umm-svc-ic is-unknown"><svg width="${w}" height="${w}"></svg></span>`).join('')}
            </span></div>
          </div>
        </div>
        <div class="umm-sr-right">
          ${!smart && !i ? '<svg class="umm-check" width="15" height="15"></svg>' : ''}
          <span>${smart ? 'HTTPS ' : ''}1234 мс</span>
          ${smart || i === 0 ? '<span class="umm-speed">' + (i ? '64 КиБ · 1234 мс' : '≈ 123,4 Мбит/с · 4 МиБ') + '</span>' : ''}
        </div>
      </button>`).join('');
    await page.setContent(`<style>${scaled}body{margin:0;padding:0 20px}</style>
      <span class="umm-scale-marker">0</span><div class="umm-anim-list" style="height:21.25em">${list(true)}</div>${list(false)}`);
    const markerHeight = await page.locator(".umm-scale-marker").evaluate(el => el.offsetHeight);
    assert.equal(markerHeight, 100 * scale);
    await page.evaluate(h => document.body.style.setProperty("--umm-row-zoom", String(100 / h)), markerHeight);
    const rows = await page.locator("button").evaluateAll(nodes => nodes.map(row => {
      const rect = el => el.getBoundingClientRect().toJSON();
      const meta = row.querySelector(".umm-sr-meta");
      const icons = [...row.querySelectorAll(".umm-svc-ic")].map(rect);
      const name = row.querySelector(".umm-sr-name");
      const proto = row.querySelector(".umm-sr-proto");
      const hidden = getComputedStyle(proto).position === "absolute";
      const full = name.scrollWidth > name.clientWidth;
      const titleOK = rect(name).width > 0 && rect(name).left === icons[0].left &&
        (!full || getComputedStyle(name).textOverflow === "ellipsis") &&
        (hidden || (rect(name).right <= rect(proto).left && rect(proto).right <= rect(meta).right + 1));
      const speed = row.querySelector(".umm-speed");
      const ping = row.querySelector(".umm-sr-right > span:not(.umm-speed)");
      const wrapped = speed && (
        speed.clientHeight > 1.8 * parseFloat(getComputedStyle(speed).fontSize) ||
        rect(speed).right > rect(row).right ||
        rect(speed).top < rect(ping).bottom ||
        Math.abs(rect(speed).right - rect(ping).right) > 1 ||
        rect(speed).top >= rect(meta).bottom || rect(speed).bottom <= rect(meta).top ||
        icons.some(icon => icon.bottom <= rect(speed).top || icon.top >= rect(speed).bottom)
      );
      const metrics = [...row.querySelectorAll(".umm-sr-right > *")].map(rect);
      return {icons, metrics, wrapped, titleOK, hidden, full, box:rect(row), clipped:meta.scrollWidth > meta.clientWidth ||
        meta.firstElementChild.scrollWidth > meta.firstElementChild.clientWidth};
    }));
    for (const [i, row] of rows.entries()) {
      const label = JSON.stringify({width, scale, i, count:icons.length});
      assert.equal(row.clipped, false, label);
      assert.ok(row.titleOK, label);
      if (i % 5 >= 2) assert.ok(row.full, label);
      if (width === 411 && i === 0 && scale === 1) assert.ok(!row.hidden && !row.full, label);
      assert.ok(!row.wrapped, label);
      assert.deepEqual(row.icons.map(x => x.left), rows[0].icons.map(x => x.left), label);
      for (const r of [...row.icons, ...row.metrics]) {
        assert.ok(r.width > 0 && r.left >= 0 && r.right <= width &&
          r.top >= row.box.top && r.bottom <= row.box.bottom, label);
      }
      for (const a of row.icons) for (const b of row.metrics) {
        assert.ok(a.right <= b.left || a.left >= b.right || a.bottom <= b.top || a.top >= b.bottom, label);
      }
      if (i) assert.ok(rows[i-1].box.bottom <= row.box.top, label);
    }
  }
  console.log("180 server rows passed");
} finally { await browser.close(); }
