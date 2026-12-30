import { chromium } from "playwright";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";

const css = (await readFile(new URL("../src/styles.css", import.meta.url), "utf8"))
  .replace(/^@import.*$/gm, "");
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
const iconSets = [[], [13.5], [13.5, 14.5, 13], [13.5, 14.5, 13, 13.5, 14.5]];
try {
  const page = await browser.newPage();
  let totalRows = 0;
  for (const width of [320, 360, 411]) for (const scale of [1, 1.5]) for (const icons of iconSets) {
    await page.setViewportSize({ width, height: 1400 });
    const scaled = css.replace(/font-size:\s*([^;{}]+);/g, (_, value) =>
      "font-size: " + value.replace(/([\d.]+)(px|vw)/g, (__, n, unit) => Number(n) * scale + unit) + ";");
    const makeRows = (smart) => {
      let y = 0;
      const items = [0, 1, 2, 3, 4].map((i) => {
        const hasSpeed = i === 0;
        const hasLeftSub = icons.length > 0;
        const hasBottom = hasLeftSub || hasSpeed;
        const h = 4.125;
        const curY = y;
        y += h + 0.375;
        const name = i === 0 ? "Sweden 0" : i === 1 ? "A" : "Very long server name with details ".repeat(i * 4);
        return `
          <button class="${smart ? "umm-anim-row" : "umm-srv-row"} ${hasBottom ? "has-bottom" : "is-single-line"} ${i === 0 ? (smart ? "is-winner" : "is-selected") : ""}"
            style="${smart ? `transform:translate3d(0, ${curY}em, 0)` : ""}">
            <div class="umm-sr-media">
              <span class="umm-sr-flag-wrap">
                ${i % 2 ? '<svg class="umm-flag-svg" width="16" height="16"></svg>' : '<span class="umm-flag"></span>'}
              </span>
              <div class="umm-sr-left-col">
                <div class="umm-sr-head">
                  <span class="umm-sr-name" title="${name}">${name}</span>
                </div>
                ${hasLeftSub ? `<div class="umm-sr-sub"><span class="umm-svc-icons">
                  ${icons.map((w) => `<span class="umm-svc-ic is-ok"><svg width="${w}" height="${w}"></svg></span>`).join("")}
                </span></div>` : ""}
              </div>
            </div>
            <div class="umm-sr-right">
              ${smart ? `<span class="umm-ping-pill" title="HTTPS 1234 мс" aria-label="HTTPS 1234 мс">
                <span class="umm-ping-dot is-mid"></span>
                <span>1234 мс</span>
              </span>` : `<span class="umm-sr-ping-row" title="HTTPS 1234 мс" aria-label="HTTPS 1234 мс">
                <span class="umm-ping-dot is-mid"></span>
                <span>1234 мс</span>
              </span>`}
              ${hasSpeed ? '<span class="umm-speed">≈ 123,4 Мбит/с · 4 МиБ</span>' : ""}
            </div>
          </button>`;
      });
      return smart
        ? `<div class="umm-anim-list" style="height:${Math.max(0, y - 0.375)}em">${items.join("")}</div>`
        : items.join("");
    };
    await page.setContent(`<style>${scaled}body{margin:0;padding:0 20px}</style>
      <span class="umm-scale-marker">0</span>${makeRows(true)}${makeRows(false)}`);
    const markerHeight = await page.locator(".umm-scale-marker").evaluate((el) => el.offsetHeight);
    assert.equal(markerHeight, 100 * scale);
    await page.evaluate((h) => document.body.style.setProperty("--umm-row-zoom", String(100 / h)), markerHeight);

    const rows = await page.locator("button").evaluateAll((nodes) => nodes.map((row) => {
      const rect = (el) => el.getBoundingClientRect().toJSON();
      const flag = row.querySelector(".umm-sr-flag-wrap");
      const name = row.querySelector(".umm-sr-name");
      const sub = row.querySelector(".umm-sr-sub");
      const icons = [...row.querySelectorAll(".umm-svc-ic")].map(rect);
      const ping = row.querySelector(".umm-ping-pill, .umm-sr-ping-row");
      const speed = row.querySelector(".umm-speed");
      const full = name.scrollWidth > name.clientWidth + 1;
      const flagR = rect(flag);
      const nameR = rect(name);
      const box = rect(row);
      const centerDelta = Math.abs((flagR.top + flagR.height / 2) - (box.top + box.height / 2));
      const iconFlushOk = icons.length === 0 || Math.abs(icons[0].left - nameR.left) <= 1.5;
      const subOk = !sub || (sub.scrollWidth <= sub.clientWidth + 1 && sub.firstElementChild.scrollWidth <= sub.firstElementChild.clientWidth + 1);
      const speedOk = !speed || (
        rect(speed).top >= rect(ping).bottom - 1 &&
        Math.abs(rect(speed).right - rect(ping).right) <= 1.5 &&
        rect(speed).height <= 1.9 * parseFloat(getComputedStyle(speed).fontSize) * (parseFloat(getComputedStyle(row.querySelector(".umm-sr-right")).zoom) || 1)
      );
      const hasAnyProto = /vless|trojan|vmess|socks|hysteria|64 КиБ/i.test(row.textContent || "");
      const noBottomOk = (icons.length > 0 || Boolean(speed)) === row.classList.contains("has-bottom");
      const metrics = [...row.querySelectorAll(".umm-ping-pill, .umm-sr-ping-row, .umm-speed")].map(rect);
      return {
        box, nameR, flagR, icons, metrics, full,
        ellipsisOk: !full || getComputedStyle(name).textOverflow === "ellipsis",
        centerDelta, iconFlushOk, subOk, speedOk, hasAnyProto, noBottomOk,
        singleLineCenterOk: icons.length > 0 || Boolean(speed) || Math.abs((nameR.top + nameR.height / 2) - (box.top + box.height / 2)) <= 2.5,
      };
    }));
    totalRows += rows.length;
    for (const [i, row] of rows.entries()) {
      const label = JSON.stringify({ width, scale, i, count: icons.length });
      assert.equal(row.hasAnyProto, false, label);
      assert.equal(row.noBottomOk, true, label);
      assert.equal(row.ellipsisOk, true, label);
      assert.equal(row.iconFlushOk, true, label);
      assert.equal(row.subOk, true, label);
      assert.equal(row.speedOk, true, label);
      assert.ok(row.centerDelta <= 2.5, `${label} centerDelta=${row.centerDelta}`);
      assert.equal(row.singleLineCenterOk, true, label);
      for (const r of [...row.icons, ...row.metrics]) {
        assert.ok(r.width > 0 && r.left >= 0 && r.right <= width + 0.5 &&
          r.top >= row.box.top - 0.5 && r.bottom <= row.box.bottom + 0.5, label);
      }
      for (const a of row.icons) for (const b of row.metrics) {
        assert.ok(a.right <= b.left + 0.5 || a.left >= b.right - 0.5 || a.bottom <= b.top + 0.5 || a.top >= b.bottom - 0.5, label);
      }
      if (i % 5 !== 0) {
        assert.ok(rows[i - 1].box.bottom <= row.box.top + 0.5, `${label} vertical collision`);
      }
    }
  }
  console.log(`${totalRows} simplified server rows passed`);
} finally {
  await browser.close();
}
