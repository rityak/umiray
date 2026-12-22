// Проверка простоя. Для изолированного WebView2 передайте локальный порт CDP.
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { preview } from "vite";

const port = process.env.UMIRAY_TEST_CDP_PORT;
let server;
let browser;
try {
  let page;
  if (port) {
    assert.match(port, /^\d{1,5}$/);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
    const pages = browser.contexts().flatMap(context => context.pages());
    assert.equal(pages.length, 1, "Нужен отдельный экземпляр тестового окна");
    [page] = pages;
  } else {
    server = await preview({ preview: { host: "127.0.0.1", port: 0, strictPort: false } });
    browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
    page = await browser.newPage({ viewport: { width: 1000, height: 700 } });
    await page.goto(server.resolvedUrls.local[0]);
  }
  const session = await page.context().newCDPSession(page);
  await session.send("Performance.enable");
  await session.send("LayerTree.enable");
  let paints = 0;
  session.on("LayerTree.layerPainted", () => paints++);
  async function layouts() {
    const { metrics } = await session.send("Performance.getMetrics");
    return metrics.find(m => m.name === "LayoutCount").value;
  }
  const results = [];
  for (const name of ["Сеть", "Маршруты", "Монитор", "Настройки"]) {
    await page.locator(".um-dock").getByRole("button", { name, exact: true }).click();
    await page.mouse.move(1, 1);
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(900);
    assert(await page.evaluate(() => !document.hidden));
    const start = await layouts();
    paints = 0;
    const mutations = await page.evaluate(() => new Promise(resolve => {
      let count = 0;
      const observer = new MutationObserver(records => { count += records.length; });
      observer.observe(document.querySelector(".um-desktop"), {
        subtree: true, childList: true, attributes: true, characterData: true,
      });
      setTimeout(() => {
        observer.disconnect();
        resolve(count);
      }, 4400);
    }));
    results.push({ name, mutations, paints, layouts: await layouts() - start });
  }
  console.table(results);
  for (const row of results) assert.equal(row.paints + row.layouts + row.mutations, 0, row.name);
} finally {
  await browser?.close();
  await server?.close();
}
