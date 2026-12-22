// Из client после npm run build запустить node acceptance/android-glow.mjs.
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { preview } from "vite";

const server = await preview({ preview: { host: "127.0.0.1", port: 0, strictPort: false } });
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  for (const [width, height] of [[360, 740], [411, 911]]) {
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
    await page.goto(server.resolvedUrls.local[0] + "?mobile=1");
    const button = page.locator(".umm-power-row");
    await button.waitFor();
    await page.addStyleTag({ content: "* { animation: none !important; transition: none !important }" });

    // Измеряем зелёную составляющую вдоль вертикали через центр круга.
    // Разрыв заметен на фоне тени, когда её обрезает нижний край кнопки.
    for (const state of ["connected", "connecting", "disconnected"]) {
      await page.locator(".umm-shell").evaluate((el, value) => { el.dataset.state = value; }, state);
      const box = await button.boundingBox();
      const orb = await page.locator(".umm-pwr-orb").boundingBox();
      const seam = box.y + box.height;
      const x = Math.round(orb.x + orb.width / 2);
      const png = await page.screenshot({ clip: { x: x - 5, y: Math.round(seam) - 3, width: 10, height: 6 } });
      const step = await page.evaluate(async (data) => {
        const image = new Image();
        image.src = "data:image/png;base64," + data;
        await image.decode();
        const canvas = document.createElement("canvas");
        canvas.width = image.width;
        canvas.height = image.height;
        const ctx = canvas.getContext("2d");
        ctx.drawImage(image, 0, 0);
        const averages = [];
        for (let y = 0; y < image.height; y++) {
          const row = ctx.getImageData(0, y, image.width, 1).data;
          let sum = 0;
          for (let i = 1; i < row.length; i += 4) sum += row[i];
          averages.push(sum / image.width);
        }
        return Math.max(...averages.slice(1).map((v, i) => Math.abs(v - averages[i])));
      }, png.toString("base64"));
      console.log(width, state, "максимальный перепад", step.toFixed(2));
      assert.ok(step < 2, "Свечение обрезано у границы кнопки");
    }

    // В браузерном макете нажатие не запускает системный VPN.
    await button.click();
    const clip = button.locator(".umm-power-wave-clip");
    await clip.waitFor({ state: "attached", timeout: 1000 });
    assert.equal(await clip.evaluate(el => getComputedStyle(el).overflow), "hidden");
    assert.deepEqual(await clip.boundingBox(), await button.boundingBox());
    await page.close();
  }
} finally {
  await browser?.close();
  await server.close();
}
