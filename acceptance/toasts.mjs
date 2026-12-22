// Проверяем настоящую геометрию интерфейса в браузере на демонстрационном профиле.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { chromium } from "playwright";
import { createServer } from "vite";

const server = await createServer({
  server: { port: 0, strictPort: false, hmr: false },
  logLevel: "error",
  plugins: [{
    name: "simulate-service-failures",
    enforce: "pre",
    transform(source, id) {
      if (!id.endsWith("/src/v2Api.ts")) return;
      return source.replace(
        /export async function (previewConfig|queryDiagnostics)[^{]+\{/g,
        '$& if (window.testFailure) throw Error(window.testFailure);',
      );
    },
  }],
});
let browser;
try {
  await server.listen();
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  const errors = [];
  const output = process.env.TOAST_SCREENSHOTS;
  if (output) await mkdir(output, { recursive: true });
  for (const [width, height, mode, clarity] of [
    [1000, 700, "dark", "rich"],
    [680, 540, "light", "rich"],
    [680, 540, "dark", "minimal"],
  ]) {
    const page = await browser.newPage({ viewport: { width, height } });
    page.on("pageerror", error => errors.push(error.message));
    page.setDefaultTimeout(7500);
    await page.addInitScript(settings => {
      localStorage.setItem("umiray:appearance:v2", JSON.stringify(settings));
    }, { mode, clarity });
    await page.goto(server.resolvedUrls.local[0]);
    const toast = page.locator(".rk-toast");
    const dock = page.locator(".um-dock");
    const geometry = () => page.locator("main, .um-views button, .um-dock button").evaluateAll(
      items => items.map(el => el.getBoundingClientRect().toJSON()),
    );
    for (const [i, name] of ["network", "routes", "monitor", "settings"].entries()) {
      await page.evaluate(() => { window.testFailure = ""; });
      await dock.locator("button").nth(i).click();
      if (i === 3) await page.getByRole("button", { name: "Подключение", exact: true }).click();
      await page.locator("main .um-views").waitFor();
      await page.evaluate(async () => {
        await document.fonts.ready;
        await Promise.all(document.querySelector("main").getAnimations().map(a => a.finished));
      });
      const before = await geometry();
      if (i === 0) {
        await page.getByLabel("Замерить задержку узлов").click();
      } else if (i === 3) {
        await page.getByRole("button", { name: "Сохранить", exact: true }).click();
      } else {
        await page.evaluate(message => { window.testFailure = message; },
          i === 1 ? "Служба недоступна. Повторите попытку через несколько секунд." : "x".repeat(900));
        await page.locator(".um-refresh").click();
      }
      await toast.waitFor();
      assert.equal(await toast.getAttribute("data-rk-tone"), ["info", "danger", "danger", "success"][i]);
      assert.equal(await toast.getAttribute("role"), i === 1 || i === 2 ? "alert" : "status");
      if (clarity === "minimal") {
        assert.equal(await toast.evaluate(el => el.getAnimations().length), 0);
        assert.equal(await toast.evaluate(el => getComputedStyle(el).backgroundImage), "none");
      }
      assert.deepEqual(await geometry(), before);
      await toast.evaluate(el => Promise.all(el.getAnimations().map(a => a.finished)));
      const rect = await toast.boundingBox();
      const nav = await dock.boundingBox();
      assert(rect.y >= 0 && rect.y + rect.height < nav.y && rect.x > 0 && rect.x + rect.width < width);
      assert(await toast.evaluate(el => el.scrollWidth <= el.clientWidth));
      if (i === 2) assert(await toast.locator(".um-toast-text").evaluate(el =>
        el.scrollHeight > el.clientHeight && el.scrollWidth <= el.clientWidth));
      if (output) await page.screenshot({ path: `${output}/${name}-${mode}-${clarity}.png` });
      if (i === 0 && width === 1000) {
        await toast.hover();
        await page.waitForTimeout(4400);
        assert(await toast.isVisible());
        await page.mouse.move(1, 1);
      } else if (i === 1 && width === 1000) {
        await page.waitForTimeout(4600);
        assert(await toast.isVisible());
      } else {
        if (i === 2) {
          const message = toast.locator(".um-toast-text");
          await message.focus();
          await page.keyboard.press("End");
          await page.waitForFunction(() => document.querySelector(".um-toast-text").scrollTop > 0);
        }
        await toast.getByRole("button").click();
      }
      await toast.waitFor({ state: "detached" });
      assert.deepEqual(await geometry(), before);
      console.log("PASS", name, mode, clarity, width, height);
    }
    // Пользователь может уйти со страницы до автозакрытия.
    await page.getByRole("button", { name: "Сохранить", exact: true }).click();
    await toast.waitFor();
    await dock.locator("button").first().click();
    await page.getByLabel("Замерить задержку узлов").click();
    await toast.getByText(/Пинг завершён/).waitFor();
    assert.equal(await toast.count(), 1);
    assert.equal(await toast.getAttribute("data-rk-tone"), "info");
    await page.getByLabel("Импорт подписки", { exact: true }).click();
    const submit = page.getByRole("dialog").getByRole("button", { name: "Импортировать" });
    assert(await submit.evaluate(el => {
      const { x, y, width, height } = el.getBoundingClientRect();
      return el.contains(document.elementFromPoint(x + width / 2, y + height / 2));
    }));
    await submit.click();
    const alert = page.getByRole("alert");
    await alert.getByText(/Укажите HTTPS/).waitFor();
    assert.equal(await toast.count(), 2);
    await alert.getByRole("button").click();
    assert(await page.getByRole("dialog").isVisible());
    await page.close();
  }
  assert.deepEqual(errors, []);
} finally {
  await browser?.close();
  await server.close();
}
