// Из client после npm run build запустить node acceptance/android-smart-layout.mjs.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright";

function mockMobile(state) {
  const connected = state === "cache";
  const node = { id: "a", source_id: "src", display_name: "Sweden", protocol: "vless" };
  const mock = {
    app_meta: { version: "2.0", platform: "android" },
    initial_snapshot: {
      revision: 1,
      active_target: { kind: "node", node_id: "a" },
      connection: { state: connected ? "connected" : "disconnected" },
    },
    list_nodes: state === "add" ? [] : [node],
    list_sources: state === "add" ? [] : [{ id: "src", enabled: true, name: "List" }],
    get_mobile_routing: { adblock: true, ru_direct: true, categories: {} },
    get_excluded_apps: [],
    get_smart_state: {
      phase: "idle", connected, network_key: "wifi1", network_kind: "wifi",
      active_node_id: "a", ranked_nodes: [], manual_mode: false,
    },
    get_smart_pool_cache: {
      updated_at_ms: Date.now(), active_node_id: "a", network_key: "cellular",
      nodes: [{ node_id: "a", admitted: true, checked_at_ms: Date.now(), ping_ms: 314 }],
    },
    get_traffic_stats: { rx_bytes: 0, tx_bytes: 0 },
    gpu_ready: null,
  };
  window.__TAURI_INTERNALS__ = {
    invoke: async (key) => {
      if (key in mock) return mock[key];
      throw new Error(key);
    },
  };
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  for (const state of ["add", "empty", "cache"]) {
    const page = await browser.newPage();
    await page.route("**/*", (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "http://umi.test") return route.abort();
      return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
    });
    await page.addInitScript(mockMobile, state);
    await page.goto("http://umi.test/?mobile=1");
    const list = page.locator(".umm-smart-scroll");
    const control = list.locator(state === "cache" ? ".umm-cache-action" : ".umm-placeholder");
    await control.filter({ hasText: state === "add" ? "Добавьте подписку" : state === "empty" ? "Готов к подбору" : "" }).waitFor();
    for (const [width, height] of [[320, 640], [411, 911]]) {
      await page.setViewportSize({ width, height });
      assert.ok(await list.evaluate((el) => el.scrollWidth <= el.clientWidth));
      const box = await control.boundingBox();
      assert.equal(await control.evaluate((el) => getComputedStyle(el).backgroundColor), "rgba(0, 0, 0, 0)");
      if (state === "cache") {
        assert.ok(box.width >= 48 && box.height >= 48);
        assert.equal((await control.locator("svg").boundingBox()).width, 21);
        assert.equal(await list.locator(".umm-cache-bar").evaluate((el) => getComputedStyle(el).backgroundColor), "rgba(0, 0, 0, 0)");
      } else {
        const area = await list.boundingBox();
        assert.ok(Math.abs(area.height - box.height) <= 13);
        assert.equal(await control.evaluate((el) => getComputedStyle(el).borderTopWidth), "0px");
      }
      console.log(state, width, height, "OK");
    }
    await page.close();
  }
} finally {
  await browser.close();
}
