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
      last_decision: { kind: "idle" },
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
      if (key === "connect_vpn") {
        await new Promise((resolve) => setTimeout(resolve, 600));
        mock.initial_snapshot.connection.state = "connected";
        mock.get_smart_state.connected = true;
        return mock.initial_snapshot;
      }
      if (key === "run_smart_selection") {
        return { snapshot: mock.initial_snapshot, state: mock.get_smart_state };
      }
      if (key in mock) return mock[key];
      throw new Error(key);
    },
  };
}

async function checkConnectors(page, aligned) {
  const geometry = await page.locator(".umm-constellation").evaluate((hero) => {
    const circle = (el) => {
      const { x, y, width, height } = el.getBoundingClientRect();
      return { x: x + width / 2, y: y + height / 2, radius: width / 2 };
    };
    const orb = circle(hero.querySelector(".umm-power-row"));
    return ["left", "right"].map((side) => {
      const sat = circle(hero.querySelector(`.umm-sat.is-${side} .umm-sat-ring`));
      const dx = orb.x - sat.x;
      const dy = orb.y - sat.y;
      const distance = Math.hypot(dx, dy);
      const satEdge = sat.x + dx / distance * sat.radius;
      const orbEdge = orb.x - dx / distance * orb.radius;
      const line = hero.querySelector(`.umm-link-line.is-${side}`).getBoundingClientRect();
      return {
        offset: dy,
        edgeError: Math.max(
          Math.abs(line.left - Math.min(satEdge, orbEdge)),
          Math.abs(line.right - Math.max(satEdge, orbEdge)),
          Math.abs(line.height - (Math.abs(dy) * (distance - sat.radius - orb.radius) + Math.abs(dx)) / distance),
        ),
      };
    });
  });
  for (const { offset, edgeError } of geometry) {
    assert.ok(aligned ? Math.abs(offset) < 1 : offset >= 70, `Смещение центра боковой кнопки: ${offset}`);
    assert.ok(edgeError < 1, `Линия выходит за край круга на ${edgeError.toFixed(2)} px`);
  }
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

    if (state === "add") {
      await page.locator(".umm-empty-orb").waitFor();
      for (const [width, height] of [[320, 640], [411, 911]]) {
        await page.setViewportSize({ width, height });
        const check = await page.evaluate(() => {
          const shell = document.querySelector(".umm-shell");
          const orb = document.querySelector(".umm-empty-orb")?.getBoundingClientRect();
          const bar = document.querySelector(".umm-bottom-bar")?.getBoundingClientRect();
          const actions = document.querySelector(".umm-header-actions");
          const help = document.querySelector(".umm-empty-help-link")?.getBoundingClientRect();
          return {
            viewMode: shell?.dataset.viewMode,
            noActions: !actions,
            orbCenteredX: orb ? Math.abs((orb.left + orb.width / 2) - window.innerWidth / 2) <= 2 : false,
            helpAboveBar: Boolean(help && bar && help.bottom <= bar.top + 1),
            noOverflow: document.documentElement.scrollWidth <= window.innerWidth + 1,
          };
        });
        assert.deepEqual(check, { viewMode: "empty", noActions: true, orbCenteredX: true, helpAboveBar: true, noOverflow: true });
        const orb = page.getByRole("button", { name: "Добавить профиль" });
        assert.equal((await orb.locator("svg").boundingBox()).width, 44);
        await orb.click();
        const sheet = page.locator(".umm-sheet-add");
        await sheet.getByRole("button", { name: "QR-код" }).waitFor();
        assert.ok(await sheet.getByRole("button", { name: "Добавить", exact: true }).isDisabled());
        await sheet.getByRole("button", { name: "Закрыть" }).click();
        await sheet.waitFor({ state: "hidden" });
        console.log(state, width, height, "OK");
      }
    } else if (state === "empty") {
      await page.locator('.umm-shell[data-view-mode="hero-center"] .umm-power-row').waitFor();
      for (const [width, height] of [[320, 640], [411, 911]]) {
        await page.setViewportSize({ width, height });
        await page.waitForTimeout(60);
        const check = await page.evaluate(() => {
          const modeBar = document.querySelector(".umm-mode-bar")?.getBoundingClientRect();
          const bar = document.querySelector(".umm-bottom-bar")?.getBoundingClientRect();
          const orb = document.querySelector(".umm-power-row")?.getBoundingClientRect();
          const header = document.querySelector(".umm-header")?.getBoundingClientRect();
          const tray = document.querySelector(".umm-tray")?.getBoundingClientRect();
          return {
            modePinnedBottom: Boolean(modeBar && bar && Math.abs(bar.top - modeBar.bottom) <= 2),
            orbCenteredX: Boolean(orb && Math.abs((orb.left + orb.width / 2) - window.innerWidth / 2) <= 2),
            orbInMiddleZone: Boolean(orb && header && bar && orb.top > header.bottom + 20 && orb.bottom < modeBar.top - 20),
            trayOffscreen: Boolean(tray && bar && tray.top >= bar.top - 1),
          };
        });
        assert.deepEqual(check, { modePinnedBottom: true, orbCenteredX: true, orbInMiddleZone: true, trayOffscreen: true }, `${width}x${height} ${JSON.stringify(check)}`);
        await checkConnectors(page, false);
        console.log(state, width, height, "OK");
      }
      const orb = page.locator(".umm-power-row");
      await page.locator(".umm-hero-stage").evaluate((hero) =>
        Promise.all(hero.getAnimations({ subtree: true }).filter((a) => a instanceof CSSTransition).map((a) => a.finished)),
      );
      const before = await orb.boundingBox();
      const layoutWidth = await orb.evaluate((button) => button.offsetWidth);
      await orb.evaluate((button) => {
        const bar = document.querySelector(".umm-mode-bar");
        const tray = document.querySelector(".umm-tray");
        const samples = [];
        window.powerButtonFrames = samples;
        const start = performance.now();
        function sample(now) {
          samples.push({ orb: button.getBoundingClientRect().top, bar: bar.getBoundingClientRect().top, height: tray.offsetHeight });
          if (now - start < 1100) requestAnimationFrame(sample);
        }
        requestAnimationFrame(sample);
      });
      await orb.click();
      await page.locator('.umm-shell[data-state="connecting"][data-view-mode="expanded"]').waitFor();
      await page.locator('.umm-shell[data-state="connected"] .umm-anim-list').waitFor();
      await page.waitForFunction(() =>
        window.powerButtonFrames.at(-1).orb < window.powerButtonFrames[0].orb - 40 &&
        !document.querySelector(".umm-lower").getAnimations().some((a) => a.transitionProperty === "transform"),
      );
      const positions = await page.evaluate(() => window.powerButtonFrames);
      assert.equal(await page.locator(".umm-error-line").count(), 0);
      assert.equal(new Set(positions.map((p) => p.height)).size, 1, "Высота списка меняется во время подъёма");
      for (const key of ["orb", "bar"]) {
        const maxReverse = Math.max(...positions.slice(1).map((p, i) => p[key] - positions[i][key]));
        assert.ok(maxReverse < 1.5, `${key} сместился вниз при подъёме на ${maxReverse.toFixed(2)} px`);
      }
      const progress = (p, key) => (positions[0][key] - p[key]) / (positions[0][key] - positions.at(-1)[key]);
      assert.ok(positions.some((p) => progress(p, "orb") - progress(p, "bar") > 0.08),
        "Кнопка должна опережать нижнюю панель при подъёме");
      const after = await orb.boundingBox();
      assert.ok(before.y - after.y > 40, "Кнопка не поднялась после подключения");
      assert.ok(after.width < before.width, "Кнопка должна зрительно уменьшиться");
      assert.equal(await orb.evaluate((button) => button.offsetWidth), layoutWidth,
        "Изменение размера кнопки затрагивает раскладку вложенных слоёв");
      const gridTransitions = await page.locator(".umm-network-stage").evaluate(
        (grid) => getComputedStyle(grid).transitionProperty.split(",").map((name) => name.trim()),
      );
      assert.ok(!gridTransitions.some((name) => name.startsWith("--")),
        "Анимация переменных на сетке затрагивает весь список серверов");
      await checkConnectors(page, true);
      await page.locator(".umm-icon-btn.is-stats").click();
      await page.locator(".umm-stats-view").waitFor();
      console.log("connect → expanded → stats OK");
    } else {
      const list = page.locator(".umm-smart-scroll");
      const control = list.locator(".umm-cache-action");
      await control.waitFor();
      for (const [width, height] of [[320, 640], [411, 911]]) {
        await page.setViewportSize({ width, height });
        assert.ok(await list.evaluate((el) => el.scrollWidth <= el.clientWidth));
        const box = await control.boundingBox();
        assert.equal(await control.evaluate((el) => getComputedStyle(el).backgroundColor), "rgba(0, 0, 0, 0)");
        assert.ok(box.width >= 48 && box.height >= 48);
        assert.equal((await control.locator("svg").boundingBox()).width, 21);
        assert.equal(await list.locator(".umm-cache-bar").evaluate((el) => getComputedStyle(el).backgroundColor), "rgba(0, 0, 0, 0)");
        console.log(state, width, height, "OK");
      }
    }
    await page.close();
  }
} finally {
  await browser.close();
}
