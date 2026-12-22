// Из client после npm run build запустить node acceptance/android-glow.mjs.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright";
import { preview } from "vite";

function mockConnectedForDisconnect() {
  const now = Date.now();
  const snap = {
    revision: 1,
    active_target: { kind: "node", node_id: "n-fi" },
    connection: { state: "connected", engine: "sing-box" },
  };
  const mock = {
    app_meta: { version: "2.0", platform: "android" },
    initial_snapshot: snap,
    list_nodes: [{ id: "n-fi", source_id: "src", name: "Finland #1", display_name: "Finland #1", protocol: "vless" }],
    list_sources: [{ id: "src", enabled: true, name: "List", has_url: false, nodes_count: 1 }],
    get_mobile_routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
    get_excluded_apps: [],
    get_smart_settings: {
      auto_check_enabled: true, interval_min: 5, auto_switch_enabled: true, check_depth: "auto",
      check_telegram: true, check_youtube: true, check_instagram: false, check_openai: false,
      check_cloudflare: false, keep_high_ping: true, sub_auto_update_enabled: false, sub_auto_update_hours: 24,
    },
    get_dns_state: { proxy_ranked: [], direct_ranked: [], proxy_tested_at_ms: 0, direct_network_key: "" },
    get_device_identity: null,
    get_smart_state: {
      phase: "idle", phase_label: "", connected: true, network_key: "wifi:1", network_kind: "wifi",
      network_generation: 1, session_generation: 1, run_id: 1, active_node_id: "n-fi",
      ranked_nodes: [], manual_mode: false, last_decision: { kind: "idle" },
    },
    get_smart_pool_cache: { version: 1, updated_at_ms: now, network_key: "wifi:1", network_kind: "wifi", active_node_id: "n-fi", nodes: [], manual_pings: {}, manual_pings_updated_at_ms: 0 },
    get_vpn_stats: { is_connected: true, session_duration_ms: 10000, session_rx_bytes: 0, session_tx_bytes: 0, session_switches: 0, total_connected_ms: 10000, total_rx_bytes: 0, total_tx_bytes: 0, total_sessions: 1, total_auto_switches: 0, last_session_duration_ms: 0, last_session_rx_bytes: 0, last_session_tx_bytes: 0, last_session_ended_at_ms: 0, recent_servers: [] },
    get_traffic_stats: { rx_bytes: 0, tx_bytes: 0, connected_since_ms: now - 10000, is_running: true, session_rx_bytes: 0, session_tx_bytes: 0, session_duration_ms: 10000, total_connected_ms: 10000 },
    gpu_ready: null,
  };
  window.__TAURI_INTERNALS__ = {
    invoke: async (key) => {
      if (key === "disconnect_vpn") {
        await new Promise((r) => setTimeout(r, 350));
        return { ...snap, connection: { state: "disconnected" } };
      }
      if (key in mock) return mock[key];
      throw new Error(key);
    },
  };
}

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
    // Разрыв заметен на фоне тени, когда её обрезает нижний край обёртки капсулы.
    const wrap = page.locator(".umm-power-wrap");
    for (const state of ["connected", "connecting", "disconnected"]) {
      await page.locator(".umm-shell").evaluate((el, value) => { el.dataset.state = value; }, state);
      const wrapBox = await wrap.boundingBox();
      const orb = await page.locator(".umm-pwr-orb").boundingBox();
      const seam = wrapBox.y + wrapBox.height;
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

  // Проверка плавного отключения без вспышки в 3 фазах фоновой анимации ummConnectedShimmer
  for (const phaseMs of [0, 2500, 4500]) {
    const page = await browser.newPage({ viewport: { width: 360, height: 740 }, deviceScaleFactor: 1 });
    await page.route("**/*", (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "http://umi.test") return route.abort();
      return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
    });
    await page.addInitScript(mockConnectedForDisconnect);
    await page.goto("http://umi.test/?mobile=1");
    await page.locator('.umm-shell[data-state="connected"] .umm-power-row').waitFor();
    await page.evaluate((ms) => {
      const fill = document.querySelector(".umm-wash-connected");
      for (const anim of fill?.getAnimations() ?? []) anim.currentTime = ms;
    }, phaseMs);

    const avgGreen = async (buf) => page.evaluate(async (b64) => {
      const img = new Image();
      img.src = "data:image/png;base64," + b64;
      await img.decode();
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0);
      const d = ctx.getImageData(0, 0, img.width, img.height).data;
      let sum = 0;
      const count = img.width * img.height;
      for (let i = 1; i < d.length; i += 4) sum += d[i];
      return sum / count;
    }, buf.toString("base64"));

    const samples = [];
    const readFrame = async () => {
      const state = await page.evaluate(() => ({
        dataState: document.querySelector(".umm-shell")?.dataset.state,
        idle: Number(getComputedStyle(document.querySelector(".umm-wash-idle")).opacity),
        connecting: Number(getComputedStyle(document.querySelector(".umm-wash-connecting-wrap")).opacity),
        connected: Number(getComputedStyle(document.querySelector(".umm-wash-connected-wrap")).opacity),
      }));
      const png = await page.screenshot({ clip: { x: 0, y: 0, width: 180, height: 220 } });
      return { ...state, green: await avgGreen(png) };
    };

    await page.locator(".umm-power-row").click();
    const t0 = Date.now();
    while (Date.now() - t0 < 1100) {
      samples.push(await readFrame());
      await page.waitForTimeout(35);
    }
    assert.ok(samples.length >= 6, "Недостаточно кадров перехода");
    for (let i = 0; i < samples.length; i++) {
      assert.equal(samples[i].connecting, 0, `phase=${phaseMs} frame=${i} вспышка connecting`);
      assert.equal(samples[i].dataState, "disconnected", `phase=${phaseMs} frame=${i} неверный state`);
      if (i > 0) {
        assert.ok(
          samples[i].connected <= samples[i - 1].connected + 0.001,
          `phase=${phaseMs} frame=${i} рост connected opacity ${samples[i - 1].connected} -> ${samples[i].connected}`,
        );
        assert.ok(
          samples[i].idle >= samples[i - 1].idle - 0.001,
          `phase=${phaseMs} frame=${i} падение idle opacity ${samples[i - 1].idle} -> ${samples[i].idle}`,
        );
        assert.ok(
          samples[i].green - samples[i - 1].green <= 3,
          `phase=${phaseMs} frame=${i} скачок яркости зелёного канала ${samples[i - 1].green.toFixed(2)} -> ${samples[i].green.toFixed(2)}`,
        );
      }
    }
    console.log(`disconnect fade phase=${phaseMs}ms OK (${samples.length} frames, G ${samples[0].green.toFixed(1)} -> ${samples.at(-1).green.toFixed(1)})`);
    await page.close();
  }
} finally {
  await browser?.close();
  await server.close();
}
