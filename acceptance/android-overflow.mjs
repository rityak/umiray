// Из client после npm run build запустить node acceptance/android-overflow.mjs.
// Общая проверка переполнения текста и стабильности геометрии Android WebView UI.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright";

const VIEWPORTS = [
  [320, 640],
  [360, 740],
  [411, 911],
];
const SCALES = [1, 1.5];

const SMART_STATUS_CASES = [
  {
    lang: "ru",
    label: "repro-64k",
    down: "↓ 4,5 Мбит/с",
    up: "↑ 2,6 Мбит/с",
    phase: "проверка передачи 64 КиБ…",
    sessionBytes: "",
  },
  {
    lang: "ru",
    label: "long-ru",
    down: "↓ 12,8 Мбит/с",
    up: "↑ 6,4 Мбит/с",
    phase: "проверка выбранных сервисов и резервных маршрутов…",
    sessionBytes: "",
  },
  {
    lang: "en",
    label: "long-en",
    down: "↓ 48,2 Мбит/с",
    up: "↑ 19,7 Мбит/с",
    phase: "checking transfer throughput across candidate exits…",
    sessionBytes: "",
  },
  {
    lang: "de",
    label: "long-de",
    down: "↓ 31,4 Мбит/с",
    up: "↑ 11,9 Мбит/с",
    phase: "Geschwindigkeitsüberprüfung läuft für ausgewählte Server…",
    sessionBytes: "",
  },
  {
    lang: "xx",
    label: "spaceless",
    down: "↓ 4,5 Мбит/с",
    up: "↑ 2,6 Мбит/с",
    phase: "CheckingThroughputWithoutSpaces256KiBForFallbackExitCandidate",
    sessionBytes: "",
  },
  {
    lang: "ru",
    label: "huge-numbers",
    down: "↓ 999,9 Мбит/с",
    up: "↑ 888,8 Мбит/с",
    phase: "",
    sessionBytes: "999.99 ГБ",
  },
  {
    lang: "ru",
    label: "session-bytes",
    down: "↓ 4,5 Мбит/с",
    up: "↑ 2,6 Мбит/с",
    phase: "",
    sessionBytes: "148.6 МБ",
  },
];

function createMockInit({ smartPhase = "проверка передачи 64 КиБ…" } = {}) {
  const now = Date.now();
  const nodes = [
    { id: "n-fi", source_id: "src", name: "Finland #1", display_name: "Finland #1", protocol: "vless" },
    { id: "n-de", source_id: "src", name: "Germany #2", display_name: "Germany #2", protocol: "trojan" },
  ];
  const smartState = {
    phase: smartPhase ? "probing" : "idle",
    phase_label: smartPhase,
    check_depth_setting: "auto",
    effective_depth: "basic",
    network_kind: "wifi",
    network_key: "wifi:wlan0:home",
    network_generation: 1,
    session_generation: 1,
    run_id: 1,
    connected: true,
    manual_mode: false,
    progress_watch_enabled: false,
    active_node_id: "n-fi",
    consecutive_active_failures: 0,
    cooling_down: false,
    backoff_active: false,
    bytes_spent_hour: 0,
    bytes_budget_hour: 4_000_000,
    budget_limited: false,
    last_decision: { kind: "idle" },
    ranked_nodes: [
      {
        node_id: "n-fi",
        ping_ms: 42,
        speed_kbps: 4_500,
        winner_speed_kbps: 47_600,
        transfer_64k_ms: 410,
        transfer_256k_ms: null,
        ready_count: 2,
        sample_count: 2,
        services_passed: 2,
        services_total: 2,
        last_outcome: "ready",
        tg_ok: true,
        yt_ok: true,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
      },
      {
        node_id: "n-de",
        ping_ms: 68,
        speed_kbps: 2_600,
        winner_speed_kbps: null,
        transfer_64k_ms: 530,
        transfer_256k_ms: null,
        ready_count: 2,
        sample_count: 2,
        services_passed: 1,
        services_total: 2,
        last_outcome: "ready",
        tg_ok: true,
        yt_ok: false,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
      },
    ],
  };
  const snap = {
    revision: 5,
    active_connection_id: "default",
    active_engine: "sing-box",
    active_route_profile_id: "preset-smart-ru",
    active_target: { kind: "node", node_id: "n-fi" },
    sources_count: 1,
    nodes_count: 2,
    groups_count: 0,
    rules_count: 0,
    mcp_enabled: false,
    protection: {
      kill_switch_enabled: false,
      mode: "single-owner",
      allow_service_network: true,
      allow_bootstrap_dns: true,
      allow_lan: true,
    },
    connection: {
      state: "connected",
      engine: "sing-box",
      pid: 1234,
      mixed_port: 2080,
      config_sha256: "abc",
      rulesets_materialized: true,
    },
  };
  const mock = {
    app_meta: { is_dev: true, app_name: "umiray-dev", version: "2.0.0", service_socket: "android://umiray", service_connected: true },
    initial_snapshot: snap,
    list_nodes: nodes,
    list_sources: [{ id: "src", name: "Main", kind: "subscription-url", has_url: true, nodes_count: 2, enabled: true }],
    get_mobile_routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
    get_excluded_apps: [],
    get_smart_settings: {
      auto_check_enabled: true,
      interval_min: 5,
      auto_switch_enabled: true,
      check_depth: "auto",
      check_telegram: true,
      check_youtube: true,
      check_instagram: false,
      check_openai: true,
      check_cloudflare: true,
      keep_high_ping: true,
      sub_auto_update_enabled: false,
      sub_auto_update_hours: 24,
    },
    get_dns_state: { proxy_ranked: [], direct_ranked: [], proxy_tested_at_ms: 0, direct_network_key: "" },
    get_device_identity: null,
    get_smart_state: smartState,
    get_smart_pool_cache: {
      version: 1,
      service_session: 1,
      service_network: 1,
      service_run: 1,
      updated_at_ms: now,
      network_key: "wifi:wlan0:home",
      network_kind: "wifi",
      active_node_id: "n-fi",
      nodes: [],
      manual_pings: {},
      manual_pings_updated_at_ms: 0,
    },
    get_vpn_stats: {
      is_connected: true,
      session_started_at_ms: now - 2000,
      session_duration_ms: 2000,
      session_rx_bytes: 1_500_000,
      session_tx_bytes: 500_000,
      session_switches: 0,
      current_node_id: "n-fi",
      current_node_label: "Finland #1",
      total_connected_ms: 2000,
      total_rx_bytes: 1_500_000,
      total_tx_bytes: 500_000,
      total_sessions: 1,
      total_auto_switches: 0,
      last_session_duration_ms: 0,
      last_session_rx_bytes: 0,
      last_session_tx_bytes: 0,
      last_session_ended_at_ms: 0,
      recent_servers: [],
    },
    get_traffic_stats: {
      rx_bytes: 1_500_000,
      tx_bytes: 500_000,
      connected_since_ms: now - 2000,
      is_running: true,
      session_rx_bytes: 1_500_000,
      session_tx_bytes: 500_000,
      session_duration_ms: 2000,
      total_connected_ms: 2000,
    },
    run_smart_selection: { snapshot: snap, state: smartState },
    gpu_ready: null,
  };
  window.__UMIRAY_MOCK__ = mock;
  window.__TAURI_INTERNALS__ = {
    invoke: async (key) => {
      if (key in window.__UMIRAY_MOCK__) return window.__UMIRAY_MOCK__[key];
      throw new Error(`Unexpected invoke: ${key}`);
    },
  };
}

async function waitForFiniteAnimations(page) {
  await page.evaluate(async () => {
    const finite = document.getAnimations({ subtree: true }).filter((a) => {
      const end = a.effect?.getComputedTiming().endTime;
      return typeof end === "number" && Number.isFinite(end);
    });
    await Promise.all(finite.map((a) => a.finished.catch(() => {})));
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  });
}

async function applyFontScale(page, scale) {
  await page.evaluate(async (s) => {
    document.querySelectorAll("style[data-overflow-scaled]").forEach((el) => el.remove());
    if (s === 1) {
      document.querySelectorAll('link[rel="stylesheet"]').forEach((l) => { l.disabled = false; });
      await document.fonts.ready;
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return;
    }
    const links = [...document.querySelectorAll('link[rel="stylesheet"]')];
    for (const link of links) {
      const resp = await fetch(link.href);
      const css = await resp.text();
      const scaled = css.replace(/font-size\s*:\s*([^;{}]+)/g, (_, value) =>
        "font-size:" + value.replace(/([\d.]+)(px|vw|rem)/g, (__, n, unit) => `${Number(n) * s}${unit}`));
      const style = document.createElement("style");
      style.dataset.overflowScaled = "1";
      style.textContent = scaled;
      document.head.append(style);
      link.disabled = true;
    }
    await document.fonts.ready;
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  }, scale);
}

async function checkSmartStatusRow(page, ctx, item) {
  const result = await page.evaluate(({ item: c }) => {
    const speeds = document.querySelector(".umm-speeds");
    const svg = document.querySelector(".umm-spark-svg");
    const downEl = speeds?.querySelector(".umm-spd-main");
    const upEl = speeds?.querySelector(".umm-spd-sub");
    if (!speeds || !svg || !downEl || !upEl) {
      return { ok: false, field: "smart-status", reason: "missing .umm-speeds or .umm-spark-svg" };
    }
    downEl.textContent = c.down;
    upEl.textContent = c.up;
    let statusEl = speeds.querySelector(".umm-phase-inline");
    let bytesEl = speeds.querySelector(".umm-session-bytes");
    if (c.phase) {
      if (!statusEl) {
        statusEl = document.createElement("span");
        statusEl.className = "umm-phase-inline";
        speeds.append(statusEl);
      }
      if (bytesEl) bytesEl.remove();
      statusEl.textContent = c.phase;
      statusEl.setAttribute("title", c.phase);
      statusEl.setAttribute("aria-label", c.phase);
    } else {
      if (statusEl) statusEl.remove();
      if (!bytesEl) {
        bytesEl = document.createElement("span");
        bytesEl.className = "umm-session-bytes";
        speeds.append(bytesEl);
      }
      bytesEl.textContent = c.sessionBytes;
    }
    const rightEl = c.phase ? statusEl : bytesEl;
    const speedsRect = speeds.getBoundingClientRect();
    const downRect = downEl.getBoundingClientRect();
    const upRect = upEl.getBoundingClientRect();
    const rightRect = rightEl.getBoundingClientRect();
    const svgRect = svg.getBoundingClientRect();
    const csRight = getComputedStyle(rightEl);
    const rangeLines = (el) => {
      if (!el.firstChild || !el.textContent) return 1;
      const r = document.createRange();
      r.selectNodeContents(el);
      const ys = new Set([...r.getClientRects()].filter((b) => b.width > 0.5 && b.height > 0.5).map((b) => Math.round(b.top)));
      return ys.size;
    };
    const isWrapped =
      rightEl.textContent.length > 0 &&
      (rightRect.top >= downRect.bottom - 1 ||
        rightRect.top >= upRect.bottom - 1 ||
        rangeLines(rightEl) > 1 ||
        rangeLines(downEl) > 1 ||
        rangeLines(upEl) > 1);
    const isOverlapping =
      rightEl.textContent.length > 0 &&
      (downRect.right > upRect.left + 0.5 ||
        upRect.right > rightRect.left + 0.5);
    const outOfBounds =
      downRect.left < speedsRect.left - 1 ||
      (rightEl.textContent.length > 0 && rightRect.right > speedsRect.right + 1) ||
      speeds.scrollWidth > speeds.clientWidth + 1;
    const clipped = rightEl.scrollWidth > rightEl.clientWidth + 1;
    const hasEllipsis = !clipped || csRight.textOverflow === "ellipsis";
    const ariaPreserved = !c.phase || rightEl.getAttribute("aria-label") === c.phase;
    return {
      ok: !isWrapped && !isOverlapping && !outOfBounds && hasEllipsis && ariaPreserved,
      field: "smart-status",
      isWrapped,
      isOverlapping,
      outOfBounds,
      clipped,
      hasEllipsis,
      ariaPreserved,
      speedsHeight: speedsRect.height,
      svgTop: svgRect.top,
      downRect: downRect.toJSON(),
      upRect: upRect.toJSON(),
      rightRect: rightRect.toJSON(),
      speedsRect: speedsRect.toJSON(),
      lines: { down: rangeLines(downEl), up: rangeLines(upEl), right: rangeLines(rightEl) },
    };
  }, { item });

  const tag = JSON.stringify({ field: result.field, width: ctx.width, lang: item.lang, scale: ctx.scale, case: item.label });
  assert.equal(result.ok, true, `${tag} ${JSON.stringify(result)}`);
  return result;
}

const CONNECTION_CASES = [
  { lang: "ru", label: "short", name: "Finland #1", timer: "2 с" },
  { lang: "ru", label: "sec-59", name: "Finland #1", timer: "59 с" },
  { lang: "ru", label: "min-59", name: "Finland #1", timer: "59 мин 59 с" },
  { lang: "ru", label: "hours-700", name: "Finland #1", timer: "700 ч 12 мин" },
  { lang: "en", label: "three-word-ny", name: "New York Prime", timer: "4 мин 37 с" },
  { lang: "en", label: "three-word-uk", name: "United Kingdom London", timer: "4 мин 37 с" },
  { lang: "ru", label: "three-word-ru", name: "Франкфурт Быстрый Узел", timer: "12 мин 34 с" },
  { lang: "en", label: "long-profile", name: "Stockholm Ultra Fast Residential Exit Node #42", timer: "12 мин 34 с" },
  { lang: "xx", label: "spaceless-profile", name: "HelsinkiDedicatedTunnelExitNodeWithoutSpaces42", timer: "700 ч 12 мин" },
];

async function checkConnectionBlock(page, ctx, item) {
  const result = await page.evaluate(({ item: c, vw }) => {
    const row = document.querySelector(".umm-power-row");
    const orb = row?.querySelector(".umm-pwr-orb");
    const titleRow = row?.querySelector(".umm-split-title-row");
    const title = titleRow?.querySelector(".umm-split-title");
    const srv = row?.querySelector(".umm-split-srv");
    const main = srv?.querySelector(".umm-srv-main");
    const meta = row?.querySelector(".umm-split-meta");
    const proto = meta?.querySelector(".umm-srv-proto");
    const time = meta?.querySelector(".umm-split-time");
    if (!row || !orb || !titleRow || !title || !srv || !main || !meta || !proto || !time) {
      return { ok: false, field: "connection-block", reason: "missing connection block nodes" };
    }
    main.textContent = c.name;
    main.setAttribute("title", c.name);
    main.setAttribute("aria-label", c.name);
    time.textContent = c.timer;

    const rowR = row.getBoundingClientRect();
    const orbR = orb.getBoundingClientRect();
    const titleR = title.getBoundingClientRect();
    const srvR = srv.getBoundingClientRect();
    const mainR = main.getBoundingClientRect();
    const metaR = meta.getBoundingClientRect();
    const protoR = proto.getBoundingClientRect();
    const timeR = time.getBoundingClientRect();
    const rowCenter = rowR.left + rowR.width / 2;
    const centerOf = (r) => r.left + r.width / 2;
    const titleCenterDiff = Math.abs(centerOf(titleR) - rowCenter);
    const srvCenterDiff = Math.abs(centerOf(srvR) - rowCenter);
    const metaCenterDiff = Math.abs(centerOf(metaR) - rowCenter);
    const railSymmetric = Math.abs(rowR.left - (vw - rowR.right)) <= 1.5;
    const orbFlushRight = Math.abs(orbR.right - (rowR.right - 1.75)) <= 2.5;
    const noOrbCollision =
      titleR.right <= orbR.left - 1.5 &&
      srvR.right <= orbR.left - 1.5 &&
      metaR.right <= orbR.left - 1.5;
    const leftClearance =
      titleR.left >= rowR.left + orbR.width + 1.5 &&
      srvR.left >= rowR.left + orbR.width + 1.5 &&
      metaR.left >= rowR.left + orbR.width + 1.5;
    const hasTimerInTitle = Boolean(titleRow.querySelector(".umm-split-time"));
    const timerCount = row.querySelectorAll(".umm-split-time").length;
    const hasPing = Boolean(row.querySelector(".umm-srv-ping"));
    const rangeLines = (el) => {
      if (!el.firstChild || !el.textContent) return 1;
      const r = document.createRange();
      r.selectNodeContents(el);
      const ys = new Set([...r.getClientRects()].filter((b) => b.width > 0.5 && b.height > 0.5).map((b) => Math.round(b.top)));
      return ys.size;
    };
    const singleLine = rangeLines(title) <= 1 && rangeLines(main) <= 1 && rangeLines(proto) <= 1 && rangeLines(time) <= 1;
    const clippedMain = main.scrollWidth > main.clientWidth + 1;
    const ellipsisOk = !clippedMain || getComputedStyle(main).textOverflow === "ellipsis";
    const ariaOk = main.getAttribute("aria-label") === c.name;
    const noOverlap = protoR.right <= timeR.left + 1 && mainR.right <= orbR.left - 1.5;
    const inBounds = srv.scrollWidth <= srv.clientWidth + 1 && meta.scrollWidth <= meta.clientWidth + 1 && timeR.right <= orbR.left - 1.5;
    return {
      ok:
        railSymmetric &&
        orbFlushRight &&
        titleCenterDiff <= 2.5 &&
        srvCenterDiff <= 2.5 &&
        metaCenterDiff <= 2.5 &&
        noOrbCollision &&
        leftClearance &&
        !hasTimerInTitle &&
        timerCount === 1 &&
        !hasPing &&
        singleLine &&
        ellipsisOk &&
        ariaOk &&
        noOverlap &&
        inBounds,
      field: "connection-block",
      railSymmetric,
      orbFlushRight,
      titleCenterDiff,
      srvCenterDiff,
      metaCenterDiff,
      noOrbCollision,
      leftClearance,
      rowLeft: rowR.left,
      rowRight: rowR.right,
      orbLeft: orbR.left,
      orbRight: orbR.right,
      hasTimerInTitle,
      timerCount,
      hasPing,
      singleLine,
      clippedMain,
      ellipsisOk,
      ariaOk,
      noOverlap,
      inBounds,
      titleRect: { left: titleR.left, top: titleR.top, width: titleR.width, height: titleR.height },
    };
  }, { item, vw: ctx.width });
  const tag = JSON.stringify({ field: result.field, width: ctx.width, lang: item.lang, scale: ctx.scale, case: item.label });
  assert.equal(result.ok, true, `${tag} ${JSON.stringify(result)}`);
  return result;
}

async function checkDisconnectedCapsule(page, ctx, connectedTitleHeight) {
  const result = await page.evaluate((connH) => {
    const row = document.querySelector(".umm-power-row");
    const orb = row?.querySelector(".umm-pwr-orb");
    const title = row?.querySelector(".umm-split-title");
    if (!row || !orb || !title) {
      return { ok: false, field: "disconnected-capsule", reason: "missing capsule nodes" };
    }
    const rowR = row.getBoundingClientRect();
    const orbR = orb.getBoundingClientRect();
    const titleR = title.getBoundingClientRect();
    const rowCenter = rowR.left + rowR.width / 2;
    const titleCenterDiff = Math.abs((titleR.left + titleR.width / 2) - rowCenter);
    const orbFlushLeft = Math.abs(orbR.left - (rowR.left + 1.75)) <= 2.5;
    const textExact = row.textContent?.trim() === "Отключено";
    const noOrbCollision = titleR.left >= orbR.right + 1.5;
    const tallerThanConnected = titleR.height > connH + 1.5;
    return {
      ok: orbFlushLeft && textExact && titleCenterDiff <= 2.5 && noOrbCollision && tallerThanConnected,
      field: "disconnected-capsule",
      orbFlushLeft,
      textExact,
      text: row.textContent?.trim(),
      titleCenterDiff,
      noOrbCollision,
      tallerThanConnected,
      titleHeight: titleR.height,
      connectedTitleHeight: connH,
      orbLeft: orbR.left,
      orbRight: orbR.right,
      rowLeft: rowR.left,
      titleLeft: titleR.left,
    };
  }, connectedTitleHeight);
  const tag = JSON.stringify({ field: result.field, width: ctx.width, scale: ctx.scale });
  assert.equal(result.ok, true, `${tag} ${JSON.stringify(result)}`);
  return result;
}

async function checkServerRows(page, ctx, scenario) {
  const result = await page.evaluate((sc) => {
    const mock = window.__UMIRAY_MOCK__;
    return { ready: Boolean(mock && document.querySelector(".umm-anim-list")), sc };
  }, scenario);
  assert.equal(result.ready, true);

  const check = await page.evaluate((sc) => {
    const smartRows = [...document.querySelectorAll(".umm-anim-row")];
    const manualRows = [...document.querySelectorAll(".umm-srv-row")];
    const all = [...smartRows.map((el) => ({ kind: "smart", el })), ...manualRows.map((el) => ({ kind: "manual", el }))];
    const issues = [];
    for (const { kind, el } of all) {
      const box = el.getBoundingClientRect();
      const flag = el.querySelector(".umm-sr-head > :first-child");
      const name = el.querySelector(".umm-sr-name");
      const sub = el.querySelector(".umm-sr-sub");
      const icons = [...el.querySelectorAll(".umm-svc-ic")];
      const badIcons = el.querySelectorAll(".umm-svc-ic.is-unknown, .umm-svc-ic.is-fail").length;
      const speed = el.querySelector(".umm-speed");
      const ping = el.querySelector(".umm-sr-ping-row, .umm-sr-right > span:first-child");
      if (/vless|trojan|vmess|socks|hysteria|64 КиБ/i.test(el.textContent || "")) {
        issues.push(`${kind}: forbidden protocol or 64 KiB text`);
      }
      if (badIcons > 0) issues.push(`${kind}: unexpected grey/red icons=${badIcons}`);
      if (icons.length === 0 && !speed && !el.querySelector(".umm-stage") && sub) {
        issues.push(`${kind}: empty bottom row should be removed`);
      }
      if (flag && name) {
        const flagR = flag.getBoundingClientRect();
        const nameR = name.getBoundingClientRect();
        if (icons.length > 0 && Math.abs(icons[0].getBoundingClientRect().left - flagR.left) > 1.5) {
          issues.push(`${kind}: icons not aligned flush with flag left edge`);
        }
        if (icons.length === 0 && Math.abs((flagR.top + flagR.height / 2) - (nameR.top + nameR.height / 2)) > 2.5) {
          issues.push(`${kind}: name not centered on flag height`);
        }
        const clipped = name.scrollWidth > name.clientWidth + 1;
        if (clipped && getComputedStyle(name).textOverflow !== "ellipsis") {
          issues.push(`${kind}: name missing ellipsis`);
        }
        if (icons.length > 0 && ping) {
          for (const ic of icons) {
            const a = ic.getBoundingClientRect();
            const targets = [ping.getBoundingClientRect(), ...(speed ? [speed.getBoundingClientRect()] : [])];
            for (const b of targets) {
              if (!(a.right <= b.left + 0.5 || a.left >= b.right - 0.5 || a.bottom <= b.top + 0.5 || a.top >= b.bottom - 0.5)) {
                issues.push(`${kind}: icon overlaps right metrics`);
              }
            }
          }
        }
      }
      if (kind === "smart" && (box.width <= 0 || box.height <= 0)) {
        issues.push("smart: collapsed box");
      }
    }
    for (let i = 1; i < smartRows.length; i++) {
      if (smartRows[i - 1].getBoundingClientRect().bottom > smartRows[i].getBoundingClientRect().top + 0.5) {
        issues.push(`smart: row collision at index ${i}`);
      }
    }
    return {
      ok: issues.length === 0 && smartRows.length === sc.expectedSmartRows,
      field: "server-rows",
      issues,
      smartCount: smartRows.length,
      manualCount: manualRows.length,
      iconsFirstRow: smartRows[0]?.querySelectorAll(".umm-svc-ic").length ?? -1,
    };
  }, scenario);

  const tag = JSON.stringify({ field: check.field, width: ctx.width, lang: scenario.lang, scale: ctx.scale, case: scenario.label });
  assert.equal(check.ok, true, `${tag} ${JSON.stringify(check)}`);
}

const SERVER_SCENARIOS = [
  {
    lang: "ru",
    label: "five-ok-and-zero-ok-mixed",
    expectedSmartRows: 2,
    ranked: [
      { node_id: "n-fi", ping_ms: 42, speed_kbps: 4500, winner_speed_kbps: 47600, transfer_64k_ms: 410, last_outcome: "ready", tg_ok: true, yt_ok: true, ig_ok: true, openai_ok: true, cf_ok: true, admitted: true, finalist: true },
      { node_id: "n-de", ping_ms: 68, speed_kbps: 2600, winner_speed_kbps: null, transfer_64k_ms: 530, last_outcome: "ready", tg_ok: false, yt_ok: null, ig_ok: false, openai_ok: null, cf_ok: false, admitted: true, finalist: true },
    ],
    name0: "VeryLongFinlandServerNameWithoutSpacesForEllipsisCheck",
    checkInstagram: true,
    stale: false,
  },
  {
    lang: "ru",
    label: "active-no-speed-one-ok",
    expectedSmartRows: 2,
    ranked: [
      { node_id: "n-fi", ping_ms: 42, speed_kbps: 4500, winner_speed_kbps: null, transfer_64k_ms: 410, last_outcome: "ready", tg_ok: true, yt_ok: false, ig_ok: null, openai_ok: false, cf_ok: null, admitted: true, finalist: true },
      { node_id: "n-de", ping_ms: 68, speed_kbps: 2600, winner_speed_kbps: null, transfer_64k_ms: 530, last_outcome: "ready", tg_ok: true, yt_ok: true, ig_ok: null, openai_ok: true, cf_ok: false, admitted: true, finalist: true },
    ],
    name0: "Finland #1",
    checkInstagram: false,
    stale: false,
  },
  {
    lang: "en",
    label: "stale-cache-zero-icons",
    expectedSmartRows: 1,
    ranked: [],
    name0: "Finland #1",
    checkInstagram: true,
    stale: true,
  },
];

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  // 1) Негативный самотест: проверяем, что тест ловит прежний перенос статуса при flex-wrap: wrap
  {
    const page = await browser.newPage({ viewport: { width: 320, height: 640 } });
    await page.route("**/*", (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "http://umi.test") return route.abort();
      return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
    });
    await page.addInitScript(createMockInit, { smartPhase: "проверка передачи 64 КиБ…" });
    await page.goto("http://umi.test/?mobile=1");
    await page.locator(".umm-speeds").waitFor();
    await page.addStyleTag({ content: ".umm-speeds { flex-wrap: wrap !important; }" });
    let caught = null;
    try {
      await checkSmartStatusRow(page, { width: 320, scale: 1 }, SMART_STATUS_CASES[0]);
    } catch (e) {
      caught = String(e.message);
    }
    assert.ok(caught && caught.includes('"field":"smart-status"') && caught.includes('"width":320') && caught.includes('"lang":"ru"') && caught.includes('"scale":1'),
      `Negative self-check failed to catch wrap: ${caught}`);
    console.log("negative self-check (smart-status wrap caught) OK");
    await page.close();
  }

  // 2) Основная матрица: 320, 360, 411 x 100%, 150%
  for (const [width, height] of VIEWPORTS) {
    for (const scale of SCALES) {
      const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
      await page.route("**/*", (route) => {
        const url = new URL(route.request().url());
        if (url.origin !== "http://umi.test") return route.abort();
        return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
      });
      await page.addInitScript(createMockInit, { smartPhase: "проверка передачи 64 КиБ…" });
      await page.goto("http://umi.test/?mobile=1");
      await page.locator(".umm-speeds").waitFor();
      await applyFontScale(page, scale);
      await waitForFiniteAnimations(page);

      const markerHeight = await page.locator(".umm-scale-marker").evaluate((el) => el.offsetHeight);
      assert.equal(markerHeight, 100 * scale, JSON.stringify({ field: "scale-marker", width, lang: "ru", scale }));

      const baseline = await checkSmartStatusRow(page, { width, scale }, SMART_STATUS_CASES[0]);
      for (const item of SMART_STATUS_CASES) {
        const res = await checkSmartStatusRow(page, { width, scale }, item);
        const shift = Math.abs(res.svgTop - baseline.svgTop);
        assert.ok(
          shift <= 0.5,
          `${JSON.stringify({ field: "smart-status-graph-shift", width, lang: item.lang, scale, case: item.label })} shift=${shift.toFixed(2)}`,
        );
      }
      const connBase = await checkConnectionBlock(page, { width, scale }, CONNECTION_CASES[0]);
      for (const item of CONNECTION_CASES) {
        const res = await checkConnectionBlock(page, { width, scale }, item);
        for (const k of ["left", "top", "width", "height"]) {
          const shift = Math.abs(res.titleRect[k] - connBase.titleRect[k]);
          assert.ok(
            shift <= 0.5,
            `${JSON.stringify({ field: "connection-title-shift", width, lang: item.lang, scale, case: item.label, prop: k })} shift=${shift.toFixed(2)}`,
          );
        }
      }
      const brandCheck = await page.evaluate(() => {
        const header = document.querySelector(".umm-header");
        const brand = document.querySelector(".umm-brand");
        const wm = brand?.querySelector("svg.umm-brand-wordmark");
        const actions = document.querySelector(".umm-header-actions");
        if (!header || !brand || !wm || !actions) return { ok: false, reason: "missing header brand nodes" };
        const wr = wm.getBoundingClientRect();
        const hr = header.getBoundingClientRect();
        const ar = actions.getBoundingClientRect();
        return {
          ok: wm.getAttribute("role") === "img" && wm.getAttribute("aria-label") === "Umiray" &&
            !brand.querySelector(".umm-brand-title") &&
            wr.width > 50 && wr.height > 14 &&
            wr.left >= hr.left - 0.5 && wr.right <= ar.left + 1 &&
            wr.top >= hr.top - 0.5 && wr.bottom <= hr.bottom + 0.5,
          wr: wr.toJSON(),
          ar: ar.toJSON(),
        };
      });
      assert.equal(brandCheck.ok, true, `${JSON.stringify({ field: "brand-wordmark", width, lang: "ru", scale })} ${JSON.stringify(brandCheck)}`);
      const routesCheck = await page.evaluate(async () => {
        const tabs = [...document.querySelectorAll(".umm-b-tab")];
        tabs[1]?.click();
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        const sections = [...document.querySelectorAll("[data-route-section]")];
        const order = sections.map((s) => s.dataset.routeSection);
        const tops = sections.map((s) => s.getBoundingClientRect().top);
        const monotonic = tops.every((t, i) => i === 0 || t > tops[i - 1]);
        tabs[0]?.click();
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        return { order, monotonic, ok: order.join(",") === "quick,apps,categories,default-traffic" && monotonic };
      });
      assert.equal(routesCheck.ok, true, `${JSON.stringify({ field: "routes-order", width, lang: "ru", scale })} ${JSON.stringify(routesCheck)}`);
      console.log(`overflow matrix ${width}x${height} @ ${scale * 100}% OK (${SMART_STATUS_CASES.length} status, ${CONNECTION_CASES.length} conn cases)`);
      await page.close();

      // Проверка отключённой капсулы: орб слева, только «Отключено», крупнее подключённого заголовка, по центру от края до края
      {
        const dp = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
        await dp.route("**/*", (route) => {
          const url = new URL(route.request().url());
          if (url.origin !== "http://umi.test") return route.abort();
          return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
        });
        await dp.addInitScript(createMockInit, { smartPhase: "" });
        await dp.addInitScript(() => {
          const m = window.__UMIRAY_MOCK__;
          m.initial_snapshot.connection.state = "disconnected";
          m.get_smart_state.connected = false;
          m.get_smart_state.phase = "idle";
          m.get_smart_state.phase_label = "";
        });
        await dp.goto("http://umi.test/?mobile=1");
        await dp.locator('.umm-shell[data-state="disconnected"] .umm-power-row[data-has-details="0"]').waitFor();
        await applyFontScale(dp, scale);
        await waitForFiniteAnimations(dp);
        await checkDisconnectedCapsule(dp, { width, scale }, connBase.titleRect.height);
        await dp.close();
      }

      for (const sc of SERVER_SCENARIOS) {
        const sp = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
        await sp.route("**/*", (route) => {
          const url = new URL(route.request().url());
          if (url.origin !== "http://umi.test") return route.abort();
          return route.fulfill({ path: path.join("dist", url.pathname === "/" ? "index.html" : url.pathname) });
        });
        await sp.addInitScript(createMockInit, { smartPhase: "" });
        await sp.addInitScript((s) => {
          const now = Date.now();
          const m = window.__UMIRAY_MOCK__;
          m.list_nodes[0].name = s.name0;
          m.list_nodes[0].display_name = s.name0;
          m.get_smart_settings.check_instagram = s.checkInstagram;
          m.get_smart_state.phase = "idle";
          m.get_smart_state.phase_label = "";
          m.get_smart_state.ranked_nodes = s.ranked;
          if (s.stale) {
            m.get_smart_pool_cache.updated_at_ms = now - 3 * 3_600_000;
            m.get_smart_pool_cache.nodes = [
              { node_id: "n-fi", ping_ms: 42, speed_kbps: 4500, transfer_64k_ms: 410, last_outcome: "ready", tg_ok: true, yt_ok: true, ig_ok: true, openai_ok: true, cf_ok: true, admitted: true, checked_at_ms: now - 3 * 3_600_000 },
            ];
          }
        }, sc);
        await sp.goto("http://umi.test/?mobile=1");
        await sp.locator(".umm-anim-list").waitFor();
        await applyFontScale(sp, scale);
        await checkServerRows(sp, { width, scale }, sc);
        await sp.close();
      }
    }
  }
} finally {
  await browser?.close();
}
