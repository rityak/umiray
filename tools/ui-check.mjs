// Rootik 2.x UI smoke check against the mock or a CDP-enabled desktop WebView.
// UI_CHECK_PORT=9333; UI_CHECK_CONNECT/ADD/PRESETS/SETUP=1 opt into state-changing flows.
import { attach, SHOTS_DIR } from "./cdp.mjs";

const session = await attach({
  port: Number(process.env.UI_CHECK_PORT ?? 9222),
  shots: process.env.UI_CHECK_SHOTS ?? SHOTS_DIR,
});
await session.send("Emulation.setDeviceMetricsOverride", {
  width: 1000,
  height: 700,
  deviceScaleFactor: 1,
  mobile: false,
});
let failed = 0;
const check = (name, ok, detail = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
};
const errors = [];
session.socket.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  if (message.method === "Runtime.exceptionThrown")
    errors.push(message.params.exceptionDetails.text);
});
const PAGE = `
  const { t, setLang } = await import('/src/i18n.ts');
  setLang(document.documentElement.lang === 'ru' ? 'ru' : 'en');
  const wait = (ms = 300) => new Promise((resolve) => setTimeout(resolve, ms));
  const byText = (selector, text) => [...document.querySelectorAll(selector)].find((node) => node.checkVisibility() && node.textContent.includes(t(text)));
  const named = (label) => [...document.querySelectorAll('[aria-label]')].find((node) => node.getAttribute('aria-label') === t(label) && node.checkVisibility());
  const dock = async (id) => { document.getElementById('tab-' + id)?.click(); await wait(600); };
  const side = async (label) => dock({Nodes:"connection",Groups:"groups",Sources:"sources"}[label]);
  const select = (node, value) => { node.value = value; node.dispatchEvent(new Event('change', { bubbles: true })); };
  const type = (node, value) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(node, value); node.dispatchEvent(new Event('input', { bubbles: true })); };
`;
const run = (body) => session.eval(PAGE + body);
const screenshot = (name) => session.shot(`rootik2-${name}`);

try {
  if (process.env.UI_CHECK_SETUP === "1") {
    const setup = await run(`
      const dialog = document.querySelector('dialog[open]');
      if (!dialog) return false;
      const next = async () => { byText('dialog[open] button', 'Next')?.click(); await wait(800); };
      // Manual avoids DNS/MTU probes; it still exercises source, capture and route steps.
      const manual = dialog.querySelector('input[value="manual"]');
      manual?.click(); await wait();
      await next();
      const input = document.querySelector('dialog[open] input[type="url"]');
      type(input, 'vless://00000000-0000-0000-0000-000000000000@127.0.0.1:9#ui-check');
      await wait();
      byText('dialog[open] button', 'Add')?.click(); await wait(800);
      await next();
      const captures = document.querySelectorAll('dialog[open] input[type="radio"]').length;
      await next();
      const route = document.querySelector('dialog[open] [data-node="DIRECT"] button.um-node-select[aria-pressed]');
      const ready = !!route;
      byText('dialog[open] button', 'Connect')?.click(); await wait(1000);
      return { manual: !!manual, captures, ready, closed: !document.querySelector('dialog[open]') };
    `);
    check(
      "setup: manual, source, capture and route",
      setup.manual && setup.captures === 3 && setup.ready && setup.closed,
      JSON.stringify(setup),
    );
  }
  check(
    "no modal blocks the workspace",
    await run("return !document.querySelector('dialog[open]');"),
  );
  const frame = await run(`
    const header = document.querySelector('header');
    return {
      logo: header.querySelector('img')?.naturalWidth > 0,
      status: !!header.querySelector('[role="status"]')?.textContent.trim(),
      controls: header.querySelectorAll('.rk-window-controls button').length,
      drag: header.hasAttribute('data-tauri-drag-region'),
      tabs: [...document.querySelectorAll('[role="tab"]')].map((node) => node.id),
      names: [...document.querySelectorAll('[role="tab"]')].every((node) => node.textContent.trim()||node.getAttribute("aria-label")),
    };
  `);
  check(
    "frame: status, logo, window controls and drag region",
    frame.logo && frame.status && frame.controls === 3 && frame.drag,
    JSON.stringify(frame),
  );
  check(
    "named workspace sections",
    frame.tabs.join() ===
      "tab-connection,tab-groups,tab-sources,tab-rules,tab-advanced,tab-traffic,tab-logs" &&
      frame.names,
  );
  await run("await dock('connection'); return 1;");
  const connection = await run(`
    const modes = named('Capture');
    const buttons = modes ? [...modes.querySelectorAll('button')].map((node) => node.textContent.trim()) : [];
    return { power: !!document.querySelector('.um-power[aria-checked]'), buttons,
      nodes: [...document.querySelectorAll('[data-node]')].slice(0, 2).map((node) => node.dataset.node),
      tabs: !!document.querySelector('#tab-sources'),
      scroll: document.documentElement.scrollHeight <= innerHeight && document.documentElement.scrollWidth <= innerWidth };
  `);
  check(
    "connection: power, capture and exit choices",
    connection.power &&
      connection.buttons.join() === "Proxy,System,TUN" &&
      connection.nodes.join() === "DIRECT,AUTO",
    JSON.stringify(connection),
  );
  check("workspace has local scrolling", connection.scroll && connection.tabs);
  const hoverTargets = await run(`
    const nodes=[...document.querySelectorAll('.um-node-tile[data-node]')];
    return [nodes.find(node=>!['DIRECT','AUTO'].includes(node.dataset.node)),...nodes.filter(node=>['DIRECT','AUTO'].includes(node.dataset.node))].filter(Boolean).map(node=>{
      const button=node.querySelector('button.um-node-select[aria-pressed]');const rect=button.getBoundingClientRect();
      return {name:node.dataset.node,x:rect.left+rect.width/2,y:rect.top+rect.height/2};
    });
  `);
  for (const target of hoverTargets) {
    const titleStyle = () =>
      run(`
      const tile=[...document.querySelectorAll('.um-node-tile[data-node]')].find(node=>node.dataset.node===${JSON.stringify(target.name)});
      const style=getComputedStyle(tile.querySelector('button.um-node-select[aria-pressed]'));
      return [style.backgroundColor,style.boxShadow,style.color];
    `);
    await session.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
    await run("await wait();return 1;");
    const before = await titleStyle();
    await session.send("Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: target.x,
      y: target.y,
    });
    await run("await wait();return 1;");
    const after = await titleStyle();
    check(
      "tile hover leaves its title unhighlighted",
      JSON.stringify(before) === JSON.stringify(after),
      JSON.stringify({ before, after }),
    );
  }
  await session.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
  const selection = await run(`
    const before = document.querySelector('[data-node][data-selected="true"]')?.dataset.node;
    const target = [...document.querySelectorAll('[data-node] .um-node-select[aria-pressed="false"]')].find((node) => !node.disabled && node.closest('[data-node]').dataset.node !== 'DIRECT');
    if (!target) return true;
    target.click(); await wait(700);
    if (document.querySelector('dialog[open]')) { byText('dialog[open] button', 'Cancel')?.click(); return true; }
    const picked = target.getAttribute('aria-pressed') === 'true';
    [...document.querySelectorAll('[data-node]')].find((node) => node.dataset.node === before)?.querySelector('button.um-node-select[aria-pressed]')?.click();
    await wait(500);
    return picked;
  `);
  check("node selection updates its pressed state", selection);
  const tile = await run(`
    const node=[...document.querySelectorAll('.um-node-tile[data-node]')].find(node=>!['DIRECT','AUTO'].includes(node.dataset.node)&&!node.querySelector('button.um-node-select[aria-pressed]')?.disabled);
    if(!node)return null;
    const r=node.getBoundingClientRect();return {name:node.dataset.node,before:document.querySelector('[data-node][data-selected="true"]')?.dataset.node,demo:document.documentElement.dataset.demo==='true',x:r.left+r.width/2,y:r.bottom-10};
  `);
  if (tile?.demo) {
    await session.clickAt(tile.x, tile.y);
    check(
      "the whole node tile selects it",
      await run(
        `return [...document.querySelectorAll('[data-node]')].some(node=>node.dataset.node===${JSON.stringify(tile.name)}&&node.dataset.selected==='true');`,
      ),
    );
  }
  await run("named('Choose nodes for AUTO')?.click(); await wait(); return 1;");
  check(
    "AUTO membership uses switches",
    await run("return document.querySelectorAll('[role=\"switch\"]').length > 0;"),
  );
  const membership = await run(`
    const node=document.querySelector('[data-node]:not([data-node="DIRECT"]):not([data-node="AUTO"])');
    const toggle=node?.querySelector('[role="switch"]');if(!toggle||toggle.disabled)return null;
    const before=toggle.getAttribute('aria-checked');const selected=node.dataset.selected;toggle.click();await wait();
    return {changed:toggle.getAttribute('aria-checked')!==before,selected:node.dataset.selected===selected};
  `);
  if (membership)
    check(
      "AUTO switch changes membership without selecting the node",
      membership.changed && membership.selected,
    );
  await run("named('Cancel')?.click(); await wait(); return 1;");
  if (tile?.demo && tile.before)
    await run(
      `const node=[...document.querySelectorAll('[data-node]')].find(node=>node.dataset.node===${JSON.stringify(tile.before)});node?.querySelector('button.um-node-select[aria-pressed]')?.click();await wait();return 1;`,
    );
  await run("await side('Groups'); return 1;");
  check(
    "group view and actions",
    await run("return !!byText('button','Auto groups') && !!byText('button','Create');"),
  );
  await run("await side('Sources'); return 1;");
  check(
    "sources can expand and collapse",
    await run(`
    const button = document.querySelector('#section-panel .rk-accordion-trigger');
    if (!button) return false;
    const before = button.getAttribute('aria-expanded'); button.click(); await wait();
    const changed = button.getAttribute('aria-expanded') !== before;
    button.click(); return changed;
  `),
  );
  await screenshot("sources");
  await run(
    "await side('Nodes'); named('Add a subscription or a link')?.click(); await wait(); return 1;",
  );
  check(
    "add menu offers four actions",
    await run(
      "return [...document.querySelectorAll('[role=\"menuitem\"]')].filter((node) => node.checkVisibility()).length === 4;",
    ),
  );
  await run(
    "byText('[role=\"menuitem\"]','Subscription or link')?.click(); await wait(); return 1;",
  );
  check(
    "link dialog opens with focus in its labelled field",
    await run(
      "const input = document.querySelector('dialog[open] input[type=\"url\"]'); return !!input && document.activeElement === input && !!document.querySelector('label[for=\"' + input.id + '\"]');",
    ),
  );
  await session.key("Escape", 27);
  check("Escape closes the modal", await run("return !document.querySelector('dialog[open]');"));

  for (const id of ["groups", "rules", "advanced", "logs"]) {
    await run(`await dock('${id}'); return 1;`);
    check(
      `section ${id} renders without an error boundary`,
      await run(
        "return !!document.querySelector('#section-panel')?.textContent.trim() && !byText('#section-panel','This section failed to open');",
      ),
    );
    if (id === "advanced") {
      check(
        "settings use local contents and a document selector",
        await run("return !!named('Settings sections') && !!named('Settings document');"),
      );
      await run(
        "const view = named('View'); byText('[aria-label=\"' + t('View') + '\"] button','Code')?.click(); await wait(1000); return 1;",
      );
      check(
        "code view mounts CodeMirror",
        await run("return !!document.querySelector('.cm-editor');"),
      );
      await run(
        "byText('[aria-label=\"' + t('View') + '\"] button','Form')?.click(); await wait(); return 1;",
      );
    }
    await screenshot(id);
  }
  await run("await dock('connection'); named('Appearance')?.click(); await wait(); return 1;");
  const appearance = await run(`
    const before = document.querySelector('.rk-root').dataset.rkMode;
    const target = before === 'dark' ? 'Light' : 'Dark';
    byText('[aria-label="' + t('Color scheme') + '"] button', target)?.click(); await wait();
    const after = document.querySelector('.rk-root').dataset.rkMode;
    byText('[aria-label="' + t('Color scheme') + '"] button', before === 'dark' ? 'Dark' : 'Light')?.click();
    await wait();
    return { before, after, back: document.querySelector('.rk-root').dataset.rkMode,
      saved: !!localStorage.getItem('umiray:appearance:v2') };
  `);
  check(
    "appearance: color scheme changes, persists and restores",
    appearance.before !== appearance.after &&
      appearance.back === appearance.before &&
      appearance.saved,
    JSON.stringify(appearance),
  );
  await screenshot("appearance");
  await run("named('Close')?.click(); await wait(); return 1;");
  // New NavItems keep tab relationships and keyboard navigation.
  await session.clickReal("#tab-connection");
  await session.key("ArrowRight", 39);
  check(
    "keyboard navigation selects the next section",
    await run(
      "return document.getElementById('tab-groups')?.getAttribute('aria-selected') === 'true';",
    ),
  );
  await run("await dock('connection'); return 1;");
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 680,
    height: 600,
    deviceScaleFactor: 1,
    mobile: false,
  });
  check(
    "680px: no horizontal page overflow",
    await run("await wait(); return document.documentElement.scrollWidth <= 680;"),
  );
  await screenshot("narrow");
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 1000,
    height: 700,
    deviceScaleFactor: 1,
    mobile: false,
  });

  if (process.env.UI_CHECK_CONNECT === "1") {
    const wasOn = await run(
      "return document.querySelector('.um-power').getAttribute('aria-checked') === 'true';",
    );
    if (!wasOn) {
      await session.clickReal(".um-power");
      check(
        "power connects",
        await session.until(
          "document.querySelector('.um-power')?.getAttribute('aria-checked') === 'true'",
        ),
      );
      check(
        "live traffic chart appears",
        await session.until("!!document.querySelector('.um-speed-chart svg')"),
      );
      await screenshot("connected");
      await session.clickReal(".um-power");
      check(
        "power disconnects",
        await session.until(
          "document.querySelector('.um-power')?.getAttribute('aria-checked') === 'false'",
        ),
      );
    }
  }
  if (process.env.UI_CHECK_ADD === "1") {
    const existing = await run(
      "return (await window.__TAURI_INTERNALS__.invoke('sources_list')).some((source) => source.id === 'links');",
    );
    if (existing) console.log("--   add flow skipped: the user's links source already exists");
    else {
      await run(
        `named('Add a subscription or a link').click(); await wait(); byText('[role="menuitem"]','Subscription or link').click(); await wait(); type(document.querySelector('dialog[open] input[type="url"]'), 'vless://00000000-0000-0000-0000-000000000000@127.0.0.1:9#ui-check'); await wait(); byText('dialog[open] button','Add').click(); await wait(1200); return 1;`,
      );
      check(
        "link import closes the dialog",
        await run("return !document.querySelector('dialog[open]');"),
      );
      await run("await side('Sources'); return 1;");
      // Only a source that did not exist before this test may be removed.
      await run(
        `const source = [...document.querySelectorAll('.um-panel')].find((node) => node.textContent.includes(t('my links'))); source?.querySelector('button[aria-label="' + t('Delete') + '"]')?.click(); await wait(); return 1;`,
      );
      check(
        "removal asks for confirmation",
        await run("return !!document.querySelector('dialog[open]');"),
      );
      await run("byText('dialog[open] button','Confirm')?.click(); await wait(800); return 1;");
    }
  }
  if (process.env.UI_CHECK_PRESETS === "1") {
    const result = await run(`
      const invoke = window.__TAURI_INTERNALS__.invoke;
      const was = await invoke('presets_list');
      const settings = await invoke('settings_get');
      const route = await invoke('connection_snapshot');
      await dock('rules');
      named('Preset actions').click(); await wait();
      byText('[role="menuitem"]','New preset').click(); await wait(1000);
      const created = named('Routing preset').value;
      let applied = false, refused = false;
      try {
        byText('button','Use')?.click(); await wait(800);
        applied = !!byText('.rk-badge','in use');
        named('Preset actions').click(); await wait();
        byText('[role="menuitem"]','Delete preset').click(); await wait();
        byText('[role="menuitem"]','Delete for sure?').click(); await wait(600);
        refused = !!document.querySelector('[role="alert"]');
      } finally {
        if (was.active) await invoke('presets_select', {id:was.active});
        await invoke('direction_set', {direction:route.direction,node:route.node});
        await invoke('routing_set', {on:settings.routing});
        if (created !== was.active) await invoke('presets_delete', {id:created});
      }
      await dock('connection');
      return {applied,refused};
    `);
    check(
      "routing presets: apply and reject deleting the active one",
      result.applied && result.refused,
      JSON.stringify(result),
    );
  }
  check("no browser exceptions", errors.length === 0, errors.join("; "));
} finally {
  session.socket.close();
}
console.log(failed ? `\nfailed: ${failed}` : "\nall checks passed");
process.exitCode = failed ? 1 : 0;
