// Isolated browser/mock only: network, routing, monitor and settings (D-206).
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { attach } from "./cdp.mjs";

const options = {
  port: Number(process.env.UI_CHECK_PORT ?? 9333),
  shots: process.env.UI_WORKSPACE_SHOTS ?? "shots/workspace",
};
let session = await attach(options);
const run = (code) =>
  session.eval(`
    const {t,setLang}=await import('/src/i18n.ts');setLang(document.documentElement.lang==='ru'?'ru':'en');
    const buttons=(root='document')=>[...(root==='document'?document:document.querySelector(root)).querySelectorAll('button')];
    const named=(label,root='document')=>buttons(root).find(n=>n.checkVisibility()&&(n.getAttribute('aria-label')===t(label)||n.textContent.trim()===t(label)||n.querySelector('.rk-chip-label')?.textContent.trim()===label||n.matches('[aria-pressed]')&&n.textContent.trim().startsWith(label)));
    ${code}
  `);
assert.equal(await run("return document.documentElement.dataset.demo;"), "true", "mock only");
const original = await run("return localStorage.getItem('umiray:appearance:v2');");
const check = (name, value) => {
  assert.ok(value, name);
  console.log(`ok   ${name}`);
};
const click = async (label, root = "document") => {
  const point = await run(`
    const node=named(${JSON.stringify(label)},${JSON.stringify(root)});
    if(!node) return null;
    node.scrollIntoView({block:'nearest'});
    const r=node.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};
  `);
  assert.ok(point, `button: ${label}`);
  await session.clickAt(point.x, point.y);
};
const dock = async (id) => {
  const selector = `#tab-${id}`;
  check(`open ${id}`, await session.clickReal(selector));
  check(
    `selected ${id}`,
    await session.until(
      `document.querySelector('${selector}')?.getAttribute('aria-current')==='page'`,
    ),
  );
};
const tab = async (label) => {
  const index = await run(`
    return [...document.querySelectorAll('#section-panel [role=tab]')].findIndex(
      node=>node.textContent.trim().startsWith(t(${JSON.stringify(label)}))
    );
  `);
  assert.ok(index >= 0, `missing tab ${label}`);
  const point = await run(`
    const node=document.querySelectorAll('#section-panel [role=tab]')[${index}];
    node.scrollIntoView({block:'nearest'});
    const r=node.getBoundingClientRect();
    return {x:r.x+r.width/2,y:r.y+r.height/2};
  `);
  await session.clickAt(point.x, point.y);
  check(
    label,
    await session.until(
      `document.querySelectorAll('#section-panel [role=tab]')[${index}]?.getAttribute('aria-selected')==='true'`,
    ),
  );
};
const states = [];
const capture = async (name, hidden = false) => {
  const snapshot = await run(`
    const panel=document.querySelector('#section-panel'), box=panel.getBoundingClientRect();
    const hints=[...document.querySelectorAll('[title],[aria-label]')].flatMap(
      el=>[el.title, el.getAttribute('aria-label')]
    );
    return {
      width:innerWidth,height:innerHeight,
      fits:box.width>0 && box.height>0 && box.left>=-1 && box.right<=innerWidth+1 &&
        panel.scrollWidth<=panel.clientWidth+2 && document.documentElement.scrollWidth<=innerWidth+2,
      failed:panel.textContent.includes(t('This section failed to open')),
      exposed:/rityak|Program Files|test[.]invalid|Entry [AB]|192[.]0[.]2[.]42/.test([document.body.innerText,...hints].join(' '))
    };
  `);
  states.push({ name, ...snapshot });
  mkdirSync(options.shots, { recursive: true });
  writeFileSync(`${options.shots}/manifest.json`, JSON.stringify(states, null, 2));
  await session.shot(name);
  check(`${name}: layout and section`, snapshot.fits && !snapshot.failed);
  if (hidden) check(`${name}: hidden in text and hints`, !snapshot.exposed);
};
const reset = async (mode = "dark", fontSize = 13, width = 1000, height = 700) => {
  await run(
    `localStorage.setItem('umiray:appearance:v2',JSON.stringify({theme:'oneDarkNight',mode:${JSON.stringify(mode)},fontSize:${fontSize}}));return true;`,
  );
  session.socket.close();
  session = await attach(options);
  await session.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: false,
  });
  assert.equal(await run("return document.documentElement.dataset.demo;"), "true");
  await session.until("document.querySelector('#tab-network')!==null");
  await run("named('Not now')?.click();return true;");
  await dock("network");
};
const active = (engine) =>
  session.until(
    `(await window.__TAURI_INTERNALS__.invoke('core_status')).active===${JSON.stringify(engine)}`,
    { timeout: 6000, step: 200 },
  );
try {
  await reset();
  await click("Connect");
  check("mihomo connected", await active("mihomo"));
  await dock("monitor");
  await tab("Logs");
  await dock("network");
  check("navigation keeps connection", await active("mihomo"));
  await click("Disconnect");
  check("mihomo stopped", await active(null));
  await tab("Nodes");
  await click("rityak · QD");
  await click("Connect");
  check("QD connected", await active("qd"));
  await dock("monitor");
  await tab("Logs");
  check(
    "raw QD logs",
    await session.until(
      "document.querySelector('[role=log]')?.textContent.includes('tunnel  up via Entry A')",
      { timeout: 5000 },
    ),
  );
  await capture("qd-logs");
  await tab("Traffic");
  await dock("network");
  await click("Hide addresses and subscription names");
  for (const label of ["Nodes", "Groups", "Sources"]) {
    await tab(label);
    await capture(`private-${label}`, true);
  }
  for (const id of ["routing", "monitor", "settings"]) {
    await dock(id);
    if (id === "routing")
      check(
        "private routes loaded",
        await session.until(
          "document.querySelector('#section-panel')?.textContent.includes('chrome.exe')",
        ),
      );
    await capture(`private-${id}`, true);
  }
  await dock("network");
  await click("Disconnect");
  check("QD stopped", await active(null));
  for (const [mode, font, width, height] of [
    ["light", 13, 1000, 700],
    ["dark", 20, 820, 620],
    ["dark", 13, 680, 540],
    ["dark", 13, 500, 350],
  ]) {
    await reset(mode, font, width, height);
    for (const id of ["network", "routing", "monitor", "settings"]) {
      await dock(id);
      await capture(`${width}-font${font}-${id}`);
    }
  }
  console.log("all workspace checks passed");
} finally {
  await run(
    `const value=${JSON.stringify(original)};if(value===null)localStorage.removeItem('umiray:appearance:v2');else localStorage.setItem('umiray:appearance:v2',value);return true;`,
  );
  await session.send("Emulation.clearDeviceMetricsOverride");
  session.socket.close();
}
