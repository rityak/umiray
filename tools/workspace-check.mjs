// Isolated browser/mock only: persistent controls, live traffic and changing workspaces.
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
    const named=(label,root='document')=>buttons(root).find(n=>n.checkVisibility()&&(n.getAttribute('aria-label')===t(label)||n.textContent.trim()===t(label)));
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
  check(`open ${id}`, await session.clickReal(`#tab-${id}`));
  await session.until(
    `document.getElementById('section-panel')?.getAttribute('aria-labelledby')==='tab-${id}'`,
  );
};
const remember = () =>
  run(`window.__workspace={
    sidebar:document.querySelector('aside.um-panel-stack'),
    power:document.querySelector('aside.um-panel-stack button'),
    traffic:document.querySelector('aside .um-speed'),
    chart:document.querySelector('aside .um-speed-chart')
  };return true;`);
const persistent = () =>
  run(
    `const w=window.__workspace;return w.sidebar===document.querySelector('aside.um-panel-stack')&&w.power===document.querySelector('aside.um-panel-stack button')&&w.traffic===document.querySelector('aside .um-speed')&&(!w.chart||w.chart===document.querySelector('aside .um-speed-chart'))&&w.sidebar.isConnected&&!document.getElementById('section-panel').contains(w.sidebar);`,
  );
const states = [];
const capture = async (name) => {
  const geometry = await run(`
    const sidebar=document.querySelector('aside.um-panel-stack'),panel=document.getElementById('section-panel'),layout=document.querySelector('.um-panels');
    const box=n=>{const r=n.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height,right:r.right,bottom:r.bottom};};
    const outside=[...document.querySelectorAll('aside button,#section-panel button,#section-panel input,#section-panel select')].filter(n=>n.checkVisibility()).map(n=>({name:n.getAttribute('aria-label')||n.textContent.slice(0,60),box:box(n)})).filter(n=>n.box.width>0&&(n.box.x<-2||n.box.right>innerWidth+2));
    return {width:innerWidth,height:innerHeight,sidebar:box(sidebar),panel:box(panel),outside,
      overflow:layout.scrollWidth>layout.clientWidth+2||panel.scrollWidth>panel.clientWidth+2,
      contentsVisible:!!document.querySelector('.um-settings-contents')&&getComputedStyle(document.querySelector('.um-settings-contents')).display!=='none',
      boundary:panel.textContent.includes(t('This section failed to open')),
      labelled:sidebar.getAttribute('aria-label')===t('Connection controls'),
      trafficClipped:document.querySelector('.um-speed').scrollHeight>document.querySelector('.um-speed').clientHeight+2};
  `);
  states.push({ name, ...geometry });
  mkdirSync(options.shots, { recursive: true });
  writeFileSync(`${options.shots}/manifest.json`, JSON.stringify(states, null, 2));
  await session.shot(name);
  check(
    `${name}: controls, bounded workspace and no failed section`,
    geometry.labelled &&
      !geometry.overflow &&
      !geometry.outside.length &&
      !geometry.boundary &&
      !geometry.trafficClipped &&
      geometry.panel.height > 0,
  );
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
  await session.until("document.querySelector('#tab-advanced')!==null");
  await run("named('Not now')?.click();return true;");
};
try {
  await reset();
  await dock("logs");
  await click("Connect", "aside");
  check(
    "connect from Logs",
    await session.until("document.querySelector('aside .um-speed-chart')!==null", {
      timeout: 15000,
    }),
  );
  await remember();
  for (const id of ["connection", "groups", "sources", "traffic", "rules", "advanced", "logs"]) {
    await dock(id);
    check(`${id}: controls and graph retain DOM identity`, await persistent());
    await capture(`dark-${id}`);
  }
  await run(
    "window.__workspacePlot=document.querySelector('aside .um-speed-chart svg')?.innerHTML;return true;",
  );
  check(
    "traffic keeps updating in Logs",
    await session.until(
      "document.querySelector('aside .um-speed-chart svg')?.innerHTML!==window.__workspacePlot",
    ),
  );
  await click("Appearance", "header");
  check("appearance keeps controls and graph", await persistent());
  await capture("appearance");
  await click("Developer mode", "header");
  check("developer view keeps controls and graph", await persistent());
  await capture("developer");
  await dock("groups");
  await click("System", "aside");
  check(
    "capture changes from Groups",
    await session.until(
      "[...document.querySelectorAll('aside button')].some(n=>n.textContent.trim()==='System'&&n.getAttribute('aria-pressed')==='true')",
    ),
  );
  await click("Create", "#section-panel");
  await session.until("document.querySelector('#section-panel input')!==null");
  await run(
    `const label=[...document.querySelectorAll('#section-panel label')].find(n=>n.textContent.trim()===t('Group name'));const input=label?.control;if(!input)throw new Error('group name input');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,'workspace-draft');input.dispatchEvent(new Event('input',{bubbles:true}));window.__workspaceInput=input;return true;`,
  );
  await session.eval("await new Promise(r=>setTimeout(r,1800));return true;");
  check(
    "traffic tick does not remount an open editor",
    await run(
      "return window.__workspaceInput.isConnected&&window.__workspaceInput.value==='workspace-draft';",
    ),
  );
  await dock("logs");
  await dock("groups");
  await click("Edit", "#section-panel");
  await session.until(
    "document.getElementById('section-panel').textContent.includes('workspace-draft')",
  );
  check(
    "draft survives navigation",
    await run(
      "return document.getElementById('section-panel').textContent.includes('workspace-draft');",
    ),
  );
  await click("Disconnect", "aside");
  check(
    "disconnect from Groups",
    await session.until("!document.querySelector('aside .um-speed-chart')"),
  );

  await dock("logs");
  await click("qd", "header");
  await session.until(
    "!document.getElementById('tab-groups')&&document.querySelector('aside')?.textContent.includes('qd')",
  );
  await run("await new Promise(r=>setTimeout(r,700));return true;");
  await click("Connect", "aside");
  check(
    "qd connects from Logs",
    await session.until("document.querySelector('aside .um-speed-chart')!==null", {
      timeout: 15000,
    }),
  );
  await remember();
  for (const id of ["connection", "rules", "advanced", "logs"]) {
    await dock(id);
    check(`qd ${id}: persistent controls and graph`, await persistent());
    await capture(`qd-${id}`);
  }
  await click("Disconnect", "aside");
  await dock("connection");
  await run(
    `const invoke=window.__TAURI_INTERNALS__.invoke;window.__workspaceInvoke=invoke;window.__TAURI_INTERNALS__.invoke=async(cmd,args)=>{const result=await invoke(cmd,args);return cmd==='qd_status'?{...result,elevated:false}:result;};return true;`,
  );
  check(
    "qd without rights keeps disabled controls",
    await session.until("document.querySelector('aside button')?.disabled===true"),
  );
  await capture("qd-needs-admin");
  await run("window.__TAURI_INTERNALS__.invoke=window.__workspaceInvoke;return true;");

  await reset("light");
  await remember();
  for (const id of ["connection", "groups", "sources", "traffic", "rules", "advanced", "logs"]) {
    await dock(id);
    check(`light ${id}: persistent controls`, await persistent());
    await capture(`light-${id}`);
  }
  for (const size of [
    { width: 820, height: 620, font: 20 },
    { width: 680, height: 540, font: 13 },
    { width: 680, height: 700, font: 13 },
    { width: 500, height: 350, font: 13 },
  ]) {
    await reset("dark", size.font, size.width, size.height);
    await remember();
    for (const id of ["connection", "groups", "sources", "traffic", "advanced", "rules"]) {
      await dock(id);
      check(`${size.width}px ${id}: persistent controls`, await persistent());
      await capture(`${size.width}-font${size.font}-${id}`);
    }
  }
  console.log("all workspace checks passed");
} finally {
  await run(
    `const value=${JSON.stringify(original)};if(value===null)localStorage.removeItem('umiray:appearance:v2');else localStorage.setItem('umiray:appearance:v2',value);return true;`,
  );
  session.socket.close();
}
