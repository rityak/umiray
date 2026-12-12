// Visual audit in an isolated Chromium profile against src/dev/mock.ts.
// UI_AUDIT_PORT=9333 node tools/ui-audit.mjs -> screenshots, geometry and a review index.
import { mkdirSync, writeFileSync } from "node:fs";
import { attach } from "./cdp.mjs";

const output = process.env.UI_AUDIT_SHOTS ?? "shots/audit";
const session = await attach({ port: Number(process.env.UI_AUDIT_PORT ?? 9333), shots: output });
if (!(await session.eval("return document.documentElement.dataset.demo === 'true';"))) {
  session.socket.close();
  throw new Error("Use an isolated browser profile with the development mock for this audit.");
}
const original = await session.eval("return localStorage.getItem('umiray:appearance:v2');");
const pages = [];
const errors = [];
session.socket.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  if (message.method === "Runtime.exceptionThrown")
    errors.push(message.params.exceptionDetails.text);
});
const PAGE = `
 const {t,setLang}=await import('/src/i18n.ts');setLang(document.documentElement.lang==='ru'?'ru':'en');
 const wait=(ms=300)=>new Promise(resolve=>setTimeout(resolve,ms));
 const visible=(node)=>node.checkVisibility();
 const named=(label,vars)=>[...document.querySelectorAll('[aria-label]')].find(node=>visible(node)&&node.getAttribute('aria-label')===t(label,vars));
 const byText=(selector,label)=>[...document.querySelectorAll(selector)].find(node=>visible(node)&&node.textContent.trim().includes(t(label)));
 const dock=async(id)=>{document.getElementById('tab-'+id)?.click();await wait(550);};
  const side = async (label) => dock({Nodes:"connection",Groups:"groups",Sources:"sources"}[label]);
 const pick=(node,value)=>{node.value=value;node.dispatchEvent(new Event('change',{bubbles:true}));};
`;
const run = (code) => session.eval(PAGE + code);
const capture = async (name) => {
  const geometry = await run(`
    const candidates=[...document.querySelectorAll('.um-node-tile,.um-rule,.um-route-row,[data-anchor]')].filter(visible);
    return {width:innerWidth,height:innerHeight,mode:document.querySelector(".rk-root").getAttribute("data-rk-mode"),fontSize:getComputedStyle(document.querySelector(".rk-root")).fontSize,
      overflow:candidates.filter(node=>node.scrollWidth>node.clientWidth+2).map(node=>({node:node.dataset.node??node.id??node.className,width:node.clientWidth,scroll:node.scrollWidth})),
      nestedButtons:[...document.querySelectorAll('button')].filter(node=>node.querySelector('button,input,select')).length,
      routingRowHeights:[...document.querySelectorAll(".um-route-row")].filter(visible).map(node=>Math.round(node.getBoundingClientRect().height)),
      errorBoundary:!!byText('#section-panel','This section failed to open')};
  `);
  const image = `${name}.png`;
  await session.shot(name);
  pages.push({ name, image, ...geometry });
  console.log(
    `${geometry.overflow.length || geometry.errorBoundary ? "REVIEW" : "ok    "} ${name}${geometry.overflow.length ? ` ${JSON.stringify(geometry.overflow)}` : ""}`,
  );
};
const close = () => session.key("Escape", 27);
const settings = async (prefix) => {
  await run("await dock('advanced');return 1;");
  const docs = await run(
    "return [...(named('Settings document')?.options??[])].map(option=>option.value);",
  );
  for (const doc of docs) {
    await run(`pick(named('Settings document'),${JSON.stringify(doc)});await wait(700);return 1;`);
    const ids = await run(
      "return [...document.querySelectorAll('[data-anchor]')].map(node=>node.id);",
    );
    if (!ids.length) await capture(`${prefix}-${doc}`);
    for (const id of ids) {
      await run(
        `document.getElementById(${JSON.stringify(id)}).scrollIntoView({block:'start',behavior:'instant'});await wait(180);return 1;`,
      );
      await capture(`${prefix}-${doc}-${id}`);
      if (id === "antidpi-wireguard") {
        const opened = await run(`
          const labels=['Junk packets before handshake','AmneziaWG server'];
          const opened=[];
          for(const label of labels){const control=named(label);if(control?.getAttribute('aria-checked')==='false'){control.click();opened.push(label);await wait(100);}}
          return opened;
        `);
        await capture(`${prefix}-${doc}-${id}-expanded`);
        await run(`
          for(const label of ${JSON.stringify(opened)}){named(label)?.click();await wait(100);}
          [...document.getElementById('antidpi-wireguard').querySelectorAll('button')].find(node=>node.textContent.trim()===t('Revert'))?.click();await wait();return 1;
        `);
      }
      const remaining = await run(
        `const node=document.getElementById(${JSON.stringify(id)});let scroll=node.parentElement;while(scroll&&!/auto|scroll/.test(getComputedStyle(scroll).overflowY))scroll=scroll.parentElement;return scroll?Math.max(0,Math.ceil((node.getBoundingClientRect().height-scroll.clientHeight)/(scroll.clientHeight*0.8))):0;`,
      );
      for (let part = 0; part < remaining; part++) {
        await run(
          `const node=document.getElementById(${JSON.stringify(id)});let scroll=node.parentElement;while(scroll&&!/auto|scroll/.test(getComputedStyle(scroll).overflowY))scroll=scroll.parentElement;scroll?.scrollBy(0,scroll.clientHeight*0.8);await wait(180);return 1;`,
        );
        await capture(`${prefix}-${doc}-${id}-${part + 2}`);
      }
    }
  }
};
try {
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 1000,
    height: 700,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await run("byText('button','Not now')?.click();await wait();await dock('connection');return 1;");
  await capture("nodes");
  await run("named('Choose nodes for AUTO').click();await wait();return 1;");
  await capture("nodes-auto-edit");
  await run("named('Cancel').click();await side('Groups');return 1;");
  await capture("connection-groups");
  await run(
    "document.querySelector('[data-group] button[aria-expanded=\"false\"]')?.click();await wait();return 1;",
  );
  await capture("connection-group-expanded");
  await run(
    "await side('Sources');document.querySelector('#section-panel .rk-accordion-trigger[aria-expanded=\"false\"]')?.click();await wait();return 1;",
  );
  await capture("sources");
  await run("named('Source code')?.click();await wait();return 1;");
  await capture("source-code-dialog");
  await close();
  await run(
    "await side('Nodes');document.querySelector('[data-node=\"Poland 1\"]').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,cancelable:true}));await wait(500);return 1;",
  );
  await capture("node-editor-form");
  await run("byText('dialog[open] button','Code')?.click();await wait(500);return 1;");
  await capture("node-editor-code");
  await close();
  for (const label of ["Subscription or link", "Manually", "Cloudflare WARP"]) {
    await run(
      `named('Add a subscription or a link').click();await wait();byText('[role="menuitem"]',${JSON.stringify(label)}).click();await wait(500);return 1;`,
    );
    await capture(`add-${label.toLowerCase().replaceAll(/[^a-z]+/g, "-")}`);
    await close();
  }
  await run("await dock('groups');return 1;");
  await capture("groups");
  await run("named('Edit group')?.click();await wait();return 1;");
  await capture("groups-editor");
  await settings("settings");
  await run("await dock('rules');return 1;");
  await capture("routing");
  await run("byText('button','What is inside')?.click();await wait(500);return 1;");
  await capture("routing-ready-set");
  await run(
    "byText('button','What is inside')?.click();document.querySelector('#section-panel .um-route-list')?.scrollIntoView({block:'start'});byText('.um-route-list button','Add')?.click();await wait(500);return 1;",
  );
  await capture("routing-add-list");
  await run("byText('dialog[open] button','By address')?.click();await wait();return 1;");
  await capture("routing-add-list-url");
  await close();
  await run(
    "const match=byText('#section-panel span','MATCH');match?.scrollIntoView({block:'start'});await wait();return 1;",
  );
  await capture("routing-match-geo");
  await run(
    "byText('[aria-label=\"'+t('Routing page')+'\"] button','Custom rules').click();await wait(450);return 1;",
  );
  await capture("routing-custom");
  await run("named('Edit rule {no} values',{no:1})?.click();await wait();return 1;");
  await capture("routing-custom-expanded");
  await run(
    "const row=[...document.querySelectorAll('.um-rule')].find(node=>node.querySelector('select')?.value==='PROCESS-NAME');row?.scrollIntoView({block:'start'});row?.querySelector('button[aria-expanded=\"false\"]')?.click();await wait();byText('button','Choose running process')?.click();await wait(600);return 1;",
  );
  await capture("routing-process-picker");
  await close();
  await run("await dock('connection');named('Setup wizard').click();await wait();return 1;");
  for (let step = 0; step < 4; step++) {
    await capture(`setup-${step}`);
    if (step < 3)
      await run("byText('dialog[open] button','Next')?.click();await wait(700);return 1;");
  }
  await run("byText('dialog[open] button','Skip setup').click();await wait();return 1;");
  await run("named('Appearance').click();await wait();return 1;");
  await capture("appearance");
  await run(
    "document.querySelector('input[type=color]')?.scrollIntoView({block:'center'});await wait();return 1;",
  );
  await capture("appearance-controls");
  await run("named('Close').click();await dock('connection');return 1;");
  // Long strings go through the real response boundary and renderer, not edited DOM text.
  await run(
    `const original=window.__TAURI_INTERNALS__.invoke;window.__auditInvoke=original;window.__TAURI_INTERNALS__.invoke=async(cmd,args)=>{const data=await original(cmd,args);if(cmd==='connection_snapshot'){data.nodes[0]={...data.nodes[0],name:'Netherlands — very long location name — резервный узел',address:'2001:db8:0123:4567:89ab:cdef:0123:4567:443'};}return data;};await wait(1900);return 1;`,
  );
  await capture("nodes-long-names");
  await run("window.__TAURI_INTERNALS__.invoke=window.__auditInvoke;return 1;");
  await run(
    "document.querySelector('.um-power[aria-checked=\"false\"]')?.click();await wait(1800);return 1;",
  );
  await capture("nodes-connected");
  await run("await dock('logs');return 1;");
  await capture("logs");
  await run(
    "await dock('connection');document.querySelector('.um-power[aria-checked=\"true\"]')?.click();await wait();document.querySelector('[aria-label=\"'+t('Engine')+'\"] button:last-child').click();await wait(650);return 1;",
  );
  for (const id of ["connection", "rules"]) {
    await run(`await dock('${id}');return 1;`);
    await capture(`qd-${id}`);
  }
  await settings("qd-settings");
  await run(
    "document.querySelector('[aria-label=\"'+t('Engine')+'\"] button:first-child').click();await wait(650);return 1;",
  );
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 680,
    height: 700,
    deviceScaleFactor: 1,
    mobile: false,
  });
  for (const id of ["connection", "rules", "advanced"]) {
    await run(`await dock('${id}');return 1;`);
    if (id === "rules")
      await run(
        "byText('[aria-label=\"'+t('Routing page')+'\"] button','Route')?.click();await wait();return 1;",
      );
    await capture(`narrow-${id}`);
  }
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 1000,
    height: 700,
    deviceScaleFactor: 1,
    mobile: false,
  });
  // Use the public appearance form for the second scheme and scale.
  await run(
    "named('Appearance').click();await wait();byText('[aria-label=\"'+t('Color scheme')+'\"] button','Light').click();await wait();byText('[aria-label=\"'+t('Interface style')+'\"] button','Minimal').click();await wait();named('Close').click();return 1;",
  );
  for (const id of ["connection", "rules", "advanced"]) {
    await run(`await dock('${id}');return 1;`);
    await capture(`light-${id}`);
  }
  await run(
    "named('Appearance').click();await wait();const font=document.querySelector('input[type=number]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(font,'18');font.dispatchEvent(new Event('input',{bubbles:true}));await wait();named('Close').click();return 1;",
  );
  for (const id of ["connection", "rules", "advanced"]) {
    await run(`await dock('${id}');return 1;`);
    await capture(`large-${id}`);
  }
  if (
    pages
      .filter((page) => page.name.startsWith("light-") || page.name.startsWith("large-"))
      .some((page) => page.mode !== "light")
  )
    throw new Error("The light theme did not apply");
} finally {
  await run(
    `if(${JSON.stringify(original)}===null)localStorage.removeItem('umiray:appearance:v2');else localStorage.setItem('umiray:appearance:v2',${JSON.stringify(original)});return 1;`,
  );
  session.socket.close();
  mkdirSync(output, { recursive: true });
  writeFileSync(`${output}/manifest.json`, JSON.stringify({ pages, errors }, null, 2));
  writeFileSync(
    `${output}/index.html`,
    `<!doctype html><meta charset="utf-8"><title>umiray UI audit</title><style>body{font:14px system-ui;margin:2em;background:#eee}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(450px,1fr));gap:2em}img{width:100%;height:auto}figure{margin:0}figcaption{padding:1em 0}</style><h1>umiray — visual audit</h1><p>${pages.length} views; ${errors.length} browser exceptions</p><main>${pages.map(({ name, image }) => `<figure><a href="${image}"><img loading="lazy" src="${image}"></a><figcaption>${name}</figcaption></figure>`).join("")}</main>`,
  );
}
if (
  errors.length ||
  pages.some(
    (page) =>
      page.errorBoundary ||
      page.nestedButtons ||
      page.overflow.length ||
      page.routingRowHeights.some((height) => height > 120),
  )
)
  process.exitCode = 1;
