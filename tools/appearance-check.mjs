// Isolated browser/mock only: real file decoding, persistence, OS chrome and accessibility.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attach } from "./cdp.mjs";

const options = {
  port: Number(process.env.UI_CHECK_PORT ?? 9333),
  shots: process.env.UI_APPEARANCE_SHOTS ?? "shots/appearance",
};
let session = await attach(options);
const run = (code) =>
  session.eval(`
  const {t,setLang}=await import('/src/i18n.ts');setLang(document.documentElement.lang==='ru'?'ru':'en');
  const wait=(ms=350)=>new Promise(resolve=>setTimeout(resolve,ms));
  const named=(label)=>[...document.querySelectorAll('[aria-label]')].find(node=>node.checkVisibility()&&node.getAttribute('aria-label')===t(label));
  const text=(selector,label)=>[...document.querySelectorAll(selector)].find(node=>node.checkVisibility()&&node.textContent.trim()===t(label));
  const saved=()=>JSON.parse(localStorage.getItem('umiray:appearance:v2')??'{}');
  ${code}
`);
assert.equal(await run("return document.documentElement.dataset.demo;"), "true");
const original = await run("return localStorage.getItem('umiray:appearance:v2');");
const directory = mkdtempSync(join(tmpdir(), "umiray-appearance-"));
const check = (label, condition) => {
  assert.ok(condition, label);
  console.log(`ok   ${label}`);
};
const upload = async (path) => {
  const { root } = await session.send("DOM.getDocument");
  const { nodeId } = await session.send("DOM.querySelector", {
    nodeId: root.nodeId,
    selector: 'input[type="file"]',
  });
  assert.ok(nodeId, "image picker is mounted");
  await session.send("DOM.setFileInputFiles", { nodeId, files: [path] });
};
try {
  await session.send("Emulation.setDeviceMetricsOverride", {
    width: 1000,
    height: 700,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await run("text('button','Not now')?.click();return 1;");
  check(
    "only compact, flush composition",
    await run(
      "return document.querySelector('.rk-app-shell').dataset.rkChrome==='flush'&&document.querySelector('.rk-root').dataset.rkDensity==='compact';",
    ),
  );
  check(
    "dock selection has no vertical marker",
    await run(
      "return getComputedStyle(document.querySelector('.um-dock [aria-selected=true]'),'::before').display==='none';",
    ),
  );
  check(
    "background moves in rich mode",
    await run(
      "const c=document.querySelector('.um-mist');const before=getComputedStyle(c).transform;await wait(500);return before!==getComputedStyle(c).transform&&!document.querySelector('.rk-backdrop canvas')&&getComputedStyle(c).animationDuration==='96s';",
    ),
  );
  await session.shot("atmosphere");

  await session.send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-motion", value: "reduce" }],
  });
  await run("await wait();return 1;");
  check(
    "reduced motion stops the gradient",
    await run(
      "return getComputedStyle(document.querySelector('.um-mist')).animationName==='none';",
    ),
  );
  await session.send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-transparency", value: "reduce" }],
  });
  await run("await wait();return 1;");
  check(
    "reduced transparency removes canvas and blur",
    await run(
      "return !document.querySelector('.rk-backdrop canvas')&&getComputedStyle(document.querySelector('.rk-shell-chrome')).backdropFilter==='none';",
    ),
  );
  await session.shot("reduced-transparency");
  await session.send("Emulation.setEmulatedMedia", { features: [] });

  await run("named('Appearance').click();await wait();return 1;");
  check(
    "obsolete frame and density selectors are absent",
    await run("return !named('Panel layout')&&!named('Density');"),
  );
  const png = await run(
    "const c=document.createElement('canvas');c.width=120;c.height=80;const ctx=c.getContext('2d');for(const [i,color] of ['#ee6438','#8036db','#20bcab'].entries()){ctx.fillStyle=color;ctx.fillRect(i*40,0,40,80);}return c.toDataURL('image/png');",
  );
  const image = join(directory, "Palette.png");
  writeFileSync(image, Buffer.from(png.split(",")[1], "base64"));
  const before = await run(
    "return getComputedStyle(document.querySelector('.rk-root')).getPropertyValue('--rk-primary');",
  );
  await upload(image);
  check(
    "image file produces a theme",
    await session.until(
      "JSON.parse(localStorage.getItem('umiray:appearance:v2')??'{}').palette?.name==='Palette.png'",
    ),
  );
  const palette = await run("return saved().palette;");
  const dark = await run(
    "return getComputedStyle(document.querySelector('.rk-root')).getPropertyValue('--rk-primary');",
  );
  check(
    "image colors replace the preset",
    dark !== before && !!palette.secondary && !!palette.tertiary,
  );
  check(
    "only a small seed is stored",
    await run(
      "const value=localStorage.getItem('umiray:appearance:v2');return value.length<2000&&!value.includes('data:image')&&!value.includes('blob:');",
    ),
  );
  await session.shot("image-theme-settings");
  await run("named('Close').click();await wait();return 1;");
  check(
    "appearance closes without targeting the window controls",
    await run("return !named('Theme')&&!!named('Close window');"),
  );
  await session.shot("image-theme");
  session.socket.close();
  session = await attach(options);
  check(
    "palette and theme survive reload",
    await run(
      `return JSON.stringify(saved().palette)===${JSON.stringify(JSON.stringify(palette))}&&getComputedStyle(document.querySelector('.rk-root')).getPropertyValue('--rk-primary')===${JSON.stringify(dark)};`,
    ),
  );
  await run(
    "named('Appearance').click();await wait();text('[aria-label=\"'+t('Color scheme')+'\"] button','Light').click();await wait();return 1;",
  );
  check(
    "light mode regenerates tokens from the same seed",
    await run(
      `return JSON.stringify(saved().palette)===${JSON.stringify(JSON.stringify(palette))}&&getComputedStyle(document.querySelector('.rk-root')).getPropertyValue('--rk-primary')!==${JSON.stringify(dark)};`,
    ),
  );
  await run("named('Close').click();await wait();return 1;");
  await session.shot("image-theme-light");
  await run(
    "named('Appearance').click();await wait();const select=named('Theme');select.value='obsidianAmber';select.dispatchEvent(new Event('change',{bubbles:true}));await wait();return 1;",
  );
  check(
    "choosing a preset removes the image palette",
    await run("return !saved().palette&&saved().theme==='obsidianAmber';"),
  );
  await run("text('button','Reset to default').click();await wait();return 1;");
  check(
    "reset restores the default rich theme",
    await run(
      "return !saved().palette&&!saved().accent&&saved().theme==='oneDarkNight'&&saved().clarity==='rich'&&saved().mode==='dark';",
    ),
  );
  const invalid = join(directory, "Invalid.png");
  writeFileSync(invalid, "not an image");
  await upload(invalid);
  const imageError = await run(
    "return t('Could not read the image. Try another PNG, JPEG, WebP or AVIF file.');",
  );
  check(
    "broken images show a recoverable error",
    await session.until(`document.body.textContent.includes(${JSON.stringify(imageError)})`),
  );
  check(
    "broken image preserves the active theme",
    await run("return !saved().palette&&saved().theme==='oneDarkNight';"),
  );
  await run(
    "named('Close').click();await wait();named('Developer mode').click();await wait();return 1;",
  );
  for (const [platform, variant] of [
    ["macos", "macos"],
    ["windows", "windows"],
    ["linux", "minimal"],
  ]) {
    await run(
      `const label=${JSON.stringify(platform === "macos" ? "macOS" : platform === "windows" ? "Windows" : "Linux")};[...named('Window controls preview').querySelectorAll('button')].find(node=>node.textContent.trim()===label).click();await wait();return 1;`,
    );
    check(
      `${platform} window controls and placement`,
      await run(
        `const header=document.querySelector('header');const controls=header.querySelector('.rk-window-controls');const left=controls.getBoundingClientRect().left<header.querySelector('img').getBoundingClientRect().left;return header.dataset.windowPlatform===${JSON.stringify(platform)}&&controls.dataset.rkVariant===${JSON.stringify(variant)}&&left===${platform === "macos"};`,
      ),
    );
    await session.shot(`window-${platform}`);
  }
  await run(
    "text('[aria-label=\"'+t('Window controls preview')+'\"] button','Auto').click();named('Developer mode').click();return 1;",
  );
  await session.shot("final-default");
} finally {
  await session.send("Emulation.setEmulatedMedia", { features: [] });
  await run(
    `if(${JSON.stringify(original)}===null)localStorage.removeItem('umiray:appearance:v2');else localStorage.setItem('umiray:appearance:v2',${JSON.stringify(original)});return 1;`,
  );
  await session.send("Page.reload");
  session.socket.close();
  rmSync(directory, { recursive: true, force: true });
}
