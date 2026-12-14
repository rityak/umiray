// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as apiModule from "../api";
import { setLang } from "../i18n";

const mocks = vi.hoisted(() => ({
  configRead: vi.fn<() => Promise<string>>(),
  groupsParse: vi.fn<() => Promise<apiModule.Group[]>>(),
  connectionSnapshot: vi.fn<() => Promise<apiModule.ConnectionSnapshot>>(),
  listsList: vi.fn<() => Promise<apiModule.RuleList[]>>(),
  listsCatalog: vi.fn<() => Promise<apiModule.ListOffer[]>>(),
  rulesetsList: vi.fn<() => Promise<apiModule.Ruleset[]>>(),
  rulesParse: vi.fn<(text: string) => Promise<apiModule.Routing>>(),
  rulesRender: vi.fn<(base: string, routing: apiModule.Routing) => Promise<string>>(),
}));

vi.mock("../api", async (actual) => {
  const real = await actual<typeof apiModule>();
  return {
    ...real,
    configRead: mocks.configRead,
    groupsParse: mocks.groupsParse,
    connectionSnapshot: mocks.connectionSnapshot,
    listsList: mocks.listsList,
    listsCatalog: mocks.listsCatalog,
    rulesetsList: mocks.rulesetsList,
    rulesParse: mocks.rulesParse,
    rulesRender: mocks.rulesRender,
  };
});

const { default: MinimalRulesView } = await import("./MinimalRulesView");

function findSelect(host: HTMLElement, contextLabel: string): HTMLSelectElement {
  const select = [...host.querySelectorAll<HTMLSelectElement>("select")].find((el) => {
    const label = el.getAttribute("aria-label") ?? "";
    return label === contextLabel || label.startsWith(`${contextLabel}:`);
  });
  expect(select, `select for ${contextLabel}`).toBeDefined();
  return select as HTMLSelectElement;
}

function chooseOption(select: HTMLSelectElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  setter?.call(select, value);
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

const BUNDLES: apiModule.Ruleset[] = [
  {
    id: "direct-ru",
    title: "Russia direct (ru)",
    titleEn: "Russia direct",
    description: "RU TLDs, GeoIP RU, banks (ru)",
    descriptionEn: ".ru/.xn--p1ai/.su TLDs, GeoIP RU, banks",
    target: "DIRECT",
    rules: [
      "GEOIP,RU,DIRECT,no-resolve",
      "DOMAIN-REGEX,^(.+\\.)?yandex\\.(ru|net|com)$,DIRECT",
      "DOMAIN-SUFFIX,gosuslugi.ru,DIRECT",
    ],
  },
  {
    id: "ai",
    title: "AI (ru)",
    titleEn: "AI",
    description: "ChatGPT / OpenAI, Claude, Gemini",
    descriptionEn: "ChatGPT / OpenAI, Claude, Gemini",
    target: "AUTO",
    rules: ["DOMAIN-SUFFIX,openai.com,AUTO", "DOMAIN-SUFFIX,anthropic.com,AUTO"],
  },
  {
    id: "messengers",
    title: "Messengers (ru)",
    titleEn: "Messengers",
    description: "Telegram, Discord, WhatsApp",
    descriptionEn: "Telegram, Discord, WhatsApp",
    target: "AUTO",
    rules: ["DOMAIN-SUFFIX,telegram.org,AUTO", "IP-CIDR,91.108.4.0/22,AUTO,no-resolve"],
  },
];

describe("MinimalRulesView service bundles", () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    setLang("en");
    vi.clearAllMocks();
    mocks.configRead.mockResolvedValue("");
    mocks.groupsParse.mockResolvedValue([]);
    mocks.connectionSnapshot.mockResolvedValue({
      direction: "auto",
      node: null,
      groups: [],
    } as unknown as apiModule.ConnectionSnapshot);
    mocks.listsList.mockResolvedValue([]);
    mocks.listsCatalog.mockResolvedValue([]);
    mocks.rulesetsList.mockResolvedValue(BUNDLES);
    mocks.rulesParse.mockResolvedValue({
      rules: [],
      fallback: "umiray",
      ruleSets: [],
      ready: [{ id: "direct-ru", target: "DIRECT", priority: "medium" }],
    });
    mocks.rulesRender.mockResolvedValue("rendered");
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
  });

  const renderView = async () => {
    const onDraft = vi.fn();
    await act(async () => {
      root.render(
        <MinimalRulesView
          onRuleConsumed={vi.fn()}
          text="initial"
          onDraft={onDraft}
          onMessage={vi.fn()}
          onPending={vi.fn()}
        />,
      );
    });
    await act(async () => {
      await Promise.resolve();
    });
    return { onDraft };
  };

  it("orders service bundles in QD order, shows descriptions, and toggles targets via SoftSelect", async () => {
    await renderView();

    expect(host.textContent).toContain("Service bundles");
    expect(host.textContent).toContain("ChatGPT / OpenAI, Claude, Gemini");
    expect(host.textContent).toContain(".ru/.xn--p1ai/.su TLDs, GeoIP RU, banks");

    // AI should appear before Messengers and Russia direct despite backend order.
    const text = host.textContent ?? "";
    expect(text.indexOf("AI")).toBeLessThan(text.indexOf("Messengers"));
    expect(text.indexOf("Messengers")).toBeLessThan(text.indexOf("Russia direct"));

    // Active bundle starts at its target; inactive bundle starts at Off.
    const ruSelect = findSelect(host, "Where to send «Russia direct»");
    const aiSelect = findSelect(host, "Where to send «AI»");
    expect(ruSelect.value).toBe("DIRECT");
    expect(aiSelect.value).toBe("__off__");

    // Picking AUTO enables AI with target AUTO.
    await act(async () => {
      chooseOption(aiSelect, "AUTO");
    });
    expect(mocks.rulesRender).toHaveBeenLastCalledWith(
      "initial",
      expect.objectContaining({
        ready: expect.arrayContaining([
          { id: "direct-ru", target: "DIRECT", priority: "medium" },
          { id: "ai", target: "AUTO", priority: "medium" },
        ]),
      }),
    );

    // Picking Off disables Russia direct.
    await act(async () => {
      chooseOption(ruSelect, "__off__");
    });
    expect(mocks.rulesRender).toHaveBeenLastCalledWith(
      "initial",
      expect.objectContaining({
        ready: [{ id: "ai", target: "AUTO", priority: "medium" }],
      }),
    );
  });

  it("expands a bundle to show its mihomo rule breakdown and sample rules", async () => {
    await renderView();

    const expandButton = host.querySelector<HTMLButtonElement>(
      'button[aria-label="Show «Russia direct» rules"]',
    );
    expect(expandButton).not.toBeNull();
    await act(async () => {
      expandButton?.click();
    });

    expect(host.textContent).toContain("GEOIP: 1");
    expect(host.textContent).toContain("DOMAIN-REGEX: 1");
    expect(host.textContent).toContain("DOMAIN-SUFFIX: 1");
    expect(host.textContent).toContain("GEOIP,RU,DIRECT,no-resolve");
  });
});
