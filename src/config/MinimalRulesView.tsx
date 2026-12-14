import {
  AppWindow,
  Briefcase,
  ChevronDown,
  ChevronUp,
  Code2,
  Folder,
  Gamepad2,
  Globe,
  Landmark,
  type LucideIcon,
  MessageCircle,
  Plane,
  Plus,
  ShieldBan,
  ShoppingBag,
  Sparkles,
  Trash2,
  Tv,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Badge,
  Button,
  EmptyState,
  IconButton,
  List,
  ListRow,
  SettingsGroup,
  SettingsRow,
  Switch,
  Text,
  Textarea,
} from "rootik";
import * as api from "../api";
import { chosen } from "../connection/exits";
import { groupName } from "../connection/groups";
import { useCached } from "../hooks/useCached";
import { getLang, locale, t, tn } from "../i18n";
import { failure, type Message } from "../shell/Banner";
import ProcessPicker from "../shell/ProcessPicker";
import SoftSelect from "../shell/SoftSelect";
import ListDialog from "./ListDialog";
import { retyped, ruleValues } from "./rule-values";

type Props = {
  onRuleConsumed: (rule: null) => void;
  processRule?: { name: string; target: string } | null;
  addRuleSignal?: number;
  text: string;
  onDraft: (text: string) => void;
  onMessage: (message: Message | null) => void;
  onPending: (pending: boolean) => void;
};

const KINDS = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "DOMAIN-REGEX",
  "PROCESS-NAME",
  "IP-CIDR",
  "GEOIP",
  "RULE-SET",
];

const TARGETS = ["umiray", "AUTO", "DIRECT", "REJECT"];

const PLACEHOLDER: Record<string, string> = {
  "DOMAIN-SUFFIX": "example.org\nexample.net",
  DOMAIN: "www.example.org",
  "DOMAIN-KEYWORD": "example",
  "DOMAIN-REGEX": "^(.+\\.)?example\\.(com|org|net)$",
  "IP-CIDR": "192.168.0.0/16",
  GEOIP: "RU",
  "PROCESS-NAME": "chrome\nTelegram",
  "RULE-SET": "antizapret",
};

const OFF_TARGET = "__off__";

const BUNDLE_ICONS: Record<string, LucideIcon> = {
  ai: Sparkles,
  streaming: Tv,
  social: Users,
  messengers: MessageCircle,
  games: Gamepad2,
  work: Briefcase,
  dev: Code2,
  shopping: ShoppingBag,
  travel: Plane,
  finance: Landmark,
  "direct-ru": Globe,
  geoblock: ShieldBan,
};

const BUNDLE_ORDER = [
  "ai",
  "streaming",
  "social",
  "messengers",
  "games",
  "work",
  "dev",
  "shopping",
  "travel",
  "finance",
  "direct-ru",
  "geoblock",
];

const KIND_SAMPLE_PRIORITY = [
  "GEOIP",
  "DOMAIN-REGEX",
  "IP-CIDR",
  "IP-CIDR6",
  "DOMAIN-SUFFIX",
  "DOMAIN",
];

const EMPTY: api.Routing = { rules: [], fallback: "umiray", ruleSets: [], ready: [] };

function unique(items: string[]): string[] {
  return items.filter((item, at) => items.indexOf(item) === at);
}

function listTitle(id: string, cache: api.RuleList[], offers: api.ListOffer[]): string {
  const known = cache.find((item) => item.id === id) ?? offers.find((item) => item.id === id);
  if (!known) return id;
  return getLang() === "en" ? (known.titleEn ?? known.title) : known.title;
}

function listSummary(list: api.RuleList | undefined): string | undefined {
  if (!list) return t("not downloaded");
  const parts: string[] = [];
  const grouped = (n: number) => ({ n: n.toLocaleString(locale()) });
  if (list.domains > 0)
    parts.push(tn(list.domains, "{n} domain", "{n} domains", grouped(list.domains)));
  if (list.cidrs > 0) parts.push(tn(list.cidrs, "{n} subnet", "{n} subnets", grouped(list.cidrs)));
  return parts.join(" · ") || undefined;
}

function readyName(set: api.Ruleset): string {
  return getLang() === "en" ? (set.titleEn ?? set.title) : set.title;
}

function readyDescription(set: api.Ruleset): string | null {
  const value = getLang() === "en" ? (set.descriptionEn ?? set.description) : set.description;
  return value?.trim() || null;
}

function orderBundles(sets: api.Ruleset[]): api.Ruleset[] {
  return [...sets].sort((a, b) => {
    const ia = BUNDLE_ORDER.indexOf(a.id);
    const ib = BUNDLE_ORDER.indexOf(b.id);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return readyName(a).localeCompare(readyName(b), locale());
  });
}

function summarizeBundle(rules: string[]): {
  breakdown: { kind: string; count: number }[];
  samples: string[];
} {
  const byKind = new Map<string, string[]>();
  for (const rule of rules) {
    const comma = rule.indexOf(",");
    const kind = (comma === -1 ? rule : rule.slice(0, comma)).trim() || "OTHER";
    const bucket = byKind.get(kind);
    if (bucket) bucket.push(rule);
    else byKind.set(kind, [rule]);
  }
  const order = [...byKind.keys()].sort((a, b) => {
    const ia = KIND_SAMPLE_PRIORITY.indexOf(a);
    const ib = KIND_SAMPLE_PRIORITY.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });
  const breakdown = order.map((kind) => ({ kind, count: byKind.get(kind)?.length ?? 0 }));
  const samples: string[] = [];
  for (const kind of order) {
    const bucket = byKind.get(kind) ?? [];
    for (const line of bucket.slice(0, 2)) {
      if (samples.length < 6) samples.push(line);
    }
  }
  return { breakdown, samples };
}

/**
 * Minimalist Routing editor: calm SettingsGroups for route lists, custom rules, and default exit.
 * Uses SoftSelect (Rootik Menu popups) instead of native GTK <select>.
 * Advanced controls (priorities, GeoIP/GeoSite DBs, inline YAML sets, preset manager) live in Developer mode.
 */
export default function MinimalRulesView({
  processRule,
  onRuleConsumed,
  addRuleSignal = 0,
  text,
  onDraft,
  onMessage,
  onPending,
}: Props) {
  const [routing, setRouting] = useState<api.Routing>(EMPTY);
  const [parsed, setParsed] = useState<string | null>(null);
  const [refused, setRefused] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [expandedBundle, setExpandedBundle] = useState<string | null>(null);
  const [pickingFor, setPickingFor] = useState<number | null>(null);
  const [addingList, setAddingList] = useState(false);

  const [groupNames, setGroups] = useCached<string[]>("rules.groups.min", []);
  const [clientGroups, setClientGroups] = useCached<string[]>("rules.client.min", []);
  const [exit, setExit] = useCached<string | null>("rules.exit", null);
  const [cache, setCache] = useCached<api.RuleList[]>("lists", []);
  const [offers, setOffers] = useCached<api.ListOffer[]>("lists.catalog", []);
  const [readyCatalog, setReadyCatalog] = useCached<api.Ruleset[]>("rulesets", []);

  const revision = useRef(0);
  const base = useRef<string | null>(null);
  const ours = useRef<string | null>(null);

  useEffect(() => {
    api
      .configRead("groups")
      .then(api.groupsParse)
      .then(
        (list) => setGroups(list.map((group) => group.name)),
        () => {},
      );
    api.connectionSnapshot().then(
      (snapshot) => {
        setClientGroups(snapshot.groups.map((group) => group.name));
        setExit(chosen(snapshot.direction, snapshot.node));
      },
      () => {},
    );
    api.listsList().then(setCache, () => {});
    api.listsCatalog().then(setOffers, () => {});
    api.rulesetsList().then(setReadyCatalog, () => {});
  }, []);

  useEffect(() => {
    if (text === ours.current) return;
    const current = ++revision.current;
    onPending(false);
    base.current = text;
    let alive = true;
    api.rulesParse(text).then(
      (next) => {
        if (!alive || current !== revision.current) return;
        setRefused(null);
        setRouting(next);
        setParsed(text);
      },
      (e) => alive && current === revision.current && setRefused(api.asAppError(e).message),
    );
    return () => {
      alive = false;
    };
  }, [text, onPending]);

  const commit = useCallback(
    async (next: api.Routing) => {
      const current = ++revision.current;
      onPending(true);
      setRouting(next);
      try {
        const rendered = await api.rulesRender(base.current ?? "", next);
        if (current !== revision.current) return;
        ours.current = rendered;
        onDraft(rendered);
      } catch (e) {
        if (current === revision.current) onMessage(failure(e));
      } finally {
        if (current === revision.current) onPending(false);
      }
    },
    [onDraft, onMessage, onPending],
  );

  useEffect(() => {
    if (!processRule || parsed !== text || refused !== null) return;
    onRuleConsumed(null);
    setExpanded(0);
    commit({
      ...routing,
      rules: [
        {
          kind: "PROCESS-NAME",
          values: [processRule.name],
          target: processRule.target,
          options: [],
        },
        ...routing.rules,
      ],
    });
  }, [processRule, parsed, text, refused, commit, routing, onRuleConsumed]);

  const lastAddSignal = useRef(addRuleSignal);
  useEffect(() => {
    if (addRuleSignal === lastAddSignal.current) return;
    if (parsed !== text || refused !== null) return;
    lastAddSignal.current = addRuleSignal;
    setExpanded(0);
    commit({
      ...routing,
      rules: [{ kind: KINDS[0], values: [], target: TARGETS[0], options: [] }, ...routing.rules],
    });
  }, [addRuleSignal, parsed, text, refused, commit, routing]);

  if (refused !== null) {
    return (
      <EmptyState
        title={t("This document can only be edited as code")}
        description={`${refused} ${t("Open Code to edit the document without losing anything.")}`}
      />
    );
  }

  const allTargets = unique([
    ...TARGETS,
    ...groupNames,
    ...clientGroups,
    routing.fallback,
    ...routing.rules.map((r) => r.target),
    ...routing.ruleSets.map((s) => s.target),
    ...routing.ready.flatMap((s) => (s.target ? [s.target] : [])),
  ]);
  const targetOptions = allTargets.map((id) => ({ value: id, label: groupName(id) }));
  const bundleTargetOptions = [{ value: OFF_TARGET, label: t("Off") }, ...targetOptions];
  const orderedBundles = orderBundles(readyCatalog);

  const kindList = unique([...KINDS, ...routing.rules.map((r) => r.kind)]);
  const kindOptions = kindList.map((k) => ({ value: k, label: k }));

  const addedList = async (list: api.RuleList, url?: string) => {
    setAddingList(false);
    await api.listsList().then(setCache, () => {});
    if (routing.ruleSets.some((item) => item.id === list.id)) return;
    commit({ ...routing, ruleSets: [...routing.ruleSets, { id: list.id, url, target: "umiray" }] });
    onMessage({
      tone: "info",
      text: t("«{name}» added to the route — save to apply.", {
        name: listTitle(list.id, cache, offers),
      }),
      details: [],
    });
  };

  const toggleReady = (set: api.Ruleset, on: boolean) => {
    const rest = routing.ready.filter((item) => item.id !== set.id);
    commit({
      ...routing,
      ready: on
        ? [...rest, { id: set.id, target: set.target ?? undefined, priority: "medium" as const }]
        : rest,
    });
  };

  const setBundleTarget = (set: api.Ruleset, value: string) => {
    const rest = routing.ready.filter((item) => item.id !== set.id);
    if (value === OFF_TARGET) {
      commit({ ...routing, ready: rest });
      return;
    }
    const existing = routing.ready.find((item) => item.id === set.id);
    commit({
      ...routing,
      ready: [...rest, { id: set.id, target: value, priority: existing?.priority ?? "medium" }],
    });
  };

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
      {orderedBundles.length > 0 && (
        <SettingsGroup title={t("Service bundles")}>
          <List variant="inset">
            {orderedBundles.map((set) => {
              const Icon = BUNDLE_ICONS[set.id] ?? Folder;
              const active = routing.ready.find((item) => item.id === set.id);
              const title = readyName(set);
              const desc = readyDescription(set);
              const open = expandedBundle === set.id;
              const summary = open ? summarizeBundle(set.rules) : null;
              const countLabel = tn(set.rules.length, "{n} rule", "{n} rules");
              return (
                <div key={`ready:${set.id}`} className="flex flex-col">
                  <ListRow
                    leading={
                      <span
                        className={
                          active
                            ? "flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-primary-container) text-(--rk-primary)"
                            : "flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-secondary)"
                        }
                      >
                        <Icon className="size-4" aria-hidden="true" />
                      </span>
                    }
                    onSelect={() => setExpandedBundle(open ? null : set.id)}
                    selectLabel={title}
                    title={title}
                    description={desc ?? countLabel}
                    trailing={
                      <div className="flex items-center gap-1.5">
                        {set.target !== null ? (
                          <SoftSelect
                            size="xs"
                            ariaLabel={t("Where to send «{name}»", { name: title })}
                            value={active ? (active.target ?? set.target) : OFF_TARGET}
                            options={bundleTargetOptions}
                            onValueChange={(value) => setBundleTarget(set, value)}
                          />
                        ) : (
                          <Switch
                            aria-label={title}
                            checked={Boolean(active)}
                            onCheckedChange={(checked) => toggleReady(set, checked)}
                          />
                        )}
                        <IconButton
                          size="sm"
                          variant="ghost"
                          aria-label={
                            open
                              ? t("Hide «{name}» rules", { name: title })
                              : t("Show «{name}» rules", { name: title })
                          }
                          onClick={() => setExpandedBundle(open ? null : set.id)}
                        >
                          {open ? <ChevronUp /> : <ChevronDown />}
                        </IconButton>
                      </div>
                    }
                  />
                  {summary && (
                    <div className="flex flex-col gap-2 border-t border-(--rk-hairline-subtle) bg-(--rk-bg-recessed) px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Text size="xs" tone="muted">
                          {countLabel}
                        </Text>
                        {summary.breakdown.map((part) => (
                          <Badge key={part.kind} size="sm" variant="plain" tone="neutral">
                            {part.kind}: {part.count.toLocaleString(locale())}
                          </Badge>
                        ))}
                      </div>
                      {summary.samples.length > 0 && (
                        <div className="flex flex-col gap-0.5 font-mono text-xs text-(--rk-fg-secondary)">
                          {summary.samples.map((line) => (
                            <span key={line} className="truncate">
                              {line}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </List>
        </SettingsGroup>
      )}

      <SettingsGroup
        title={t("Route lists")}
        action={
          <Button
            size="xs"
            variant="soft"
            leadingIcon={<Plus />}
            onClick={() => setAddingList(true)}
          >
            {t("Add")}
          </Button>
        }
      >
        {routing.ruleSets.map((entry) => {
          const downloaded = cache.find((item) => item.id === entry.id);
          const name = listTitle(entry.id, cache, offers);
          return (
            <SettingsRow
              key={`set:${entry.id}`}
              title={name}
              description={listSummary(downloaded)}
              control={
                <div className="flex items-center gap-1.5">
                  <SoftSelect
                    size="xs"
                    ariaLabel={t("Where to send «{name}»", { name })}
                    value={entry.target}
                    options={targetOptions}
                    onValueChange={(target) =>
                      commit({
                        ...routing,
                        ruleSets: routing.ruleSets.map((item) =>
                          item.id === entry.id ? { ...item, target } : item,
                        ),
                      })
                    }
                  />
                  <IconButton
                    size="sm"
                    variant="ghost"
                    aria-label={t("Remove «{name}» from the route", { name })}
                    onClick={() =>
                      commit({
                        ...routing,
                        ruleSets: routing.ruleSets.filter((item) => item.id !== entry.id),
                      })
                    }
                  >
                    <X />
                  </IconButton>
                </div>
              }
            />
          );
        })}

        {routing.ruleSets.length === 0 && (
          <Text size="xs" tone="muted" className="py-2">
            {t("No rule sets in this route")}
          </Text>
        )}
      </SettingsGroup>

      <SettingsGroup
        title={`${t("Custom rules")} (${routing.rules.length})`}
        action={
          <Button
            size="xs"
            variant="soft"
            leadingIcon={<Plus />}
            onClick={() => {
              setExpanded(0);
              commit({
                ...routing,
                rules: [
                  { kind: KINDS[0], values: [], target: TARGETS[0], options: [] },
                  ...routing.rules,
                ],
              });
            }}
          >
            {t("Rule")}
          </Button>
        }
      >
        {routing.rules.length === 0 ? (
          <Text size="xs" tone="muted" className="py-2">
            {t("No custom rules")}
          </Text>
        ) : (
          <List variant="plain">
            {routing.rules.map((rule, index) => {
              const open = expanded === index;
              const preview = rule.values.slice(0, 2).join(" · ");
              const summary =
                preview +
                (rule.values.length > 2
                  ? ` · ${t("+{n} more", { n: rule.values.length - 2 })}`
                  : "");
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: rule position is its priority order
                <div key={index} className="flex flex-col">
                  <ListRow
                    className="px-(--rk-space-1)"
                    onSelect={() => setExpanded(open ? null : index)}
                    selectLabel={rule.kind}
                    title={rule.kind}
                    subtitle={summary || t("Add values")}
                    trailing={
                      <>
                        <SoftSelect
                          size="xs"
                          ariaLabel={t("Where to send, rule {no}", { no: index + 1 })}
                          value={rule.target}
                          options={targetOptions}
                          onValueChange={(target) =>
                            commit({
                              ...routing,
                              rules: routing.rules.map((item, at) =>
                                at === index ? { ...item, target } : item,
                              ),
                            })
                          }
                        />
                        <IconButton
                          size="sm"
                          variant="ghost"
                          aria-label={
                            open
                              ? t("Collapse rule {no}", { no: index + 1 })
                              : t("Edit rule {no} values", { no: index + 1 })
                          }
                          onClick={() => setExpanded(open ? null : index)}
                        >
                          {open ? <ChevronUp /> : <ChevronDown />}
                        </IconButton>
                        <IconButton
                          size="sm"
                          variant="ghost"
                          className="text-(--rk-danger)"
                          aria-label={t("Delete rule {no}", { no: index + 1 })}
                          onClick={() => {
                            setExpanded((was) =>
                              was === null || was < index ? was : was === index ? null : was - 1,
                            );
                            commit({
                              ...routing,
                              rules: routing.rules.filter((_, at) => at !== index),
                            });
                          }}
                        >
                          <Trash2 />
                        </IconButton>
                      </>
                    }
                  />
                  {open && (
                    <div className="flex flex-col gap-2.5 px-(--rk-space-1) pb-3 pt-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SoftSelect
                          size="xs"
                          ariaLabel={t("Rule {no} kind", { no: index + 1 })}
                          value={rule.kind}
                          options={kindOptions}
                          onValueChange={(kind) =>
                            commit({
                              ...routing,
                              rules: routing.rules.map((item, at) =>
                                at === index ? retyped(item, kind) : item,
                              ),
                            })
                          }
                        />
                        {rule.kind === "PROCESS-NAME" && (
                          <Button
                            size="xs"
                            variant="soft"
                            leadingIcon={<AppWindow />}
                            onClick={() => setPickingFor(index)}
                          >
                            {t("Choose running process")}
                          </Button>
                        )}
                      </div>
                      <Textarea
                        className="um-rule-values w-full resize-y"
                        mono
                        rows={4}
                        spellCheck={false}
                        aria-label={t("Rule {no} values", { no: index + 1 })}
                        placeholder={PLACEHOLDER[rule.kind] ?? "example"}
                        value={rule.values.join("\n")}
                        onChange={(event) => {
                          const values = ruleValues(event.target.value);
                          commit({
                            ...routing,
                            rules: routing.rules.map((item, at) =>
                              at === index ? { ...item, values } : item,
                            ),
                          });
                        }}
                      />
                      <Text size="xs" tone="muted">
                        {t("One value per line. You can paste a whole list.")}
                      </Text>
                    </div>
                  )}
                </div>
              );
            })}
          </List>
        )}
      </SettingsGroup>

      <SettingsGroup title={t("Default exit")}>
        <SettingsRow
          title={t("Everything else")}
          description={
            routing.fallback === "umiray" && exit !== null
              ? t("everything not matched above · now {exit}", { exit: groupName(exit) })
              : t("everything not matched above")
          }
          control={
            <SoftSelect
              ariaLabel={t("Where to send everything else")}
              value={routing.fallback}
              options={targetOptions}
              onValueChange={(fallback) => commit({ ...routing, fallback })}
            />
          }
        />
      </SettingsGroup>

      {addingList && (
        <ListDialog
          taken={routing.ruleSets.map((item) => item.id)}
          onCatalog={async (id) => addedList(await api.listsFetch(id))}
          onUrl={async (url, name) => addedList(await api.listsAddUrl(url, name), url)}
          onClose={() => setAddingList(false)}
        />
      )}

      {pickingFor !== null && routing.rules[pickingFor] && (
        <ProcessPicker
          supportsModes
          taken={new Set(routing.rules[pickingFor].values.map((v) => v.toLowerCase()))}
          onPick={({ processes }) => {
            const rule = routing.rules[pickingFor];
            if (!rule) return;
            const existing = new Set(rule.values.map((v) => v.toLowerCase()));
            const added = processes.filter((name) => {
              const key = name.toLowerCase();
              if (existing.has(key)) return false;
              existing.add(key);
              return true;
            });
            if (added.length === 0) return;
            commit({
              ...routing,
              rules: routing.rules.map((item, at) =>
                at === pickingFor ? { ...item, values: [...item.values, ...added] } : item,
              ),
            });
          }}
          onClose={() => setPickingFor(null)}
          load={api.rulesProcesses}
          loadIcon={api.rulesProcessIcon}
          cacheKey="rules.processes"
          title={t("Choose running process")}
          searchLabel={t("Search by name")}
        />
      )}
    </div>
  );
}
