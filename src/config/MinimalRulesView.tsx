import { AppWindow, ChevronDown, ChevronUp, Plus, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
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
  "IP-CIDR": "192.168.0.0/16",
  GEOIP: "RU",
  "PROCESS-NAME": "chrome\nTelegram",
  "RULE-SET": "antizapret",
};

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

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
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

        {readyCatalog.map((set) => {
          const active = routing.ready.find((item) => item.id === set.id);
          const title = readyName(set);
          const effectiveTarget = active?.target ?? set.target;
          return (
            <SettingsRow
              key={`ready:${set.id}`}
              title={title}
              description={tn(set.rules.length, "{n} rule", "{n} rules")}
              control={
                <div className="flex items-center gap-2">
                  {active && effectiveTarget && (
                    <SoftSelect
                      size="xs"
                      ariaLabel={t("Where to send «{name}»", { name: title })}
                      value={effectiveTarget}
                      options={targetOptions}
                      onValueChange={(target) =>
                        commit({
                          ...routing,
                          ready: routing.ready.map((item) =>
                            item.id === set.id ? { ...item, target } : item,
                          ),
                        })
                      }
                    />
                  )}
                  <Switch
                    aria-label={title}
                    checked={Boolean(active)}
                    onCheckedChange={(checked) => toggleReady(set, checked)}
                  />
                </div>
              }
            />
          );
        })}

        {routing.ruleSets.length === 0 && readyCatalog.length === 0 && (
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
