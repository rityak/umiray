import {
  AppWindow,
  Briefcase,
  Code2,
  Download,
  Folder,
  Gamepad2,
  Globe,
  Landmark,
  type LucideIcon,
  MessageCircle,
  Plane,
  Plus,
  ShoppingBag,
  Sparkles,
  Trash2,
  Tv,
  Upload,
  Users,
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
  Text,
  useConfirm,
} from "rootik";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t, tk } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import ProcessPicker from "../shell/ProcessPicker";
import Scroll from "../shell/Scroll";
import SoftSelect from "../shell/SoftSelect";
import { hide } from "../shell/secret";
import * as qd from "./api";
import {
  createRoutingQueue,
  defaultRoleOptions,
  inheritableRoleOptions,
  isKnownRuleRole,
  type RoutingOp,
  ruleTargetKey,
} from "./routing";

type Props = {
  live: boolean;
  hidden?: boolean;
  onMessage: (message: Message) => void;
};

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
  ru: Globe,
};

const ROLE_LABELS: Record<qd.RuleRole, string> = {
  default: tk("Default"),
  direct: tk("Direct"),
  tunnel: tk("Tunnel (ingress)"),
  egress: "+Egress",
  noEgress: "-Egress",
};

function roleLabel(role: string): string {
  if (!isKnownRuleRole(role)) return role;
  return role === "egress" || role === "noEgress" ? ROLE_LABELS[role] : t(ROLE_LABELS[role]);
}

/// Маршрутизация QuickDive (qd): наборы сервисов (`bundles`), правила по приложениям,
/// доменные правила и MATCH.
export default function QdRouting({ live, hidden = false, onMessage }: Props) {
  const { confirm } = useConfirm();
  const [routing, setRouting] = useState<qd.Routing | null>(null);
  const [picking, setPicking] = useState(false);
  const generation = useRef(0);
  const loading = useRef<number | null>(null);
  const callbacks = useRef({ onMessage, load: () => {} });
  const [queue] = useState(() =>
    createRoutingQueue({
      initial: routing,
      saveRouting: qd.saveRouting,
      saveBundles: qd.saveBundles,
      onState: unchanged(setRouting),
      onError: (error) => callbacks.current.onMessage(failure(error)),
      onReload: () => callbacks.current.load(),
    }),
  );

  const load = useCallback(() => {
    const asked = generation.current;
    if (queue.isBusy() || loading.current === asked) return;
    loading.current = asked;
    qd.routing()
      .then(
        (got) => {
          if (asked === generation.current && !queue.isBusy()) queue.sync(got);
        },
        () => {},
      )
      .finally(() => {
        if (loading.current === asked) loading.current = null;
      });
  }, [queue]);

  useEffect(() => {
    callbacks.current = { onMessage, load };
  }, [onMessage, load]);

  useEffect(() => {
    if (!live) setRouting(null);
    return () => {
      generation.current++;
    };
  }, [live]);
  usePoll(load, live);

  const enqueue = useCallback(
    (op: RoutingOp) => {
      generation.current++;
      return queue.enqueue(op);
    },
    [queue],
  );

  const doExport = async () => {
    try {
      const path = await qd.exportRules();
      if (path) onMessage(notice(t("Rules saved: {path}", { path })));
    } catch (e) {
      onMessage(failure(e));
    }
  };

  const doImport = async () => {
    const ok = await confirm({
      title: t("Load rules from .qdr file?"),
      description: t(
        "This replaces the current MATCH exit, application rules, domain rules and service bundle assignments.",
      ),
      confirmLabel: t("Load from file"),
      cancelLabel: t("Cancel"),
      tone: "danger",
    });
    if (!ok || queue.isBusy()) return;
    try {
      const loaded = await qd.importRules();
      if (!loaded) return;
      onMessage(notice(t("Loaded {count} rules", { count: loaded.rules })));
      generation.current++;
      load();
    } catch (e) {
      onMessage(failure(e));
    }
  };

  if (!live || !routing) {
    return (
      <Scroll className="px-5 pb-8 pt-4">
        <div className="mx-auto w-full max-w-2xl">
          <EmptyState
            title={t("qd is not running")}
            description={t("Routing loads once qd is up.")}
          />
        </div>
      </Scroll>
    );
  }

  const { defaultRole, allowExit, byDomain, rules, bundles = [], domains = [] } = routing;
  const taken = new Set(rules.map((rule) => (rule.path || rule.process).toLowerCase()));

  const add = ({ process, path }: { process: string; path?: string }) => {
    if (taken.has((path || process).toLowerCase())) return;
    void enqueue({ kind: "addRule", process, path });
  };

  return (
    <Scroll className="px-5 pb-8 pt-4">
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge size="sm" variant="plain" tone={allowExit ? "accent" : "neutral"}>
              {allowExit ? t("Ingress + Egress") : t("Ingress only")}
            </Badge>
            {!allowExit && (
              <Text size="xs" tone="muted">
                {t("No exit node in this subscription")}
              </Text>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button size="xs" variant="soft" onClick={doExport} leadingIcon={<Download />}>
              {t("Save to file")}
            </Button>
            <Button size="xs" variant="soft" onClick={doImport} leadingIcon={<Upload />}>
              {t("Load from file")}
            </Button>
          </div>
        </div>

        {bundles.length > 0 && (
          <SettingsGroup title={t("Service bundles")}>
            <List variant="inset">
              {bundles.map((bundle) => {
                const Icon = BUNDLE_ICONS[bundle.id] ?? Folder;
                const preview = bundle.services
                  .slice(0, 5)
                  .map((service) => service.name)
                  .join(", ");
                const extra = bundle.services.length > 5 ? ` +${bundle.services.length - 5}` : "";
                return (
                  <ListRow
                    key={bundle.id}
                    leading={
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-secondary)">
                        <Icon className="size-4" aria-hidden="true" />
                      </span>
                    }
                    title={bundle.name}
                    description={preview ? `${preview}${extra}` : undefined}
                    trailing={
                      <SoftSelect
                        ariaLabel={bundle.name}
                        value={bundle.role}
                        options={inheritableRoleOptions(bundle.role, allowExit, roleLabel)}
                        onValueChange={(next) =>
                          void enqueue({ kind: "bundle", id: bundle.id, role: next })
                        }
                      />
                    }
                  />
                );
              })}
            </List>
          </SettingsGroup>
        )}

        <SettingsGroup
          title={t("Applications")}
          action={
            <Button
              size="xs"
              variant="soft"
              onClick={() => setPicking(true)}
              leadingIcon={<Plus />}
            >
              {t("Rule")}
            </Button>
          }
        >
          {rules.length === 0 ? (
            <Text size="xs" tone="muted" className="block px-1 py-2">
              {t("no rules — all traffic goes to MATCH below")}
            </Text>
          ) : (
            <List variant="inset">
              {rules.map((rule) => (
                <ListRow
                  key={rule.id > 0 ? rule.id : ruleTargetKey(rule)}
                  leading={
                    rule.icon ? (
                      <img src={rule.icon} alt="" width={24} height={24} className="rounded-sm" />
                    ) : (
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-secondary)">
                        <AppWindow className="size-4" aria-hidden="true" />
                      </span>
                    )
                  }
                  title={rule.process}
                  description={hidden ? undefined : rule.path}
                  trailing={
                    <div className="flex items-center gap-1.5">
                      <SoftSelect
                        ariaLabel={rule.process}
                        value={rule.role}
                        options={inheritableRoleOptions(rule.role, allowExit, roleLabel)}
                        onValueChange={(next) =>
                          void enqueue({
                            kind: "ruleRole",
                            id: rule.id,
                            key: ruleTargetKey(rule),
                            role: next,
                          })
                        }
                      />
                      <IconButton
                        size="sm"
                        variant="ghost"
                        className="text-(--rk-danger)"
                        aria-label={t("Delete")}
                        title={t("Delete")}
                        onClick={() =>
                          void enqueue({
                            kind: "removeRule",
                            id: rule.id,
                            key: ruleTargetKey(rule),
                          })
                        }
                      >
                        <Trash2 />
                      </IconButton>
                    </div>
                  }
                />
              ))}
            </List>
          )}
        </SettingsGroup>

        {(byDomain || domains.length > 0) && (
          <SettingsGroup
            title={t("Domains")}
            action={
              <Badge size="sm" variant="plain">
                {t("Read-only")}
              </Badge>
            }
          >
            {byDomain === false && domains.length > 0 && (
              <Text size="xs" tone="muted" className="block px-1 pb-2">
                {t("Domain routing is inactive on this platform.")}
              </Text>
            )}
            {domains.length === 0 ? (
              <Text size="xs" tone="muted" className="block px-1 py-2">
                {t("No domain rules yet.")}
              </Text>
            ) : (
              <List variant="inset">
                {domains.map((item) => {
                  const shownDomain = hide(item.domain, hidden) ?? item.domain;
                  return (
                    <ListRow
                      key={item.id ?? item.domain}
                      leading={
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-secondary)">
                          <Globe className="size-4" aria-hidden="true" />
                        </span>
                      }
                      title={shownDomain}
                      trailing={
                        <Badge size="sm" variant="soft">
                          {roleLabel(item.role)}
                        </Badge>
                      }
                    />
                  );
                })}
              </List>
            )}
          </SettingsGroup>
        )}

        <SettingsGroup title={t("Default exit")}>
          <SettingsRow
            title="MATCH"
            description={t("apps without a rule and system traffic")}
            control={
              <SoftSelect
                ariaLabel={t("Where to send everything else")}
                value={defaultRole}
                options={defaultRoleOptions(defaultRole, roleLabel)}
                onValueChange={(next) => void enqueue({ kind: "defaultRole", role: next })}
              />
            }
          />
        </SettingsGroup>

        {picking && (
          <ProcessPicker
            taken={taken}
            onPick={add}
            onClose={() => setPicking(false)}
            load={qd.processes}
            cacheKey="qd.processes"
            title={t("New rule")}
            searchLabel={t("Search by name or path")}
          />
        )}
      </div>
    </Scroll>
  );
}
