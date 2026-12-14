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
  Callout,
  EmptyState,
  IconButton,
  Input,
  List,
  ListRow,
  SettingsGroup,
  SettingsRow,
  Text,
  useConfirm,
} from "rootik";
import { asAppError } from "../api";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t, tk } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import ProcessPicker from "../shell/ProcessPicker";
import Scroll from "../shell/Scroll";
import SoftSelect from "../shell/SoftSelect";
import { hide } from "../shell/secret";
import * as qd from "./api";
import { formatRulesDiff } from "./conflict";
import {
  createRoutingQueue,
  defaultRoleOptions,
  inheritableRoleOptions,
  isKnownRuleRole,
  normalizeDomain,
  type RoutingOp,
  ruleTargetKey,
} from "./routing";

type Props = {
  live: boolean;
  hidden?: boolean;
  hasRulesBackup?: boolean;
  onBackupChanged?: () => void;
  onMessage: (message: Message) => void;
};

type RoutingOperation = null | "importing" | "restoring" | "syncing" | "dismissing";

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

/// Маршрутизация qd: наборы сервисов (`bundles`), правила по приложениям,
/// доменные правила и MATCH.
export default function QdRouting({
  live,
  hidden = false,
  hasRulesBackup = false,
  onBackupChanged,
  onMessage,
}: Props) {
  const { confirm } = useConfirm();
  const [routing, setRouting] = useState<qd.Routing | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [operation, setOperation] = useState<RoutingOperation>(null);
  const [staleReadOnly, setStaleReadOnly] = useState(false);
  const [partialImport, setPartialImport] = useState<qd.RulesImportOutcome | null>(null);
  const [backupDismissed, setBackupDismissed] = useState(false);
  const [picking, setPicking] = useState(false);
  const [domainInput, setDomainInput] = useState("");
  const [domainError, setDomainError] = useState<string | null>(null);

  const sessionRef = useRef(0);
  const loadSeq = useRef(0);
  const opRef = useRef<RoutingOperation>(null);
  const staleRef = useRef(false);
  const callbacks = useRef({
    onMessage,
    onBackupChanged,
    syncFresh: (_background?: boolean) => Promise.resolve(false),
  });

  const setOp = useCallback((next: RoutingOperation) => {
    opRef.current = next;
    setOperation(next);
  }, []);

  const setStale = useCallback((next: boolean) => {
    staleRef.current = next;
    setStaleReadOnly(next);
  }, []);

  const [queue] = useState(() =>
    createRoutingQueue({
      initial: routing,
      saveRouting: qd.saveRouting,
      saveBundles: qd.saveBundles,
      saveDomains: qd.saveDomains,
      onState: unchanged(setRouting),
      onError: (error) => callbacks.current.onMessage(failure(error)),
      onReload: () => {
        void callbacks.current.syncFresh(false);
      },
    }),
  );

  const syncFresh = useCallback(
    async (background = false): Promise<boolean> => {
      if (background && (opRef.current !== null || queue.isBusy() || staleRef.current)) {
        return false;
      }
      const session = sessionRef.current;
      const seq = ++loadSeq.current;
      if (!background) setRetrying(true);
      try {
        const got = await qd.routing();
        if (session !== sessionRef.current) return false;
        // Drop stale/out-of-order GET response if a newer GET or mutation already started (P1 #3).
        if (seq !== loadSeq.current || queue.isBusy()) return false;
        setLoadError(null);
        setStale(false);
        queue.sync(got);
        return true;
      } catch (error) {
        if (session !== sessionRef.current || seq !== loadSeq.current) return false;
        setLoadError(asAppError(error).message);
        if (!background) setStale(true);
        return false;
      } finally {
        if (session === sessionRef.current && seq === loadSeq.current) {
          setRetrying(false);
        }
      }
    },
    [queue, setStale],
  );

  useEffect(() => {
    callbacks.current = { onMessage, onBackupChanged, syncFresh };
  }, [onMessage, onBackupChanged, syncFresh]);

  useEffect(() => {
    if (hasRulesBackup) setBackupDismissed(false);
  }, [hasRulesBackup]);

  useEffect(() => {
    const nextSession = ++sessionRef.current;
    if (!live) {
      queue.reset();
      setRouting(null);
      setLoadError(null);
      setPartialImport(null);
      setOp(null);
      setStale(false);
      setRetrying(false);
    }
    return () => {
      if (sessionRef.current === nextSession) {
        sessionRef.current++;
      }
    };
  }, [live, queue, setOp, setStale]);

  usePoll(() => {
    void syncFresh(true);
  }, live);

  const enqueue = useCallback(
    (op: RoutingOp) => {
      if (opRef.current !== null || staleRef.current) return Promise.resolve();
      loadSeq.current++;
      return queue.enqueue(op);
    },
    [queue],
  );

  const retrySync = useCallback(async () => {
    if (opRef.current !== null) return;
    const session = sessionRef.current;
    setOp("syncing");
    try {
      await syncFresh(false);
    } finally {
      if (session === sessionRef.current) setOp(null);
    }
  }, [setOp, syncFresh]);

  const doExport = async () => {
    if (opRef.current !== null) return;
    try {
      const path = await qd.exportRules();
      if (path) onMessage(notice(t("Rules saved: {path}", { path })));
    } catch (e) {
      onMessage(failure(e));
    }
  };

  const doImport = async () => {
    if (opRef.current !== null) return;
    const session = sessionRef.current;
    setOp("importing");
    let mutated = false;
    try {
      // Wait for any already-queued edit to finish before opening the confirm dialog (P1 #3).
      await queue.waitIdle();
      if (session !== sessionRef.current) return;
      const ok = await confirm({
        title: t("Load rules from .qdr file?"),
        description: t(
          "This replaces the current MATCH exit, application rules, domain rules and service bundle assignments.",
        ),
        confirmLabel: t("Load from file"),
        cancelLabel: t("Cancel"),
        tone: "danger",
      });
      if (!ok || session !== sessionRef.current) return;
      const loaded = await qd.importRules();
      if (session !== sessionRef.current) return;
      if (!loaded) return;
      mutated = true;
      if (loaded.partial) {
        setBackupDismissed(false);
        setPartialImport(loaded);
        onMessage(
          failure(
            loaded.error ||
              t("Import failed after modifying part of the routing rules. Review changes below."),
          ),
        );
      } else {
        setPartialImport(null);
        onMessage(notice(t("Loaded {count} rules", { count: loaded.rules })));
      }
      callbacks.current.onBackupChanged?.();
    } catch (e) {
      if (session !== sessionRef.current) return;
      mutated = true;
      onMessage(failure(e));
    } finally {
      if (session === sessionRef.current) {
        if (mutated) {
          // Keep editing locked until a fresh GET is accepted into queue.sync (P1 #3).
          setOp("syncing");
          await syncFresh(false);
        }
        if (session === sessionRef.current) setOp(null);
      }
    }
  };

  const doRestore = async () => {
    if (opRef.current !== null) return;
    const session = sessionRef.current;
    setOp("restoring");
    let attempted = false;
    try {
      await queue.waitIdle();
      if (session !== sessionRef.current) return;
      attempted = true;
      await qd.restoreRules();
      if (session !== sessionRef.current) return;
      setPartialImport(null);
      setBackupDismissed(true);
      onMessage(notice(t("Previous routing rules restored")));
      callbacks.current.onBackupChanged?.();
    } catch (e) {
      if (session !== sessionRef.current) return;
      onMessage(failure(e));
    } finally {
      if (session === sessionRef.current) {
        if (attempted) {
          setOp("syncing");
          await syncFresh(false);
        }
        if (session === sessionRef.current) setOp(null);
      }
    }
  };

  const doDismissBackup = async () => {
    if (opRef.current !== null) return;
    const session = sessionRef.current;
    setOp("dismissing");
    try {
      await qd.dismissRulesBackup();
      if (session !== sessionRef.current) return;
      setPartialImport(null);
      setBackupDismissed(true);
      callbacks.current.onBackupChanged?.();
    } catch (e) {
      if (session !== sessionRef.current) return;
      onMessage(failure(e));
    } finally {
      if (session === sessionRef.current) setOp(null);
    }
  };

  if (!live) {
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

  if (!routing) {
    return (
      <Scroll className="px-5 pb-8 pt-4">
        <div className="mx-auto w-full max-w-2xl">
          {loadError ? (
            <EmptyState
              title={t("Failed to load routing")}
              description={loadError}
              action={
                <Button
                  size="sm"
                  variant="soft"
                  loading={retrying}
                  onClick={() => void retrySync()}
                >
                  {t("Try again")}
                </Button>
              }
            />
          ) : (
            <EmptyState title={t("Loading routing…")} description={t("Reading rules from qd.")} />
          )}
        </div>
      </Scroll>
    );
  }

  const {
    defaultRole,
    allowExit,
    byDomain,
    pendingRestart,
    rules,
    bundles = [],
    domains = [],
  } = routing;
  const taken = new Set(rules.map(ruleTargetKey));
  const takenDomains = new Set(domains.map((item) => item.domain.toLowerCase()));
  const hasActiveDomainsOrBundles =
    domains.length > 0 || bundles.some((bundle) => bundle.role !== "default");
  const trimmedDomain = domainInput.trim();
  const normalizedPreview = trimmedDomain ? normalizeDomain(trimmedDomain) : null;
  const showNormalizedPreview =
    normalizedPreview !== null && normalizedPreview !== trimmedDomain.toLowerCase();
  const showRestoreOffer = Boolean(
    partialImport?.canRestore || (hasRulesBackup && !backupDismissed),
  );
  const importing = operation === "importing" || operation === "syncing";
  const restoring = operation === "restoring";
  const dismissing = operation === "dismissing";
  const controlsDisabled = operation !== null || staleReadOnly;

  const add = ({ process, path }: { process: string; path?: string }) => {
    if (controlsDisabled) return;
    if (taken.has(ruleTargetKey({ process, path }))) return;
    void enqueue({ kind: "addRule", process, path });
  };

  const addDomain = (event: React.FormEvent) => {
    event.preventDefault();
    if (controlsDisabled) return;
    const normalized = normalizeDomain(domainInput);
    if (!normalized) {
      setDomainError(t("Enter a valid domain (not an IP address or CIDR), e.g. example.com"));
      return;
    }
    if (takenDomains.has(normalized)) {
      setDomainError(t("A rule for this domain already exists."));
      return;
    }
    setDomainError(null);
    setDomainInput("");
    void enqueue({ kind: "addDomain", domain: normalized });
  };

  return (
    <Scroll className="px-5 pb-8 pt-4">
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
        {(loadError || staleReadOnly) && (
          <Callout
            tone="warning"
            title={
              staleReadOnly
                ? t("Routing rules could not be synced — editing is paused until reloaded")
                : t("Failed to refresh routing")
            }
          >
            <div className="flex flex-wrap items-center gap-2">
              {loadError && <span>{loadError}</span>}
              <Button
                size="xs"
                variant="soft"
                loading={retrying || operation === "syncing"}
                disabled={operation !== null && operation !== "syncing"}
                onClick={() => void retrySync()}
              >
                {t("Try again")}
              </Button>
            </div>
          </Callout>
        )}

        {(partialImport || showRestoreOffer) && (
          <Callout
            tone="danger"
            title={
              partialImport?.error ||
              t("Routing rules were partially changed during the last .qdr import")
            }
          >
            {partialImport && partialImport.diffs.length > 0 && (
              <ul className="m-0 list-disc pl-4">
                {partialImport.diffs.map((diff, index) => {
                  const text = formatRulesDiff(diff, hidden, roleLabel);
                  return (
                    // biome-ignore lint/suspicious/noArrayIndexKey: ordered diff entries
                    <li key={`${diff.kind}:${index}`}>{text}</li>
                  );
                })}
              </ul>
            )}
            {showRestoreOffer && (
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <Button
                  size="xs"
                  variant="primary"
                  loading={restoring}
                  disabled={operation !== null && !restoring}
                  onClick={() => void doRestore()}
                >
                  {t("Restore previous rules")}
                </Button>
                <Button
                  size="xs"
                  variant="soft"
                  loading={dismissing}
                  disabled={operation !== null && !dismissing}
                  onClick={() => void doDismissBackup()}
                >
                  {t("Dismiss backup")}
                </Button>
              </div>
            )}
          </Callout>
        )}

        {pendingRestart && (
          <Callout tone="info" title={t("Some routing changes apply after reconnecting qd")} />
        )}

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
            <Button
              size="xs"
              variant="soft"
              disabled={operation !== null}
              onClick={() => void doExport()}
              leadingIcon={<Download />}
            >
              {t("Save to file")}
            </Button>
            <Button
              size="xs"
              variant="soft"
              loading={importing}
              disabled={operation !== null}
              onClick={() => void doImport()}
              leadingIcon={<Upload />}
            >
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
                        disabled={controlsDisabled}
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
              disabled={controlsDisabled}
              onClick={() => setPicking(true)}
              leadingIcon={<Plus />}
            >
              {t("Rule")}
            </Button>
          }
        >
          {rules.length === 0 ? (
            <Text size="xs" tone="muted" className="block px-1 py-2">
              {hasActiveDomainsOrBundles
                ? t("No application rules yet.")
                : t("no rules — all traffic goes to MATCH below")}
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
                        disabled={controlsDisabled}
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
                        disabled={controlsDisabled}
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

        {(byDomain !== false || domains.length > 0) && (
          <SettingsGroup title={t("Domains")}>
            {byDomain === false && domains.length > 0 && (
              <Text size="xs" tone="muted" className="block px-1 pb-2">
                {t("Domain routing is inactive on this platform.")}
              </Text>
            )}
            {byDomain !== false && (
              <div className="mb-2 flex flex-col gap-1.5">
                <form className="flex items-center gap-2" onSubmit={addDomain}>
                  <Input
                    size="sm"
                    wrapperClassName="min-w-0 flex-1"
                    aria-label={t("Domain")}
                    placeholder="example.com"
                    disabled={controlsDisabled}
                    value={domainInput}
                    onChange={(event) => {
                      setDomainInput(event.currentTarget.value);
                      if (domainError) setDomainError(null);
                    }}
                  />
                  <Button
                    size="sm"
                    variant="soft"
                    type="submit"
                    disabled={controlsDisabled || domainInput.trim().length === 0}
                    leadingIcon={<Plus />}
                  >
                    {t("Add")}
                  </Button>
                </form>
                {domainError ? (
                  <Text size="xs" tone="danger" className="block px-1">
                    {domainError}
                  </Text>
                ) : (
                  <div className="flex flex-col gap-0.5 px-1">
                    {showNormalizedPreview && (
                      <Text size="xs" tone="muted" className="block">
                        {t("Will be saved as: {domain}", {
                          domain: hide(normalizedPreview, hidden) ?? normalizedPreview,
                        })}
                      </Text>
                    )}
                    <Text size="xs" tone="muted" className="block">
                      {t(
                        "Covers the domain and all its subdomains. Depends on observed DNS; explicit application rules take priority over domains and service bundles.",
                      )}
                    </Text>
                  </div>
                )}
              </div>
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
                      key={item.id && item.id > 0 ? item.id : item.domain.toLowerCase()}
                      leading={
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-secondary)">
                          <Globe className="size-4" aria-hidden="true" />
                        </span>
                      }
                      title={shownDomain}
                      trailing={
                        <div className="flex items-center gap-1.5">
                          <SoftSelect
                            ariaLabel={hidden ? t("Domain rule") : shownDomain}
                            disabled={controlsDisabled}
                            value={item.role}
                            options={inheritableRoleOptions(item.role, allowExit, roleLabel)}
                            onValueChange={(next) =>
                              void enqueue({
                                kind: "domainRole",
                                domain: item.domain,
                                role: next,
                              })
                            }
                          />
                          <IconButton
                            size="sm"
                            variant="ghost"
                            className="text-(--rk-danger)"
                            disabled={controlsDisabled}
                            aria-label={t("Delete")}
                            title={t("Delete")}
                            onClick={() =>
                              void enqueue({
                                kind: "removeDomain",
                                domain: item.domain,
                              })
                            }
                          >
                            <Trash2 />
                          </IconButton>
                        </div>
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
                disabled={controlsDisabled}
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
            targetKey={ruleTargetKey}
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
