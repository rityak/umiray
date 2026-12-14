import { z } from "zod";
import { type Node as AppNode, call, done } from "../api";

export const Node = z.object({
  id: z.number(),
  name: z.string(),
  role: z.string(),
  reachable: z.boolean(),
  selected: z.boolean(),
  latencyMs: z.number().optional(),
});
export type Node = z.infer<typeof Node>;

export const asNode = (node: Node): AppNode => ({
  name: node.name,
  kind: "qd",
  source: "qd",
  supported: true,
  delay: node.latencyMs ?? null,
  method: node.latencyMs === undefined ? null : "proxy",
  fallback: false,
  address: null,
  country: null,
  edited: false,
});

export const State = z.object({
  imported: z.boolean(),
  connected: z.boolean(),
  node: Node.nullable(),
  nodes: z.object({ total: z.number(), reachable: z.number() }),
  egress: z.boolean(),
  adblock: z.boolean(),
  allowExit: z.boolean(),
  road: z.string().optional(),
  subscription: z.object({
    lastRefresh: z.number(),
    intervalMinutes: z.number(),
    expiresAt: z.number(),
  }),
  failed: z.boolean().optional(),
});
export type State = z.infer<typeof State>;

export const PendingConflictReason = z.enum(["alreadySubscribed", "invalidLink", "rejected"]);
export type PendingConflictReason = z.infer<typeof PendingConflictReason>;

export const PendingConflict = z.object({
  reason: PendingConflictReason,
  existingLabel: z.string().nullable(),
  pendingLabel: z.string().nullable(),
  detail: z.string().nullable().optional(),
  replaceable: z.boolean(),
});
export type PendingConflict = z.infer<typeof PendingConflict>;

export const RulesDiff = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("defaultRole"), before: z.string(), after: z.string() }),
  z.object({ kind: z.literal("processAdded"), target: z.string(), role: z.string() }),
  z.object({ kind: z.literal("processRemoved"), target: z.string(), role: z.string() }),
  z.object({
    kind: z.literal("processRoleChanged"),
    target: z.string(),
    before: z.string(),
    after: z.string(),
  }),
  z.object({ kind: z.literal("domainAdded"), domain: z.string(), role: z.string() }),
  z.object({ kind: z.literal("domainRemoved"), domain: z.string(), role: z.string() }),
  z.object({
    kind: z.literal("domainRoleChanged"),
    domain: z.string(),
    before: z.string(),
    after: z.string(),
  }),
  z.object({
    kind: z.literal("bundleRoleChanged"),
    id: z.string(),
    before: z.string(),
    after: z.string(),
  }),
  z.object({ kind: z.literal("verifyFailed") }),
]);
export type RulesDiff = z.infer<typeof RulesDiff>;

export const RulesImportOutcome = z.object({
  rules: z.number(),
  partial: z.boolean().optional().default(false),
  diffs: z.array(RulesDiff).optional().default([]),
  canRestore: z.boolean().optional().default(false),
  error: z.string().nullable().optional().default(null),
});
export type RulesImportOutcome = z.infer<typeof RulesImportOutcome>;

export const NotificationItem = z.object({
  id: z.number(),
  severity: z.string(),
  text: z.string(),
  ts: z.number(),
  read: z.boolean(),
});
export type NotificationItem = z.infer<typeof NotificationItem>;

export const Notifications = z.object({
  items: z
    .array(NotificationItem)
    .nullable()
    .optional()
    .transform((items) => items ?? []),
  unread: z.number().optional().default(0),
});
export type Notifications = z.infer<typeof Notifications>;

export const Status = z.object({
  present: z.boolean(),
  elevated: z.boolean(),
  running: z.boolean(),
  state: State.nullable(),
  problem: z.string().nullable(),
  conflict: z.boolean().optional(),
  pending: z.boolean().optional(),
  pendingConflict: PendingConflict.nullable().optional(),
  hasRulesBackup: z.boolean().optional(),
  lastVerified: z.number().nullable().optional(),
});
export type Status = z.infer<typeof Status>;

/// Strip any embedded `qd://...` credentials before rendering backend or provider messages.
export function sanitizeQdText(text: string): string {
  return text.replace(/qd:\/\/\S+/gi, "qd://***");
}

export const About = z.object({
  tag: z.string(),
  version: z.string().optional(),
  createdAt: z.number().optional(),
  up: z.number(),
  down: z.number(),
  expiresAt: z.number(),
});
export type About = z.infer<typeof About>;

export const Sample = z.object({ t: z.number(), up: z.number(), down: z.number() });
export const History = z.object({ window: z.number(), points: z.array(Sample) });
export type History = z.infer<typeof History>;

export const Settings = z.object({
  refreshMinutes: z.number(),
  refreshPinned: z.boolean().optional().default(false),
  fixedRate: z.number(),
  ratePinned: z.boolean().optional().default(false),
  relayMode: z.enum(["off", "auto", "only"]).optional(),
});
export type Settings = z.infer<typeof Settings>;

export const DEFAULT_ROLES = ["direct", "tunnel"] as const;
export type DefaultRole = (typeof DEFAULT_ROLES)[number];
/// MATCH role from QD: known values are `direct`/`tunnel`, unknown values are preserved untouched.
const SavedDefaultRole = z.string().min(1);
export type SavedDefaultRole = z.infer<typeof SavedDefaultRole>;

export const ROLES = ["direct", "tunnel", "egress", "noEgress"] as const;
export type Role = (typeof ROLES)[number];

export const RULE_ROLES = ["default", ...ROLES] as const;
export type RuleRole = (typeof RULE_ROLES)[number];
/// Inheritable rule/domain role: preserves `default` and any unknown future role without rewriting.
const SavedRole = z.string().min(1);
export type SavedRole = z.infer<typeof SavedRole>;

export const BUNDLE_ROLES = RULE_ROLES;
/// Bundle role: QD treats empty string as inherit (`default`), unknown values stay untouched.
const BundleRole = z.string().transform((value) => (value === "" ? "default" : value));
export type BundleRole = z.infer<typeof BundleRole>;

export const BundleService = z.object({
  id: z.string(),
  name: z.string(),
});
export type BundleService = z.infer<typeof BundleService>;

export const Bundle = z.object({
  id: z.string(),
  name: z.string(),
  role: BundleRole,
  matched: z.number().optional(),
  services: z
    .array(BundleService)
    .nullable()
    .optional()
    .transform((list) => list ?? []),
});
export type Bundle = z.infer<typeof Bundle>;

export const DomainRule = z.object({
  id: z.number().optional(),
  domain: z.string(),
  role: SavedRole,
  matched: z.number().optional(),
});
export type DomainRule = z.infer<typeof DomainRule>;

export const Rule = z.object({
  id: z.number(),
  process: z.string(),
  path: z.string().optional(),
  role: SavedRole,
  matched: z.number().optional(),
  running: z.boolean().optional(),
  icon: z.string().optional(),
});
export type Rule = z.infer<typeof Rule>;

export const Routing = z.object({
  defaultRole: SavedDefaultRole,
  allowExit: z.boolean().catch(false),
  byDomain: z.boolean().optional(),
  applyMode: z.string().optional(),
  pendingRestart: z.boolean().optional(),
  rules: z
    .array(Rule)
    .nullable()
    .transform((rules) => rules ?? []),
  bundles: z
    .array(Bundle)
    .nullable()
    .optional()
    .transform((bundles) => bundles ?? []),
  domains: z
    .array(DomainRule)
    .nullable()
    .optional()
    .transform((domains) => domains ?? []),
});
export type Routing = z.infer<typeof Routing>;

export const Process = z.object({
  name: z.string(),
  path: z.string().optional(),
  icon: z.string().optional(),
  connections: z.number().optional(),
});
export type Process = z.infer<typeof Process>;

const ask = <T extends z.ZodType>(
  schema: T,
  method: "GET" | "POST",
  path: string,
  body?: unknown,
) => call(schema, "qd_call", { method, path, body: body ?? null });

export const status = () => call(Status, "qd_status");

/// Ссылка qd — та, что отдаёт `adopt`. Остальное в поле добавления — источник mihomo.
/// Схема ссылки регистра не различает (RFC 3986): `QD://` — тоже ссылка qd, а не узел mihomo.
export const isLink = (input: string) => input.trim().toLowerCase().startsWith("qd://");

export const Adopted = z.object({
  /// Версия qd, если его пришлось скачать ради ссылки.
  downloaded: z.string().nullable(),
  /// Прав нет: ссылка ждёт первого подъёма qd (D-161).
  pending: z.boolean(),
  /// Не удалось прочитать state после сбоя импорта: бинарь и база сохранены (P2 #7).
  uncertain: z.boolean().optional(),
  detail: z.string().nullable().optional(),
});
export type Adopted = z.infer<typeof Adopted>;

/// Ссылка `qd://` из любого поля добавления: qd скачивается, если его нет (D-161).
export const adopt = (link: string) => call(Adopted, "qd_adopt", { link });
/// Выключить qd — удалить бинарь. Работающий не удаляется.
export const remove = () => call(done, "qd_remove");

export const nodes = () => ask(z.array(Node), "GET", "/client/api/nodes");
export const toggle = (patch: { egress?: boolean; adblock?: boolean }) =>
  ask(State, "POST", "/client/api/toggle", patch);
export const importLink = (uri: string) => ask(State, "POST", "/client/api/import", { uri });
export const unlink = () => ask(State, "POST", "/client/api/reset", { subscription: true });
export const refresh = () =>
  ask(z.object({ nodes: z.number() }), "POST", "/client/api/subscription/refresh");
export const about = () => ask(About, "GET", "/client/api/about");
export const history = (window: 1 | 5 | 15 | 60) =>
  ask(History, "GET", `/client/api/history/${window}`);
export const settings = () => ask(Settings, "GET", "/client/api/settings");
export const saveSettings = (patch: Partial<Pick<Settings, "refreshMinutes" | "relayMode">>) =>
  ask(Settings, "POST", "/client/api/settings", patch);
export const routing = () => ask(Routing, "GET", "/client/api/routing");
export const saveRouting = (defaultRole: SavedDefaultRole, rules: Rule[]) =>
  ask(Routing, "POST", "/client/api/routing", {
    defaultRole,
    rules: rules.map(({ process, path, role }) => ({ process, path, role })),
  });
export const saveBundles = (bundles: { id: string; role: BundleRole }[]) =>
  ask(Routing, "POST", "/client/api/routing", { bundles });
export const saveDomains = (domains: { domain: string; role: SavedRole }[]) =>
  ask(Routing, "POST", "/client/api/routing", { domains });
export const processes = () =>
  ask(
    z
      .array(Process)
      .nullable()
      .transform((list) => list ?? []),
    "GET",
    "/client/api/routing/processes",
  );
export const exportRules = () => call(z.string().nullable(), "qd_rules_export");
export const importRules = () => call(RulesImportOutcome.nullable(), "qd_rules_import");
export const restoreRules = () =>
  call(z.object({ rules: z.number().optional() }), "qd_rules_restore");
export const dismissRulesBackup = () => call(done, "qd_rules_dismiss_backup");
export const resolvePending = (action: "keep" | "replace" | "retry") =>
  call(z.unknown(), "qd_resolve_pending", { action });
export const notifications = () => ask(Notifications, "GET", "/client/api/notifications");
export const markNotificationsRead = () =>
  ask(z.unknown(), "POST", "/client/api/notifications/read");
