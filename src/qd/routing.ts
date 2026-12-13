import * as qd from "./api";

export type RoleOption = { value: string; label: string };

export function isDefaultRole(role: string): role is qd.DefaultRole {
  return role === "direct" || role === "tunnel";
}

export function isKnownRuleRole(role: string): role is qd.RuleRole {
  return qd.RULE_ROLES.some((known) => known === role);
}

/// Options for MATCH (`defaultRole`): always offers `tunnel`/`direct` and preserves an unknown value.
export function defaultRoleOptions(
  current: qd.SavedDefaultRole,
  label: (role: string) => string,
): RoleOption[] {
  const options: RoleOption[] = [
    { value: "tunnel", label: label("tunnel") },
    { value: "direct", label: label("direct") },
  ];
  if (!isDefaultRole(current)) {
    options.push({ value: current, label: label(current) });
  }
  return options;
}

/// Options for inheritable rules (process rules and service bundles): includes `default`,
/// hides exit roles when the subscription disallows them unless already set, and keeps unknown roles.
export function inheritableRoleOptions(
  current: qd.SavedRole,
  allowExit: boolean,
  label: (role: string) => string,
): RoleOption[] {
  const options: RoleOption[] = [
    { value: "default", label: label("default") },
    ...qd.ROLES.filter((role) => allowExit || isDefaultRole(role) || role === current).map(
      (role) => ({
        value: role,
        label: label(role),
      }),
    ),
  ];
  if (!isKnownRuleRole(current)) {
    options.push({ value: current, label: label(current) });
  }
  return options;
}

/// Matches QD v0.4.5-alpha `clientstate.targetKey`: path takes precedence over process name.
export function ruleTargetKey(rule: { process: string; path?: string }): string {
  return rule.path ? `p:${rule.path.toLowerCase()}` : `n:${rule.process.toLowerCase()}`;
}

/// Full bundle assignment snapshot sent to QD `POST /client/api/routing` (`ReplaceBundleRoles`
/// replaces the entire `bundle_rules` table on every write).
export function bundleSnapshot(
  bundles: readonly qd.Bundle[],
): { id: string; role: qd.BundleRole }[] {
  return bundles.map(({ id, role }) => ({ id, role }));
}

export type RoutingOp =
  | { kind: "bundle"; id: string; role: qd.BundleRole }
  | { kind: "defaultRole"; role: qd.SavedDefaultRole }
  | { kind: "addRule"; process: string; path?: string }
  | { kind: "ruleRole"; id: number; key: string; role: qd.SavedRole }
  | { kind: "removeRule"; id: number; key: string };

function sameRule(item: qd.Rule, target: { id: number; key: string }): boolean {
  // После записи QD может перенумеровать правила и отдать тот же id другому процессу.
  return ruleTargetKey(item) === target.key;
}

export function applyRoutingOp(routing: qd.Routing, op: RoutingOp): qd.Routing {
  switch (op.kind) {
    case "bundle":
      return {
        ...routing,
        bundles: routing.bundles.map((bundle) =>
          bundle.id === op.id ? { ...bundle, role: op.role } : bundle,
        ),
      };
    case "defaultRole":
      return { ...routing, defaultRole: op.role };
    case "addRule": {
      const key = ruleTargetKey(op);
      if (routing.rules.some((rule) => ruleTargetKey(rule) === key)) return routing;
      const role: qd.DefaultRole = routing.defaultRole === "direct" ? "tunnel" : "direct";
      return {
        ...routing,
        rules: [...routing.rules, { id: 0, process: op.process, path: op.path, role }],
      };
    }
    case "ruleRole":
      return {
        ...routing,
        rules: routing.rules.map((rule) =>
          sameRule(rule, op) ? { ...rule, role: op.role } : rule,
        ),
      };
    case "removeRule":
      return {
        ...routing,
        rules: routing.rules.filter((rule) => !sameRule(rule, op)),
      };
  }
}

export type RoutingQueueDeps = {
  initial?: qd.Routing | null;
  saveRouting: (defaultRole: qd.SavedDefaultRole, rules: qd.Rule[]) => Promise<qd.Routing>;
  saveBundles: (bundles: { id: string; role: qd.BundleRole }[]) => Promise<qd.Routing>;
  onState: (next: qd.Routing) => void;
  onError: (error: unknown) => void;
  onReload?: () => void;
};

export type RoutingQueue = {
  sync: (fresh: qd.Routing) => void;
  enqueue: (op: RoutingOp) => Promise<void>;
  isBusy: () => boolean;
};

/// Serializes QD routing mutations so rapid edits never race or overwrite each other:
/// each queued operation computes its full payload against the latest confirmed snapshot.
export function createRoutingQueue(deps: RoutingQueueDeps): RoutingQueue {
  let confirmed: qd.Routing | null = deps.initial ?? null;
  const pending: RoutingOp[] = [];
  let draining: Promise<void> | null = null;

  const project = (): qd.Routing | null => {
    if (!confirmed) return null;
    return pending.reduce(applyRoutingOp, confirmed);
  };

  const emitProjected = () => {
    const view = project();
    if (view) deps.onState(view);
  };

  const drain = async () => {
    let hadError = false;
    while (pending.length > 0) {
      const head = pending[0];
      if (!head || !confirmed) {
        pending.shift();
        continue;
      }
      const next = applyRoutingOp(confirmed, head);
      try {
        confirmed =
          head.kind === "bundle"
            ? await deps.saveBundles(bundleSnapshot(next.bundles))
            : await deps.saveRouting(next.defaultRole, next.rules);
        pending.shift();
        emitProjected();
      } catch (error) {
        pending.shift();
        hadError = true;
        deps.onError(error);
        emitProjected();
      }
    }
    draining = null;
    if (hadError) deps.onReload?.();
  };

  return {
    sync(fresh) {
      if (pending.length > 0 || draining !== null) return;
      confirmed = fresh;
      deps.onState(fresh);
    },
    enqueue(op) {
      if (!confirmed) return Promise.resolve();
      pending.push(op);
      emitProjected();
      if (!draining) draining = drain();
      return draining;
    },
    isBusy() {
      return pending.length > 0 || draining !== null;
    },
  };
}
