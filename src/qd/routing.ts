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

/// Normalize and validate a domain entered by the user for qd domain routing (P2 #10).
/// Rejects raw IPv4/IPv6, CIDR prefixes, URLs with IP hosts, invalid ports, empty labels,
/// and whitespace. Converts Unicode IDN to ASCII punycode so it matches DNS/SNI in QD.
export function normalizeDomain(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }

  const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  const hasScheme = Boolean(schemeMatch);
  const rest = hasScheme && schemeMatch ? trimmed.slice(schemeMatch[0].length) : trimmed;
  if (!rest || rest.includes("://")) return null;

  // Reject bare CIDR notation such as 192.0.2.0/24, 2001:db8::/32, or example.com/24.
  if (!hasScheme && /^[^/?#]+\/\d{1,3}$/.test(rest)) return null;

  const authority = rest.split(/[/?#]/, 1)[0] ?? "";
  if (!authority || authority.includes("@")) return null;

  // Reject IPv6 literals ([::1], ::1, etc.).
  if (authority.startsWith("[") || authority.includes("]")) return null;
  const colons = authority.split(":");
  if (colons.length > 2) return null;

  let host = colons[0] ?? "";
  if (colons.length === 2) {
    const portStr = colons[1] ?? "";
    if (!/^\d+$/.test(portStr)) return null;
    const port = Number(portStr);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  }

  // Strip a single leading `*.` and a single trailing `.` (reject `**.` or `..`).
  if (host.startsWith("*.")) host = host.slice(2);
  if (host.includes("*")) return null;
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host || host.startsWith(".") || host.endsWith(".") || host.includes("..")) return null;

  // Convert Unicode IDN and catch obfuscated IPv4 (127.1, 0x7f000001) via WHATWG URL parser.
  let asciiHost: string;
  try {
    asciiHost = new URL(`http://${host}`).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (!asciiHost || asciiHost.length > 253 || !asciiHost.includes(".")) return null;
  if (asciiHost.startsWith("[")) return null;

  const labels = asciiHost.split(".");
  // Reject IPv4 (all numeric labels) and numeric TLDs (RFC 1123/3696).
  if (/^\d+$/.test(labels[labels.length - 1] ?? "")) return null;
  if (
    labels.some(
      (label) =>
        label.length === 0 ||
        label.length > 63 ||
        !/^[a-z0-9-]+$/.test(label) ||
        label.startsWith("-") ||
        label.endsWith("-"),
    )
  ) {
    return null;
  }
  return asciiHost;
}

/// Full domain rule snapshot sent to QD `POST /client/api/routing` (`ReplaceDomainRules`
/// replaces the entire `domain_rules` table on every write).
export function domainSnapshot(
  domains: readonly qd.DomainRule[],
): { domain: string; role: qd.SavedRole }[] {
  return domains.map(({ domain, role }) => ({ domain, role }));
}

export type RoutingOp =
  | { kind: "bundle"; id: string; role: qd.BundleRole }
  | { kind: "defaultRole"; role: qd.SavedDefaultRole }
  | { kind: "addRule"; process: string; path?: string; role?: qd.SavedRole }
  | { kind: "ruleRole"; id: number; key: string; role: qd.SavedRole }
  | { kind: "removeRule"; id: number; key: string }
  | { kind: "addDomain"; domain: string; role?: qd.SavedRole }
  | { kind: "domainRole"; domain: string; role: qd.SavedRole }
  | { kind: "removeDomain"; domain: string };

function isDomainOp(op: RoutingOp): boolean {
  return op.kind === "addDomain" || op.kind === "domainRole" || op.kind === "removeDomain";
}

function sameDomain(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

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
      // QD applies changes live. Inherit until the user selects an explicit route.
      return {
        ...routing,
        rules: [
          ...routing.rules,
          { id: 0, process: op.process, path: op.path, role: op.role ?? "default" },
        ],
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
    case "addDomain": {
      const normalized = normalizeDomain(op.domain);
      if (!normalized) return routing;
      if (routing.domains.some((item) => sameDomain(item.domain, normalized))) return routing;
      // QD applies changes live. Inherit (`default`) until the user chooses an explicit route.
      const role: qd.SavedRole = op.role ?? "default";
      return {
        ...routing,
        domains: [...routing.domains, { id: 0, domain: normalized, role }],
      };
    }
    case "domainRole":
      return {
        ...routing,
        domains: routing.domains.map((item) =>
          sameDomain(item.domain, op.domain) ? { ...item, role: op.role } : item,
        ),
      };
    case "removeDomain":
      return {
        ...routing,
        domains: routing.domains.filter((item) => !sameDomain(item.domain, op.domain)),
      };
  }
}

export type RoutingQueueDeps = {
  initial?: qd.Routing | null;
  saveRouting: (defaultRole: qd.SavedDefaultRole, rules: qd.Rule[]) => Promise<qd.Routing>;
  saveBundles: (bundles: { id: string; role: qd.BundleRole }[]) => Promise<qd.Routing>;
  saveDomains?: (domains: { domain: string; role: qd.SavedRole }[]) => Promise<qd.Routing>;
  onState: (next: qd.Routing) => void;
  onError: (error: unknown) => void;
  onReload?: () => void;
};

export type RoutingQueue = {
  sync: (fresh: qd.Routing) => void;
  enqueue: (op: RoutingOp) => Promise<void>;
  isBusy: () => boolean;
  waitIdle: () => Promise<void>;
  reset: () => void;
};

/// Serializes QD routing mutations so rapid edits never race or overwrite each other:
/// each queued operation computes its full payload against the latest confirmed snapshot.
export function createRoutingQueue(deps: RoutingQueueDeps): RoutingQueue {
  let confirmed: qd.Routing | null = deps.initial ?? null;
  const pending: RoutingOp[] = [];
  let draining: Promise<void> | null = null;
  let epoch = 0;

  const project = (): qd.Routing | null => {
    if (!confirmed) return null;
    return pending.reduce(applyRoutingOp, confirmed);
  };

  const emitProjected = () => {
    const view = project();
    if (view) deps.onState(view);
  };

  const drain = async () => {
    const startedEpoch = epoch;
    let hadError = false;
    while (pending.length > 0 && epoch === startedEpoch) {
      const head = pending[0];
      if (!head || !confirmed) {
        pending.shift();
        continue;
      }
      const next = applyRoutingOp(confirmed, head);
      try {
        const saved =
          head.kind === "bundle"
            ? await deps.saveBundles(bundleSnapshot(next.bundles))
            : isDomainOp(head) && deps.saveDomains
              ? await deps.saveDomains(domainSnapshot(next.domains))
              : await deps.saveRouting(next.defaultRole, next.rules);
        if (epoch !== startedEpoch) return;
        confirmed = saved;
        pending.shift();
        emitProjected();
      } catch (error) {
        if (epoch !== startedEpoch) return;
        pending.shift();
        hadError = true;
        deps.onError(error);
        emitProjected();
      }
    }
    if (epoch !== startedEpoch) return;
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
    async waitIdle() {
      while (draining !== null) {
        await draining;
      }
    },
    reset() {
      epoch++;
      confirmed = null;
      pending.length = 0;
      draining = null;
    },
  };
}
