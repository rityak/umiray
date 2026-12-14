import * as qd from "./api";

export type QdStanding =
  | { kind: "checking" }
  | { kind: "verified" }
  | { kind: "unreachable"; reason?: string | null }
  | { kind: "tunnelFailed" }
  | { kind: "uncertain"; reason: string | null }
  | { kind: "rejected"; reason: string | null };

export type StandingContext = {
  /// `about.createdAt` (epoch ms) of the current subscription; notifications older than this
  /// belong to a previous subscription and are ignored (P2 #5).
  subscriptionCreatedAt?: number | null;
};

/// QD client update failure notifications (`internal/clientapi/update.go:135`).
/// Never represent a subscription refusal.
function isUpdateError(item: qd.NotificationItem): boolean {
  return item.severity === "error" && /^the update to .+ failed:/i.test(item.text.trim());
}

/// Known provider refusal messages emitted by `Standing.Why()` in QD `internal/clientapi/standing.go`.
function isKnownProviderRefusal(item: qd.NotificationItem): boolean {
  if (item.severity !== "error") return false;
  const text = item.text.toLowerCase();
  return (
    text.includes("subscription is no longer valid") ||
    text.includes("subscription was disabled by the administrator") ||
    text.includes("subscription has expired")
  );
}

/// Subscription-check unreachable warning emitted by `API.check` in QD `internal/clientapi/api.go:253`.
function isUnreachableWarning(item: qd.NotificationItem): boolean {
  if (item.severity !== "warning") return false;
  return /couldn't reach any server to update the subscription/i.test(item.text);
}

/// Derive subscription standing strictly from live QD state and notifications (P2 #5).
///
/// Key invariants aligned with QD v0.4.5-alpha:
/// - `state.failed` comes from `tunnel.lastErr` (`cmd/qd-tun/tunnel.go`) — it is a tunnel failure,
///   NEVER a provider refusal.
/// - Client update errors (`internal/clientapi/update.go:135`) are ignored for standing.
/// - Notifications older than `subscriptionCreatedAt` (previous subscription) or older than
///   `state.subscription.lastRefresh` (superseded by a newer successful check) are ignored.
/// - First check failure (`lastRefresh === 0` + unreachable warning) reports `unreachable`
///   instead of getting stuck in `checking` forever.
/// - Unclassified `error` notifications (where the API cannot prove provider refusal vs other
///   client error) surface a neutral `uncertain` status with an explicit retry action.
export function deriveStanding(
  state: qd.State | null,
  notifications: readonly qd.NotificationItem[],
  context: StandingContext = {},
): QdStanding | null {
  if (!state?.imported) return null;

  const createdAt =
    typeof context.subscriptionCreatedAt === "number" && context.subscriptionCreatedAt > 0
      ? context.subscriptionCreatedAt
      : 0;
  const lastRefresh = state.subscription.lastRefresh;

  // Keep only notifications that belong to the current subscription, newest first.
  const currentSubNotes = notifications
    .filter((item) => createdAt === 0 || item.ts >= createdAt)
    .slice()
    .sort((a, b) => b.ts - a.ts || b.id - a.id);

  // Only notifications at or after the latest successful refresh can override a verified check.
  const activeNotes = currentSubNotes.filter((item) => lastRefresh === 0 || item.ts >= lastRefresh);

  // 1. Confirmed provider refusal from the current subscription after the last successful check.
  const refusal = activeNotes.find(isKnownProviderRefusal);
  if (refusal) {
    return { kind: "rejected", reason: qd.sanitizeQdText(refusal.text) };
  }

  // 2. Unclassified active error (excluding client update errors): could be custom server `refused`
  //    or another QD error — present neutrally and offer re-check instead of accusing the provider.
  const ambiguousError = activeNotes.find(
    (item) => item.severity === "error" && !isUpdateError(item) && !isKnownProviderRefusal(item),
  );
  if (ambiguousError) {
    return { kind: "uncertain", reason: qd.sanitizeQdText(ambiguousError.text) };
  }

  // 3. First check hasn't succeeded yet (`lastRefresh === 0`): distinguish failed reachability
  //    from an active initial check so UI doesn't spin forever.
  if (lastRefresh === 0) {
    const unreachableNote = activeNotes.find(isUnreachableWarning);
    if (unreachableNote) {
      return { kind: "unreachable", reason: qd.sanitizeQdText(unreachableNote.text) };
    }
    if (state.failed && !state.connected) {
      return { kind: "tunnelFailed" };
    }
    return { kind: "checking" };
  }

  // 4. All entry nodes currently unreachable.
  if (state.nodes.total > 0 && state.nodes.reachable === 0) {
    return { kind: "unreachable" };
  }

  // 5. Tunnel failure (`state.failed` = `tunnel.lastErr != nil`), distinct from provider refusal.
  if (state.failed && !state.connected) {
    return { kind: "tunnelFailed" };
  }

  return { kind: "verified" };
}
