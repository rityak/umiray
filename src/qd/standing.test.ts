import { describe, expect, it } from "vitest";
import type * as qd from "./api";
import { deriveStanding } from "./standing";

const NOW = 1_700_000_100_000;

const baseState = (over: Partial<qd.State> = {}): qd.State => ({
  imported: true,
  connected: false,
  node: null,
  nodes: { total: 2, reachable: 2 },
  egress: false,
  adblock: false,
  allowExit: true,
  subscription: {
    lastRefresh: NOW - 10_000,
    intervalMinutes: 60,
    expiresAt: NOW + 86_400_000,
  },
  failed: false,
  ...over,
});

describe("qd/standing (P2 #5)", () => {
  it("distinguishes checking, verified, temporary unreachable, tunnelFailed, uncertain, and confirmed provider refusal", () => {
    expect(deriveStanding(null, [])).toBeNull();
    expect(deriveStanding(baseState({ imported: false }), [])).toBeNull();

    // Newly imported with no warnings: checking.
    expect(
      deriveStanding(
        baseState({ subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 } }),
        [],
      ),
    ).toEqual({ kind: "checking" });

    // Verified with reachable nodes.
    expect(deriveStanding(baseState(), [])).toEqual({ kind: "verified" });

    // All entry nodes currently unreachable.
    expect(deriveStanding(baseState({ nodes: { total: 2, reachable: 0 } }), [])).toEqual({
      kind: "unreachable",
    });
  });

  it("never misreports state.failed (tunnel error) as provider refusal", () => {
    expect(deriveStanding(baseState({ failed: true, connected: false }), [])).toEqual({
      kind: "tunnelFailed",
    });
  });

  it("ignores QD client update error notifications for subscription standing", () => {
    const res = deriveStanding(baseState(), [
      {
        id: 10,
        severity: "error",
        text: "The update to v0.4.6-alpha failed: checksum mismatch",
        ts: NOW,
        read: false,
      },
    ]);
    expect(res).toEqual({ kind: "verified" });
  });

  it("surfaces unreachable instead of infinite checking when first server check fails (lastRefresh=0)", () => {
    const res = deriveStanding(
      baseState({ subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 } }),
      [
        {
          id: 1,
          severity: "warning",
          text: "Couldn't reach any server to update the subscription. Nothing was changed.",
          ts: NOW,
          read: false,
        },
      ],
    );
    expect(res).toEqual({
      kind: "unreachable",
      reason: "Couldn't reach any server to update the subscription. Nothing was changed.",
    });
  });

  it("reports confirmed provider refusal only for current subscription after lastRefresh, with secret scrubbing", () => {
    const refusalNote: qd.NotificationItem = {
      id: 5,
      severity: "error",
      text: "This subscription has expired. Link qd://topsecret@node.example:443?k=deadbeef",
      ts: NOW,
      read: false,
    };
    expect(
      deriveStanding(baseState(), [refusalNote], { subscriptionCreatedAt: NOW - 50_000 }),
    ).toEqual({
      kind: "rejected",
      reason: "This subscription has expired. Link qd://***",
    });

    // Stale refusal older than lastRefresh is superseded by the newer successful refresh.
    const staleRefusal: qd.NotificationItem = {
      ...refusalNote,
      ts: NOW - 20_000,
    };
    expect(
      deriveStanding(baseState(), [staleRefusal], { subscriptionCreatedAt: NOW - 50_000 }),
    ).toEqual({ kind: "verified" });

    // Notification from a previous subscription (ts < subscriptionCreatedAt) is ignored.
    const oldSubRefusal: qd.NotificationItem = {
      ...refusalNote,
      ts: NOW - 60_000,
    };
    expect(
      deriveStanding(
        baseState({ subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 } }),
        [oldSubRefusal],
        { subscriptionCreatedAt: NOW - 5_000 },
      ),
    ).toEqual({ kind: "checking" });
  });

  it("surfaces unclassified active errors neutrally as uncertain instead of blaming the provider", () => {
    const res = deriveStanding(baseState(), [
      {
        id: 7,
        severity: "error",
        text: "Custom notice qd://secret@example.com:443",
        ts: NOW,
        read: false,
      },
    ]);
    expect(res).toEqual({
      kind: "uncertain",
      reason: "Custom notice qd://***",
    });
  });
});
