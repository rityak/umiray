import { useCallback, useEffect, useRef, useState } from "react";
import { asAppError } from "../api";
import { unchanged, usePoll } from "../hooks/usePoll";
import * as qd from "./api";

export type Qd = {
  status: qd.Status | null;
  /// IPC or schema parse error from `qd_status` (distinct from backend `status.problem`).
  error: string | null;
  /// Epoch ms of the last confirmed `qd.state` reply from the QD API.
  lastReplyAt: number | null;
  /// True while a status check is in flight.
  checking: boolean;
  reload: () => Promise<void>;
};

export type QdHealth =
  | { kind: "connected"; state: qd.State }
  | { kind: "disconnected"; state: qd.State | null; problem: string | null }
  | { kind: "checking"; problem: string | null; lastReplyAt: number | null };

/// Pure state derivation for QD: never claim "connected" when a poll/parse error occurred
/// or when `state` is missing while backend still considers QD active/running (T-199 #13).
export function qdHealth(
  coreActive: boolean,
  seen: Pick<Qd, "status" | "error" | "lastReplyAt">,
): QdHealth {
  const { status, error, lastReplyAt } = seen;
  const running = status?.running ?? false;

  if (error !== null) {
    return coreActive || running
      ? { kind: "checking", problem: error, lastReplyAt }
      : { kind: "disconnected", state: null, problem: error };
  }

  if (status === null) {
    return coreActive
      ? { kind: "checking", problem: null, lastReplyAt }
      : { kind: "disconnected", state: null, problem: null };
  }

  if (status.state !== null) {
    if (status.problem !== null && (coreActive || status.state.connected)) {
      return { kind: "checking", problem: status.problem, lastReplyAt };
    }
    if (status.state.connected) {
      return { kind: "connected", state: status.state };
    }
    return { kind: "disconnected", state: status.state, problem: status.problem };
  }

  if (coreActive || running) {
    return { kind: "checking", problem: status.problem, lastReplyAt };
  }
  return { kind: "disconnected", state: null, problem: status.problem };
}

/// What qd says about itself: the process, rights, the tunnel. Asked only while someone
/// needs it — its sections are open or it is the one carrying traffic (the header names it).
/// Asking starts the qd API process, so a window that never looks at qd never starts it.
export function useQd(needed: boolean): Qd {
  const [status, setStatus] = useState<qd.Status | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastReplyAt, setLastReplyAt] = useState<number | null>(null);
  const [checking, setChecking] = useState(false);
  const seq = useRef(0);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const reload = useCallback(async () => {
    const mine = ++seq.current;
    setChecking(true);
    try {
      const next = await qd.status();
      if (!mounted.current || mine !== seq.current) return;
      unchanged(setStatus)(next);
      setError(null);
      if (next.lastVerified != null) setLastReplyAt(next.lastVerified * 1000);
      else if (next.state !== null) setLastReplyAt(Date.now());
    } catch (e) {
      if (!mounted.current || mine !== seq.current) return;
      setError(asAppError(e).message);
      setStatus((was) => (was ? { ...was, state: null } : null));
    } finally {
      if (mounted.current && mine === seq.current) setChecking(false);
    }
  }, []);

  usePoll(() => {
    if (!checking) void reload();
  }, needed);

  return { status, error, lastReplyAt, checking, reload };
}
