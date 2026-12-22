import { extractRevision as rev } from "./v2Api";
import type { ConnectionState, RuleAction, ServiceSnapshot } from "./v2Api";

export interface SnapshotDiff {
  changed: boolean;
  revision: boolean;
  mcp: boolean;
  connection: boolean;
  target: boolean;
}


function same(a: ConnectionState | RuleAction | null | undefined, b: typeof a): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  const ka = Object.keys(a);
  if (ka.length !== Object.keys(b).length) return false;
  const ra = a as Record<string, unknown>, rb = b as Record<string, unknown>;
  return ka.every((k) => {
    const va = ra[k], vb = rb[k];
    return k in rb && (Array.isArray(va) && Array.isArray(vb)
      ? va.length === vb.length && va.every((x, i) => x === vb[i])
      : va === vb);
  });
}

export function diffSnapshots(prev: ServiceSnapshot | null, next: ServiceSnapshot): SnapshotDiff {
  if (!prev) return { changed: true, revision: true, mcp: true, connection: true, target: true };
  const revision = rev(prev.revision) !== rev(next.revision);
  const mcp = prev.mcp_enabled !== next.mcp_enabled;
  const connection = !same(prev.connection, next.connection);
  const target = !same(prev.active_target, next.active_target)
    || (prev.active_node_id ?? null) !== (next.active_node_id ?? null);
  return { changed: revision || mcp || connection || target, revision, mcp, connection, target };
}
