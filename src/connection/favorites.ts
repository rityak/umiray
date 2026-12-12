import { useCallback, useEffect, useState } from "react";
import type { Node } from "../api";

const STORAGE_KEY = "umiray:favorites:v1";

export function nodeIdentity(node: Pick<Node, "source" | "name">): string {
  return JSON.stringify([node.source, node.name]);
}

function readStars(): Set<string> {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    if (Array.isArray(saved)) return new Set(saved.filter((value) => typeof value === "string"));
  } catch {
    return new Set();
  }
  return new Set();
}

let currentStars: Set<string> | null = null;
const listeners = new Set<() => void>();

function getStars(): Set<string> {
  if (!currentStars) currentStars = readStars();
  return currentStars;
}

function toggleStarId(id: string) {
  const next = new Set(getStars());
  if (!next.delete(id)) next.add(id);
  currentStars = next;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify([...next]));
  } catch {
    /* Storage may be disabled in the webview. */
  }
  for (const notify of listeners) notify();
}

/**
 * Shared favorites store synced across Nodes, Groups, and Sources views.
 */
export function useFavorites() {
  const [stars, setStars] = useState<Set<string>>(() => getStars());

  useEffect(() => {
    const sync = () => setStars(getStars());
    listeners.add(sync);
    return () => {
      listeners.delete(sync);
    };
  }, []);

  const toggleId = useCallback((id: string) => toggleStarId(id), []);
  const toggleNode = useCallback(
    (node: Pick<Node, "source" | "name">) => toggleStarId(nodeIdentity(node)),
    [],
  );
  const isStarred = useCallback(
    (node: Pick<Node, "source" | "name">) => stars.has(nodeIdentity(node)),
    [stars],
  );

  return { stars, toggleId, toggleNode, isStarred };
}
