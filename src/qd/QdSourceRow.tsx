// D-201. Перед удалением источника перечисляем последствия и даём отменить действие.
import { ChevronDown, ChevronUp, Plus, RefreshCw, Trash2, Zap } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Badge, Button, Callout, IconButton, ListRow, MotionLayer, Text, useConfirm } from "rootik";
import { formatBytes } from "../api";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { locale, t } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import SoftSelect from "../shell/SoftSelect";
import { hide } from "../shell/secret";
import type { AddKind } from "../sources/AddMenu";
import * as qd from "./api";
import { formatPendingConflict, formatReplaceConfirmDescription } from "./conflict";
import {
  canEditRefresh,
  clampRefreshMinutes,
  formatRefreshInterval,
  refreshOptions,
  selectedRefreshMinutes,
} from "./settings";
import { deriveStanding } from "./standing";

type Props = {
  status: qd.Status | null;
  error?: string | null;
  checking?: boolean;
  label: string | null;
  hidden: boolean;
  onChanged: () => void;
  onRetry?: () => void;
  onResolvePending?: (action: "keep" | "replace" | "retry") => Promise<void>;
  onAdd: (kind: AddKind) => void;
  onMessage: (message: Message) => void;
};

/// Подписка qd в общем списке «Источники»: срок, трафик, обновление и удаление
/// живут здесь рядом с остальными подписками, не загромождая домашний экран «Узлы».
/// Различает загрузку, нехватку прав, конфликт, ошибку API, пустую базу и активную подписку (P2 #6).
export default function QdSourceRow({
  status,
  error = null,
  checking = false,
  label,
  hidden,
  onChanged,
  onRetry,
  onResolvePending,
  onAdd,
  onMessage,
}: Props) {
  const { confirm } = useConfirm();
  const [about, setAbout] = useCached<qd.About | null>("qd.about", null);
  const [settings, setSettings] = useCached<qd.Settings | null>("qd.settings", null);
  const [notifications, setNotifications] = useState<qd.NotificationItem[]>([]);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [savingRefresh, setSavingRefresh] = useState(false);
  const [resolving, setResolving] = useState(false);
  const subGen = useRef(0);
  const lastCreatedAt = useRef<number | null>(null);

  const state = error ? null : (status?.state ?? null);
  const live = state !== null;
  const confirmedImported = state?.imported === true;
  const confirmedEmpty = state?.imported === false;
  const displayLabel = label ? (hide(label, hidden) ?? label) : "qd";

  useEffect(() => {
    subGen.current++;
    if (confirmedEmpty || !confirmedImported) {
      lastCreatedAt.current = null;
      if (confirmedEmpty) {
        setAbout(null);
        setNotifications([]);
      }
    }
  }, [confirmedEmpty, confirmedImported]);

  usePoll(() => {
    const asked = subGen.current;
    qd.about().then(
      (got) => {
        if (asked !== subGen.current) return;
        const prevCreated = lastCreatedAt.current;
        const nextCreated = got.createdAt ?? null;
        if (prevCreated !== null && nextCreated !== null && prevCreated !== nextCreated) {
          // Subscription changed underneath us: drop stale notifications from the previous sub.
          subGen.current++;
          setNotifications([]);
        }
        lastCreatedAt.current = nextCreated;
        unchanged(setAbout)(got);
      },
      () => {},
    );
  }, confirmedImported);
  usePoll(() => {
    qd.settings().then(unchanged(setSettings), () => {});
  }, live);
  usePoll(() => {
    const asked = subGen.current;
    qd.notifications().then(
      (got) => {
        if (asked !== subGen.current) return;
        unchanged(setNotifications)(got.items);
      },
      () => {},
    );
  }, confirmedImported);

  const refresh = useCallback(async () => {
    setBusy(true);
    try {
      await qd.refresh();
      onMessage(notice(t("Subscription refreshed")));
      onChanged();
    } catch (e) {
      onMessage(failure(e));
    } finally {
      setBusy(false);
    }
  }, [onChanged, onMessage]);

  const unlink = useCallback(async () => {
    setBusy(true);
    try {
      await qd.unlink();
      subGen.current++;
      lastCreatedAt.current = null;
      setAbout(null);
      setSettings(null);
      setNotifications([]);
      onMessage(notice(t("qd link removed")));
      onChanged();
    } catch (e) {
      onMessage(failure(e));
    } finally {
      setBusy(false);
    }
  }, [onChanged, onMessage]);

  const schedule = useCallback(
    async (minutes: number) => {
      setSavingRefresh(true);
      try {
        setSettings(await qd.saveSettings({ refreshMinutes: clampRefreshMinutes(minutes) }));
      } catch (e) {
        onMessage(failure(e));
      } finally {
        setSavingRefresh(false);
      }
    },
    [onMessage],
  );

  const resolveConflict = useCallback(
    async (action: "keep" | "replace" | "retry") => {
      if (!onResolvePending) return;
      if (action === "replace") {
        const ok = await confirm({
          title: t("Replace existing qd subscription?"),
          description: formatReplaceConfirmDescription(status?.pendingConflict, hidden),
          confirmLabel: t("Replace subscription"),
          cancelLabel: t("Cancel"),
          tone: "danger",
        });
        if (!ok) return;
      }
      setResolving(true);
      try {
        await onResolvePending(action);
      } finally {
        setResolving(false);
      }
    },
    [confirm, hidden, onResolvePending, status?.pendingConflict],
  );

  const conflictBanner = status?.pendingConflict ? (
    <div className="px-3 pb-2 pt-1">
      <Callout tone="warning" title={formatPendingConflict(status.pendingConflict, hidden)}>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="xs"
            variant="soft"
            loading={resolving}
            onClick={() => void resolveConflict("keep")}
          >
            {t("Use current subscription")}
          </Button>
          {status.pendingConflict.replaceable && (
            <Button
              size="xs"
              variant="primary"
              loading={resolving}
              onClick={() => void resolveConflict("replace")}
            >
              {t("Replace subscription")}
            </Button>
          )}
        </div>
      </Callout>
    </div>
  ) : null;

  // 1. Unknown / loading: status not fetched yet and no error.
  if (status === null && error === null) {
    return (
      <ListRow
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title={displayLabel}
        subtitle="qd://"
        description={t("Checking qd status…")}
      />
    );
  }

  // 2. External qd conflict (e.g. standalone qd running on Windows).
  if (status?.conflict) {
    return (
      <ListRow
        leading={<Zap className="size-4 text-(--rk-warning)" />}
        title={displayLabel}
        subtitle="qd://"
        description={status.problem || t("Another qd client is already running.")}
        trailing={
          onRetry ? (
            <Button size="xs" variant="soft" loading={checking} onClick={onRetry}>
              {t("Try again")}
            </Button>
          ) : undefined
        }
      />
    );
  }

  // 3. Needs administrator rights (Windows without elevation — cannot read qd DB yet).
  if (status !== null && !status.elevated && state === null && !status.problem && !error) {
    return (
      <ListRow
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title={displayLabel}
        subtitle="qd://"
        description={
          status.pending
            ? t("qd takes the link once the client runs as administrator.")
            : t("qd needs administrator rights")
        }
      />
    );
  }

  // 4. API / IPC error while reading qd state — never misreport as empty DB or missing rights.
  if (error !== null || (status !== null && state === null)) {
    return (
      <ListRow
        leading={<Zap className="size-4 text-(--rk-danger)" />}
        title={displayLabel}
        subtitle="qd://"
        description={error || status?.problem || t("Failed to read qd status")}
        trailing={
          onRetry ? (
            <Button size="xs" variant="soft" loading={checking} onClick={onRetry}>
              {t("Try again")}
            </Button>
          ) : undefined
        }
      />
    );
  }

  // 5. Confirmed empty DB (state.imported === false).
  if (confirmedEmpty) {
    return (
      <div className="flex flex-col">
        {conflictBanner}
        <ListRow
          leading={<Zap className="size-4 text-(--rk-primary)" />}
          title="qd"
          subtitle="qd://"
          description={t(
            "Add a qd:// link from your provider. Remove the current one first to switch.",
          )}
          trailing={
            <Button size="xs" variant="soft" leadingIcon={<Plus />} onClick={() => onAdd("link")}>
              {t("Add source")}
            </Button>
          }
        />
      </div>
    );
  }

  // 6. Confirmed imported subscription (state.imported === true).
  const standing = deriveStanding(state, notifications, {
    subscriptionCreatedAt: about?.createdAt,
  });
  const rawName = about?.tag || label;
  const name = rawName ? (hide(rawName, hidden) ?? rawName) : "qd";
  const last = state?.subscription.lastRefresh ?? 0;
  const expiresAt = about?.expiresAt || state?.subscription.expiresAt || 0;
  const standingNote =
    standing?.kind === "checking"
      ? t("Verifying subscription…")
      : standing?.kind === "unreachable"
        ? standing.reason || t("Entry nodes unreachable")
        : standing?.kind === "tunnelFailed"
          ? t("Tunnel disconnected — subscription is active")
          : standing?.kind === "uncertain"
            ? standing.reason || t("Subscription status could not be confirmed")
            : standing?.kind === "rejected"
              ? standing.reason || t("Provider rejected subscription")
              : null;
  const showRecheckButton = standing?.kind === "unreachable" || standing?.kind === "uncertain";
  const description = [
    standingNote,
    last > 0 ? new Date(last).toLocaleString(locale()) : null,
    expiresAt > 0
      ? t("until {date}", { date: new Date(expiresAt).toLocaleDateString(locale()) })
      : null,
    about ? `↓ ${formatBytes(about.down)} · ↑ ${formatBytes(about.up)}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const minutes = selectedRefreshMinutes(settings, state);
  const options = refreshOptions(minutes);

  return (
    <div className="flex flex-col">
      {conflictBanner}
      <ListRow
        onSelect={() => setOpen((was) => !was)}
        selectLabel={name}
        trailingReveal="hover"
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title={name}
        subtitle="qd://"
        description={description || t("qd subscription")}
        meta={
          standing?.kind === "rejected" ? (
            <Badge size="sm" variant="soft" tone="danger">
              {t("Rejected")}
            </Badge>
          ) : standing?.kind === "checking" ? (
            <Badge size="sm" variant="soft" tone="warning">
              {t("Checking")}
            </Badge>
          ) : standing?.kind === "unreachable" ? (
            <Badge size="sm" variant="soft" tone="warning">
              {t("Unreachable")}
            </Badge>
          ) : standing?.kind === "tunnelFailed" ? (
            <Badge size="sm" variant="soft" tone="warning">
              {t("Tunnel error")}
            </Badge>
          ) : standing?.kind === "uncertain" ? (
            <Badge size="sm" variant="soft" tone="warning">
              {t("Check status")}
            </Badge>
          ) : about?.version ? (
            <Badge size="sm" variant="plain">
              {about.version}
            </Badge>
          ) : undefined
        }
        trailing={
          <>
            {showRecheckButton ? (
              <Button
                size="xs"
                variant="soft"
                loading={busy}
                disabled={!live || busy}
                data-rk-keep-visible="true"
                onClick={refresh}
              >
                {t("Check again")}
              </Button>
            ) : (
              <IconButton
                size="sm"
                variant="ghost"
                loading={busy}
                disabled={!live || busy}
                data-rk-keep-visible={busy ? "true" : undefined}
                onClick={refresh}
                aria-label={t("Refresh")}
                title={t("Refresh")}
              >
                <RefreshCw />
              </IconButton>
            )}
            <IconButton
              size="sm"
              variant="ghost"
              disabled={!live || busy}
              className="text-(--rk-danger)"
              aria-label={t("Remove qd subscription «{name}»?", { name })}
              title={t("Delete")}
              onClick={async () => {
                const ok = await confirm({
                  title: t("Remove qd subscription «{name}»?", { name }),
                  description: t(
                    "This disconnects qd and deletes the subscription, its nodes, all qd settings, routing rules, service bundles and relays.",
                  ),
                  confirmLabel: t("Delete"),
                  cancelLabel: t("Cancel"),
                  tone: "danger",
                });
                if (ok) void unlink();
              }}
            >
              <Trash2 />
            </IconButton>
            <IconButton
              size="sm"
              variant="ghost"
              data-rk-keep-visible="true"
              aria-expanded={open}
              onClick={() => setOpen((was) => !was)}
              aria-label={open ? t("Fold") : t("Details")}
            >
              {open ? <ChevronUp /> : <ChevronDown />}
            </IconButton>
          </>
        }
      />
      {open && (
        <MotionLayer
          animate
          className="flex flex-wrap items-center justify-between gap-3 pb-3 pe-3 ps-9 pt-1"
        >
          <div className="flex flex-wrap items-center gap-2">
            {state && (
              <Badge size="sm" variant="soft">
                {state.allowExit ? t("Ingress + Egress") : t("Ingress only")}
              </Badge>
            )}
            {state && (
              <Text size="xs" tone="muted">
                {state.nodes.reachable}/{state.nodes.total} {t("Entry nodes").toLowerCase()}
              </Text>
            )}
          </div>
          {live && (
            <div className="flex items-center gap-2">
              <Text size="xs" tone="muted">
                {t("Auto-refresh")}
              </Text>
              <SoftSelect
                ariaLabel={t("Auto-refresh")}
                disabled={!canEditRefresh(settings, savingRefresh)}
                value={String(minutes)}
                options={options.map((value) => ({
                  value: String(value),
                  label: formatRefreshInterval(value, {
                    min: (n) => t("{n} min", { n }),
                    hours: (n) => t("{n} h", { n }),
                  }),
                }))}
                onValueChange={(next) => void schedule(Number(next))}
              />
            </div>
          )}
        </MotionLayer>
      )}
    </div>
  );
}
