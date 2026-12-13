// D-201. Перед удалением источника перечисляем последствия и даём отменить действие.
import { ChevronDown, ChevronUp, Plus, RefreshCw, Trash2, Zap } from "lucide-react";
import { useCallback, useState } from "react";
import { Badge, Button, IconButton, ListRow, MotionLayer, Text, useConfirm } from "rootik";
import { formatBytes } from "../api";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { locale, t } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import SoftSelect from "../shell/SoftSelect";
import { hide } from "../shell/secret";
import type { AddKind } from "../sources/AddMenu";
import * as qd from "./api";
import {
  canEditRefresh,
  clampRefreshMinutes,
  formatRefreshInterval,
  refreshOptions,
  selectedRefreshMinutes,
} from "./settings";

type Props = {
  state: qd.State | null;
  label: string | null;
  elevated: boolean;
  hidden: boolean;
  onChanged: () => void;
  onAdd: (kind: AddKind) => void;
  onMessage: (message: Message) => void;
};

/// Подписка QuickDive (qd) в общем списке «Источники»: срок, трафик, обновление и удаление
/// живут здесь рядом с остальными подписками, не загромождая домашний экран «Узлы».
export default function QdSourceRow({
  state,
  label,
  elevated,
  hidden,
  onChanged,
  onAdd,
  onMessage,
}: Props) {
  const { confirm } = useConfirm();
  const [about, setAbout] = useCached<qd.About | null>("qd.about", null);
  const [settings, setSettings] = useCached<qd.Settings | null>("qd.settings", null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [savingRefresh, setSavingRefresh] = useState(false);
  const imported = state?.imported ?? Boolean(label);
  const live = Boolean(state);

  usePoll(() => {
    qd.about().then(unchanged(setAbout), () => {});
  }, Boolean(state?.imported));
  usePoll(() => {
    qd.settings().then(unchanged(setSettings), () => {});
  }, live);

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
      setAbout(null);
      setSettings(null);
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

  if (!imported) {
    return (
      <ListRow
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title="QuickDive (qd)"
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
    );
  }

  const rawName = about?.tag || label;
  const name = rawName ? (hide(rawName, hidden) ?? rawName) : "QuickDive";
  const last = state?.subscription.lastRefresh ?? 0;
  const expiresAt = about?.expiresAt || state?.subscription.expiresAt || 0;
  const description = [
    last > 0 ? new Date(last).toLocaleString(locale()) : null,
    expiresAt > 0
      ? t("until {date}", { date: new Date(expiresAt).toLocaleDateString(locale()) })
      : null,
    about ? `↓ ${formatBytes(about.down)} · ↑ ${formatBytes(about.up)}` : null,
    !live && !elevated ? t("qd needs administrator rights") : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const minutes = selectedRefreshMinutes(settings, state);
  const options = refreshOptions(minutes);

  return (
    <div className="flex flex-col">
      <ListRow
        onSelect={() => setOpen((was) => !was)}
        selectLabel={name}
        trailingReveal="hover"
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title={name}
        subtitle="QuickDive · qd://"
        description={description || t("QuickDive subscription")}
        meta={
          about?.version ? (
            <Badge size="sm" variant="plain">
              {about.version}
            </Badge>
          ) : undefined
        }
        trailing={
          <>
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
