import { Download } from "lucide-react";
import { useState } from "react";
import { Badge, Button } from "rootik";
import Page, { type Group } from "../config/Page";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t } from "../i18n";
import { failure, type Message } from "../shell/Banner";
import SectionBar from "../shell/SectionBar";
import * as qd from "./api";
import { formatFixedRate } from "./settings";

type Props = {
  live: boolean;
  active?: boolean;
  start: React.ReactNode;
  onInstall: () => Promise<boolean>;
  onMessage: (message: Message | null) => void;
};

export default function QdSettings({ live, active = false, start, onInstall, onMessage }: Props) {
  const [settings, setSettings] = useCached<qd.Settings | null>("qd.settings", null);
  const [updating, setUpdating] = useState(false);

  usePoll(() => {
    qd.settings().then(unchanged(setSettings), () => {});
  }, live);

  const current = live ? settings : null;

  const groups: Group[] = [
    {
      id: "qd-transport",
      label: t("qd transport"),
      parts: [
        {
          id: "qd-rate",
          label: t("Fixed send rate"),
          settings: [
            {
              id: "qd-rate-value",
              label: t("Fixed send rate"),
              hint: t("Managed by the subscription in this qd version (read-only)."),
              inline: true,
              control: (
                <Badge size="sm" variant="soft" tone="neutral">
                  {formatFixedRate(current, {
                    auto: t("Automatic"),
                    unit: t("Mbit/s"),
                    empty: "—",
                  })}
                </Badge>
              ),
            },
          ],
        },
      ],
    },
    {
      id: "qd-binary",
      label: t("qd binary"),
      parts: [
        {
          id: "qd-update",
          label: t("Update qd"),
          settings: [
            {
              id: "qd-update-now",
              label: t("Update qd"),
              hint: active
                ? t("Disconnect qd first — a running core cannot be replaced.")
                : t(
                    "Downloads the verified qd release and checks its published checksum. Available while qd is disconnected.",
                  ),
              control: (
                <Button
                  loading={updating}
                  disabled={active || updating}
                  onClick={async () => {
                    if (active || updating) return;
                    setUpdating(true);
                    try {
                      await onInstall();
                    } catch (e) {
                      onMessage(failure(e));
                    } finally {
                      setUpdating(false);
                    }
                  }}
                  leadingIcon={<Download />}
                >
                  {t("Update")}
                </Button>
              ),
            },
          ],
        },
      ],
    },
  ];

  return <Page groups={groups} bar={<SectionBar start={start} hint={t("qd client settings")} />} />;
}
