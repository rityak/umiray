import { ShieldCheck } from "lucide-react";
import { Button } from "rootik";
import { t } from "../i18n";
import NoticeBar from "./NoticeBar";

type Props = {
  os?: "windows" | "linux" | "macos";
  onAccept: () => void;
  onDismiss: () => void;
};

/**
 * An offer to pin administrator rights (D-087, D-173). Shows once: the client can elevate,
 * permanent elevation is not configured yet, and it has not been declined.
 */
export default function AdminOffer({ os, onAccept, onDismiss }: Props) {
  if (os === "linux") {
    return (
      <NoticeBar
        tone="offer"
        icon={<ShieldCheck className="size-4" aria-hidden="true" />}
        title={t("Skip password prompts?")}
        description={t(
          "Allow TUN, QD and Kill Switch for this local user without asking for a password on every launch or reboot. Requires one administrator approval; you can turn it off in Settings.",
        )}
        actions={
          <>
            <Button size="sm" variant="ghost" onClick={onDismiss}>
              {t("Not now")}
            </Button>
            <Button size="sm" variant="primary" onClick={onAccept}>
              {t("Enable")}
            </Button>
          </>
        }
        onDismiss={onDismiss}
      />
    );
  }
  return (
    <NoticeBar
      tone="offer"
      icon={<ShieldCheck className="size-4" aria-hidden="true" />}
      title={t("Always run umiray as administrator?")}
      description={t(
        "You have admin rights now, so the scheduler task can be created right away. Then TUN starts at once, with no UAC prompt at launch or sign-in. Remove it in Settings → Umiray Settings.",
      )}
      actions={
        <>
          <Button size="sm" variant="ghost" onClick={onDismiss}>
            {t("Not now")}
          </Button>
          <Button size="sm" variant="primary" onClick={onAccept}>
            {t("Create task")}
          </Button>
        </>
      }
      onDismiss={onDismiss}
    />
  );
}
