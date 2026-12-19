import { Zap } from "lucide-react";
import { Button } from "rootik";
import type * as api from "../api";
import { t } from "../i18n";
import NoticeBar from "./NoticeBar";

type Props = {
  external: api.ExternalQd;
  busy?: boolean;
  onCloseQd: () => void;
  onDismiss: () => void;
};

/**
 * Proactive notice when a standalone native qd client or qd-client.service is detected
 * on Linux or Windows, offering to close it before it conflicts with umiray.
 */
export default function ExternalQdOffer({ external, busy = false, onCloseQd, onDismiss }: Props) {
  return (
    <NoticeBar
      tone="warning"
      icon={<Zap className="size-4" aria-hidden="true" />}
      title={
        external.service
          ? t("System qd-client.service is running")
          : t("Another qd client is running")
      }
      description={
        external.service
          ? t(
              "umiray keeps native qd-client.service paused while running and restores it on full exit.",
            )
          : t("Close it to avoid conflicts with umiray's VPN tunnel and qd mode.")
      }
      actions={
        <>
          <Button size="sm" variant="ghost" disabled={busy} onClick={onDismiss}>
            {t("Not now")}
          </Button>
          {!external.service && (
            <Button size="sm" variant="primary" loading={busy} onClick={onCloseQd}>
              {t("Close qd")}
            </Button>
          )}
        </>
      }
      onDismiss={onDismiss}
    />
  );
}
