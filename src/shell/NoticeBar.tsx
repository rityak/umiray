import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  X,
} from "lucide-react";
import { type ReactNode, useState } from "react";
import { Button, IconButton } from "rootik";
import { t } from "../i18n";

export type NoticeTone = "info" | "offer" | "success" | "warning" | "danger";

type Props = {
  tone: NoticeTone;
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  details?: string[];
  actions?: ReactNode;
  onDismiss?: () => void;
  role?: "alert" | "status";
};

const DEFAULT_ICONS: Record<NoticeTone, ReactNode> = {
  info: <Info className="size-4" aria-hidden="true" />,
  offer: <Info className="size-4" aria-hidden="true" />,
  success: <CheckCircle2 className="size-4" aria-hidden="true" />,
  warning: <AlertTriangle className="size-4" aria-hidden="true" />,
  danger: <AlertCircle className="size-4" aria-hidden="true" />,
};

/**
 * Единая компактная плашка уведомления/действия в верхней части окна:
 * ровные отступы, иконка-бейдж, обычный регистр, кнопки в строку справа и крестик закрытия.
 */
export default function NoticeBar({
  tone,
  icon,
  title,
  description,
  details,
  actions,
  onDismiss,
  role = "status",
}: Props) {
  const [expanded, setExpanded] = useState(false);
  const hasDetails = Boolean(details && details.length > 0);

  return (
    <div className="um-notice" data-notice-tone={tone} role={role}>
      <div className="um-notice-row">
        <span className="um-notice-icon">{icon ?? DEFAULT_ICONS[tone]}</span>
        <div className="um-notice-body">
          <div className="um-notice-title">{title}</div>
          {description && <div className="um-notice-desc">{description}</div>}
        </div>
        {(hasDetails || actions || onDismiss) && (
          <div className="um-notice-actions">
            {hasDetails && (
              <Button
                size="xs"
                variant="ghost"
                onClick={() => setExpanded((was) => !was)}
                trailingIcon={expanded ? <ChevronUp /> : <ChevronDown />}
              >
                {expanded ? t("Hide") : t("Details")}
              </Button>
            )}
            {actions}
            {onDismiss && (
              <IconButton
                size="sm"
                variant="ghost"
                aria-label={t("Close")}
                title={t("Close")}
                onClick={onDismiss}
              >
                <X />
              </IconButton>
            )}
          </div>
        )}
      </div>
      {hasDetails && expanded && (
        <ul className="um-notice-details selectable">
          {details?.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
