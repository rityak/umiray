import { FileCog, Ruler, Server } from "lucide-react";
import type { ReactNode } from "react";
import { List, ListRow, Switch, Text } from "rootik";
import type * as api from "../api";
import { available, type Feature } from "../features";
import { t, tk } from "../i18n";

type Tune = {
  id: api.Tuning;
  /// Термин как есть (COPY): его ищут этим словом.
  title: string;
  what: string;
  /// Подпись кнопки, пока идёт замер.
  doing: string;
  icon: ReactNode;
  /// Подбор, которого эта ОС не умеет, мастер не показывает и не запускает (D-174).
  feature?: Feature;
  /// Итог зависит от блокировки рекламы: её смена перемеряет только такие подборы.
  filtered?: true;
};

/// Что делает «Рекомендованная» (D-105, D-162, D-169): запись плюс замеры в «Настройки
/// mihomo». Новый подбор — запись здесь: его и прогонит мастер, и увидит человек до «Готово».
export const TUNING: Tune[] = [
  // Первым: замеры ниже кладут резолверы и MTU уже поверх него (D-169).
  {
    id: "recommended",
    title: "mihomo",
    what: tk("Writes the recommended core config, one for Proxy, System and TUN."),
    doing: tk("Writing the core config…"),
    icon: <FileCog />,
  },
  {
    id: "dns-race",
    title: "DNS",
    what: tk("Compares public DNS servers and keeps the four fastest."),
    doing: tk("Measuring resolvers…"),
    icon: <Server />,
    filtered: true,
  },
  {
    id: "pmtu",
    title: "MTU",
    what: tk("Fits the packet size to your network so traffic in TUN isn't split."),
    doing: tk("Measuring MTU…"),
    icon: <Ruler />,
    feature: "mtuProbe",
  },
];

/// Подборы, которые есть на этой ОС.
export const tunings = () => TUNING.filter(available);

type Props = {
  /// Блокировать рекламу: DNS только из блокирующих и готовый набор правил (D-169).
  ads: boolean;
  onAds: (on: boolean) => void;
};

/// Список под карточкой «Рекомендованная»: что будет записано и замерено.
export default function Tuning({ ads, onAds }: Props) {
  return (
    <div className="flex flex-col gap-3">
      <Text size="sm" tone="muted">
        {t("What Recommended does")}
      </Text>
      <List variant="inset">
        {tunings().map((tune) => (
          <ListRow
            key={tune.id}
            title={tune.title}
            description={t(tune.what)}
            leading={tune.icon}
          />
        ))}
      </List>
      <Switch
        label={t("Block ads")}
        description={t(
          "Ads and trackers won't load in browsers or apps. DNS and routing rules take care of it.",
        )}
        checked={ads}
        onCheckedChange={(checked) => onAds(checked)}
      />
      <Text size="xs" tone="muted">
        {t("Everything is saved to Mihomo Settings, where you can change it.")}
      </Text>
    </div>
  );
}
