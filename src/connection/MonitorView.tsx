import { Badge, Tab, TabList, Tabs } from "rootik";
import type * as api from "../api";
import { useCached } from "../hooks/useCached";
import { useLive } from "../hooks/useTraffic";
import { t } from "../i18n";
import Logs from "../logs/Logs";
import type * as qd from "../qd/api";
import QdTrafficView from "../qd/QdTrafficView";
import TrafficView from "./TrafficView";

type MonitorTab = "traffic" | "logs";

type Props = {
  engine: api.Engine;
  qdStatus: qd.Status | null;
  running: boolean;
  hidden: boolean;
  onRule: (name: string, target: string) => void;
};

/** «Монитор» screen (Variant A): Traffic (chart + active nodes + processes) and native LogView. */
export default function MonitorView({ engine, qdStatus, running, hidden, onRule }: Props) {
  const [tab, setTab] = useCached<MonitorTab>("monitor.tab.v2", "traffic");
  const live = useLive();

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="px-5 pb-1 pt-3">
        <Tabs value={tab} onValueChange={(next) => setTab(next as MonitorTab)} variant="line">
          <TabList
            bordered={false}
            end={
              engine === "qd" ? (
                <Badge size="sm" variant="plain" tone="accent">
                  QD
                </Badge>
              ) : undefined
            }
          >
            <Tab value="traffic">{t("Traffic")}</Tab>
            <Tab value="logs">{t("Logs")}</Tab>
          </TabList>
        </Tabs>
      </div>
      {tab === "traffic" ? (
        <div className="um-scroll min-h-0 flex-1 overflow-y-auto">
          {engine === "qd" ? (
            <QdTrafficView status={qdStatus} running={running} hidden={hidden} />
          ) : (
            <TrafficView live={live} running={running} hidden={hidden} onRule={onRule} />
          )}
        </div>
      ) : (
        <Logs key={engine} engine={engine} hidden={hidden} />
      )}
    </div>
  );
}
