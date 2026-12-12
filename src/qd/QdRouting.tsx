import {
  AppWindow,
  ArrowRight,
  ArrowUpRight,
  CornerDownRight,
  Download,
  Ellipsis,
  Globe,
  type LucideIcon,
  Plane,
  Plus,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useCallback, useRef, useState } from "react";
import {
  Badge,
  Button,
  Divider,
  EmptyState,
  IconButton,
  KeyValue,
  Menu,
  MenuItem,
  SectionHeader,
  SegmentedControl,
  Select,
  Surface,
  Text,
  type BadgeTone as Tone,
  Tooltip,
} from "rootik";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t, tk } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import ProcessPicker from "../shell/ProcessPicker";
import Scroll from "../shell/Scroll";
import SectionBar from "../shell/SectionBar";
import * as qd from "./api";

type Props = {
  live: boolean;
  onMessage: (message: Message) => void;
};

const LOOK: Record<qd.Role, { label: string; word: string; tone: Tone; Icon: LucideIcon }> = {
  direct: { label: "direct", word: tk("bypass the tunnel"), tone: "neutral", Icon: ArrowUpRight },
  tunnel: { label: "tunnel", word: tk("through the tunnel"), tone: "accent", Icon: Globe },
  egress: { label: "+egress", word: tk("through the exit node"), tone: "accent", Icon: Plane },
  noEgress: {
    label: "-egress",
    word: tk("through the tunnel, never the exit node"),
    tone: "accent",
    Icon: ShieldCheck,
  },
};

const plain = (role: qd.Role) => role === "direct" || role === "tunnel";

/// qd's rules: app → role, MATCH holds the default (QD.md). Looks like the mihomo rules on purpose.
// ponytail: the frame (summary, filter chips, numbered cards, MATCH) is a copy of RulesForm's —
// the rule models differ. Lift it into a shared list when a third engine brings rules of its own.
export default function QdRouting({ live, onMessage }: Props) {
  const [routing, setRouting] = useCached<qd.Routing | null>("qd.routing", null);
  const [picking, setPicking] = useState(false);
  const [filter, setFilter] = useState<string>("all");
  const [armed, setArmed] = useState<number | null>(null);
  const generation = useRef(0);

  const load = useCallback(() => {
    const asked = generation.current;
    qd.routing().then(
      (got) => {
        if (asked === generation.current) unchanged(setRouting)(got);
      },
      () => {},
    );
  }, []);
  usePoll(load, live);

  const save = useCallback(
    async (defaultRole: qd.Role, rules: qd.Rule[]) => {
      const mine = ++generation.current;
      setRouting((was) => was && { ...was, defaultRole, rules });
      try {
        const saved = await qd.saveRouting(defaultRole, rules);
        if (mine === generation.current) setRouting(saved);
      } catch (e) {
        onMessage(failure(e));
        generation.current++;
        load();
      }
    },
    [onMessage, load],
  );

  const doExport = async () => {
    try {
      const path = await qd.exportRules();
      if (path) onMessage(notice(t("Rules saved: {path}", { path })));
    } catch (e) {
      onMessage(failure(e));
    }
  };

  const doImport = async () => {
    try {
      const loaded = await qd.importRules();
      if (!loaded) return;
      onMessage(notice(t("Loaded {count} rules", { count: loaded.rules })));
      generation.current++;
      load();
    } catch (e) {
      onMessage(failure(e));
    }
  };

  const bar = (
    <SectionBar
      end={
        <>
          <Button disabled={!routing} onClick={doExport} leadingIcon={<Download />}>
            {t("Save to file")}
          </Button>
          <Button disabled={!routing} onClick={doImport} leadingIcon={<Upload />}>
            {t("Load from file")}
          </Button>
        </>
      }
      hint={t(
        "Rules pick apps by process. An app without a rule goes to MATCH, together with traffic Windows sends on its own behalf.",
      )}
    />
  );

  if (!routing) {
    return (
      <>
        {bar}
        <Scroll>
          <Surface material="surface" border radius="none" padding="sm" className={"um-panel"}>
            <EmptyState
              title={t("qd is not running")}
              description={t("Routing loads once qd is up.")}
            />
          </Surface>
        </Scroll>
      </>
    );
  }

  const { defaultRole, allowExit, rules } = routing;
  const roles = (current: qd.Role) =>
    qd.ROLES.filter((role) => allowExit || plain(role) || role === current).map((role) => ({
      value: role,
      label: `${LOOK[role].label} ${rules.filter((rule) => rule.role === role).length}`,
      hint: t(LOOK[role].word),
      icon: (() => {
        const { Icon } = LOOK[role];
        return <Icon />;
      })(),
    }));
  const taken = new Set(rules.map((rule) => (rule.path || rule.process).toLowerCase()));
  const seen = qd.ROLES.filter((role) => rules.some((rule) => rule.role === role));
  const shown = rules
    .map((rule, index) => ({ rule, index }))
    .filter((row) => filter === "all" || row.rule.role === filter);
  const fallback = LOOK[plain(defaultRole) ? defaultRole : "tunnel"];

  const add = ({ process, path }: { process: string; path?: string }) => {
    if (taken.has((path || process).toLowerCase())) return;
    const role: qd.Role = defaultRole === "direct" ? "tunnel" : "direct";
    setFilter("all");
    save(defaultRole, [...rules, { id: 0, process, path, role }]);
  };

  return (
    <>
      {bar}
      <Scroll>
        <div className="flex flex-col gap-3">
          <Surface padding="sm" material="surface" border radius="none" className={"um-panel"}>
            <div className="grid grid-cols-4 gap-3 max-[640px]:grid-cols-2">
              <KeyValue label={t("Rules")} value={rules.length} orientation="vertical" />
              <KeyValue
                label={t("Through the tunnel")}
                value={rules.filter((rule) => rule.role !== "direct").length}
                orientation="vertical"
              />
              <KeyValue
                label={t("Bypass the tunnel")}
                value={rules.filter((rule) => rule.role === "direct").length}
                orientation="vertical"
              />
              {allowExit && (
                <KeyValue
                  label={t("Through the exit node")}
                  value={rules.filter((rule) => rule.role === "egress").length}
                  orientation="vertical"
                />
              )}
            </div>
          </Surface>
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              size="sm"
              aria-label={t("Filter rules by target")}
              value={filter}
              onValueChange={(next) => setFilter(next)}
              options={[
                { value: "all", label: `${t("All")} ${rules.length}` },
                ...seen.map((role) => ({
                  value: role,
                  label: `${LOOK[role].label} ${rules.filter((rule) => rule.role === role).length}`,
                  icon: (() => {
                    const { Icon } = LOOK[role];
                    return <Icon />;
                  })(),
                  count: rules.filter((rule) => rule.role === role).length,
                })),
              ]}
            />
            <span className="flex-1" />
            {rules.length === 0 && (
              <Text tone="muted" size="xs" className="block">
                {t("no rules — all traffic goes to MATCH below")}
              </Text>
            )}
          </div>
          {shown.map(({ rule, index }) => {
            const look = LOOK[rule.role];
            const no = index + 1;
            return (
              <Surface
                key={rule.id}
                padding="sm"
                material="surface"
                border
                radius="none"
                className={"um-panel um-rule"}
              >
                <div className="um-rule-header grid grid-cols-[24px_minmax(0,1fr)_16px_210px_32px] items-center gap-2">
                  <Tooltip content={t(look.word)}>
                    <span className="um-no" data-tone={look.tone}>
                      {no}
                    </span>
                  </Tooltip>
                  <div className="flex min-w-0 items-center gap-2">
                    {rule.icon ? (
                      <img src={rule.icon} alt="" width={20} height={20} />
                    ) : (
                      <AppWindow size={20} aria-hidden="true" />
                    )}
                    <div className="min-w-0">
                      <Text size="sm" truncate className="block">
                        {rule.process}
                      </Text>
                      {rule.path && (
                        <Text tone="muted" size="xs" truncate className="block">
                          {rule.path}
                        </Text>
                      )}
                    </div>
                  </div>
                  <ArrowRight aria-hidden="true" className="um-rule-arrow" size={14} />
                  <Select
                    aria-label={t("Where to send, rule {no}", { no })}
                    value={rule.role}
                    onChange={(event) =>
                      ((role) =>
                        save(
                          defaultRole,
                          rules.map((item) =>
                            item.id === rule.id
                              ? { ...item, role: qd.Routing.shape.defaultRole.parse(role) }
                              : item,
                          ),
                        ))(event.currentTarget.value)
                    }
                  >
                    {roles(rule.role).map((option) => (
                      <option
                        key={option.value}
                        value={option.value}
                        title={"hint" in option ? String(option.hint ?? "") : undefined}
                      >
                        {option.label}
                      </option>
                    ))}
                  </Select>
                  <Menu
                    onOpenChange={(next) => !next && setArmed(null)}
                    trigger={(props) => (
                      <IconButton
                        {...props}
                        size="sm"
                        variant="ghost"
                        aria-label={t("Rule {no} actions", { no })}
                      >
                        {<Ellipsis />}
                      </IconButton>
                    )}
                  >
                    <MenuItem
                      icon={<Trash2 />}
                      onSelect={() =>
                        armed === rule.id
                          ? save(
                              defaultRole,
                              rules.filter((item) => item.id !== rule.id),
                            )
                          : setArmed(rule.id)
                      }
                      tone="danger"
                      closeOnSelect={!(armed !== rule.id)}
                    >
                      {armed === rule.id ? t("Delete this rule?") : t("Delete rule {no}", { no })}
                    </MenuItem>
                  </Menu>
                </div>
                {!allowExit && !plain(rule.role) && (
                  <Badge size="sm" tone="warning" className="self-start">
                    {t("no exit — follows the default")}
                  </Badge>
                )}
              </Surface>
            );
          })}
          <Button className="self-start" onClick={() => setPicking(true)} leadingIcon={<Plus />}>
            {t("Rule")}
          </Button>
          {picking && (
            <ProcessPicker
              taken={taken}
              onPick={add}
              onClose={() => setPicking(false)}
              load={qd.processes}
              cacheKey="qd.processes"
              title={t("New rule")}
              searchLabel={t("Search by name or path")}
            />
          )}
          <div className="flex items-center gap-3">
            <Text size="xs" tone="muted">
              {t("below your rules — MATCH")}
            </Text>
            <Divider className="min-w-0 flex-1" />
          </div>
          <Surface padding="sm" material="surface" border radius="none" className={"um-panel"}>
            <SectionHeader
              start={
                <div className="flex min-w-0 items-center gap-2">
                  <span className="flex shrink-0 items-center gap-2">
                    {<CornerDownRight className="um-tone" data-tone={fallback.tone} />}
                  </span>
                  <div className="min-w-0">
                    <span className="font-semibold">{"MATCH"}</span>
                    <Text as="div" tone="muted" size="xs">
                      {t("apps without a rule and traffic Windows sends on its own behalf")}
                    </Text>
                  </div>
                </div>
              }
              end={
                <div className="w-[230px]">
                  <Select
                    aria-label={t("Where to send everything else")}
                    value={plain(defaultRole) ? defaultRole : "tunnel"}
                    onChange={(event) =>
                      ((role) => save(qd.Routing.shape.defaultRole.parse(role), rules))(
                        event.currentTarget.value,
                      )
                    }
                  >
                    {(["direct", "tunnel"] as const)
                      .map((role) => ({
                        value: role,
                        label: `${LOOK[role].label} ${rules.filter((rule) => rule.role === role).length}`,
                        hint: t(LOOK[role].word),
                        icon: (() => {
                          const { Icon } = LOOK[role];
                          return <Icon />;
                        })(),
                      }))
                      .map((option) => (
                        <option
                          key={option.value}
                          value={option.value}
                          title={"hint" in option ? String(option.hint ?? "") : undefined}
                        >
                          {option.label}
                        </option>
                      ))}
                  </Select>
                </div>
              }
            />
            <div className="um-panel-body" />
          </Surface>
        </div>
      </Scroll>
    </>
  );
}
