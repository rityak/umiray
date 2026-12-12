import { useEffect, useState } from "react";
import {
  Button,
  Code,
  Input,
  NumberInput,
  RadioGroup,
  Select,
  Spinner,
  Switch,
  Textarea,
} from "rootik";
import * as api from "../api";
import { has } from "../features";
import { useCached } from "../hooks/useCached";
import { t, tk } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import DnsFilterPicker from "../shell/DnsFilterPicker";
import SaveActions from "../shell/SaveActions";
import SectionBar from "../shell/SectionBar";
import Page, { type Group } from "./Page";

type Props = {
  onMessage: (message: Message | null) => void;
  /// Refresh the shared document after saving through the form (D-052).
  onSaved: () => void;
  /// View and document controls on the left of SectionBar.
  start: React.ReactNode;
  hint: string;
  onUnsavedChange: (dirty: boolean) => void;
};

const STACKS: { id: api.Stack; label: string; hint: string }[] = [
  {
    id: "mixed",
    label: "mixed",
    hint: tk("both stacks — works on most machines; choose this if unsure"),
  },
  {
    id: "system",
    label: "system",
    hint: tk("the system network stack: fastest, but not supported on every machine"),
  },
  {
    id: "gvisor",
    label: "gvisor",
    hint: tk("core stack: works almost everywhere, a bit slower"),
  },
];

const ENHANCED: { id: api.Enhanced; label: string; hint: string }[] = [
  {
    id: "fake-ip",
    label: "fake-ip",
    hint: tk("route by domain name — faster and more precise"),
  },
  {
    id: "redir-host",
    label: "redir-host",
    hint: tk("real addresses — more compatible, but domain rules are less reliable"),
  },
];

const LEVELS: api.LogLevel[] = ["silent", "error", "warning", "info", "debug"];

/// One record per line.
const lines = (list: string[]) => list.join("\n");
const parse = (text: string) => text.split("\n");

/// Convert option metadata into choice cards.
const cards = <T extends string>(items: { id: T; label: string; hint: string }[]) =>
  items.map(({ id, label, hint }) => ({ value: id, label, description: t(hint) }));

/**
 * Edit the supported subset of Mihomo Settings (D-086, D-117).
 * tun.enable belongs to capture controls; mode and profile remain code-only.
 * Save explicitly so partially typed ports and MTUs never reach the core.
 */
export default function CoreForm({ onMessage, onSaved, start, hint, onUnsavedChange }: Props) {
  /// Keep the disk snapshot for revert and dirty detection.
  const [disk, setDisk] = useCached<api.Advanced | null>("core.disk", null);
  const [draft, setDraft] = useCached<api.Advanced | null>("core.draft", null);
  const [busy, setBusy] = useState(false);
  const [dnsFilter, setDnsFilter] = useState<api.DnsFilter>("clean");
  const [picking, setPicking] = useState(false);

  // An unsaved edit outlives leaving the section, as a document draft does (`fromDisk`):
  // the fresh file replaces only an untouched draft. `disk` is the snapshot the cached
  // draft was made against — read once, on opening.
  // biome-ignore lint/correctness/useExhaustiveDependencies: snapshot at opening
  useEffect(() => {
    api.advancedGet().then(
      (options) => {
        setDraft((was) =>
          was !== null && JSON.stringify(was) !== JSON.stringify(disk) ? was : options,
        );
        setDisk(options);
      },
      (e) => onMessage(failure(e)),
    );
  }, [onMessage]);

  const dirty = JSON.stringify(draft) !== JSON.stringify(disk);
  useEffect(() => {
    onUnsavedChange(dirty);
    return () => onUnsavedChange(false);
  }, [dirty, onUnsavedChange]);

  if (draft === null || disk === null) {
    return <Spinner label={t("Loading")} />;
  }

  const edit = (patch: Partial<api.Advanced>) => setDraft({ ...draft, ...patch });

  const save = async () => {
    setBusy(true);
    onMessage(null);
    try {
      // Show normalized values read back from disk.
      const written = await api.advancedSet(draft);
      setDisk(written);
      setDraft(written);
      onSaved();
      onMessage(notice(t("Saved. Applies on the next connection.")));
    } catch (e) {
      onMessage(failure(e));
    } finally {
      setBusy(false);
    }
  };

  /// Подбор пишет `nameserver` сам (D-105) — в черновик переносим только его, чтобы
  /// не потерять несохранённое в других полях.
  const pick = async () => {
    setPicking(true);
    onMessage(null);
    try {
      const report = await api.diagApply("dns-race", dnsFilter);
      const written = await api.advancedGet();
      setDisk(written);
      setDraft({ ...draft, nameserver: written.nameserver });
      onSaved();
      onMessage(report.verdict === "ok" ? notice(report.headline) : failure(report.headline));
    } catch (e) {
      onMessage(failure(e));
    } finally {
      setPicking(false);
    }
  };

  const groups: Group[] = [
    {
      id: "catch",
      label: t("Capture"),
      parts: [
        {
          id: "catch-proxy",
          label: t("Local proxy"),
          hint: t("one port for HTTP and SOCKS5 — enter it in your browser in Proxy mode."),
          settings: [
            {
              id: "mixed-port",
              label: t("Port"),
              hint: t("takes effect after reconnecting"),
              control: (
                <NumberInput
                  wrapperClassName="w-32"
                  value={draft.mixedPort}
                  disabled={busy}
                  min={1}
                  max={65535}
                  aria-label={t("Local proxy port")}
                  onValueChange={(value) => edit({ mixedPort: value ?? 0 })}
                  incrementLabel={t("Increase")}
                  decrementLabel={t("Decrease")}
                />
              ),
            },
          ],
        },
        {
          id: "catch-tun",
          label: t("Virtual adapter"),
          hint: t("carries all device traffic. Enable TUN in Connection; configure it here."),
          settings: [
            {
              id: "stack",
              label: t("TUN stack"),
              control: (
                <RadioGroup
                  aria-label={t("TUN stack")}
                  value={draft.stack}
                  options={cards(STACKS).map(({ value, label, description, ...rest }) => ({
                    value,
                    label,
                    description: (
                      <>
                        {description}
                        {"note" in rest ? rest.note : null}
                      </>
                    ),
                  }))}
                  disabled={busy}
                  onValueChange={(stack) => edit({ stack })}
                  name={t("TUN stack")}
                />
              ),
            },
            {
              id: "device",
              label: t("Adapter name"),
              hint: t("shown in Network Connections. Leave empty for the default name Meta"),
              control: (
                <Input
                  wrapperClassName="w-48"
                  value={draft.device}
                  disabled={busy}
                  placeholder="Meta"
                  aria-label={t("Adapter name")}
                  onChange={(event) => edit({ device: event.target.value })}
                />
              ),
            },
            {
              id: "mtu",
              label: "MTU",
              // Подбора MTU на этой ОС нет (D-174) — и отсылать к нему нечего.
              hint: has("mtuProbe")
                ? t("0 lets the core decide; otherwise 576–9000. Use the path MTU tool to measure")
                : t("0 lets the core decide; otherwise 576–9000"),
              control: (
                // Empty means zero: let the core decide.
                <NumberInput
                  wrapperClassName="w-32"
                  value={draft.mtu === 0 ? null : draft.mtu}
                  disabled={busy}
                  placeholder="0"
                  min={0}
                  max={9000}
                  aria-label="MTU"
                  onValueChange={(value) => edit({ mtu: value ?? 0 })}
                  incrementLabel={t("Increase")}
                  decrementLabel={t("Decrease")}
                />
              ),
            },
            {
              id: "strict-route",
              label: "strict-route",
              inline: true,
              hint: t(
                "the core blocks routes that skip the adapter — like kill-switch, but a different mechanism",
              ),
              control: (
                <Switch
                  aria-label="strict-route"
                  checked={draft.strictRoute}
                  disabled={busy}
                  onCheckedChange={(checked) => edit({ strictRoute: checked })}
                />
              ),
            },
            {
              id: "open-nat",
              label: "endpoint-independent-nat",
              inline: true,
              hint: t(
                "games, calls and torrents connect directly more easily; the adapter does a little more work",
              ),
              control: (
                <Switch
                  aria-label="endpoint-independent-nat"
                  checked={draft.openNat}
                  disabled={busy}
                  onCheckedChange={(checked) => edit({ openNat: checked })}
                />
              ),
            },
            {
              id: "dns-hijack",
              label: "dns-hijack",
              hint: (
                <>
                  {t(
                    "catch other DNS queries so apps with their own resolver don't skip the tunnel. Empty — no interception",
                  )}
                </>
              ),
              control: (
                <Textarea
                  mono
                  value={lines(draft.dnsHijack)}
                  disabled={busy}
                  rows={2}
                  aria-label={t("DNS interception targets")}
                  onChange={(event) => edit({ dnsHijack: parse(event.target.value) })}
                />
              ),
            },
          ],
        },
      ],
    },
    {
      id: "names",
      label: t("Names"),
      parts: [
        {
          id: "names-dns",
          label: t("Name resolution"),
          hint: t("the core resolves names itself, without system DNS."),
          settings: [
            {
              id: "dns-enable",
              label: t("Core DNS resolver"),
              inline: true,
              hint: t("needed in every mode; TUN doesn't work without it"),
              control: (
                <Switch
                  aria-label={t("Core DNS resolver")}
                  checked={draft.dnsEnable}
                  disabled={busy}
                  onCheckedChange={(checked) => edit({ dnsEnable: checked })}
                />
              ),
            },
            {
              id: "enhanced-mode",
              label: "enhanced-mode",
              control: (
                <RadioGroup
                  aria-label={t("Address resolution mode")}
                  value={draft.enhancedMode}
                  options={cards(ENHANCED).map(({ value, label, description, ...rest }) => ({
                    value,
                    label,
                    description: (
                      <>
                        {description}
                        {"note" in rest ? rest.note : null}
                      </>
                    ),
                  }))}
                  disabled={busy || !draft.dnsEnable}
                  onValueChange={(enhancedMode) => edit({ enhancedMode })}
                  name={t("Address resolution mode")}
                />
              ),
            },
            {
              id: "prefer-h3",
              label: "prefer-h3",
              inline: true,
              hint: t(
                "faster where QUIC gets through; where it's blocked, the first lookup waits and falls back",
              ),
              control: (
                <Switch
                  aria-label="prefer-h3"
                  checked={draft.preferH3}
                  disabled={busy || !draft.dnsEnable}
                  onCheckedChange={(checked) => edit({ preferH3: checked })}
                />
              ),
            },
            {
              id: "nameserver",
              label: "nameserver",
              hint: (
                <>
                  {t("one server per line")} — <Code>8.8.8.8</Code>, <Code>tls://1.1.1.1</Code>, DoH
                </>
              ),
              control: (
                <Textarea
                  mono
                  value={lines(draft.nameserver)}
                  disabled={busy || picking}
                  rows={3}
                  aria-label={t("Name servers")}
                  onChange={(event) => edit({ nameserver: parse(event.target.value) })}
                />
              ),
            },
            {
              id: "nameserver-pick",
              label: t("Pick automatically"),
              hint: t(
                "measures public DNS servers and writes the four fastest; the core asks them all at once",
              ),
              control: (
                <div className="flex flex-col gap-2">
                  <DnsFilterPicker value={dnsFilter} onChange={setDnsFilter} disabled={picking} />
                  <Button className="self-start" loading={picking} disabled={busy} onClick={pick}>
                    {picking ? t("Measuring resolvers…") : t("Pick")}
                  </Button>
                </div>
              ),
            },
          ],
        },
        {
          id: "names-sniff",
          label: t("Connection inspection"),
          hint: t("finds the site name in connections opened straight to an IP."),
          settings: [
            {
              id: "sniffer",
              label: "Sniffing",
              inline: true,
              hint: t(
                "reads names from TLS and HTTP so domain rules work even when a name was resolved outside the core",
              ),
              control: (
                <Switch
                  aria-label="Sniffing"
                  checked={draft.sniffer}
                  disabled={busy}
                  onCheckedChange={(checked) => edit({ sniffer: checked })}
                />
              ),
            },
          ],
        },
      ],
    },
    {
      id: "log",
      label: t("Logging"),
      parts: [
        {
          id: "log-level",
          label: t("Verbosity"),
          hint: t("how much detail the core writes to Logs."),
          settings: [
            {
              id: "log",
              label: t("Level"),
              hint: t("debug is for troubleshooting and writes a lot"),
              control: (
                <Select
                  value={draft.logLevel}
                  disabled={busy}
                  aria-label={t("Log verbosity")}
                  onChange={(event) =>
                    ((logLevel) => edit({ logLevel: api.Advanced.shape.logLevel.parse(logLevel) }))(
                      event.currentTarget.value,
                    )
                  }
                >
                  {LEVELS.map((level) => ({ value: level, label: level })).map((option) => (
                    <option
                      key={option.value}
                      value={option.value}
                      title={"hint" in option ? String(option.hint ?? "") : undefined}
                    >
                      {option.label}
                    </option>
                  ))}
                </Select>
              ),
            },
          ],
        },
      ],
    },
  ];

  return (
    <Page
      groups={groups}
      bar={
        <SectionBar
          start={start}
          hint={hint}
          end={
            <SaveActions dirty={dirty} busy={busy} onUndo={() => setDraft(disk)} onSave={save} />
          }
        />
      }
    />
  );
}
