// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, test } from "vitest";
import { setLang } from "../i18n";
import ProxyForm from "./ProxyForm";

test.each([
  { kind: "vless", fields: ["Name", "Address", "Port", "UUID", "Security"] },
  { kind: "openvpn", fields: ["Name", "Password", "Transport", "Server CA"] },
])("$kind controls are connected to their visible labels", async ({ kind, fields }) => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  setLang("en");
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  try {
    await act(async () => root.render(<ProxyForm kind={kind} values={{}} onChange={() => {}} />));
    for (const name of fields) {
      const label = [...host.querySelectorAll("label")].find(
        (node) => node.textContent?.replace("*", "").trim() === name,
      );
      expect(label, name).toBeDefined();
      const control = label?.control;
      expect(control, name).toBeTruthy();
      expect(control?.getAttribute("aria-labelledby")?.split(" "), name).toContain(label?.id);
      if (["Name", "Address", "Port", "UUID", "Server CA"].includes(name))
        expect(control?.hasAttribute("required"), name).toBe(true);
    }
  } finally {
    await act(async () => root.unmount());
    host.remove();
  }
});
