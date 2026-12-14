import { t } from "../i18n";
import { hide } from "../shell/secret";
import * as qd from "./api";

/// Format a pending-link conflict neutrally with privacy masking for both labels (P2 #6).
/// Computed dynamically on render so toggling private mode updates open banners immediately.
export function formatPendingConflict(conflict: qd.PendingConflict, hidden: boolean): string {
  const current = hide(conflict.existingLabel, hidden);
  const incoming = hide(conflict.pendingLabel, hidden);
  const detail = conflict.detail ? qd.sanitizeQdText(conflict.detail) : null;

  switch (conflict.reason) {
    case "alreadySubscribed": {
      if (current && incoming) {
        return t("qd already uses «{current}». Keep it or replace with «{incoming}»?", {
          current,
          incoming,
        });
      }
      if (current) {
        return t("qd already uses «{current}». Keep it or replace with the new link?", {
          current,
        });
      }
      if (incoming) {
        return t("qd already has a subscription. Keep it or replace with «{incoming}»?", {
          incoming,
        });
      }
      return t("qd already has a subscription. Keep it or replace with the new link?");
    }
    case "invalidLink":
      return detail
        ? t("Pending qd link was rejected: {detail}", { detail })
        : t("Pending qd link was rejected.");
    case "rejected":
      return detail
        ? t("Pending qd link was not applied: {detail}", { detail })
        : t("Pending qd link was not applied.");
  }
}

/// Format the replacement confirmation description with privacy masking for both labels (P2 #6).
export function formatReplaceConfirmDescription(
  conflict: qd.PendingConflict | null | undefined,
  hidden: boolean,
): string {
  const current = hide(conflict?.existingLabel, hidden);
  const incoming = hide(conflict?.pendingLabel, hidden);
  if (current && incoming) {
    return t("This resets «{current}», its settings and routing rules, and imports «{incoming}».", {
      current,
      incoming,
    });
  }
  if (current) {
    return t("This resets «{current}», its settings and routing rules, and imports the new link.", {
      current,
    });
  }
  if (incoming) {
    return t(
      "This resets the current qd subscription, its settings and routing rules, and imports «{incoming}».",
      { incoming },
    );
  }
  return t(
    "This resets the current qd subscription, its settings and routing rules, and imports the new link.",
  );
}

/// Format a structured `.qdr` partial-import diff entry with privacy masking (P2 #4).
export function formatRulesDiff(
  diff: qd.RulesDiff,
  hidden: boolean,
  roleLabel: (role: string) => string,
): string {
  switch (diff.kind) {
    case "defaultRole":
      return t("MATCH: {before} → {after}", {
        before: roleLabel(diff.before),
        after: roleLabel(diff.after),
      });
    case "processAdded":
      return t("Application {target}: added ({role})", {
        target: hide(diff.target, hidden) ?? diff.target,
        role: roleLabel(diff.role),
      });
    case "processRemoved":
      return t("Application {target}: removed ({role})", {
        target: hide(diff.target, hidden) ?? diff.target,
        role: roleLabel(diff.role),
      });
    case "processRoleChanged":
      return t("Application {target}: {before} → {after}", {
        target: hide(diff.target, hidden) ?? diff.target,
        before: roleLabel(diff.before),
        after: roleLabel(diff.after),
      });
    case "domainAdded":
      return t("Domain {domain}: added ({role})", {
        domain: hide(diff.domain, hidden) ?? diff.domain,
        role: roleLabel(diff.role),
      });
    case "domainRemoved":
      return t("Domain {domain}: removed ({role})", {
        domain: hide(diff.domain, hidden) ?? diff.domain,
        role: roleLabel(diff.role),
      });
    case "domainRoleChanged":
      return t("Domain {domain}: {before} → {after}", {
        domain: hide(diff.domain, hidden) ?? diff.domain,
        before: roleLabel(diff.before),
        after: roleLabel(diff.after),
      });
    case "bundleRoleChanged":
      return t("Bundle {id}: {before} → {after}", {
        id: diff.id,
        before: roleLabel(diff.before),
        after: roleLabel(diff.after),
      });
    case "verifyFailed":
      return t(
        "Could not re-read routing rules after import failed — review current rules or restore backup.",
      );
  }
}
