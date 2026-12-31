export const DISPLAY_TIMEZONE = "Asia/Kolkata";
export const DISPLAY_TIMEZONE_LABEL = "IST";

const IST_DATE_TIME_FORMATTER = new Intl.DateTimeFormat("en-IN", {
  timeZone: DISPLAY_TIMEZONE,
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

export function formatTimestamp(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  const parts = IST_DATE_TIME_FORMATTER.formatToParts(d);
  const get = (type) => parts.find((p) => p.type === type)?.value || "";
  const day = get("day");
  const month = get("month");
  const year = get("year");
  const hour = get("hour") === "24" ? "00" : get("hour");
  const minute = get("minute");
  return `${day} ${month} ${year}, ${hour}:${minute} ${DISPLAY_TIMEZONE_LABEL}`;
}

export function formatRelativeTime(value, nowMs = Date.now()) {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  const diffSec = Math.round((nowMs - d.getTime()) / 1000);
  if (diffSec < -45) {
    const aheadSec = Math.abs(diffSec);
    if (aheadSec < 3600) {
      const mins = Math.max(1, Math.round(aheadSec / 60));
      return `in ${mins} minute${mins === 1 ? "" : "s"}`;
    }
    const hrs = Math.round(aheadSec / 3600);
    return `in ${hrs} hour${hrs === 1 ? "" : "s"}`;
  }
  if (diffSec < 45) return "just now";
  if (diffSec < 3600) {
    const mins = Math.round(diffSec / 60);
    return `${mins} minute${mins === 1 ? "" : "s"} ago`;
  }
  if (diffSec < 86400) {
    const hrs = Math.round(diffSec / 3600);
    return `${hrs} hour${hrs === 1 ? "" : "s"} ago`;
  }
  if (diffSec < 86400 * 30) {
    const days = Math.round(diffSec / 86400);
    return `${days} day${days === 1 ? "" : "s"} ago`;
  }
  if (diffSec < 86400 * 365) {
    const months = Math.round(diffSec / (86400 * 30));
    return `${months} month${months === 1 ? "" : "s"} ago`;
  }
  const years = Math.round(diffSec / (86400 * 365));
  return `${years} year${years === 1 ? "" : "s"} ago`;
}

export function formatTimestampWithRelative(value, nowMs = Date.now()) {
  if (!value) return { absolute: "—", relative: "" };
  const absolute = formatTimestamp(value);
  const relative = formatRelativeTime(value, nowMs);
  return { absolute, relative };
}

export function formatSyncStatusSummary(syncStatus, nowMs = Date.now()) {
  if (!syncStatus) {
    return { label: "Checking sync...", tone: "warn", detail: "", error: "" };
  }
  const lastSuccess = syncStatus.last_successful_sync_at;
  const lastSuccessAbs = lastSuccess ? formatTimestamp(lastSuccess) : "";
  const lastSuccessRel = lastSuccess ? formatRelativeTime(lastSuccess, nowMs) : "";

  if (syncStatus.running || syncStatus.status === "running") {
    return {
      label: "Syncing pulses...",
      tone: "warn",
      detail: lastSuccessAbs ? `Last OK: ${lastSuccessAbs}` : "Initial sync in progress",
      error: "",
    };
  }
  if (syncStatus.status === "error") {
    return {
      label: "Last sync failed",
      tone: "err",
      detail: lastSuccessAbs ? `Last OK: ${lastSuccessAbs} (${lastSuccessRel})` : "No successful sync yet",
      error: syncStatus.last_error || "Collection error",
    };
  }
  if (lastSuccess) {
    return {
      label: `Synced ${lastSuccessRel}`,
      tone: "ok",
      detail: lastSuccessAbs,
      error: "",
    };
  }
  if (syncStatus.enabled === false || syncStatus.status === "disabled") {
    return {
      label: "Auto-sync disabled",
      tone: "warn",
      detail: "Set OTX_API_KEY and COLLECTION_INTERVAL",
      error: "",
    };
  }
  return {
    label: "Awaiting first sync",
    tone: "warn",
    detail: syncStatus.interval_seconds
      ? `Every ${Math.max(1, Math.round(syncStatus.interval_seconds / 60))}m`
      : "",
    error: "",
  };
}

export function tlpBadgeClass(tlp) {
  const norm = String(tlp || "").trim().toLowerCase();
  if (norm === "red") return "ts-tlp ts-tlp-red";
  if (norm === "amber" || norm === "amber+strict") return "ts-tlp ts-tlp-amber";
  if (norm === "green") return "ts-tlp ts-tlp-green";
  return "ts-tlp ts-tlp-white";
}

export function buildIndicatorRelevanceReasons(lookupData, selectedIndicator, currentPulse) {
  const reasons = [];
  const results = Array.isArray(lookupData?.results) ? lookupData.results : [];
  const distinctPulses = Number(
    lookupData?.distinct_pulses || new Set(results.map((r) => r.pulse?.id).filter(Boolean)).size || 0,
  );
  const totalOccurrences = Number(lookupData?.total || results.length || 0);

  if (distinctPulses > 1) {
    reasons.push(
      `Observed across ${distinctPulses} stored pulses (${totalOccurrences} active indicator rows).`,
    );
  } else if (distinctPulses === 1) {
    reasons.push("Observed in 1 stored pulse in the local collection.");
  }

  if (selectedIndicator?.type) {
    reasons.push(
      `Recorded as type ${selectedIndicator.type}${selectedIndicator.is_active ? " (marked active in current pulse)" : ""}.`,
    );
  }

  const malwareSet = new Set();
  const cveSet = new Set();
  const cveRe = /^cve-[0-9]{4}-[0-9]{4,7}$/i;

  const collectPulseContext = (pulse) => {
    if (!pulse) return;
    for (const mal of pulse.malware_families || []) {
      const m = String(mal || "").trim();
      if (m) malwareSet.add(m);
    }
    for (const tag of pulse.tags || []) {
      const t = String(tag || "").trim();
      if (cveRe.test(t)) cveSet.add(t.toUpperCase());
    }
  };

  collectPulseContext(currentPulse);
  for (const row of results) {
    collectPulseContext(row?.pulse);
  }

  if (malwareSet.size > 0) {
    const sampleMal = Array.from(malwareSet).slice(0, 4).join(", ");
    reasons.push(`Associated with pulses mentioning malware: ${sampleMal}.`);
  }
  if (cveSet.size > 0) {
    const sampleCVE = Array.from(cveSet).slice(0, 4).join(", ");
    reasons.push(`Linked pulses reference CVE(s): ${sampleCVE}.`);
  }
  if (currentPulse?.adversary) {
    reasons.push(`Current pulse attributes activity to adversary ${currentPulse.adversary}.`);
  }

  return reasons;
}

export function formatTimestampSourceLabel(source) {
  switch (source) {
    case "indicator":
      return "Observed on indicator records";
    case "pulse_fallback":
      return "Derived from pulse timestamps (indicator created timestamp unavailable)";
    default:
      return "Timestamp unavailable in stored data";
  }
}

export function formatTimelinePrecisionLabel(precision) {
  return precision === "day_bucket" ? "Daily activity bucket (UTC)" : "Exact timestamp";
}
