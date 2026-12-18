export function formatTimestamp(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function tlpBadgeClass(tlp) {
  const norm = String(tlp || "").trim().toLowerCase();
  if (norm === "red") return "ts-tlp ts-tlp-red";
  if (norm === "amber" || norm === "amber+strict") return "ts-tlp ts-tlp-amber";
  if (norm === "green") return "ts-tlp ts-tlp-green";
  return "ts-tlp ts-tlp-white";
}

export function severityBadgeClass(sev) {
  const norm = String(sev || "").trim().toLowerCase();
  if (norm === "critical") return "ts-sev ts-sev-critical";
  if (norm === "high") return "ts-sev ts-sev-high";
  if (norm === "medium") return "ts-sev ts-sev-medium";
  if (norm === "low") return "ts-sev ts-sev-low";
  return "ts-sev ts-sev-unknown";
}

export function formatSeverityLabel(sev) {
  const norm = String(sev || "").trim().toLowerCase();
  if (!norm) return "Unknown";
  return norm.charAt(0).toUpperCase() + norm.slice(1);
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
