export function formatWindowLabel(days) {
  return Number(days) === 0 ? "All time" : `${Number(days)}d window`;
}

export function formatWindowPhrase(days) {
  return Number(days) === 0 ? "all recorded time" : `the last ${Number(days)} days`;
}

export function formatBucketShortLabel(bucket) {
  const s = String(bucket || "");
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    return s.slice(5); // MM-DD
  }
  return s; // YYYY-MM for monthly buckets
}

export function pickAxisTickIndices(totalPoints, maxTicks = 6) {
  if (!Number.isFinite(totalPoints) || totalPoints <= 0) {
    return [];
  }
  if (totalPoints <= maxTicks) {
    return Array.from({ length: totalPoints }, (_, i) => i);
  }
  const indices = new Set([0, totalPoints - 1]);
  const steps = maxTicks - 1;
  for (let i = 1; i < steps; i++) {
    indices.add(Math.round((i * (totalPoints - 1)) / steps));
  }
  return Array.from(indices).sort((a, b) => a - b);
}

export function computeAnalyticsKPIs({ timeline, indicatorTypes, malwareFamilies }) {
  const pulsesInWindow = (timeline || []).reduce((sum, pt) => sum + (pt.count || 0), 0);
  const totalActiveIndicators = (indicatorTypes || []).reduce(
    (sum, item) => sum + (item.count || 0),
    0,
  );
  const topType = (indicatorTypes && indicatorTypes[0]) || null;
  const topMalware = (malwareFamilies && malwareFamilies[0]) || null;
  return {
    pulsesInWindow,
    totalActiveIndicators,
    topType,
    topMalware,
  };
}

export function summarizeIOCLifecycle(iocActivity) {
  const distinct = Number(iocActivity?.distinct_active_count || 0);
  const newlyObserved = Number(iocActivity?.newly_observed_count || 0);
  const recurring = Number(iocActivity?.recurring_count || 0);
  const singlePulse = Number(iocActivity?.single_pulse_count || 0);
  const inactiveSoftDeleted = Number(iocActivity?.inactive_soft_deleted || 0);

  const pct = (part, whole) => (whole > 0 ? Math.round((part / whole) * 100) : 0);

  return {
    distinct,
    newlyObserved,
    recurring,
    singlePulse,
    inactiveSoftDeleted,
    newlyObservedPct: pct(newlyObserved, distinct),
    recurringPct: pct(recurring, distinct),
    singlePulsePct: pct(singlePulse, distinct),
  };
}

export function formatCorrelationSignals(pair) {
  if (!pair) return [];
  const signals = [];
  if (pair.shared_ioc_count > 0) {
    signals.push(`${pair.shared_ioc_count} shared IOC${pair.shared_ioc_count === 1 ? "" : "s"}`);
  }
  if (pair.shared_malware_count > 0) {
    signals.push(
      `${pair.shared_malware_count} malware (${(pair.shared_malware || []).join(", ")})`,
    );
  }
  if (pair.shared_cve_count > 0) {
    signals.push(`${pair.shared_cve_count} CVE${pair.shared_cve_count === 1 ? "" : "s"} (${(pair.shared_cves || []).join(", ")})`);
  }
  if (pair.shared_attack_count > 0) {
    signals.push(
      `${pair.shared_attack_count} ATT&CK (${(pair.shared_attack_ids || []).join(", ")})`,
    );
  }
  return signals;
}
