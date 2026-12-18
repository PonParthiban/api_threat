import assert from "node:assert/strict";
import test from "node:test";
import {
  computeAnalyticsKPIs,
  formatBucketShortLabel,
  formatCorrelationSignals,
  formatWindowLabel,
  formatWindowPhrase,
  pickAxisTickIndices,
  summarizeIOCLifecycle,
} from "./analyticsHelpers.js";

test("formatWindowLabel and formatWindowPhrase handle fixed and All time windows", () => {
  assert.equal(formatWindowLabel(7), "7d window");
  assert.equal(formatWindowLabel(0), "All time");
  assert.equal(formatWindowPhrase(30), "the last 30 days");
  assert.equal(formatWindowPhrase(0), "all recorded time");
});

test("formatBucketShortLabel handles daily YYYY-MM-DD and monthly YYYY-MM", () => {
  assert.equal(formatBucketShortLabel("2026-12-16"), "12-16");
  assert.equal(formatBucketShortLabel("2026-12"), "2026-12");
});

test("pickAxisTickIndices spaces ticks cleanly without crowding", () => {
  assert.deepEqual(pickAxisTickIndices(0, 6), []);
  assert.deepEqual(pickAxisTickIndices(4, 6), [0, 1, 2, 3]);
  const dense = pickAxisTickIndices(90, 6);
  assert.equal(dense.length, 6);
  assert.equal(dense[0], 0);
  assert.equal(dense[dense.length - 1], 89);
});

test("computeAnalyticsKPIs sums pulses/IOCs and selects top leaders", () => {
  const kpis = computeAnalyticsKPIs({
    timeline: [
      { date: "2026-12-10", count: 3 },
      { date: "2026-12-11", count: 5 },
    ],
    indicatorTypes: [
      { name: "IPv4", count: 40 },
      { name: "domain", count: 12 },
    ],
    malwareFamilies: [{ name: "Cobalt Strike", count: 6 }],
  });
  assert.equal(kpis.pulsesInWindow, 8);
  assert.equal(kpis.totalActiveIndicators, 52);
  assert.deepEqual(kpis.topType, { name: "IPv4", count: 40 });
  assert.deepEqual(kpis.topMalware, { name: "Cobalt Strike", count: 6 });
});

test("summarizeIOCLifecycle computes percentages safely and handles empty input", () => {
  const empty = summarizeIOCLifecycle(null);
  assert.equal(empty.distinct, 0);
  assert.equal(empty.recurringPct, 0);

  const summary = summarizeIOCLifecycle({
    distinct_active_count: 100,
    newly_observed_count: 25,
    recurring_count: 40,
    single_pulse_count: 60,
    inactive_soft_deleted: 7,
  });
  assert.equal(summary.newlyObservedPct, 25);
  assert.equal(summary.recurringPct, 40);
  assert.equal(summary.singlePulsePct, 60);
  assert.equal(summary.inactiveSoftDeleted, 7);
});

test("formatCorrelationSignals formats shared intelligence reasons without null crashes", () => {
  assert.deepEqual(formatCorrelationSignals(null), []);
  const signals = formatCorrelationSignals({
    shared_ioc_count: 3,
    shared_malware_count: 1,
    shared_malware: ["cobalt strike"],
    shared_cve_count: 2,
    shared_cves: ["CVE-2026-142748", "CVE-2021-44228"],
    shared_attack_count: 1,
    shared_attack_ids: ["T1059"],
  });
  assert.equal(signals.length, 4);
  assert.match(signals[0], /3 shared IOCs/);
  assert.match(signals[1], /cobalt strike/);
  assert.match(signals[2], /CVE-2026-142748/);
  assert.match(signals[3], /T1059/);
});
