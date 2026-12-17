import assert from "node:assert/strict";
import test from "node:test";
import {
  computeAnalyticsKPIs,
  formatBucketShortLabel,
  formatWindowLabel,
  formatWindowPhrase,
  pickAxisTickIndices,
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
