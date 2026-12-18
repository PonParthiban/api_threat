import assert from "node:assert/strict";
import test from "node:test";
import {
  buildActiveFilterChips,
  computeQuickDateRange,
  EMPTY_PULSE_FILTERS,
  filterOptionsByQuery,
  formatResultCountLabel,
  hasActivePulseFilters,
  matchingQuickRangeDays,
  summarizeBadges,
} from "./pulseFilters.js";

test("filterOptionsByQuery matches case-insensitively", () => {
  const opts = [
    { value: "finance", count: 5 },
    { value: "healthcare", count: 3 },
    { value: "energy", count: 2 },
  ];
  assert.deepEqual(filterOptionsByQuery(opts, ""), opts);
  assert.deepEqual(filterOptionsByQuery(opts, "HEAL"), [{ value: "healthcare", count: 3 }]);
  assert.deepEqual(filterOptionsByQuery(opts, "none"), []);
});

test("computeQuickDateRange and matchingQuickRangeDays support 7, 30 and 90 days", () => {
  const fixedNow = new Date("2026-12-16T20:00:00Z");

  const r7 = computeQuickDateRange(7, fixedNow);
  assert.deepEqual(r7, { modifiedFrom: "2026-12-10", modifiedTo: "2026-12-16" });
  assert.equal(matchingQuickRangeDays(r7, fixedNow), 7);

  const r30 = computeQuickDateRange(30, fixedNow);
  assert.deepEqual(r30, { modifiedFrom: "2026-11-17", modifiedTo: "2026-12-16" });
  assert.equal(matchingQuickRangeDays(r30, fixedNow), 30);

  const r90 = computeQuickDateRange(90, fixedNow);
  assert.deepEqual(r90, { modifiedFrom: "2026-09-18", modifiedTo: "2026-12-16" });
  assert.equal(matchingQuickRangeDays(r90, fixedNow), 90);

  assert.equal(
    matchingQuickRangeDays({ modifiedFrom: "2026-12-01", modifiedTo: "2026-12-16" }, fixedNow),
    null,
  );
});

test("buildActiveFilterChips and hasActivePulseFilters track all active filters", () => {
  assert.equal(hasActivePulseFilters(EMPTY_PULSE_FILTERS), false);
  assert.deepEqual(buildActiveFilterChips(EMPTY_PULSE_FILTERS), []);

  const filters = {
    ...EMPTY_PULSE_FILTERS,
    q: " cobalt ",
    severity: "critical",
    malware: "cobalt strike",
    cve: "CVE-2026-142748",
    attackId: "T1059",
    author: "AlienVault",
    country: "germany",
    industry: "finance",
  };
  assert.equal(hasActivePulseFilters(filters), true);
  assert.deepEqual(buildActiveFilterChips(filters), [
    { key: "q", label: "Search", value: "cobalt" },
    { key: "severity", label: "Severity", value: "critical" },
    { key: "malware", label: "Malware", value: "cobalt strike" },
    { key: "cve", label: "CVE", value: "CVE-2026-142748" },
    { key: "attackId", label: "ATT&CK", value: "T1059" },
    { key: "author", label: "Author", value: "AlienVault" },
    { key: "country", label: "Country", value: "germany" },
    { key: "industry", label: "Industry", value: "finance" },
  ]);
});

test("formatResultCountLabel formats total and page slice cleanly", () => {
  assert.equal(
    formatResultCountLabel({ total: 0, limit: 20, offset: 0, visibleCount: 0, hasActiveFilters: true }),
    "0 matching pulses",
  );
  assert.equal(
    formatResultCountLabel({ total: 1, limit: 20, offset: 0, visibleCount: 1, hasActiveFilters: true }),
    "1 matching pulse",
  );
  assert.equal(
    formatResultCountLabel({ total: 45, limit: 20, offset: 20, visibleCount: 20, hasActiveFilters: false }),
    "Showing 21\u201340 of 45 pulses",
  );
});

test("summarizeBadges deduplicates and caps inline row badges", () => {
  assert.deepEqual(summarizeBadges(["France", "france", "Germany", "Japan", "Italy"], 3), {
    visible: ["France", "Germany", "Japan"],
    extraCount: 1,
  });
  assert.deepEqual(summarizeBadges(["", "  "], 3), {
    visible: [],
    extraCount: 0,
  });
});
