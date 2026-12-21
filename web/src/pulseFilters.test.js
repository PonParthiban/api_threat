import assert from "node:assert/strict";
import test from "node:test";
import {
  buildActiveFilterChips,
  buildPulseFilterPatch,
  buildZeroResultsDescription,
  computeQuickDateRange,
  EMPTY_PULSE_FILTERS,
  filterOptionsByQuery,
  formatResultCountLabel,
  hasActivePulseFilters,
  matchingQuickRangeDays,
  MAX_SEARCHABLE_DROPDOWN_OPTIONS,
  PULSE_SEARCH_DEBOUNCE_MS,
  sliceFilteredOptions,
  summarizeBadges,
} from "./pulseFilters.js";
import { fetchPulses } from "./api.js";

test("filterOptionsByQuery matches case-insensitively and sliceFilteredOptions caps at 100", () => {
  const opts = [
    { value: "finance", count: 5 },
    { value: "healthcare", count: 3 },
    { value: "energy", count: 2 },
  ];
  assert.deepEqual(filterOptionsByQuery(opts, ""), opts);
  assert.deepEqual(filterOptionsByQuery(opts, "HEAL"), [{ value: "healthcare", count: 3 }]);
  assert.deepEqual(filterOptionsByQuery(opts, "none"), []);

  const many = Array.from({ length: 135 }, (_, idx) => ({
    value: `tag-${idx}`,
    count: idx + 1,
  }));
  const sliced = sliceFilteredOptions(many, "tag-", MAX_SEARCHABLE_DROPDOWN_OPTIONS);
  assert.equal(MAX_SEARCHABLE_DROPDOWN_OPTIONS, 100);
  assert.equal(sliced.items.length, 100);
  assert.equal(sliced.totalMatches, 135);
  assert.equal(sliced.hiddenCount, 35);
  assert.equal(PULSE_SEARCH_DEBOUNCE_MS, 300);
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

test("buildActiveFilterChips, hasActivePulseFilters and reset cover every filter without severity", () => {
  assert.equal("severity" in EMPTY_PULSE_FILTERS, false);
  assert.equal(hasActivePulseFilters(EMPTY_PULSE_FILTERS), false);
  assert.deepEqual(buildActiveFilterChips(EMPTY_PULSE_FILTERS), []);

  const filters = {
    ...EMPTY_PULSE_FILTERS,
    q: " cobalt ",
    malware: "cobalt strike",
    cve: "CVE-2026-142748",
    attackId: "T1059",
    author: "AlienVault",
    tag: "apt",
    country: "germany",
    industry: "finance",
    indicatorType: "ipv4",
    modifiedFrom: "2026-12-01",
    modifiedTo: "2026-12-16",
  };
  assert.equal(hasActivePulseFilters(filters), true);
  assert.deepEqual(buildActiveFilterChips(filters), [
    { key: "q", label: "Search", value: "cobalt" },
    { key: "malware", label: "Malware", value: "cobalt strike" },
    { key: "cve", label: "CVE", value: "CVE-2026-142748" },
    { key: "attackId", label: "ATT&CK", value: "T1059" },
    { key: "author", label: "Author", value: "AlienVault" },
    { key: "tag", label: "Tag", value: "apt" },
    { key: "country", label: "Country", value: "germany" },
    { key: "industry", label: "Industry", value: "finance" },
    { key: "indicatorType", label: "Indicator Type", value: "ipv4" },
    { key: "modifiedFrom", label: "Modified From", value: "2026-12-01" },
    { key: "modifiedTo", label: "Modified To", value: "2026-12-16" },
  ]);

  // Removing indicatorType individually leaves all other chips intact.
  const withoutIndType = { ...filters, indicatorType: "" };
  assert.equal(buildActiveFilterChips(withoutIndType).length, 10);
});

test("formatResultCountLabel always formats Showing X-Y of N including 0 and single page", () => {
  assert.equal(
    formatResultCountLabel({ total: 0, limit: 20, offset: 0, visibleCount: 0, hasActiveFilters: true }),
    "Showing 0\u20130 of 0 matching pulses",
  );
  assert.equal(
    formatResultCountLabel({ total: 1, limit: 20, offset: 0, visibleCount: 1, hasActiveFilters: true }),
    "Showing 1\u20131 of 1 matching pulse",
  );
  assert.equal(
    formatResultCountLabel({ total: 21, limit: 20, offset: 0, visibleCount: 20, hasActiveFilters: true }),
    "Showing 1\u201320 of 21 matching pulses",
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

test("buildPulseFilterPatch flushes pending searchDraft when another filter changes", () => {
  assert.deepEqual(
    buildPulseFilterPatch({
      patch: { industry: "business services" },
      currentQ: "",
      searchDraft: "  aadhar  ",
    }),
    { industry: "business services", q: "aadhar" },
  );

  // When searchDraft matches committed filters.q after trimming, no extra q key is added.
  assert.deepEqual(
    buildPulseFilterPatch({
      patch: { country: "american samoa" },
      currentQ: "aadhar",
      searchDraft: "aadhar ",
    }),
    { country: "american samoa" },
  );

  // Explicit q in patch wins (e.g. clearing q chip).
  assert.deepEqual(
    buildPulseFilterPatch({
      patch: { q: "" },
      currentQ: "aadhar",
      searchDraft: "aadhar",
    }),
    { q: "" },
  );
});

test("formatResultCountLabel hides stale totals while loading and buildZeroResultsDescription lists active filters", () => {
  assert.equal(
    formatResultCountLabel({
      total: 7000,
      limit: 20,
      offset: 0,
      visibleCount: 20,
      hasActiveFilters: false,
      loading: true,
    }),
    "Loading pulses\u2026",
  );
  assert.equal(
    formatResultCountLabel({
      total: 42,
      limit: 20,
      offset: 0,
      visibleCount: 20,
      hasActiveFilters: true,
      loading: true,
    }),
    "Filtering matching pulses\u2026",
  );

  const empty = buildZeroResultsDescription({
    ...EMPTY_PULSE_FILTERS,
    q: "aadhar",
    country: "american samoa",
    industry: "business services",
    indicatorType: "filehash-sha1",
  });
  assert.equal(empty.title, "No matching pulses found");
  assert.equal(empty.detail, "No stored pulses matched all 4 active filters combined (AND):");
  assert.deepEqual(
    empty.chips.map((c) => `${c.label}: ${c.value}`),
    [
      "Search: aadhar",
      "Country: american samoa",
      "Industry: business services",
      "Indicator Type: filehash-sha1",
    ],
  );
});

test("fetchPulses sends search text combined with 3 other active filters in one request", async () => {
  const originalFetch = globalThis.fetch;
  const capturedUrls = [];
  globalThis.fetch = async (url) => {
    capturedUrls.push(String(url));
    return {
      ok: true,
      status: 200,
      json: async () => ({ results: [], total: 0, limit: 20, offset: 0 }),
    };
  };

  try {
    const flushedPatch = buildPulseFilterPatch({
      patch: { indicatorType: "filehash-sha1" },
      currentQ: "",
      searchDraft: "aadhar",
    });
    const combinedFilters = {
      ...EMPTY_PULSE_FILTERS,
      country: "american samoa",
      industry: "business services",
      ...flushedPatch,
    };

    await fetchPulses({ limit: 20, offset: 0, filters: combinedFilters });

    assert.equal(capturedUrls.length, 1);
    const parsed = new URL(capturedUrls[0], "http://127.0.0.1:8081");
    assert.equal(parsed.pathname, "/api/v1/pulses");
    assert.equal(parsed.searchParams.get("q"), "aadhar");
    assert.equal(parsed.searchParams.get("country"), "american samoa");
    assert.equal(parsed.searchParams.get("industry"), "business services");
    assert.equal(parsed.searchParams.get("indicator_type"), "filehash-sha1");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
