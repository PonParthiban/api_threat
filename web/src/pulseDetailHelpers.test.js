import assert from "node:assert/strict";
import test from "node:test";
import {
  buildIndicatorRelevanceReasons,
  formatTimelinePrecisionLabel,
  formatTimestampSourceLabel,
} from "./pulseDetailHelpers.js";

test("buildIndicatorRelevanceReasons derives factual evidence from lookup matches", () => {
  const reasons = buildIndicatorRelevanceReasons(
    {
      total: 2,
      distinct_pulses: 2,
      results: [
        {
          pulse: {
            id: "p2",
            malware_families: ["Cobalt Strike"],
            tags: ["CVE-2026-142748"],
          },
        },
      ],
    },
    { indicator: "203.0.113.5", type: "IPv4", is_active: true },
    { id: "p1", adversary: "APT29", malware_families: ["Cobalt Strike"], tags: [] },
  );

  assert.equal(reasons.length, 5);
  assert.match(reasons[0], /Observed across 2 stored pulses/);
  assert.match(reasons[1], /IPv4/);
  assert.match(reasons[2], /Cobalt Strike/);
  assert.match(reasons[3], /CVE-2026-142748/);
  assert.match(reasons[4], /APT29/);
});

test("timestamp source and precision labels reflect honest data provenance", () => {
  assert.match(formatTimestampSourceLabel("indicator"), /indicator/i);
  assert.match(formatTimestampSourceLabel("pulse_fallback"), /pulse timestamps/i);
  assert.match(formatTimestampSourceLabel("unavailable"), /unavailable/i);
  assert.equal(formatTimelinePrecisionLabel("exact"), "Exact timestamp");
  assert.equal(formatTimelinePrecisionLabel("day_bucket"), "Daily activity bucket (UTC)");
});
