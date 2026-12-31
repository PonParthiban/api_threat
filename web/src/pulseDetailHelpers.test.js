import assert from "node:assert/strict";
import test from "node:test";
import {
  buildIndicatorRelevanceReasons,
  formatRelativeTime,
  formatSyncStatusSummary,
  formatTimelinePrecisionLabel,
  formatTimestamp,
  formatTimestampSourceLabel,
  formatTimestampWithRelative,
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

test("formatTimestamp formats timestamps consistently in Asia/Kolkata (IST) with date rollover", () => {
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp("2026-12-31T14:30:00Z"), "31 Dec 2026, 20:00 IST");
  assert.equal(formatTimestamp("2026-12-31T20:00:00Z"), "01 Jan 2027, 01:30 IST");
});

test("formatRelativeTime and formatTimestampWithRelative produce readable relative labels", () => {
  const now = Date.parse("2026-12-31T15:00:00Z");
  assert.equal(formatRelativeTime("2026-12-31T14:59:45Z", now), "just now");
  assert.equal(formatRelativeTime("2026-12-31T14:55:00Z", now), "5 minutes ago");
  assert.equal(formatRelativeTime("2026-12-31T13:00:00Z", now), "2 hours ago");
  assert.equal(formatRelativeTime("2026-12-28T15:00:00Z", now), "3 days ago");
  assert.equal(formatRelativeTime(null, now), "");

  const pair = formatTimestampWithRelative("2026-12-31T13:00:00Z", now);
  assert.equal(pair.absolute, "31 Dec 2026, 18:30 IST");
  assert.equal(pair.relative, "2 hours ago");
});

test("formatSyncStatusSummary handles ok, running, error, disabled, and idle states", () => {
  const now = Date.parse("2026-12-31T15:00:00Z");
  const ok = formatSyncStatusSummary(
    { status: "ok", enabled: true, last_successful_sync_at: "2026-12-31T14:55:00Z" },
    now,
  );
  assert.equal(ok.tone, "ok");
  assert.equal(ok.label, "Synced 5 minutes ago");
  assert.equal(ok.detail, "31 Dec 2026, 20:25 IST");

  const running = formatSyncStatusSummary({ status: "running", running: true }, now);
  assert.equal(running.tone, "warn");
  assert.match(running.label, /Syncing/);

  const err = formatSyncStatusSummary(
    { status: "error", last_error: "OTX 429", last_successful_sync_at: "2026-12-31T13:00:00Z" },
    now,
  );
  assert.equal(err.tone, "err");
  assert.equal(err.error, "OTX 429");
  assert.match(err.detail, /2 hours ago/);

  const dis = formatSyncStatusSummary({ status: "disabled", enabled: false }, now);
  assert.equal(dis.label, "Auto-sync disabled");
});
