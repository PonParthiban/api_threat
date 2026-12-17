import test from "node:test";
import assert from "node:assert/strict";
import {
  buildEditableDraftChips,
  computeBrowserAITimeoutMs,
  draftFromAIResponse,
  draftToPulseFiltersPatch,
  removeDraftChip,
  updateDraftChipValue,
} from "./askHelpers.js";

test("computeBrowserAITimeoutMs is strictly longer than server timeout", () => {
  assert.equal(computeBrowserAITimeoutMs(120), 135000);
  assert.equal(computeBrowserAITimeoutMs(300), 315000);
  assert.equal(computeBrowserAITimeoutMs(undefined), 135000);
  assert.ok(computeBrowserAITimeoutMs(90) > 90000);
});

test("draft filter chips can be built, edited, removed and converted to pulse filter patch", () => {
  const initial = draftFromAIResponse({
    q: "cobalt strike",
    tag: "ransomware",
    country: "united states",
    industry: "healthcare",
    indicator_type: "IPv4",
    modified_from: "2026-12-01",
    modified_to: "2026-12-17",
  });

  const chips = buildEditableDraftChips(initial);
  assert.equal(chips.length, 7);

  const edited = updateDraftChipValue(initial, "country", "germany");
  assert.equal(edited.country, "germany");

  const removed = removeDraftChip(edited, "tag");
  assert.equal(removed.tag, "");
  assert.equal(buildEditableDraftChips(removed).length, 6);

  const patch = draftToPulseFiltersPatch(removed);
  assert.deepEqual(patch, {
    q: "cobalt strike",
    tag: "",
    country: "germany",
    industry: "healthcare",
    indicatorType: "IPv4",
    modifiedFrom: "2026-12-01",
    modifiedTo: "2026-12-17",
  });
});
