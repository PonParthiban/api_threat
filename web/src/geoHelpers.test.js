import assert from "node:assert/strict";
import test from "node:test";
import {
  buildCountryActivityIndex,
  buildIntensityScale,
  canonicalizeMapCountryName,
  classifyCountryRegion,
  resolveCountryFilterMatch,
} from "./geoHelpers.js";

test("canonicalizeMapCountryName normalizes OTX aliases to world-atlas names", () => {
  const worldNames = [
    "United States of America",
    "Russia",
    "United Kingdom",
    "South Korea",
    "Vietnam",
    "Turkey",
    "Czechia",
    "Iran",
    "Brazil",
  ];
  const worldSet = new Set(worldNames);

  assert.equal(canonicalizeMapCountryName("Russian Federation", worldSet), "Russia");
  assert.equal(
    canonicalizeMapCountryName("United Kingdom of Great Britain and Northern Ireland", worldSet),
    "United Kingdom",
  );
  assert.equal(canonicalizeMapCountryName("Korea, Republic of", worldSet), "South Korea");
  assert.equal(canonicalizeMapCountryName("Viet Nam", worldSet), "Vietnam");
  assert.equal(canonicalizeMapCountryName("Türkiye", worldSet), "Turkey");
  assert.equal(canonicalizeMapCountryName("Singapore", worldSet), "");
});

test("buildCountryActivityIndex keeps regional totals consistent and aggregates aliases", () => {
  const countries = [
    { value: "United States of America", count: 100 },
    { value: "Mexico", count: 20 },
    { value: "United Kingdom of Great Britain and Northern Ireland", count: 40 },
    { value: "United Kingdom", count: 5 },
    { value: "Singapore", count: 12 },
    { value: "Israel", count: 15 },
    { value: "Invalid Zero", count: 0 },
  ];
  const index = buildCountryActivityIndex(countries, [
    "United States of America",
    "Mexico",
    "United Kingdom",
    "Israel",
  ]);

  assert.equal(index.regionTotals.na, 100);
  assert.equal(index.regionTotals.latam, 20);
  assert.equal(index.regionTotals.eu, 45);
  assert.equal(index.regionTotals.apac, 12);
  assert.equal(index.regionTotals.mea, 15);
  assert.equal(index.regionTotals.totalMentions, 192);

  const uk = index.countryByMapName.get("United Kingdom");
  assert.equal(uk.totalMentions, 45);
  assert.equal(uk.primaryValue, "United Kingdom of Great Britain and Northern Ireland");
  assert.equal(
    resolveCountryFilterMatch(uk, "United Kingdom"),
    "United Kingdom",
  );
  assert.equal(index.unmappedTerritories.length, 1);
  assert.equal(index.unmappedTerritories[0].value, "Singapore");
});

test("classifyCountryRegion routes OTX edge countries accurately", () => {
  assert.equal(classifyCountryRegion("Türkiye"), "mea");
  assert.equal(classifyCountryRegion("Viet Nam"), "apac");
  assert.equal(classifyCountryRegion("Kazakhstan"), "apac");
  assert.equal(classifyCountryRegion("Ukraine"), "eu");
  assert.equal(classifyCountryRegion("Colombia"), "latam");
  assert.equal(classifyCountryRegion(""), "other");
});

test("buildIntensityScale assigns neutral tier for zero and monotonic active tiers", () => {
  const empty = buildIntensityScale(0);
  assert.equal(empty.levelForCount(0), 0);

  const scale = buildIntensityScale(400);
  assert.equal(scale.levelForCount(0), 0);
  assert.ok(scale.levelForCount(5) >= 1);
  assert.ok(scale.levelForCount(400) === 4);
  assert.ok(scale.levelForCount(20) <= scale.levelForCount(120));
  assert.ok(scale.levelForCount(120) <= scale.levelForCount(400));
});
