import test from "node:test";
import assert from "node:assert/strict";
import {
  buildEditableDraftChips,
  CLOUD_PROVIDER_DATA_NOTICE,
  computeBrowserAITimeoutMs,
  draftFromAIResponse,
  draftToPulseFiltersPatch,
  findProviderMeta,
  formatAskPathBadge,
  formatTraceDuration,
  formatTraceTokens,
  getTraceVisibleSections,
  normalizeAvailableProviders,
  removeDraftChip,
  resolveSelectedProvider,
  updateDraftChipValue,
} from "./askHelpers.js";
import { aiAskQuestion } from "./api.js";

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

test("normalizeAvailableProviders hides unconfigured cloud options and supports Local, Kimi, and NVIDIA", () => {
  const onlyLocal = normalizeAvailableProviders({
    configured: true,
    model: "qwen3.5:4b",
    default_provider: "ollama",
    providers: [
      { id: "ollama", label: "Local (Ollama)", model: "qwen3.5:4b", cloud: false, configured: true },
    ],
  });
  assert.equal(onlyLocal.length, 1);
  assert.equal(onlyLocal[0].id, "ollama");
  assert.equal(onlyLocal.some((p) => p.id === "nvidia"), false);

  const statusWithCloud = {
    configured: true,
    default_provider: "ollama",
    providers: [
      { id: "ollama", label: "Local (Ollama)", model: "qwen3.5:4b", cloud: false, configured: true },
      { id: "moonshot", label: "Kimi (cloud, Moonshot)", model: "kimi-k2-0711-preview", cloud: true, configured: true },
      { id: "nvidia", label: "NVIDIA (cloud, Kimi)", model: "moonshotai/kimi-k2-instruct", cloud: true, configured: true },
    ],
  };
  const all = normalizeAvailableProviders(statusWithCloud);
  assert.deepEqual(
    all.map((p) => p.label),
    ["Local (Ollama)", "Kimi (cloud, Moonshot)", "NVIDIA (cloud, Kimi)"],
  );
  assert.equal(resolveSelectedProvider(statusWithCloud, ""), "ollama");
  assert.equal(resolveSelectedProvider(statusWithCloud, "nvidia"), "nvidia");
  assert.equal(resolveSelectedProvider(statusWithCloud, "missing"), "ollama");
  assert.equal(findProviderMeta(statusWithCloud, "nvidia").cloud, true);
  assert.equal(findProviderMeta(statusWithCloud, "ollama").cloud, false);
  assert.ok(CLOUD_PROVIDER_DATA_NOTICE.includes("external provider"));
});

test("formatAskPathBadge labels analytics, retrieval, mixed, and empty results accurately", () => {
  assert.equal(formatAskPathBadge({ path: "analytics" }), "Answered from live analytics");
  assert.equal(formatAskPathBadge({ path: "retrieval" }), "Answered from retrieved pulses");
  assert.equal(formatAskPathBadge({ path: "mixed" }), "Use Search or Analytics");
  assert.equal(formatAskPathBadge({ path: "no_results", no_results: true }), "No matching pulses");
});

test("getTraceVisibleSections hides irrelevant sections per execution path", () => {
  const lookupVis = getTraceVisibleSections({
    request: { question: "What are the recent phishing campaigns?" },
    classification: { selected_path: "lookup" },
    retrieval: { result_count: 1, hits: [] },
    llm_calls: [{ operation: "classification" }, { operation: "answer_generation" }],
    final: { final_answer: "ok" },
  });
  assert.deepEqual(lookupVis, {
    request: true,
    classification: true,
    retrieval: true,
    analytics: false,
    llmInput: true,
    llmOutput: true,
    validation: true,
    finalAnswer: true,
  });

  const analyticsVis = getTraceVisibleSections({
    request: { question: "How many threat pulses were added recently?" },
    classification: { selected_path: "count_or_rank" },
    analytics: { metric: "pulses_over_time", total_result: 42 },
    llm_calls: [{ operation: "classification" }, { operation: "analytics_phrasing" }],
    final: { final_answer: "42 pulses" },
  });
  assert.equal(analyticsVis.retrieval, false);
  assert.equal(analyticsVis.analytics, true);
  assert.equal(analyticsVis.llmInput, true);

  const mixedVis = getTraceVisibleSections({
    request: { question: "How many phishing attacks happened and explain their techniques?" },
    classification: { selected_path: "mixed" },
    llm_calls: [{ operation: "classification" }],
    final: { final_answer: "Use Search or Analytics" },
  });
  assert.equal(mixedVis.retrieval, false);
  assert.equal(mixedVis.analytics, false);
  assert.equal(mixedVis.classification, true);
});

test("formatTraceDuration and formatTraceTokens format edge and available values", () => {
  assert.equal(formatTraceDuration(42), "42 ms");
  assert.equal(formatTraceDuration(1500), "1.50 s");
  assert.equal(formatTraceDuration(-1), "—");
  assert.equal(formatTraceTokens({ available: false }), "Not reported by provider");
  assert.equal(
    formatTraceTokens({ available: true, prompt_tokens: 120, completion_tokens: 30, total_tokens: 150 }),
    "prompt 120 · completion 30 · total 150",
  );
});

test("aiAskQuestion omits include_trace by default and sends include_trace=true when requested", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    return {
      ok: true,
      status: 200,
      async json() {
        return { answer: "ok", sources: [], cited_sources: [], rejected_citations: [], caveats: [] };
      },
    };
  };

  try {
    await aiAskQuestion({ question: "Default ask" });
    await aiAskQuestion({ question: "Traced ask", includeTrace: true });

    assert.equal(calls.length, 2);
    assert.equal("include_trace" in calls[0].body, false);
    assert.equal(calls[1].body.include_trace, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
