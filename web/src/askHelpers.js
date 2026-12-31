import { EMPTY_PULSE_FILTERS } from "./pulseFilters.js";

export const DEFAULT_AI_SERVER_TIMEOUT_SEC = 120;
export const BROWSER_TIMEOUT_BUFFER_MS = 15000;
export const CLOUD_PROVIDER_DATA_NOTICE =
  "Cloud AI notice: your question and bounded OTX pulse excerpts will be sent to the selected external provider API.";

export function normalizeAvailableProviders(status) {
  const raw = Array.isArray(status?.providers) ? status.providers : [];
  const configured = raw.filter(
    (p) => p && typeof p.id === "string" && p.id.trim() !== "" && p.configured !== false,
  );
  if (configured.length > 0) {
    return configured.map((p) => ({
      id: p.id.trim(),
      label: p.label || p.id.trim(),
      model: p.model || "",
      cloud: Boolean(p.cloud),
      configured: true,
    }));
  }
  return [
    {
      id: "ollama",
      label: "Local (Ollama)",
      model: status?.model || "qwen3.5:4b",
      cloud: false,
      configured: Boolean(status?.configured ?? true),
    },
  ];
}

export function resolveSelectedProvider(status, currentId = "") {
  const providers = normalizeAvailableProviders(status);
  if (currentId && providers.some((p) => p.id === currentId)) {
    return currentId;
  }
  const def = status?.default_provider;
  if (def && providers.some((p) => p.id === def)) {
    return def;
  }
  return providers[0]?.id || "ollama";
}

export function findProviderMeta(status, selectedId) {
  const providers = normalizeAvailableProviders(status);
  return providers.find((p) => p.id === selectedId) || providers[0];
}

export function formatAskPathBadge(askResult) {
  if (!askResult) return "";
  if (askResult.path === "tool") {
    return "Answered from live database tool";
  }
  if (askResult.path === "analytics") {
    return "Answered from live analytics";
  }
  if (askResult.path === "clarification") {
    return "Clarification requested";
  }
  if (askResult.path === "mixed") {
    return "Use Search or Analytics";
  }
  if (askResult.path === "no_results" || askResult.no_results) {
    return "No matching pulses";
  }
  return "Answered from retrieved pulses";
}

export const DRAFT_FIELD_DEFS = [
  { key: "q", label: "Keyword (q)", type: "text", optionKey: null },
  { key: "tag", label: "Tag", type: "select", optionKey: "tags" },
  { key: "country", label: "Country", type: "select", optionKey: "countries" },
  { key: "industry", label: "Industry", type: "select", optionKey: "industries" },
  { key: "indicatorType", label: "Indicator Type", type: "select", optionKey: "indicator_types" },
  { key: "modifiedFrom", label: "Modified From", type: "date", optionKey: null },
  { key: "modifiedTo", label: "Modified To", type: "date", optionKey: null },
];

export function computeBrowserAITimeoutMs(serverTimeoutSeconds) {
  const parsed = Number(serverTimeoutSeconds);
  const baseSec =
    Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_AI_SERVER_TIMEOUT_SEC;
  return baseSec * 1000 + BROWSER_TIMEOUT_BUFFER_MS;
}

export function draftFromAIResponse(apiFilters) {
  const src = apiFilters || {};
  return {
    q: typeof src.q === "string" ? src.q.trim() : "",
    tag: typeof src.tag === "string" ? src.tag.trim() : "",
    country: typeof src.country === "string" ? src.country.trim() : "",
    industry: typeof src.industry === "string" ? src.industry.trim() : "",
    indicatorType:
      typeof src.indicator_type === "string" ? src.indicator_type.trim() : "",
    modifiedFrom:
      typeof src.modified_from === "string" ? src.modified_from.trim() : "",
    modifiedTo:
      typeof src.modified_to === "string" ? src.modified_to.trim() : "",
  };
}

export function buildEditableDraftChips(draft) {
  if (!draft) return [];
  const chips = [];
  for (const def of DRAFT_FIELD_DEFS) {
    const raw = draft[def.key];
    const value = typeof raw === "string" ? raw.trim() : "";
    if (!value) continue;
    chips.push({
      key: def.key,
      label: def.label,
      type: def.type,
      optionKey: def.optionKey,
      value,
    });
  }
  return chips;
}

export function updateDraftChipValue(draft, key, value) {
  const next = { ...(draft || EMPTY_PULSE_FILTERS) };
  if (!(key in EMPTY_PULSE_FILTERS)) {
    return next;
  }
  next[key] = typeof value === "string" ? value : "";
  return next;
}

export function removeDraftChip(draft, key) {
  return updateDraftChipValue(draft, key, "");
}

export function draftToPulseFiltersPatch(draft) {
  const d = draft || EMPTY_PULSE_FILTERS;
  return {
    q: String(d.q || "").trim(),
    tag: String(d.tag || "").trim(),
    country: String(d.country || "").trim(),
    industry: String(d.industry || "").trim(),
    indicatorType: String(d.indicatorType || "").trim(),
    modifiedFrom: String(d.modifiedFrom || "").trim(),
    modifiedTo: String(d.modifiedTo || "").trim(),
  };
}

export function formatTraceDuration(ms) {
  const num = Number(ms);
  if (!Number.isFinite(num) || num < 0) return "—";
  if (num >= 1000) {
    return `${(num / 1000).toFixed(2)} s`;
  }
  return `${Math.round(num)} ms`;
}

export function formatTraceTokens(usage) {
  if (!usage || !usage.available) {
    return "Not reported by provider";
  }
  const p = Number(usage.prompt_tokens || 0);
  const c = Number(usage.completion_tokens || 0);
  const t = Number(usage.total_tokens || p + c);
  return `prompt ${p} · completion ${c} · total ${t}`;
}

export function getTraceVisibleSections(trace) {
  if (!trace || typeof trace !== "object") {
    return {
      request: false,
      classification: false,
      retrieval: false,
      analytics: false,
      llmInput: false,
      llmOutput: false,
      validation: false,
      finalAnswer: false,
    };
  }
  const calls = Array.isArray(trace.llm_calls) ? trace.llm_calls : [];
  return {
    request: Boolean(trace.request),
    classification: Boolean(trace.classification),
    retrieval: Boolean(trace.retrieval),
    analytics: Boolean(trace.analytics),
    llmInput: calls.length > 0,
    llmOutput: calls.length > 0,
    validation: Boolean(calls.length > 0 || trace.classification || trace.analytics),
    finalAnswer: Boolean(trace.final),
  };
}
