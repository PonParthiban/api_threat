import { EMPTY_PULSE_FILTERS } from "./pulseFilters.js";

export const DEFAULT_AI_SERVER_TIMEOUT_SEC = 120;
export const BROWSER_TIMEOUT_BUFFER_MS = 15000;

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
