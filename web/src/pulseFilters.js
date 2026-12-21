export const EMPTY_PULSE_FILTERS = {
  q: "",
  tag: "",
  country: "",
  industry: "",
  indicatorType: "",
  malware: "",
  cve: "",
  attackId: "",
  author: "",
  modifiedFrom: "",
  modifiedTo: "",
};

export const QUICK_DAY_OPTIONS = [7, 30, 90];
export const PULSE_SEARCH_DEBOUNCE_MS = 300;
export const MAX_SEARCHABLE_DROPDOWN_OPTIONS = 100;

export function hasActivePulseFilters(filters) {
  if (!filters) return false;
  return Boolean(
    (filters.q && filters.q.trim()) ||
      filters.tag ||
      filters.country ||
      filters.industry ||
      filters.indicatorType ||
      filters.malware ||
      filters.cve ||
      filters.attackId ||
      filters.author ||
      filters.modifiedFrom ||
      filters.modifiedTo,
  );
}

export function filterOptionsByQuery(options, query) {
  const list = Array.isArray(options) ? options : [];
  const q = String(query || "").trim().toLowerCase();
  if (!q) return list;
  return list.filter((opt) => String(opt.value || "").toLowerCase().includes(q));
}

export function sliceFilteredOptions(options, query, maxItems = MAX_SEARCHABLE_DROPDOWN_OPTIONS) {
  const matched = filterOptionsByQuery(options, query);
  const cap = Number(maxItems) > 0 ? Number(maxItems) : MAX_SEARCHABLE_DROPDOWN_OPTIONS;
  if (matched.length <= cap) {
    return { items: matched, totalMatches: matched.length, hiddenCount: 0 };
  }
  return {
    items: matched.slice(0, cap),
    totalMatches: matched.length,
    hiddenCount: matched.length - cap,
  };
}

function toUTCDateString(d) {
  return d.toISOString().slice(0, 10);
}

export function computeQuickDateRange(days, now = new Date()) {
  const n = Number(days);
  if (!Number.isFinite(n) || n < 1) {
    return { modifiedFrom: "", modifiedTo: "" };
  }
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const start = new Date(end.getTime() - (n - 1) * 24 * 60 * 60 * 1000);
  return {
    modifiedFrom: toUTCDateString(start),
    modifiedTo: toUTCDateString(end),
  };
}

export function matchingQuickRangeDays(filters, now = new Date()) {
  if (!filters || !filters.modifiedFrom || !filters.modifiedTo) {
    return null;
  }
  for (const days of QUICK_DAY_OPTIONS) {
    const range = computeQuickDateRange(days, now);
    if (
      filters.modifiedFrom === range.modifiedFrom &&
      filters.modifiedTo === range.modifiedTo
    ) {
      return days;
    }
  }
  return null;
}

const CHIP_DEFS = [
  { key: "q", label: "Search" },
  { key: "malware", label: "Malware" },
  { key: "cve", label: "CVE" },
  { key: "attackId", label: "ATT&CK" },
  { key: "author", label: "Author" },
  { key: "tag", label: "Tag" },
  { key: "country", label: "Country" },
  { key: "industry", label: "Industry" },
  { key: "indicatorType", label: "Indicator Type" },
  { key: "modifiedFrom", label: "Modified From" },
  { key: "modifiedTo", label: "Modified To" },
];

export function buildActiveFilterChips(filters) {
  if (!filters) return [];
  const chips = [];
  for (const def of CHIP_DEFS) {
    const raw = filters[def.key];
    const trimmed = typeof raw === "string" ? raw.trim() : "";
    if (!trimmed) continue;
    chips.push({
      key: def.key,
      label: def.label,
      value: trimmed,
    });
  }
  return chips;
}

export function formatResultCountLabel({
  total,
  limit,
  offset,
  visibleCount,
  hasActiveFilters,
  loading = false,
}) {
  if (loading) {
    return hasActiveFilters ? "Filtering matching pulses\u2026" : "Loading pulses\u2026";
  }
  const safeTotal = Math.max(0, Number(total) || 0);
  const noun = hasActiveFilters ? "matching pulse" : "pulse";
  const plural = safeTotal === 1 ? noun : `${noun}s`;
  if (safeTotal === 0) {
    return `Showing 0\u20130 of 0 ${plural}`;
  }
  const safeOffset = Math.max(0, Number(offset) || 0);
  const start = Math.min(safeOffset + 1, safeTotal);
  const sliceLen =
    Number(visibleCount) > 0
      ? Number(visibleCount)
      : Math.min(Math.max(1, Number(limit) || safeTotal), safeTotal - start + 1);
  const end = Math.min(safeTotal, start + sliceLen - 1);
  return `Showing ${start}\u2013${end} of ${safeTotal} ${plural}`;
}

export function buildPulseFilterPatch({ patch = {}, currentQ = "", searchDraft = "" }) {
  const nextPatch = { ...patch };
  if (!Object.prototype.hasOwnProperty.call(nextPatch, "q")) {
    const trimmedDraft = String(searchDraft || "").trim();
    const trimmedCurrent = String(currentQ || "").trim();
    if (trimmedDraft !== trimmedCurrent) {
      nextPatch.q = trimmedDraft;
    }
  }
  return nextPatch;
}

export function buildZeroResultsDescription(filters) {
  const chips = buildActiveFilterChips(filters);
  if (chips.length === 0) {
    return {
      title: "No pulses stored yet",
      detail: "Run the collector to ingest pulses into PostgreSQL.",
      chips: [],
    };
  }
  return {
    title: "No matching pulses found",
    detail:
      chips.length === 1
        ? "No stored pulses matched this active filter:"
        : `No stored pulses matched all ${chips.length} active filters combined (AND):`,
    chips,
  };
}

export function summarizeBadges(items, maxVisible = 3) {
  if (!Array.isArray(items) || items.length === 0) {
    return { visible: [], extraCount: 0 };
  }
  const cleaned = [];
  const seen = new Set();
  for (const raw of items) {
    const val = String(raw || "").trim();
    if (!val) continue;
    const key = val.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    cleaned.push(val);
  }
  if (cleaned.length <= maxVisible) {
    return { visible: cleaned, extraCount: 0 };
  }
  return {
    visible: cleaned.slice(0, maxVisible),
    extraCount: cleaned.length - maxVisible,
  };
}
