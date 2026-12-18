export const EMPTY_PULSE_FILTERS = {
  q: "",
  tag: "",
  country: "",
  industry: "",
  indicatorType: "",
  malware: "",
  cve: "",
  attackId: "",
  severity: "",
  author: "",
  modifiedFrom: "",
  modifiedTo: "",
};

export const QUICK_DAY_OPTIONS = [7, 30, 90];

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
      filters.severity ||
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
  { key: "severity", label: "Severity" },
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

export function formatResultCountLabel({ total, limit, offset, visibleCount, hasActiveFilters }) {
  const safeTotal = Number(total) || 0;
  const noun = hasActiveFilters ? "matching pulse" : "pulse";
  const plural = safeTotal === 1 ? noun : `${noun}s`;
  if (safeTotal === 0) {
    return `0 ${plural}`;
  }
  const start = (Number(offset) || 0) + 1;
  const end = (Number(offset) || 0) + (Number(visibleCount) || Math.min(Number(limit) || safeTotal, safeTotal - (Number(offset) || 0)));
  if (start === 1 && end >= safeTotal) {
    return `${safeTotal} ${plural}`;
  }
  return `Showing ${start}\u2013${Math.min(end, safeTotal)} of ${safeTotal} ${plural}`;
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
