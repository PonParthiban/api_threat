async function requestJSON(url, signal) {
  const resp = await fetch(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });

  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }

  if (!resp.ok) {
    const msg =
      data && data.error && data.error.message
        ? data.error.message
        : `Request failed with status ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }

  return data;
}

export async function fetchHealth(signal) {
  const resp = await fetch("/health", {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  return { ok: resp.ok, status: resp.status, data };
}

export function fetchCollectionStatus(signal) {
  return requestJSON("/api/v1/collection/status", signal);
}

export function fetchPulses({ limit = 20, offset = 0, filters = {}, signal }) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.q && filters.q.trim()) params.set("q", filters.q.trim());
  if (filters.tag) params.set("tag", filters.tag);
  if (filters.country) params.set("country", filters.country);
  if (filters.industry) params.set("industry", filters.industry);
  if (filters.indicatorType) params.set("indicator_type", filters.indicatorType);
  if (filters.malware) params.set("malware", filters.malware);
  if (filters.cve) params.set("cve", filters.cve);
  if (filters.attackId) params.set("attack_id", filters.attackId);
  if (filters.author) params.set("author", filters.author);
  if (filters.modifiedFrom) params.set("modified_from", filters.modifiedFrom);
  if (filters.modifiedTo) params.set("modified_to", filters.modifiedTo);
  return requestJSON(`/api/v1/pulses?${params.toString()}`, signal);
}

export function fetchRelatedPulses(pulseId, { limit = 5, signal }) {
  const params = new URLSearchParams({ limit: String(limit) });
  return requestJSON(
    `/api/v1/pulses/${encodeURIComponent(pulseId)}/related?${params.toString()}`,
    signal,
  );
}

export function fetchPulseFilters(signal) {
  return requestJSON("/api/v1/pulses/filters", signal);
}

export function fetchPulse(pulseId, signal) {
  return requestJSON(`/api/v1/pulses/${encodeURIComponent(pulseId)}`, signal);
}

export function fetchPulseTimeline(pulseId, signal) {
  return requestJSON(`/api/v1/pulses/${encodeURIComponent(pulseId)}/timeline`, signal);
}

export function fetchPulseIndicators(pulseId, { limit = 20, offset = 0, signal }) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  return requestJSON(
    `/api/v1/pulses/${encodeURIComponent(pulseId)}/indicators?${params.toString()}`,
    signal,
  );
}

export function lookupIndicator({ value, limit = 20, offset = 0, signal }) {
  const params = new URLSearchParams({
    value,
    limit: String(limit),
    offset: String(offset),
  });
  return requestJSON(`/api/v1/indicators?${params.toString()}`, signal);
}

export function fetchPulsesOverTime({ days = 30, signal }) {
  const params = new URLSearchParams({ days: String(days) });
  return requestJSON(`/api/v1/analytics/pulses-over-time?${params.toString()}`, signal);
}

export function fetchIndicatorTypes({ days = 30, limit = 20, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/indicator-types?${params.toString()}`, signal);
}

export function fetchTopMalwareFamilies({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/malware-families?${params.toString()}`, signal);
}

export function fetchTopCountries({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/countries?${params.toString()}`, signal);
}

export function fetchTopIndustries({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/industries?${params.toString()}`, signal);
}

export function fetchCVETrends({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/cve-trends?${params.toString()}`, signal);
}

export function fetchMitreAttackAnalytics({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/mitre-attack?${params.toString()}`, signal);
}

export function fetchIOCActivity({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/ioc-activity?${params.toString()}`, signal);
}

export function fetchThreatCorrelations({ days = 30, limit = 10, signal }) {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
  });
  return requestJSON(`/api/v1/analytics/correlations?${params.toString()}`, signal);
}

async function postJSON(url, body, signal) {
  const resp = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(body),
    signal,
  });

  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }

  if (!resp.ok) {
    const msg =
      data && data.error && data.error.message
        ? data.error.message
        : `Request failed with status ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.code = data && data.error && data.error.code ? data.error.code : "";
    err.payload = data;
    throw err;
  }

  return data;
}

export function fetchAIStatus(signal) {
  return requestJSON("/api/v1/ai/status", signal);
}

export function fetchAITrace(traceId, signal) {
  return requestJSON(`/api/v1/ai/traces/${encodeURIComponent(traceId)}`, signal);
}

export function aiSearchFilters({ question, provider = "", signal }) {
  const payload = { question };
  if (provider) payload.provider = provider;
  return postJSON("/api/v1/ai/search-filters", payload, signal);
}

export function aiExplainPulse({ pulseId, provider = "", signal }) {
  const payload = { pulse_id: pulseId };
  if (provider) payload.provider = provider;
  return postJSON("/api/v1/ai/explain-pulse", payload, signal);
}

export function aiAskQuestion({
  question,
  provider = "",
  country = "",
  industry = "",
  modifiedFrom = "",
  modifiedTo = "",
  includeTrace = false,
  signal,
}) {
  const payload = {
    question,
    country,
    industry,
    modified_from: modifiedFrom,
    modified_to: modifiedTo,
  };
  if (provider) payload.provider = provider;
  if (includeTrace) payload.include_trace = true;
  return postJSON("/api/v1/ai/ask", payload, signal);
}
