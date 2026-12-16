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

export function fetchPulses({ limit = 20, offset = 0, filters = {}, signal }) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.tag) params.set("tag", filters.tag);
  if (filters.country) params.set("country", filters.country);
  if (filters.industry) params.set("industry", filters.industry);
  if (filters.indicatorType) params.set("indicator_type", filters.indicatorType);
  if (filters.modifiedFrom) params.set("modified_from", filters.modifiedFrom);
  if (filters.modifiedTo) params.set("modified_to", filters.modifiedTo);
  return requestJSON(`/api/v1/pulses?${params.toString()}`, signal);
}

export function fetchPulseFilters(signal) {
  return requestJSON("/api/v1/pulses/filters", signal);
}

export function fetchPulse(pulseId, signal) {
  return requestJSON(`/api/v1/pulses/${encodeURIComponent(pulseId)}`, signal);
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
