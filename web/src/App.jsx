import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchHealth,
  fetchIndicatorTypes,
  fetchPulse,
  fetchPulseFilters,
  fetchPulseIndicators,
  fetchPulses,
  fetchPulsesOverTime,
  fetchTopCountries,
  fetchTopIndustries,
  fetchTopMalwareFamilies,
  lookupIndicator,
} from "./api.js";
import {
  buildActiveFilterChips,
  computeQuickDateRange,
  EMPTY_PULSE_FILTERS,
  filterOptionsByQuery,
  formatResultCountLabel,
  hasActivePulseFilters,
  matchingQuickRangeDays,
  QUICK_DAY_OPTIONS,
  summarizeBadges,
} from "./pulseFilters.js";

function formatTimestamp(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function PaginationBar({ total, limit, offset, onPageChange }) {
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;

  return (
    <div className="pagination">
      <span>
        Showing {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of{" "}
        {total} (Page {currentPage} of {totalPages})
      </span>
      <div className="pagination-buttons">
        <button
          type="button"
          className="btn"
          disabled={!hasPrev}
          onClick={() => onPageChange(Math.max(0, offset - limit))}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn"
          disabled={!hasNext}
          onClick={() => onPageChange(offset + limit)}
        >
          Next
        </button>
      </div>
    </div>
  );
}

function SearchableFilterSelect({
  id,
  label,
  allLabel,
  value,
  options,
  onChange,
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const containerRef = useRef(null);

  useEffect(() => {
    function handleOutsideClick(e) {
      if (containerRef.current && !containerRef.current.contains(e.target)) {
        setOpen(false);
        setQuery("");
      }
    }
    document.addEventListener("mousedown", handleOutsideClick);
    return () => document.removeEventListener("mousedown", handleOutsideClick);
  }, []);

  const filtered = filterOptionsByQuery(options, query);
  const displayValue = open ? query : value;

  function selectValue(nextVal) {
    onChange(nextVal);
    setQuery("");
    setOpen(false);
  }

  return (
    <div className="filter-field searchable-select" ref={containerRef}>
      <label htmlFor={id}>{label}</label>
      <div className="searchable-input-box">
        <input
          id={id}
          type="text"
          className="input searchable-input"
          placeholder={allLabel}
          value={displayValue}
          role="combobox"
          aria-expanded={open}
          aria-autocomplete="list"
          onFocus={() => {
            setQuery("");
            setOpen(true);
          }}
          onChange={(e) => {
            setQuery(e.target.value);
            if (!open) setOpen(true);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              setOpen(false);
              setQuery("");
            } else if (e.key === "Enter" && open) {
              e.preventDefault();
              if (filtered.length > 0) {
                selectValue(filtered[0].value);
              }
            }
          }}
        />
        {value && !open && (
          <button
            type="button"
            className="clear-inline-btn"
            aria-label={`Clear ${label}`}
            onClick={() => selectValue("")}
          >
            &times;
          </button>
        )}
      </div>

      {open && (
        <ul className="searchable-menu" role="listbox" aria-label={`${label} options`}>
          <li>
            <button
              type="button"
              className={!value ? "searchable-option searchable-option-active" : "searchable-option"}
              onMouseDown={(e) => {
                e.preventDefault();
                selectValue("");
              }}
            >
              <span>{allLabel}</span>
            </button>
          </li>
          {filtered.length === 0 ? (
            <li className="searchable-empty">No matching options</li>
          ) : (
            filtered.map((opt) => (
              <li key={opt.value}>
                <button
                  type="button"
                  className={
                    value.toLowerCase() === opt.value.toLowerCase()
                      ? "searchable-option searchable-option-active"
                      : "searchable-option"
                  }
                  onMouseDown={(e) => {
                    e.preventDefault();
                    selectValue(opt.value);
                  }}
                >
                  <span>{opt.value}</span>
                  <span className="searchable-option-count">{opt.count}</span>
                </button>
              </li>
            ))
          )}
        </ul>
      )}
    </div>
  );
}

function RowMetadataBadges({ countries, industries, malware }) {
  const countrySummary = summarizeBadges(countries, 3);
  const industrySummary = summarizeBadges(industries, 3);
  const malwareSummary = summarizeBadges(malware, 3);

  if (
    countrySummary.visible.length === 0 &&
    industrySummary.visible.length === 0 &&
    malwareSummary.visible.length === 0
  ) {
    return null;
  }

  return (
    <div className="row-badges">
      {countrySummary.visible.map((item) => (
        <span key={`country:${item}`} className="row-badge row-badge-country">
          Country: {item}
        </span>
      ))}
      {countrySummary.extraCount > 0 && (
        <span className="row-badge row-badge-more">+{countrySummary.extraCount} countries</span>
      )}

      {industrySummary.visible.map((item) => (
        <span key={`industry:${item}`} className="row-badge row-badge-industry">
          Industry: {item}
        </span>
      ))}
      {industrySummary.extraCount > 0 && (
        <span className="row-badge row-badge-more">+{industrySummary.extraCount} industries</span>
      )}

      {malwareSummary.visible.map((item) => (
        <span key={`malware:${item}`} className="row-badge row-badge-malware">
          Malware: {item}
        </span>
      ))}
      {malwareSummary.extraCount > 0 && (
        <span className="row-badge row-badge-more">+{malwareSummary.extraCount} malware</span>
      )}
    </div>
  );
}

function PulseListView({
  limit,
  offset,
  filters,
  onLimitChange,
  onOffsetChange,
  onFilterChange,
  onPatchFilters,
  onClearFilters,
  onSelectPulse,
}) {
  const [searchDraft, setSearchDraft] = useState(filters.q || "");
  const [state, setState] = useState({
    loading: true,
    error: "",
    data: { results: [], total: 0, limit, offset },
  });
  const [filterOpts, setFilterOpts] = useState({
    loading: true,
    error: "",
    data: { tags: [], countries: [], industries: [], indicator_types: [] },
  });

  useEffect(() => {
    setSearchDraft(filters.q || "");
  }, [filters.q]);

  useEffect(() => {
    if (searchDraft === (filters.q || "")) {
      return undefined;
    }
    const timer = setTimeout(() => {
      onFilterChange("q", searchDraft);
    }, 250);
    return () => clearTimeout(timer);
  }, [searchDraft, filters.q, onFilterChange]);

  useEffect(() => {
    const controller = new AbortController();
    setFilterOpts((prev) => ({ ...prev, loading: true, error: "" }));

    fetchPulseFilters(controller.signal)
      .then((data) => {
        setFilterOpts({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setFilterOpts((prev) => ({
          ...prev,
          loading: false,
          error: err.message || "Failed to load filter options",
        }));
      });

    return () => controller.abort();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setState((prev) => ({ ...prev, loading: true, error: "" }));

    fetchPulses({ limit, offset, filters, signal: controller.signal })
      .then((data) => {
        setState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setState((prev) => ({
          ...prev,
          loading: false,
          error: err.message || "Failed to load pulses",
        }));
      });

    return () => controller.abort();
  }, [limit, offset, filters]);

  const activeFilters = hasActivePulseFilters(filters);
  const activeChips = buildActiveFilterChips(filters);
  const activeQuickDays = matchingQuickRangeDays(filters);

  function handleQuickRangeClick(days) {
    if (activeQuickDays === days) {
      onPatchFilters({ modifiedFrom: "", modifiedTo: "" });
      return;
    }
    const range = computeQuickDateRange(days);
    onPatchFilters(range);
  }

  function handleSearchSubmit(e) {
    e.preventDefault();
    if (searchDraft !== (filters.q || "")) {
      onFilterChange("q", searchDraft);
    }
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Subscribed Pulses</h2>
        <div className="toolbar">
          <label htmlFor="pulse-limit">Page size:</label>
          <select
            id="pulse-limit"
            className="select"
            value={limit}
            onChange={(e) => onLimitChange(Number(e.target.value))}
          >
            <option value={20}>20</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
        </div>
      </div>

      <div className="pulse-controls-bar">
        <form className="pulse-search-row" onSubmit={handleSearchSubmit}>
          <div className="pulse-search-input-wrap">
            <input
              type="text"
              className="input pulse-search-input"
              aria-label="Search pulse name or description"
              placeholder="Search pulse name or description..."
              value={searchDraft}
              onChange={(e) => setSearchDraft(e.target.value)}
            />
            {searchDraft && (
              <button
                type="button"
                className="clear-inline-btn"
                aria-label="Clear keyword search"
                onClick={() => {
                  setSearchDraft("");
                  if (filters.q) onFilterChange("q", "");
                }}
              >
                &times;
              </button>
            )}
          </div>
          <button type="submit" className="btn btn-primary btn-compact">
            Search
          </button>

          <div className="quick-range-group" role="group" aria-label="Quick modified date range">
            <span className="quick-range-label">Range:</span>
            {QUICK_DAY_OPTIONS.map((days) => (
              <button
                key={days}
                type="button"
                className={
                  activeQuickDays === days
                    ? "btn btn-primary btn-compact"
                    : "btn btn-compact"
                }
                onClick={() => handleQuickRangeClick(days)}
              >
                {days}d
              </button>
            ))}
          </div>
        </form>

        <div className="filter-grid filter-grid-compact">
          <SearchableFilterSelect
            id="filter-tag"
            label="Tag"
            allLabel="All tags"
            value={filters.tag}
            options={filterOpts.data.tags}
            onChange={(val) => onFilterChange("tag", val)}
          />

          <SearchableFilterSelect
            id="filter-country"
            label="Country"
            allLabel="All countries"
            value={filters.country}
            options={filterOpts.data.countries}
            onChange={(val) => onFilterChange("country", val)}
          />

          <SearchableFilterSelect
            id="filter-industry"
            label="Industry"
            allLabel="All industries"
            value={filters.industry}
            options={filterOpts.data.industries}
            onChange={(val) => onFilterChange("industry", val)}
          />

          <label className="filter-field">
            <span>Indicator Type</span>
            <select
              className="select"
              value={filters.indicatorType}
              onChange={(e) => onFilterChange("indicatorType", e.target.value)}
            >
              <option value="">All types</option>
              {filterOpts.data.indicator_types.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.value} ({opt.count})
                </option>
              ))}
            </select>
          </label>

          <label className="filter-field">
            <span>Modified From</span>
            <input
              type="date"
              className="input"
              value={filters.modifiedFrom}
              onChange={(e) => onFilterChange("modifiedFrom", e.target.value)}
            />
          </label>

          <label className="filter-field">
            <span>Modified To</span>
            <input
              type="date"
              className="input"
              value={filters.modifiedTo}
              onChange={(e) => onFilterChange("modifiedTo", e.target.value)}
            />
          </label>

          <div className="filter-actions">
            <button
              type="button"
              className="btn"
              disabled={!activeFilters}
              onClick={() => {
                setSearchDraft("");
                onClearFilters();
              }}
            >
              Clear Filters
            </button>
          </div>
        </div>
      </div>

      {filterOpts.error && (
        <p className="filter-warning">
          Filter options unavailable: {filterOpts.error}
        </p>
      )}

      {!state.loading && !state.error && (
        <div className="results-summary-bar">
          <span className="results-count">
            {formatResultCountLabel({
              total: state.data.total,
              limit: state.data.limit,
              offset: state.data.offset,
              visibleCount: state.data.results.length,
              hasActiveFilters: activeFilters,
            })}
          </span>

          {activeChips.length > 0 && (
            <div className="active-chips" aria-label="Active filters">
              {activeChips.map((chip) => (
                <span className="filter-chip" key={chip.key}>
                  <span>
                    {chip.label}: {chip.value}
                  </span>
                  <button
                    type="button"
                    className="chip-remove-btn"
                    aria-label={`Remove ${chip.label} filter`}
                    onClick={() => {
                      if (chip.key === "q") setSearchDraft("");
                      onFilterChange(chip.key, "");
                    }}
                  >
                    &times;
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {state.loading && <div className="status-box">Loading pulses...</div>}
      {!state.loading && state.error && (
        <div className="status-box status-error">{state.error}</div>
      )}
      {!state.loading && !state.error && state.data.results.length === 0 && (
        <div className="status-box">
          {activeFilters
            ? "No pulses matched the active filters."
            : "No pulses stored yet."}
        </div>
      )}
      {!state.loading && !state.error && state.data.results.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Pulse &amp; Attribution</th>
                  <th>Author</th>
                  <th>TLP</th>
                  <th>Active Indicators</th>
                  <th>Modified</th>
                </tr>
              </thead>
              <tbody>
                {state.data.results.map((pulse) => (
                  <tr key={pulse.id}>
                    <td>
                      <button
                        type="button"
                        className="btn-link"
                        onClick={() => onSelectPulse(pulse.id)}
                      >
                        {pulse.name || pulse.id}
                      </button>
                      <RowMetadataBadges
                        countries={pulse.targeted_countries}
                        industries={pulse.industries}
                        malware={pulse.malware_families}
                      />
                    </td>
                    <td>{pulse.author_name || "—"}</td>
                    <td>
                      <span className="tlp-badge">{pulse.tlp || "none"}</span>
                    </td>
                    <td>{pulse.indicator_count}</td>
                    <td>{formatTimestamp(pulse.modified)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar
            total={state.data.total}
            limit={state.data.limit}
            offset={state.data.offset}
            onPageChange={onOffsetChange}
          />
        </>
      )}
    </section>
  );
}

function BadgeGroup({ label, items }) {
  return (
    <div>
      <div className="meta-label">{label}</div>
      {!items || items.length === 0 ? (
        <div className="meta-value">—</div>
      ) : (
        <div className="badge-list">
          {items.map((item) => (
            <span key={item} className="meta-badge">
              {item}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function PulseDetailView({ pulseId, backLabel, onBack }) {
  const [limit, setLimit] = useState(20);
  const [offset, setOffset] = useState(0);
  const [pulseState, setPulseState] = useState({
    loading: true,
    error: "",
    pulse: null,
  });
  const [indState, setIndState] = useState({
    loading: true,
    error: "",
    data: { results: [], total: 0, limit: 20, offset: 0 },
  });

  useEffect(() => {
    setOffset(0);
  }, [pulseId]);

  useEffect(() => {
    const controller = new AbortController();
    setPulseState({ loading: true, error: "", pulse: null });

    fetchPulse(pulseId, controller.signal)
      .then((pulse) => {
        setPulseState({ loading: false, error: "", pulse });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setPulseState({
          loading: false,
          error: err.message || "Failed to load pulse",
          pulse: null,
        });
      });

    return () => controller.abort();
  }, [pulseId]);

  useEffect(() => {
    const controller = new AbortController();
    setIndState((prev) => ({ ...prev, loading: true, error: "" }));

    fetchPulseIndicators(pulseId, { limit, offset, signal: controller.signal })
      .then((data) => {
        setIndState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setIndState((prev) => ({
          ...prev,
          loading: false,
          error: err.message || "Failed to load indicators",
        }));
      });

    return () => controller.abort();
  }, [pulseId, limit, offset]);

  return (
    <section className="panel">
      <div className="panel-header">
        <div className="toolbar">
          <button type="button" className="btn" onClick={onBack}>
            &larr; {backLabel}
          </button>
          <h2>Pulse Details</h2>
        </div>
      </div>

      {pulseState.loading && <div className="status-box">Loading pulse details...</div>}
      {!pulseState.loading && pulseState.error && (
        <div className="status-box status-error">{pulseState.error}</div>
      )}
      {!pulseState.loading && !pulseState.error && pulseState.pulse && (
        <>
          <div className="meta-grid">
            <div>
              <div className="meta-label">Name</div>
              <div className="meta-value">{pulseState.pulse.name || "—"}</div>
            </div>
            <div>
              <div className="meta-label">Pulse ID</div>
              <div className="meta-value mono">{pulseState.pulse.id}</div>
            </div>
            <div>
              <div className="meta-label">Author</div>
              <div className="meta-value">{pulseState.pulse.author_name || "—"}</div>
            </div>
            <div>
              <div className="meta-label">Adversary</div>
              <div className="meta-value">{pulseState.pulse.adversary || "—"}</div>
            </div>
            <div>
              <div className="meta-label">TLP</div>
              <div className="meta-value">
                <span className="tlp-badge">{pulseState.pulse.tlp || "none"}</span>
              </div>
            </div>
            <div>
              <div className="meta-label">Active Indicators</div>
              <div className="meta-value">{pulseState.pulse.indicator_count}</div>
            </div>
            <div>
              <div className="meta-label">Modified</div>
              <div className="meta-value">{formatTimestamp(pulseState.pulse.modified)}</div>
            </div>
          </div>

          <p className="description">
            {pulseState.pulse.description || "No description provided."}
          </p>

          <div className="detail-meta-sections">
            <BadgeGroup label="Tags" items={pulseState.pulse.tags} />
            <BadgeGroup
              label="Targeted Countries"
              items={pulseState.pulse.targeted_countries}
            />
            <BadgeGroup label="Industries" items={pulseState.pulse.industries} />
            <BadgeGroup
              label="Malware Families"
              items={pulseState.pulse.malware_families}
            />
            <BadgeGroup label="MITRE ATT&CK IDs" items={pulseState.pulse.attack_ids} />
          </div>

          <div className="panel-header">
            <h2>Active Indicators</h2>
            <div className="toolbar">
              <label htmlFor="ind-limit">Page size:</label>
              <select
                id="ind-limit"
                className="select"
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setOffset(0);
                }}
              >
                <option value={20}>20</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </div>
          </div>

          {indState.loading && <div className="status-box">Loading indicators...</div>}
          {!indState.loading && indState.error && (
            <div className="status-box status-error">{indState.error}</div>
          )}
          {!indState.loading && !indState.error && indState.data.results.length === 0 && (
            <div className="status-box">No active indicators for this pulse.</div>
          )}
          {!indState.loading && !indState.error && indState.data.results.length > 0 && (
            <>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Indicator</th>
                      <th>Type</th>
                      <th>Active</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {indState.data.results.map((ind) => (
                      <tr key={ind.id}>
                        <td className="mono">{ind.id}</td>
                        <td>
                          <code className="mono">{ind.indicator}</code>
                        </td>
                        <td>{ind.type || "—"}</td>
                        <td>{ind.is_active ? "Yes" : "No"}</td>
                        <td>{formatTimestamp(ind.created)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                total={indState.data.total}
                limit={indState.data.limit}
                offset={indState.data.offset}
                onPageChange={setOffset}
              />
            </>
          )}
        </>
      )}
    </section>
  );
}

function IndicatorSearchView({
  inputValue,
  submittedValue,
  limit,
  offset,
  onInputChange,
  onSubmitSearch,
  onLimitChange,
  onOffsetChange,
  onSelectPulse,
}) {
  const [state, setState] = useState({
    loading: false,
    error: "",
    data: null,
  });

  useEffect(() => {
    if (!submittedValue) {
      setState({ loading: false, error: "", data: null });
      return;
    }

    const controller = new AbortController();
    setState((prev) => ({ ...prev, loading: true, error: "" }));

    lookupIndicator({ value: submittedValue, limit, offset, signal: controller.signal })
      .then((data) => {
        setState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setState({
          loading: false,
          error: err.message || "Search failed",
          data: null,
        });
      });

    return () => controller.abort();
  }, [submittedValue, limit, offset]);

  function handleSubmit(e) {
    e.preventDefault();
    const trimmed = inputValue.trim();
    if (!trimmed) return;
    onSubmitSearch(trimmed);
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Exact-Match Indicator Search</h2>
        <div className="toolbar">
          <label htmlFor="search-limit">Page size:</label>
          <select
            id="search-limit"
            className="select"
            value={limit}
            onChange={(e) => onLimitChange(Number(e.target.value))}
          >
            <option value={20}>20</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
        </div>
      </div>

      <form className="search-form" onSubmit={handleSubmit}>
        <input
          type="text"
          className="input search-input mono"
          placeholder="Enter exact IP, domain, URL, or file hash..."
          value={inputValue}
          onChange={(e) => onInputChange(e.target.value)}
        />
        <button
          type="submit"
          className="btn btn-primary"
          disabled={!inputValue.trim()}
        >
          Search
        </button>
      </form>

      {!submittedValue && (
        <div className="status-box">
          Enter an exact indicator value to find matching pulses.
        </div>
      )}
      {submittedValue && state.loading && (
        <div className="status-box">Searching indicators...</div>
      )}
      {submittedValue && !state.loading && state.error && (
        <div className="status-box status-error">{state.error}</div>
      )}
      {submittedValue &&
        !state.loading &&
        !state.error &&
        state.data &&
        state.data.results.length === 0 && (
          <div className="status-box">
            No active pulses matched <code className="mono">{submittedValue}</code>.
          </div>
        )}
      {submittedValue &&
        !state.loading &&
        !state.error &&
        state.data &&
        state.data.results.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Indicator</th>
                    <th>Type</th>
                    <th>Active</th>
                    <th>Pulse</th>
                    <th>TLP</th>
                    <th>Modified</th>
                  </tr>
                </thead>
                <tbody>
                  {state.data.results.map((match) => (
                    <tr key={`${match.pulse.id}:${match.indicator.id}`}>
                      <td>
                        <code className="mono">{match.indicator.indicator}</code>
                      </td>
                      <td>{match.indicator.type || "—"}</td>
                      <td>{match.indicator.is_active ? "Yes" : "No"}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-link"
                          onClick={() => onSelectPulse(match.pulse.id)}
                        >
                          {match.pulse.name || match.pulse.id}
                        </button>
                      </td>
                      <td>
                        <span className="tlp-badge">{match.pulse.tlp || "none"}</span>
                      </td>
                      <td>{formatTimestamp(match.pulse.modified)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <PaginationBar
              total={state.data.total}
              limit={state.data.limit}
              offset={state.data.offset}
              onPageChange={onOffsetChange}
            />
          </>
        )}
    </section>
  );
}

export default function App() {
  const [screen, setScreen] = useState("pulses");
  const [returnScreen, setReturnScreen] = useState("pulses");
  const [selectedPulseId, setSelectedPulseId] = useState("");

  // Preserved Pulse List pagination and filter state.
  const [pulseLimit, setPulseLimit] = useState(20);
  const [pulseOffset, setPulseOffset] = useState(0);
  const [pulseFilters, setPulseFilters] = useState(EMPTY_PULSE_FILTERS);

  // Preserved Indicator Search query and pagination state.
  const [searchInput, setSearchInput] = useState("");
  const [submittedSearch, setSubmittedSearch] = useState("");
  const [searchLimit, setSearchLimit] = useState(20);
  const [searchOffset, setSearchOffset] = useState(0);

  const [health, setHealth] = useState({ status: "checking", label: "Checking DB..." });

  useEffect(() => {
    const controller = new AbortController();
    fetchHealth(controller.signal)
      .then((res) => {
        if (res.ok) {
          setHealth({ status: "ok", label: "API & DB Healthy" });
        } else {
          setHealth({ status: "down", label: "DB Unavailable" });
        }
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setHealth({ status: "down", label: "API Unreachable" });
      });
    return () => controller.abort();
  }, []);

  function openPulseDetail(pulseId, fromScreen) {
    setSelectedPulseId(pulseId);
    setReturnScreen(fromScreen);
    setScreen("pulse-detail");
  }

  const handleFilterChange = useCallback((field, value) => {
    setPulseFilters((prev) => ({ ...prev, [field]: value }));
    setPulseOffset(0);
  }, []);

  const handlePatchFilters = useCallback((patch) => {
    setPulseFilters((prev) => ({ ...prev, ...patch }));
    setPulseOffset(0);
  }, []);

  const handleClearFilters = useCallback(() => {
    setPulseFilters(EMPTY_PULSE_FILTERS);
    setPulseOffset(0);
  }, []);

  const healthClass =
    health.status === "ok"
      ? "health-badge health-ok"
      : health.status === "down"
        ? "health-badge health-down"
        : "health-badge health-checking";

  const backLabel =
    returnScreen === "indicator-search" ? "Back to Search Results" : "Back to Pulses";

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>AlienVault OTX Collector</h1>
          <p>Read-only threat intelligence dashboard</p>
        </div>

        <nav className="nav-controls" aria-label="Dashboard navigation">
          <span className={healthClass}>{health.label}</span>
          <button
            type="button"
            className={screen === "pulses" ? "btn btn-primary" : "btn"}
            onClick={() => setScreen("pulses")}
          >
            Pulses
          </button>
          <button
            type="button"
            className={screen === "indicator-search" ? "btn btn-primary" : "btn"}
            onClick={() => setScreen("indicator-search")}
          >
            Indicator Search
          </button>
          <button
            type="button"
            className={screen === "analytics" ? "btn btn-primary" : "btn"}
            onClick={() => setScreen("analytics")}
          >
            Analytics
          </button>
        </nav>
      </header>

      <main>
        {screen === "pulses" && (
          <PulseListView
            limit={pulseLimit}
            offset={pulseOffset}
            filters={pulseFilters}
            onLimitChange={(nextLimit) => {
              setPulseLimit(nextLimit);
              setPulseOffset(0);
            }}
            onOffsetChange={setPulseOffset}
            onFilterChange={handleFilterChange}
            onPatchFilters={handlePatchFilters}
            onClearFilters={handleClearFilters}
            onSelectPulse={(id) => openPulseDetail(id, "pulses")}
          />
        )}

        {screen === "pulse-detail" && selectedPulseId && (
          <PulseDetailView
            pulseId={selectedPulseId}
            backLabel={backLabel}
            onBack={() => setScreen(returnScreen)}
          />
        )}

        {screen === "indicator-search" && (
          <IndicatorSearchView
            inputValue={searchInput}
            submittedValue={submittedSearch}
            limit={searchLimit}
            offset={searchOffset}
            onInputChange={setSearchInput}
            onSubmitSearch={(val) => {
              setSubmittedSearch(val);
              setSearchOffset(0);
            }}
            onLimitChange={(nextLimit) => {
              setSearchLimit(nextLimit);
              setSearchOffset(0);
            }}
            onOffsetChange={setSearchOffset}
            onSelectPulse={(id) => openPulseDetail(id, "indicator-search")}
          />
        )}

        {screen === "analytics" && <AnalyticsView />}
      </main>
    </div>
  );
}

function AnalyticsBreakdownCard({ title, rows, emptyLabel }) {
  const maxCount = rows.reduce((max, item) => Math.max(max, item.count), 0);

  return (
    <div className="analytics-card">
      <h3>{title}</h3>
      {rows.length === 0 ? (
        <div className="status-box">{emptyLabel}</div>
      ) : (
        <div className="bar-list">
          {rows.map((item) => {
            const pct = maxCount > 0 ? Math.max(4, Math.round((item.count / maxCount) * 100)) : 0;
            return (
              <div className="bar-row" key={item.name}>
                <div className="bar-row-head">
                  <span className="bar-label">{item.name}</span>
                  <span className="bar-count">{item.count}</span>
                </div>
                <div className="bar-track" aria-hidden="true">
                  <div className="bar-fill" style={{ width: `${pct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function AnalyticsTimelineCard({ days, points }) {
  const maxCount = points.reduce((max, item) => Math.max(max, item.count), 0);

  return (
    <div className="analytics-card analytics-card-wide">
      <h3>Pulses Over Time (Last {days} Days)</h3>
      {points.length === 0 ? (
        <div className="status-box">No pulse activity recorded in this time window.</div>
      ) : (
        <div className="timeline-scroll">
          <div className="timeline-bars">
            {points.map((point) => {
              const pct = maxCount > 0 ? Math.max(5, Math.round((point.count / maxCount) * 100)) : 0;
              return (
                <div className="timeline-col" key={point.date} title={`${point.date}: ${point.count}`}>
                  <span className="timeline-count">{point.count}</span>
                  <div className="timeline-bar-wrap" aria-hidden="true">
                    <div className="timeline-bar" style={{ height: `${pct}%` }} />
                  </div>
                  <span className="timeline-date">{point.date.slice(5)}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

function AnalyticsView() {
  const [days, setDays] = useState(30);
  const [limit, setLimit] = useState(10);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [state, setState] = useState({
    loading: true,
    error: "",
    timeline: [],
    indicatorTypes: [],
    malwareFamilies: [],
    countries: [],
    industries: [],
  });

  useEffect(() => {
    const controller = new AbortController();
    setState((prev) => ({ ...prev, loading: true, error: "" }));

    Promise.all([
      fetchPulsesOverTime({ days, signal: controller.signal }),
      fetchIndicatorTypes({ limit: 20, signal: controller.signal }),
      fetchTopMalwareFamilies({ limit, signal: controller.signal }),
      fetchTopCountries({ limit, signal: controller.signal }),
      fetchTopIndustries({ limit, signal: controller.signal }),
    ])
      .then(([timelineRes, typesRes, malwareRes, countriesRes, industriesRes]) => {
        setState({
          loading: false,
          error: "",
          timeline: timelineRes.results || [],
          indicatorTypes: typesRes.results || [],
          malwareFamilies: malwareRes.results || [],
          countries: countriesRes.results || [],
          industries: industriesRes.results || [],
        });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setState((prev) => ({
          ...prev,
          loading: false,
          error:
            err.status === 503
              ? "ClickHouse analytics service is currently unavailable. Existing Pulses and Indicator Search views remain operational."
              : err.message || "Failed to load threat analytics.",
        }));
      });

    return () => controller.abort();
  }, [days, limit, reloadNonce]);

  return (
    <section className="panel" aria-labelledby="analytics-heading">
      <div className="panel-header">
        <h2 id="analytics-heading">Threat Analytics</h2>
        <div className="toolbar">
          <label htmlFor="analytics-days">Window</label>
          <select
            id="analytics-days"
            className="select"
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          >
            <option value={7}>Last 7 days</option>
            <option value={30}>Last 30 days</option>
            <option value={90}>Last 90 days</option>
          </select>
          <label htmlFor="analytics-limit">Top N</label>
          <select
            id="analytics-limit"
            className="select"
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
          >
            <option value={10}>Top 10</option>
            <option value={20}>Top 20</option>
            <option value={50}>Top 50</option>
          </select>
          <button
            type="button"
            className="btn"
            onClick={() => setReloadNonce((n) => n + 1)}
          >
            Refresh
          </button>
        </div>
      </div>

      <p className="analytics-notice">
        Analytics cover only collected pulses currently stored in PostgreSQL and synced to ClickHouse
        (excluding soft-deleted indicators).
      </p>

      {state.loading && <div className="status-box">Loading ClickHouse analytics...</div>}
      {!state.loading && state.error && (
        <div className="status-box status-error">{state.error}</div>
      )}
      {!state.loading && !state.error && (
        <div className="analytics-grid">
          <AnalyticsTimelineCard days={days} points={state.timeline} />
          <AnalyticsBreakdownCard
            title="Indicator Types"
            rows={state.indicatorTypes}
            emptyLabel="No active indicators available."
          />
          <AnalyticsBreakdownCard
            title="Top Malware Families"
            rows={state.malwareFamilies}
            emptyLabel="No malware family metadata recorded."
          />
          <AnalyticsBreakdownCard
            title="Top Targeted Countries"
            rows={state.countries}
            emptyLabel="No targeted country metadata recorded."
          />
          <AnalyticsBreakdownCard
            title="Top Targeted Industries"
            rows={state.industries}
            emptyLabel="No targeted industry metadata recorded."
          />
        </div>
      )}
    </section>
  );
}
