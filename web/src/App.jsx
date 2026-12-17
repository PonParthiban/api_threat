import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Info,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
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
import { computeAnalyticsKPIs, formatWindowLabel } from "./analyticsHelpers.js";
import { Sidebar } from "./components/Sidebar.jsx";
import { Topbar } from "./components/Topbar.jsx";
import { AskPanel } from "./components/AskPanel.jsx";
import {
  IndicatorTypesDonutCard,
  RankedBarCard,
  TimelineBarChart,
} from "./components/Charts.jsx";
import {
  AnalyticsSkeleton,
  DetailSkeleton,
  TableSkeleton,
} from "./components/Skeletons.jsx";

const THEME_STORAGE_KEY = "threatscope-theme";

function loadInitialTheme() {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") {
      return saved;
    }
  } catch {
    // Ignore storage access errors.
  }
  return "dark";
}

function formatTimestamp(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function tlpBadgeClass(tlp) {
  const norm = String(tlp || "").trim().toLowerCase();
  if (norm === "red") return "ts-tlp ts-tlp-red";
  if (norm === "amber" || norm === "amber+strict") return "ts-tlp ts-tlp-amber";
  if (norm === "green") return "ts-tlp ts-tlp-green";
  return "ts-tlp ts-tlp-white";
}

function PageSizeControl({ id, value, onChange }) {
  return (
    <label className="ts-inline-label" htmlFor={id}>
      <span>Rows</span>
      <select
        id={id}
        className="ts-select ts-select-compact ts-mono"
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
      >
        <option value={20}>20</option>
        <option value={50}>50</option>
        <option value={100}>100</option>
      </select>
    </label>
  );
}

function PaginationBar({ total, limit, offset, onPageChange }) {
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;

  return (
    <div className="ts-pagination">
      <span className="ts-mono">
        Showing {total === 0 ? 0 : offset + 1}&ndash;{Math.min(offset + limit, total)} of{" "}
        {total} &middot; Page {currentPage} / {totalPages}
      </span>
      <div className="ts-pagination-buttons">
        <button
          type="button"
          className="ts-btn ts-btn-compact"
          disabled={!hasPrev}
          onClick={() => onPageChange(Math.max(0, offset - limit))}
        >
          <ChevronLeft size={14} aria-hidden="true" />
          <span>Previous</span>
        </button>
        <button
          type="button"
          className="ts-btn ts-btn-compact"
          disabled={!hasNext}
          onClick={() => onPageChange(offset + limit)}
        >
          <span>Next</span>
          <ChevronRight size={14} aria-hidden="true" />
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
    <div className="ts-filter-field ts-searchable-select" ref={containerRef}>
      <label htmlFor={id}>{label}</label>
      <div className="ts-searchable-input-box">
        <input
          id={id}
          type="text"
          className="ts-input ts-searchable-input"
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
            className="ts-clear-inline-btn"
            aria-label={`Clear ${label}`}
            onClick={() => selectValue("")}
          >
            <X size={13} aria-hidden="true" />
          </button>
        )}
      </div>

      {open && (
        <ul className="ts-searchable-menu" role="listbox" aria-label={`${label} options`}>
          <li>
            <button
              type="button"
              className={
                !value
                  ? "ts-searchable-option ts-searchable-option-active"
                  : "ts-searchable-option"
              }
              onMouseDown={(e) => {
                e.preventDefault();
                selectValue("");
              }}
            >
              <span>{allLabel}</span>
            </button>
          </li>
          {filtered.length === 0 ? (
            <li className="ts-searchable-empty">No matching options</li>
          ) : (
            filtered.map((opt) => (
              <li key={opt.value}>
                <button
                  type="button"
                  className={
                    value.toLowerCase() === opt.value.toLowerCase()
                      ? "ts-searchable-option ts-searchable-option-active"
                      : "ts-searchable-option"
                  }
                  onMouseDown={(e) => {
                    e.preventDefault();
                    selectValue(opt.value);
                  }}
                >
                  <span>{opt.value}</span>
                  <span className="ts-searchable-option-count ts-mono">{opt.count}</span>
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
    <div className="ts-row-badges">
      {countrySummary.visible.map((item) => (
        <span key={`country:${item}`} className="ts-attr-badge ts-badge-country">
          Country: {item}
        </span>
      ))}
      {countrySummary.extraCount > 0 && (
        <span className="ts-attr-badge ts-badge-more ts-mono">
          +{countrySummary.extraCount} countries
        </span>
      )}

      {industrySummary.visible.map((item) => (
        <span key={`industry:${item}`} className="ts-attr-badge ts-badge-industry">
          Industry: {item}
        </span>
      ))}
      {industrySummary.extraCount > 0 && (
        <span className="ts-attr-badge ts-badge-more ts-mono">
          +{industrySummary.extraCount} industries
        </span>
      )}

      {malwareSummary.visible.map((item) => (
        <span key={`malware:${item}`} className="ts-attr-badge ts-badge-malware">
          Malware: {item}
        </span>
      ))}
      {malwareSummary.extraCount > 0 && (
        <span className="ts-attr-badge ts-badge-more ts-mono">
          +{malwareSummary.extraCount} malware
        </span>
      )}
    </div>
  );
}

function PulseListView({
  limit,
  offset,
  filters,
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
    onPatchFilters(computeQuickDateRange(days));
  }

  function handleSearchSubmit(e) {
    e.preventDefault();
    if (searchDraft !== (filters.q || "")) {
      onFilterChange("q", searchDraft);
    }
  }

  return (
    <>
      <section className="ts-card ts-filter-panel" aria-label="Pulse search and filters">
        <form className="ts-search-bar-row" onSubmit={handleSearchSubmit}>
          <div className="ts-search-input-wrap">
            <Search size={15} className="ts-input-icon-left" aria-hidden="true" />
            <input
              type="text"
              className="ts-input ts-search-input"
              aria-label="Search pulse name or description"
              placeholder="Search pulse name or description..."
              value={searchDraft}
              onChange={(e) => setSearchDraft(e.target.value)}
            />
            {searchDraft && (
              <button
                type="button"
                className="ts-clear-inline-btn"
                aria-label="Clear keyword search"
                onClick={() => {
                  setSearchDraft("");
                  if (filters.q) onFilterChange("q", "");
                }}
              >
                <X size={13} aria-hidden="true" />
              </button>
            )}
          </div>

          <button type="submit" className="ts-btn ts-btn-primary ts-btn-compact">
            <Search size={14} aria-hidden="true" />
            <span>Search</span>
          </button>

          <div className="ts-quick-range-group" role="group" aria-label="Quick modified date range">
            <span className="ts-quick-range-label">Range:</span>
            {QUICK_DAY_OPTIONS.map((days) => (
              <button
                key={days}
                type="button"
                className={
                  activeQuickDays === days
                    ? "ts-btn ts-btn-primary ts-btn-compact ts-mono"
                    : "ts-btn ts-btn-compact ts-mono"
                }
                onClick={() => handleQuickRangeClick(days)}
              >
                {days}d
              </button>
            ))}
          </div>
        </form>

        <div className="ts-filter-grid">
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

          <label className="ts-filter-field" htmlFor="filter-indicator-type">
            <span>Indicator Type</span>
            <select
              id="filter-indicator-type"
              className="ts-select"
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

          <label className="ts-filter-field" htmlFor="filter-modified-from">
            <span>Modified From</span>
            <input
              id="filter-modified-from"
              type="date"
              className="ts-input ts-mono"
              value={filters.modifiedFrom}
              onChange={(e) => onFilterChange("modifiedFrom", e.target.value)}
            />
          </label>

          <label className="ts-filter-field" htmlFor="filter-modified-to">
            <span>Modified To</span>
            <input
              id="filter-modified-to"
              type="date"
              className="ts-input ts-mono"
              value={filters.modifiedTo}
              onChange={(e) => onFilterChange("modifiedTo", e.target.value)}
            />
          </label>

          <div className="ts-filter-actions">
            <button
              type="button"
              className="ts-btn"
              disabled={!activeFilters}
              onClick={() => {
                setSearchDraft("");
                onClearFilters();
              }}
            >
              <RotateCcw size={13} aria-hidden="true" />
              <span>Clear Filters</span>
            </button>
          </div>
        </div>
      </section>

      <section className="ts-card" aria-label="Pulse inventory results">
        {filterOpts.error && (
          <p className="ts-warning-inline">
            Filter options unavailable: {filterOpts.error}
          </p>
        )}

        {!state.loading && !state.error && (
          <div className="ts-results-summary">
            <span className="ts-results-count">
              {formatResultCountLabel({
                total: state.data.total,
                limit: state.data.limit,
                offset: state.data.offset,
                visibleCount: state.data.results.length,
                hasActiveFilters: activeFilters,
              })}
            </span>

            {activeChips.length > 0 && (
              <div className="ts-active-chips" aria-label="Active filters">
                {activeChips.map((chip) => (
                  <span className="ts-filter-chip" key={chip.key}>
                    <span>
                      {chip.label}: {chip.value}
                    </span>
                    <button
                      type="button"
                      className="ts-chip-remove-btn"
                      aria-label={`Remove ${chip.label} filter`}
                      onClick={() => {
                        if (chip.key === "q") setSearchDraft("");
                        onFilterChange(chip.key, "");
                      }}
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {state.loading && <TableSkeleton rows={6} cols={5} />}
        {!state.loading && state.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{state.error}</span>
          </div>
        )}
        {!state.loading && !state.error && state.data.results.length === 0 && (
          <div className="ts-empty-box">
            {activeFilters
              ? "No pulses matched the active filters."
              : "No pulses stored yet."}
          </div>
        )}
        {!state.loading && !state.error && state.data.results.length > 0 && (
          <>
            <div className="ts-table-wrap">
              <table className="ts-table">
                <thead>
                  <tr>
                    <th scope="col">Pulse &amp; Attribution</th>
                    <th scope="col">Author</th>
                    <th scope="col">TLP</th>
                    <th scope="col">Active Indicators</th>
                    <th scope="col">Modified</th>
                  </tr>
                </thead>
                <tbody>
                  {state.data.results.map((pulse) => (
                    <tr key={pulse.id}>
                      <td className="ts-col-pulse">
                        <button
                          type="button"
                          className="ts-btn-link"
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
                        <span className={tlpBadgeClass(pulse.tlp)}>
                          {pulse.tlp || "none"}
                        </span>
                      </td>
                      <td className="ts-mono">{pulse.indicator_count}</td>
                      <td className="ts-mono">{formatTimestamp(pulse.modified)}</td>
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
    </>
  );
}

function BadgeGroup({ label, items, mono = false }) {
  return (
    <div>
      <div className="ts-meta-label">{label}</div>
      {!items || items.length === 0 ? (
        <div className="ts-meta-value">—</div>
      ) : (
        <div className="ts-badge-list">
          {items.map((item) => (
            <span
              key={item}
              className={mono ? "ts-meta-badge ts-mono" : "ts-meta-badge"}
            >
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
    <>
      <section className="ts-card">
        <div className="ts-detail-top-actions">
          <button type="button" className="ts-btn" onClick={onBack}>
            <ArrowLeft size={14} aria-hidden="true" />
            <span>{backLabel}</span>
          </button>
        </div>

        {pulseState.loading && <DetailSkeleton />}
        {!pulseState.loading && pulseState.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{pulseState.error}</span>
          </div>
        )}
        {!pulseState.loading && !pulseState.error && pulseState.pulse && (
          <>
            <div className="ts-meta-grid">
              <div>
                <div className="ts-meta-label">Name</div>
                <div className="ts-meta-value">{pulseState.pulse.name || "—"}</div>
              </div>
              <div>
                <div className="ts-meta-label">Pulse ID</div>
                <div className="ts-meta-value ts-mono ts-wrap-break">
                  {pulseState.pulse.id}
                </div>
              </div>
              <div>
                <div className="ts-meta-label">Author</div>
                <div className="ts-meta-value">{pulseState.pulse.author_name || "—"}</div>
              </div>
              <div>
                <div className="ts-meta-label">Adversary</div>
                <div className="ts-meta-value">{pulseState.pulse.adversary || "—"}</div>
              </div>
              <div>
                <div className="ts-meta-label">TLP</div>
                <div className="ts-meta-value">
                  <span className={tlpBadgeClass(pulseState.pulse.tlp)}>
                    {pulseState.pulse.tlp || "none"}
                  </span>
                </div>
              </div>
              <div>
                <div className="ts-meta-label">Active Indicators</div>
                <div className="ts-meta-value ts-mono">{pulseState.pulse.indicator_count}</div>
              </div>
              <div>
                <div className="ts-meta-label">Modified</div>
                <div className="ts-meta-value ts-mono">
                  {formatTimestamp(pulseState.pulse.modified)}
                </div>
              </div>
              <div>
                <div className="ts-meta-label">Feed Origin</div>
                <div className="ts-meta-value ts-mono">AlienVault OTX</div>
              </div>
            </div>

            <p className="ts-description">
              {pulseState.pulse.description || "No description provided."}
            </p>

            <div className="ts-detail-meta-sections">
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
              <BadgeGroup
                label="MITRE ATT&CK IDs"
                items={pulseState.pulse.attack_ids}
                mono
              />
            </div>
          </>
        )}
      </section>

      <section className="ts-card" aria-label="Pulse active indicators">
        <div className="ts-card-header">
          <div>
            <h2 className="ts-card-title">Active Indicators</h2>
            <p className="ts-card-subtitle">
              IOCs extracted from AlienVault OTX (excluding soft-deleted rows)
            </p>
          </div>
          <PageSizeControl
            id="ind-limit"
            value={limit}
            onChange={(nextLimit) => {
              setLimit(nextLimit);
              setOffset(0);
            }}
          />
        </div>

        {indState.loading && <TableSkeleton rows={5} cols={5} />}
        {!indState.loading && indState.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{indState.error}</span>
          </div>
        )}
        {!indState.loading && !indState.error && indState.data.results.length === 0 && (
          <div className="ts-empty-box">No active indicators for this pulse.</div>
        )}
        {!indState.loading && !indState.error && indState.data.results.length > 0 && (
          <>
            <div className="ts-table-wrap">
              <table className="ts-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Indicator</th>
                    <th scope="col">Type</th>
                    <th scope="col">Active</th>
                    <th scope="col">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {indState.data.results.map((ind) => (
                    <tr key={ind.id}>
                      <td className="ts-mono">{ind.id}</td>
                      <td>
                        <code className="ts-mono ts-wrap-break">{ind.indicator}</code>
                      </td>
                      <td className="ts-mono">{ind.type || "—"}</td>
                      <td>{ind.is_active ? "Yes" : "No"}</td>
                      <td className="ts-mono">{formatTimestamp(ind.created)}</td>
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
      </section>
    </>
  );
}

function IndicatorSearchView({
  inputValue,
  submittedValue,
  limit,
  offset,
  onInputChange,
  onSubmitSearch,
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
    <section className="ts-card" aria-label="Exact-match indicator lookup">
      <div className="ts-card-header">
        <div>
          <h2 className="ts-card-title">Exact-Match Indicator Lookup</h2>
          <p className="ts-card-subtitle">
            Query exact IPv4/IPv6 addresses, domains, URLs, or file hashes across active IOCs
          </p>
        </div>
      </div>

      <form className="ts-indicator-search-form" onSubmit={handleSubmit}>
        <div className="ts-search-input-wrap ts-indicator-search-input">
          <Crosshair size={15} className="ts-input-icon-left" aria-hidden="true" />
          <input
            type="text"
            className="ts-input ts-search-input ts-mono"
            aria-label="Exact indicator value"
            placeholder="Enter exact IP, domain, URL, or file hash..."
            value={inputValue}
            onChange={(e) => onInputChange(e.target.value)}
          />
          {inputValue && (
            <button
              type="button"
              className="ts-clear-inline-btn"
              aria-label="Clear indicator input"
              onClick={() => onInputChange("")}
            >
              <X size={13} aria-hidden="true" />
            </button>
          )}
        </div>
        <button
          type="submit"
          className="ts-btn ts-btn-primary"
          disabled={!inputValue.trim()}
        >
          <Search size={14} aria-hidden="true" />
          <span>Search</span>
        </button>
      </form>

      {!submittedValue && (
        <div className="ts-empty-box">
          Enter an exact indicator value to find matching AlienVault OTX pulses.
        </div>
      )}
      {submittedValue && state.loading && <TableSkeleton rows={5} cols={6} />}
      {submittedValue && !state.loading && state.error && (
        <div className="ts-error-box">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{state.error}</span>
        </div>
      )}
      {submittedValue &&
        !state.loading &&
        !state.error &&
        state.data &&
        state.data.results.length === 0 && (
          <div className="ts-empty-box">
            No active pulses matched <code className="ts-mono">{submittedValue}</code>.
          </div>
        )}
      {submittedValue &&
        !state.loading &&
        !state.error &&
        state.data &&
        state.data.results.length > 0 && (
          <>
            <div className="ts-table-wrap">
              <table className="ts-table">
                <thead>
                  <tr>
                    <th scope="col">Indicator</th>
                    <th scope="col">Type</th>
                    <th scope="col">Active</th>
                    <th scope="col">Pulse</th>
                    <th scope="col">TLP</th>
                    <th scope="col">Modified</th>
                  </tr>
                </thead>
                <tbody>
                  {state.data.results.map((match) => (
                    <tr key={`${match.pulse.id}:${match.indicator.id}`}>
                      <td>
                        <code className="ts-mono ts-wrap-break">
                          {match.indicator.indicator}
                        </code>
                      </td>
                      <td className="ts-mono">{match.indicator.type || "—"}</td>
                      <td>{match.indicator.is_active ? "Yes" : "No"}</td>
                      <td>
                        <button
                          type="button"
                          className="ts-btn-link"
                          onClick={() => onSelectPulse(match.pulse.id)}
                        >
                          {match.pulse.name || match.pulse.id}
                        </button>
                      </td>
                      <td>
                        <span className={tlpBadgeClass(match.pulse.tlp)}>
                          {match.pulse.tlp || "none"}
                        </span>
                      </td>
                      <td className="ts-mono">{formatTimestamp(match.pulse.modified)}</td>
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

function AnalyticsView({ days, limit, reloadNonce }) {
  const [state, setState] = useState({
    loading: true,
    error: "",
    timeline: [],
    granularity: days === 0 ? "month" : "day",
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
      fetchIndicatorTypes({ days, limit: 20, signal: controller.signal }),
      fetchTopMalwareFamilies({ days, limit, signal: controller.signal }),
      fetchTopCountries({ days, limit, signal: controller.signal }),
      fetchTopIndustries({ days, limit, signal: controller.signal }),
    ])
      .then(([timelineRes, typesRes, malwareRes, countriesRes, industriesRes]) => {
        setState({
          loading: false,
          error: "",
          timeline: timelineRes.results || [],
          granularity: timelineRes.granularity || (days === 0 ? "month" : "day"),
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

  const { pulsesInWindow, totalActiveIndicators, topType, topMalware } = computeAnalyticsKPIs({
    timeline: state.timeline,
    indicatorTypes: state.indicatorTypes,
    malwareFamilies: state.malwareFamilies,
  });
  const windowLabel = formatWindowLabel(days);

  return (
    <>
      <div className="ts-notice-banner" role="note">
        <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
        <span>
          Source: AlienVault OTX. Analytics cover only collected pulses currently stored in
          PostgreSQL and synced to ClickHouse (excluding soft-deleted indicators).
        </span>
      </div>

      {state.loading && <AnalyticsSkeleton />}
      {!state.loading && state.error && (
        <div className="ts-error-box">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{state.error}</span>
        </div>
      )}
      {!state.loading && !state.error && (
        <>
          <section className="ts-kpi-grid" aria-label="Analytics summary metrics">
            <article className="ts-card ts-kpi-card">
              <div className="ts-kpi-head">
                <span>Pulses in Window</span>
                <Activity size={15} className="ts-kpi-icon" aria-hidden="true" />
              </div>
              <div className="ts-kpi-value-row">
                <span className="ts-kpi-value ts-mono">{pulsesInWindow.toLocaleString()}</span>
                <span className="ts-kpi-meta">{windowLabel}</span>
              </div>
            </article>

            <article className="ts-card ts-kpi-card">
              <div className="ts-kpi-head">
                <span>Active IOCs</span>
                <Crosshair size={15} className="ts-kpi-icon" aria-hidden="true" />
              </div>
              <div className="ts-kpi-value-row">
                <span className="ts-kpi-value ts-mono">
                  {totalActiveIndicators.toLocaleString()}
                </span>
                <span className="ts-kpi-meta">{windowLabel}</span>
              </div>
            </article>

            <article className="ts-card ts-kpi-card">
              <div className="ts-kpi-head">
                <span>Top Indicator Type</span>
                <Layers size={15} className="ts-kpi-icon" aria-hidden="true" />
              </div>
              <div className="ts-kpi-value-row">
                <span className="ts-kpi-value ts-kpi-value-sm ts-mono">
                  {topType ? topType.name : "—"}
                </span>
                <span className="ts-kpi-meta">
                  {topType ? `${topType.count.toLocaleString()} IOCs` : windowLabel}
                </span>
              </div>
            </article>

            <article className="ts-card ts-kpi-card">
              <div className="ts-kpi-head">
                <span>Leading Malware</span>
                <ShieldAlert size={15} className="ts-kpi-icon" aria-hidden="true" />
              </div>
              <div className="ts-kpi-value-row">
                <span className="ts-kpi-value ts-kpi-value-sm">
                  {topMalware ? topMalware.name : "—"}
                </span>
                <span className="ts-kpi-meta">
                  {topMalware ? `${topMalware.count.toLocaleString()} pulses` : windowLabel}
                </span>
              </div>
            </article>
          </section>

          <section className="ts-analytics-main-grid" aria-label="Time series and indicator mix">
            <TimelineBarChart
              days={days}
              granularity={state.granularity}
              points={state.timeline}
            />
            <IndicatorTypesDonutCard days={days} rows={state.indicatorTypes} />
          </section>

          <section className="ts-analytics-bars-grid" aria-label="Ranked threat distributions">
            <RankedBarCard
              title="Top Malware Families"
              subtitle={`Top ${limit} malware families (${windowLabel})`}
              rows={state.malwareFamilies}
              emptyLabel="No malware family metadata recorded."
              tone="red"
            />
            <RankedBarCard
              title="Top Targeted Countries"
              subtitle={`Top ${limit} targeted regions (${windowLabel})`}
              rows={state.countries}
              emptyLabel="No targeted country metadata recorded."
              tone="sky"
            />
            <RankedBarCard
              title="Top Targeted Industries"
              subtitle={`Top ${limit} targeted sectors (${windowLabel})`}
              rows={state.industries}
              emptyLabel="No targeted industry metadata recorded."
              tone="orange"
            />
          </section>
        </>
      )}
    </>
  );
}

export default function App() {
  const [theme, setTheme] = useState(loadInitialTheme);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [askPanelOpen, setAskPanelOpen] = useState(false);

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

  // Global Analytics controls in sticky Topbar.
  const [analyticsDays, setAnalyticsDays] = useState(30);
  const [analyticsLimit, setAnalyticsLimit] = useState(10);
  const [analyticsReloadNonce, setAnalyticsReloadNonce] = useState(0);

  const [health, setHealth] = useState({ status: "checking", label: "Checking DB..." });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage errors.
    }
  }, [theme]);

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

  const pageMeta =
    screen === "pulses"
      ? { title: "Subscribed Pulses", subtitle: "PostgreSQL pulse inventory" }
      : screen === "pulse-detail"
        ? { title: "Pulse Details", subtitle: selectedPulseId }
        : screen === "indicator-search"
          ? { title: "Exact-Match Indicator Search", subtitle: "Active IOC lookup" }
          : { title: "Threat Analytics", subtitle: "ClickHouse telemetry" };

  useEffect(() => {
    document.title = `${pageMeta.title} — ThreatScope`;
  }, [pageMeta.title]);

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

  const handleApplyAskFilters = useCallback((patch) => {
    setPulseFilters({ ...EMPTY_PULSE_FILTERS, ...patch });
    setPulseOffset(0);
    setScreen("pulses");
  }, []);

  const activeNavTab = screen === "pulse-detail" ? returnScreen : screen;
  const backLabel =
    returnScreen === "indicator-search" ? "Back to Search Results" : "Back to Pulses";

  let topbarControls = null;
  if (screen === "pulses") {
    topbarControls = (
      <PageSizeControl
        id="pulse-limit"
        value={pulseLimit}
        onChange={(nextLimit) => {
          setPulseLimit(nextLimit);
          setPulseOffset(0);
        }}
      />
    );
  } else if (screen === "indicator-search") {
    topbarControls = (
      <PageSizeControl
        id="search-limit"
        value={searchLimit}
        onChange={(nextLimit) => {
          setSearchLimit(nextLimit);
          setSearchOffset(0);
        }}
      />
    );
  } else if (screen === "analytics") {
    topbarControls = (
      <>
        <label className="ts-inline-label" htmlFor="analytics-days">
          <span>Window</span>
          <select
            id="analytics-days"
            className="ts-select ts-select-compact ts-mono"
            value={analyticsDays}
            onChange={(e) => setAnalyticsDays(Number(e.target.value))}
          >
            <option value={7}>Last 7 days</option>
            <option value={30}>Last 30 days</option>
            <option value={90}>Last 90 days</option>
            <option value={0}>All time</option>
          </select>
        </label>
        <label className="ts-inline-label" htmlFor="analytics-limit">
          <span>Top N</span>
          <select
            id="analytics-limit"
            className="ts-select ts-select-compact ts-mono"
            value={analyticsLimit}
            onChange={(e) => setAnalyticsLimit(Number(e.target.value))}
          >
            <option value={10}>Top 10</option>
            <option value={20}>Top 20</option>
            <option value={50}>Top 50</option>
          </select>
        </label>
        <button
          type="button"
          className="ts-btn ts-btn-compact"
          onClick={() => setAnalyticsReloadNonce((n) => n + 1)}
        >
          <RefreshCw size={13} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </>
    );
  }

  return (
    <div className="ts-shell">
      <Sidebar
        activeTab={activeNavTab}
        onNavigate={(tab) => setScreen(tab)}
        health={health}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="ts-workspace">
        <Topbar
          title={pageMeta.title}
          subtitle={pageMeta.subtitle}
          theme={theme}
          onToggleTheme={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          controls={topbarControls}
          askOpen={askPanelOpen}
          onToggleAsk={() => setAskPanelOpen((prev) => !prev)}
        />

        <div className="ts-workspace-body">
          <main className="ts-main">
          {screen === "pulses" && (
            <PulseListView
              limit={pulseLimit}
              offset={pulseOffset}
              filters={pulseFilters}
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
              onOffsetChange={setSearchOffset}
              onSelectPulse={(id) => openPulseDetail(id, "indicator-search")}
            />
          )}

          {screen === "analytics" && (
            <AnalyticsView
              days={analyticsDays}
              limit={analyticsLimit}
              reloadNonce={analyticsReloadNonce}
            />
          )}
          </main>

          <AskPanel
            open={askPanelOpen}
            onClose={() => setAskPanelOpen(false)}
            screen={screen}
            selectedPulseId={selectedPulseId}
            onApplyFilters={handleApplyAskFilters}
            onSelectPulse={(id) => openPulseDetail(id, screen === "pulse-detail" ? returnScreen : screen)}
          />
        </div>
      </div>
    </div>
  );
}
