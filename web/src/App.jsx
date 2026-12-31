import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Crosshair,
  GitBranch,
  Info,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import {
  fetchCVETrends,
  fetchCollectionStatus,
  fetchHealth,
  fetchIndicatorTypes,
  fetchIOCActivity,
  fetchMitreAttackAnalytics,
  fetchPulse,
  fetchPulseFilters,
  fetchPulseIndicators,
  fetchPulseTimeline,
  fetchPulses,
  fetchPulsesOverTime,
  fetchRelatedPulses,
  fetchThreatCorrelations,
  fetchTopCountries,
  fetchTopIndustries,
  fetchTopMalwareFamilies,
  lookupIndicator,
} from "./api.js";
import {
  buildActiveFilterChips,
  buildPulseFilterPatch,
  buildZeroResultsDescription,
  computeQuickDateRange,
  EMPTY_PULSE_FILTERS,
  formatResultCountLabel,
  hasActivePulseFilters,
  matchingQuickRangeDays,
  MAX_SEARCHABLE_DROPDOWN_OPTIONS,
  PULSE_SEARCH_DEBOUNCE_MS,
  QUICK_DAY_OPTIONS,
  sliceFilteredOptions,
  summarizeBadges,
} from "./pulseFilters.js";
import { computeAnalyticsKPIs, formatWindowLabel } from "./analyticsHelpers.js";
import {
  formatTimestamp,
  formatTimestampWithRelative,
  tlpBadgeClass,
} from "./pulseDetailHelpers.js";
import { Sidebar } from "./components/Sidebar.jsx";
import { Topbar } from "./components/Topbar.jsx";
import { AskPanel } from "./components/AskPanel.jsx";
import { GeoThreatCard } from "./components/GeoThreatCard.jsx";
import {
  IndicatorsInvestigationTab,
  InvestigationOverviewTab,
  MitreAttackTab,
  RelatedPulsesTab,
  TimelineTab,
} from "./components/PulseInvestigation.jsx";
import {
  CVETrendsSection,
  IndicatorTypesDonutCard,
  IOCActivitySection,
  MitreAttackSection,
  RankedBarCard,
  ThreatCorrelationSection,
  TimelineBarChart,
} from "./components/Charts.jsx";
import {
  AnalyticsSkeleton,
  DetailSkeleton,
  TableSkeleton,
} from "./components/Skeletons.jsx";

const THEME_STORAGE_KEY = "threatscope-theme";

function PulseTimestampStack({ pulse }) {
  const pub = formatTimestampWithRelative(pulse?.created);
  const mod = formatTimestampWithRelative(pulse?.modified);
  const col = formatTimestampWithRelative(pulse?.collected_at);
  return (
    <div className="ts-timestamp-stack">
      <div className="ts-timestamp-line">
        <span className="ts-timestamp-key">Published on</span>
        <span className="ts-mono">{pub.absolute}</span>
        {pub.relative && <span className="ts-timestamp-rel">({pub.relative})</span>}
      </div>
      <div className="ts-timestamp-line">
        <span className="ts-timestamp-key">Last updated</span>
        <span className="ts-mono">{mod.absolute}</span>
        {mod.relative && <span className="ts-timestamp-rel">({mod.relative})</span>}
      </div>
      <div className="ts-timestamp-line">
        <span className="ts-timestamp-key">Collected on</span>
        <span className="ts-mono">{pulse?.collected_at ? col.absolute : "Not recorded"}</span>
        {pulse?.collected_at && col.relative && (
          <span className="ts-timestamp-rel">({col.relative})</span>
        )}
      </div>
    </div>
  );
}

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

  const {
    items: filtered,
    totalMatches,
    hiddenCount,
  } = sliceFilteredOptions(options, query, MAX_SEARCHABLE_DROPDOWN_OPTIONS);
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
        <span className="ts-searchable-chevron" aria-hidden="true">
          <ChevronDown size={14} />
        </span>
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
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => selectValue("")}
            >
              <span>{allLabel}</span>
            </button>
          </li>
          {filtered.length === 0 ? (
            <li className="ts-searchable-empty">No matching stored values</li>
          ) : (
            <>
              {filtered.map((opt) => (
                <li key={opt.value}>
                  <button
                    type="button"
                    className={
                      value.toLowerCase() === opt.value.toLowerCase()
                        ? "ts-searchable-option ts-searchable-option-active"
                        : "ts-searchable-option"
                    }
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => selectValue(opt.value)}
                  >
                    <span>{opt.value}</span>
                    <span className="ts-searchable-option-count ts-mono">{opt.count}</span>
                  </button>
                </li>
              ))}
              {hiddenCount > 0 && (
                <li className="ts-searchable-hint">
                  Showing {MAX_SEARCHABLE_DROPDOWN_OPTIONS} of {totalMatches.toLocaleString()} matches
                  — type to narrow
                </li>
              )}
            </>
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
  const [reloadNonce, setReloadNonce] = useState(0);
  const [state, setState] = useState({
    loading: true,
    error: "",
    data: { results: [], total: 0, limit, offset },
  });
  const [filterOpts, setFilterOpts] = useState({
    loading: true,
    error: "",
    data: {
      tags: [],
      countries: [],
      industries: [],
      indicator_types: [],
      malware_families: [],
      cves: [],
      attack_ids: [],
      authors: [],
    },
  });
  const [expandedRelatedId, setExpandedRelatedId] = useState("");
  const [relatedState, setRelatedState] = useState({
    loading: false,
    error: "",
    items: [],
  });
  const relatedAbortRef = useRef(null);

  useEffect(() => {
    return () => {
      if (relatedAbortRef.current) {
        relatedAbortRef.current.abort();
      }
    };
  }, []);

  function handleToggleRelated(pulseId) {
    if (expandedRelatedId === pulseId) {
      if (relatedAbortRef.current) {
        relatedAbortRef.current.abort();
        relatedAbortRef.current = null;
      }
      setExpandedRelatedId("");
      setRelatedState({ loading: false, error: "", items: [] });
      return;
    }

    if (relatedAbortRef.current) {
      relatedAbortRef.current.abort();
    }
    const controller = new AbortController();
    relatedAbortRef.current = controller;

    setExpandedRelatedId(pulseId);
    setRelatedState({ loading: true, error: "", items: [] });

    fetchRelatedPulses(pulseId, { limit: 5, signal: controller.signal })
      .then((res) => {
        setRelatedState({
          loading: false,
          error: "",
          items: Array.isArray(res?.results) ? res.results : [],
        });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setRelatedState({
          loading: false,
          error: err.message || "Failed to load related pulses",
          items: [],
        });
      });
  }

  const normalizedDraft = searchDraft.trim();
  const normalizedCommittedQ = (filters.q || "").trim();
  const isSearchPending = normalizedDraft !== normalizedCommittedQ;
  const isUpdating = isSearchPending || state.loading;

  useEffect(() => {
    setSearchDraft(filters.q || "");
  }, [filters.q]);

  useEffect(() => {
    if (!isSearchPending) {
      return undefined;
    }
    const timer = setTimeout(() => {
      onFilterChange("q", normalizedDraft);
    }, PULSE_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [isSearchPending, normalizedDraft, onFilterChange]);

  const applyFilterPatch = useCallback(
    (patch) => {
      onPatchFilters(
        buildPulseFilterPatch({
          patch,
          currentQ: filters.q,
          searchDraft,
        }),
      );
    },
    [onPatchFilters, filters.q, searchDraft],
  );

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
    let activeController = null;
    const loadSyncStatus = () => {
      if (activeController) {
        activeController.abort();
      }
      const controller = new AbortController();
      activeController = controller;
      fetchCollectionStatus(controller.signal)
        .then((data) => {
          setSyncStatus(data);
        })
        .catch((err) => {
          if (err.name === "AbortError") return;
          setSyncStatus({
            status: "error",
            last_error: err.message || "Unable to load collection status",
          });
        });
    };

    loadSyncStatus();
    const timer = window.setInterval(loadSyncStatus, 30000);
    return () => {
      window.clearInterval(timer);
      if (activeController) activeController.abort();
    };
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
  }, [limit, offset, filters, reloadNonce]);

  const activeFilters = hasActivePulseFilters(filters);
  const activeChips = buildActiveFilterChips(filters);
  const activeQuickDays = matchingQuickRangeDays(filters);
  const zeroResults = buildZeroResultsDescription(filters);

  function handleQuickRangeClick(days) {
    if (activeQuickDays === days) {
      applyFilterPatch({ modifiedFrom: "", modifiedTo: "" });
      return;
    }
    applyFilterPatch(computeQuickDateRange(days));
  }

  function handleSearchSubmit(e) {
    e.preventDefault();
    if (isSearchPending) {
      onFilterChange("q", normalizedDraft);
    } else {
      setReloadNonce((n) => n + 1);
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

          <button
            type="submit"
            className="ts-btn ts-btn-compact"
            title="Auto-searches 300ms after typing; click or press Enter to run immediately"
          >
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
            id="filter-malware"
            label="Malware"
            allLabel="All malware"
            value={filters.malware}
            options={filterOpts.data.malware_families || []}
            onChange={(val) => applyFilterPatch({ malware: val })}
          />

          <SearchableFilterSelect
            id="filter-cve"
            label="CVE"
            allLabel="All CVEs"
            value={filters.cve}
            options={filterOpts.data.cves || []}
            onChange={(val) => applyFilterPatch({ cve: val })}
          />

          <SearchableFilterSelect
            id="filter-attack-id"
            label="MITRE ATT&CK"
            allLabel="All techniques"
            value={filters.attackId}
            options={filterOpts.data.attack_ids || []}
            onChange={(val) => applyFilterPatch({ attackId: val })}
          />

          <label className="ts-filter-field" htmlFor="filter-author">
            <span>Author</span>
            <select
              id="filter-author"
              className="ts-select"
              value={filters.author}
              onChange={(e) => applyFilterPatch({ author: e.target.value })}
            >
              <option value="">All authors</option>
              {(filterOpts.data.authors || []).map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.value} ({opt.count})
                </option>
              ))}
            </select>
          </label>

          <SearchableFilterSelect
            id="filter-tag"
            label="Tag"
            allLabel="All tags"
            value={filters.tag}
            options={filterOpts.data.tags}
            onChange={(val) => applyFilterPatch({ tag: val })}
          />

          <SearchableFilterSelect
            id="filter-country"
            label="Country"
            allLabel="All countries"
            value={filters.country}
            options={filterOpts.data.countries}
            onChange={(val) => applyFilterPatch({ country: val })}
          />

          <SearchableFilterSelect
            id="filter-industry"
            label="Industry"
            allLabel="All industries"
            value={filters.industry}
            options={filterOpts.data.industries}
            onChange={(val) => applyFilterPatch({ industry: val })}
          />

          <label className="ts-filter-field" htmlFor="filter-indicator-type">
            <span>Indicator Type</span>
            <select
              id="filter-indicator-type"
              className="ts-select"
              value={filters.indicatorType}
              onChange={(e) => applyFilterPatch({ indicatorType: e.target.value })}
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
              onChange={(e) => applyFilterPatch({ modifiedFrom: e.target.value })}
            />
          </label>

          <label className="ts-filter-field" htmlFor="filter-modified-to">
            <span>Modified To</span>
            <input
              id="filter-modified-to"
              type="date"
              className="ts-input ts-mono"
              value={filters.modifiedTo}
              onChange={(e) => applyFilterPatch({ modifiedTo: e.target.value })}
            />
          </label>

          <div className="ts-filter-actions">
            <button
              type="button"
              className="ts-btn"
              disabled={!activeFilters && !normalizedDraft}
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

      <GeoThreatCard
        countries={filterOpts.data.countries || []}
        activeCountry={filters.country}
        loading={filterOpts.loading}
        onSelectCountry={(countryVal) =>
          applyFilterPatch({
            country:
              countryVal && filters.country.toLowerCase() === countryVal.toLowerCase()
                ? ""
                : countryVal,
          })
        }
      />

      <section className="ts-card" aria-label="Pulse inventory results">
        {filterOpts.error && (
          <p className="ts-warning-inline">
            Filter options unavailable: {filterOpts.error}
          </p>
        )}

        <div className="ts-results-summary">
          <span
            className={isUpdating ? "ts-results-count ts-results-count-loading" : "ts-results-count"}
            role="status"
            aria-live="polite"
          >
            {isUpdating && <span className="ts-spinner-dot" aria-hidden="true" />}
            <span>
              {state.error && !isUpdating
                ? "Unable to load pulses"
                : formatResultCountLabel({
                    total: state.data.total,
                    limit: state.data.limit,
                    offset: state.data.offset,
                    visibleCount: state.data.results.length,
                    hasActiveFilters: isUpdating ? activeFilters || Boolean(normalizedDraft) : activeFilters,
                    loading: isUpdating,
                  })}
            </span>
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
                      if (chip.key === "q") {
                        setSearchDraft("");
                        onFilterChange("q", "");
                      } else {
                        applyFilterPatch({ [chip.key]: "" });
                      }
                    }}
                  >
                    <X size={12} aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>

        {isUpdating && <TableSkeleton rows={6} cols={5} />}
        {!isUpdating && state.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{state.error}</span>
          </div>
        )}
        {!isUpdating && !state.error && state.data.results.length === 0 && (
          <div className="ts-empty-results" role="status">
            <p className="ts-empty-results-title">{zeroResults.title}</p>
            <p className="ts-empty-results-detail">{zeroResults.detail}</p>
            {zeroResults.chips.length > 0 && (
              <>
                <div className="ts-empty-results-filters" aria-label="Active filters returning zero results">
                  {zeroResults.chips.map((chip) => (
                    <span className="ts-empty-filter-pill ts-mono" key={chip.key}>
                      {chip.label}: {chip.value}
                    </span>
                  ))}
                </div>
                <button
                  type="button"
                  className="ts-btn ts-btn-compact"
                  onClick={() => {
                    setSearchDraft("");
                    onClearFilters();
                  }}
                >
                  <RotateCcw size={13} aria-hidden="true" />
                  <span>Clear all filters</span>
                </button>
              </>
            )}
          </div>
        )}
        {!isUpdating && !state.error && state.data.results.length > 0 && (
          <>
            <div className="ts-table-wrap">
              <table className="ts-table">
                <thead>
                  <tr>
                    <th scope="col">Pulse &amp; Attribution</th>
                    <th scope="col">Author</th>
                    <th scope="col">TLP</th>
                    <th scope="col">Active Indicators</th>
                    <th scope="col">Timestamps (IST)</th>
                  </tr>
                </thead>
                <tbody>
                  {state.data.results.map((pulse) => {
                    const isRelatedOpen = expandedRelatedId === pulse.id;
                    return (
                      <Fragment key={pulse.id}>
                        <tr>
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
                            <div className="ts-row-actions">
                              <button
                                type="button"
                                className={
                                  isRelatedOpen
                                    ? "ts-related-toggle ts-related-toggle-active"
                                    : "ts-related-toggle"
                                }
                                aria-expanded={isRelatedOpen}
                                onClick={() => handleToggleRelated(pulse.id)}
                              >
                                <GitBranch size={12} aria-hidden="true" />
                                <span>{isRelatedOpen ? "Hide Related" : "Related Pulses"}</span>
                              </button>
                            </div>
                          </td>
                          <td>{pulse.author_name || "—"}</td>
                          <td>
                            <span className={tlpBadgeClass(pulse.tlp)}>
                              {pulse.tlp || "none"}
                            </span>
                          </td>
                          <td className="ts-mono">{pulse.indicator_count}</td>
                          <td className="ts-col-timestamps">
                            <PulseTimestampStack pulse={pulse} />
                          </td>
                        </tr>

                        {isRelatedOpen && (
                          <tr className="ts-related-row">
                            <td colSpan={5}>
                              <div className="ts-related-drawer" role="region" aria-label="Related pulses">
                                {relatedState.loading && (
                                  <div className="ts-related-status">Detecting related pulses...</div>
                                )}
                                {!relatedState.loading && relatedState.error && (
                                  <div className="ts-error-box">
                                    <AlertCircle size={14} aria-hidden="true" />
                                    <span>{relatedState.error}</span>
                                  </div>
                                )}
                                {!relatedState.loading &&
                                  !relatedState.error &&
                                  relatedState.items.length === 0 && (
                                    <div className="ts-related-status">
                                      No related pulses share active IOCs, malware, CVEs, or ATT&amp;CK techniques with this pulse.
                                    </div>
                                  )}
                                {!relatedState.loading &&
                                  !relatedState.error &&
                                  relatedState.items.length > 0 && (
                                    <div className="ts-related-list">
                                      {relatedState.items.map((rel) => (
                                        <div key={rel.pulse.id} className="ts-related-item">
                                          <div className="ts-related-item-head">
                                            <button
                                              type="button"
                                              className="ts-btn-link"
                                              onClick={() => onSelectPulse(rel.pulse.id)}
                                            >
                                              {rel.pulse.name || rel.pulse.id}
                                            </button>
                                            <div className="ts-related-item-meta">
                                              <span className={tlpBadgeClass(rel.pulse.tlp)}>
                                                {rel.pulse.tlp || "none"}
                                              </span>
                                              <span className="ts-mono ts-related-score">
                                                Overlap score: {rel.score}
                                              </span>
                                            </div>
                                          </div>
                                          <ul className="ts-related-reasons">
                                            {(rel.reasons || []).map((reason, idx) => (
                                              <li key={idx}>{reason}</li>
                                            ))}
                                          </ul>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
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

function PulseDetailView({
  pulseId,
  backLabel,
  onBack,
  onSelectPulse,
  onOpenAIInvestigate,
  onOpenInSearchTab,
}) {
  const [activeTab, setActiveTab] = useState("overview");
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
  const [relatedState, setRelatedState] = useState({
    loading: true,
    error: "",
    data: { results: [] },
  });
  const [timelineState, setTimelineState] = useState({
    loading: true,
    error: "",
    data: null,
  });
  const [selectedIOC, setSelectedIOC] = useState(null);
  const [iocLookupState, setIocLookupState] = useState({
    loading: false,
    error: "",
    data: null,
  });

  useEffect(() => {
    setOffset(0);
    setActiveTab("overview");
    setSelectedIOC(null);
    setIocLookupState({ loading: false, error: "", data: null });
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

  useEffect(() => {
    const controller = new AbortController();
    setRelatedState({ loading: true, error: "", data: { results: [] } });
    setTimelineState({ loading: true, error: "", data: null });

    fetchRelatedPulses(pulseId, { limit: 10, signal: controller.signal })
      .then((data) => {
        setRelatedState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setRelatedState({
          loading: false,
          error: err.message || "Failed to load related pulses",
          data: { results: [] },
        });
      });

    fetchPulseTimeline(pulseId, controller.signal)
      .then((data) => {
        setTimelineState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setTimelineState({
          loading: false,
          error: err.message || "Failed to load pulse timeline",
          data: null,
        });
      });

    return () => controller.abort();
  }, [pulseId]);

  useEffect(() => {
    if (!selectedIOC?.indicator) {
      setIocLookupState({ loading: false, error: "", data: null });
      return undefined;
    }
    const controller = new AbortController();
    setIocLookupState({ loading: true, error: "", data: null });

    lookupIndicator({
      value: selectedIOC.indicator,
      limit: 20,
      offset: 0,
      signal: controller.signal,
    })
      .then((data) => {
        setIocLookupState({ loading: false, error: "", data });
      })
      .catch((err) => {
        if (err.name === "AbortError") return;
        setIocLookupState({
          loading: false,
          error: err.message || "Failed to investigate indicator",
          data: null,
        });
      });

    return () => controller.abort();
  }, [selectedIOC]);

  const pulse = pulseState.pulse;
  const attackCount = pulse
    ? (pulse.attack_details || pulse.attack_ids || []).length
    : 0;
  const relatedCount = (relatedState.data?.results || []).length;
  const timelineCount = (timelineState.data?.events || []).length;

  return (
    <div className="ts-pulse-investigation">
      <section className="ts-card">
        <div className="ts-detail-top-actions">
          <button type="button" className="ts-btn" onClick={onBack}>
            <ArrowLeft size={14} aria-hidden="true" />
            <span>{backLabel}</span>
          </button>

          <button type="button" className="ts-btn ts-btn-primary" onClick={onOpenAIInvestigate}>
            <Sparkles size={14} aria-hidden="true" />
            <span>AI Investigate</span>
          </button>
        </div>

        {pulseState.loading && <DetailSkeleton />}
        {!pulseState.loading && pulseState.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{pulseState.error}</span>
          </div>
        )}
        {!pulseState.loading && !pulseState.error && pulse && (
          <div className="ts-inv-header-summary">
            <div className="ts-inv-title-row">
              <h2 className="ts-inv-title">{pulse.name || pulse.id}</h2>
              <div className="ts-inv-header-badges">
                <span className={tlpBadgeClass(pulse.tlp)} title="TLP information-sharing restriction">
                  TLP: {pulse.tlp || "none"}
                </span>
              </div>
            </div>

            <div className="ts-inv-quick-stats">
              <span className="ts-stat-pill ts-mono">ID: {pulse.id}</span>
              <span className="ts-stat-pill ts-mono">
                {Number(pulse.indicator_count || 0).toLocaleString()} active IOCs
              </span>
              <span className="ts-stat-pill ts-mono">
                Published on: {formatTimestamp(pulse.created)}
                {formatTimestampWithRelative(pulse.created).relative
                  ? ` (${formatTimestampWithRelative(pulse.created).relative})`
                  : ""}
              </span>
              <span className="ts-stat-pill ts-mono">
                Last updated: {formatTimestamp(pulse.modified)}
                {formatTimestampWithRelative(pulse.modified).relative
                  ? ` (${formatTimestampWithRelative(pulse.modified).relative})`
                  : ""}
              </span>
              <span className="ts-stat-pill ts-mono">
                Collected on: {pulse.collected_at ? formatTimestamp(pulse.collected_at) : "Not recorded"}
                {pulse.collected_at && formatTimestampWithRelative(pulse.collected_at).relative
                  ? ` (${formatTimestampWithRelative(pulse.collected_at).relative})`
                  : ""}
              </span>
            </div>

            <div className="ts-inv-tablist" role="tablist" aria-label="Pulse investigation sections">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "overview"}
                className={
                  activeTab === "overview" ? "ts-inv-tab ts-inv-tab-active" : "ts-inv-tab"
                }
                onClick={() => setActiveTab("overview")}
              >
                <Info size={14} aria-hidden="true" />
                <span>Overview</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "indicators"}
                className={
                  activeTab === "indicators" ? "ts-inv-tab ts-inv-tab-active" : "ts-inv-tab"
                }
                onClick={() => setActiveTab("indicators")}
              >
                <Crosshair size={14} aria-hidden="true" />
                <span>Indicators ({pulse.indicator_count ?? indState.data.total ?? 0})</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "mitre"}
                className={
                  activeTab === "mitre" ? "ts-inv-tab ts-inv-tab-active" : "ts-inv-tab"
                }
                onClick={() => setActiveTab("mitre")}
              >
                <Layers size={14} aria-hidden="true" />
                <span>MITRE ATT&amp;CK ({attackCount})</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "related"}
                className={
                  activeTab === "related" ? "ts-inv-tab ts-inv-tab-active" : "ts-inv-tab"
                }
                onClick={() => setActiveTab("related")}
              >
                <GitBranch size={14} aria-hidden="true" />
                <span>Related Pulses ({relatedState.loading ? "…" : relatedCount})</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "timeline"}
                className={
                  activeTab === "timeline" ? "ts-inv-tab ts-inv-tab-active" : "ts-inv-tab"
                }
                onClick={() => setActiveTab("timeline")}
              >
                <Clock size={14} aria-hidden="true" />
                <span>Timeline ({timelineState.loading ? "…" : timelineCount})</span>
              </button>
            </div>
          </div>
        )}
      </section>

      {!pulseState.loading && !pulseState.error && pulse && (
        <>
          {activeTab === "overview" && <InvestigationOverviewTab pulse={pulse} />}
          {activeTab === "indicators" && (
            <IndicatorsInvestigationTab
              pulse={pulse}
              indState={indState}
              limit={limit}
              onLimitChange={(nextLimit) => {
                setLimit(nextLimit);
                setOffset(0);
              }}
              onOffsetChange={setOffset}
              PageSizeControl={PageSizeControl}
              PaginationBar={PaginationBar}
              selectedIOC={selectedIOC}
              iocLookupState={iocLookupState}
              onSelectIOC={setSelectedIOC}
              onClearIOC={() => setSelectedIOC(null)}
              onSelectPulse={onSelectPulse}
              onOpenInSearchTab={onOpenInSearchTab}
            />
          )}
          {activeTab === "mitre" && <MitreAttackTab pulse={pulse} />}
          {activeTab === "related" && (
            <RelatedPulsesTab relatedState={relatedState} onSelectPulse={onSelectPulse} />
          )}
          {activeTab === "timeline" && <TimelineTab timelineState={timelineState} />}
        </>
      )}
    </div>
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
                    <th scope="col">Timestamps (IST)</th>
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
                      <td className="ts-col-timestamps">
                        <PulseTimestampStack pulse={match.pulse} />
                      </td>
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

function AnalyticsView({ days, limit, reloadNonce, onSelectPulse }) {
  const [state, setState] = useState({
    loading: true,
    error: "",
    timeline: [],
    granularity: days === 0 ? "month" : "day",
    indicatorTypes: [],
    malwareFamilies: [],
    countries: [],
    industries: [],
    cveTrends: null,
    mitreAttack: null,
    iocActivity: null,
    correlations: null,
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
      fetchCVETrends({ days, limit, signal: controller.signal }),
      fetchMitreAttackAnalytics({ days, limit, signal: controller.signal }),
      fetchIOCActivity({ days, limit, signal: controller.signal }),
      fetchThreatCorrelations({ days, limit, signal: controller.signal }),
    ])
      .then(
        ([
          timelineRes,
          typesRes,
          malwareRes,
          countriesRes,
          industriesRes,
          cveRes,
          attackRes,
          iocRes,
          corrRes,
        ]) => {
          setState({
            loading: false,
            error: "",
            timeline: timelineRes.results || [],
            granularity: timelineRes.granularity || (days === 0 ? "month" : "day"),
            indicatorTypes: typesRes.results || [],
            malwareFamilies: malwareRes.results || [],
            countries: countriesRes.results || [],
            industries: industriesRes.results || [],
            cveTrends: cveRes?.data || null,
            mitreAttack: attackRes?.data || null,
            iocActivity: iocRes?.data || null,
            correlations: corrRes?.data || null,
          });
        },
      )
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

          <IOCActivitySection days={days} limit={limit} data={state.iocActivity} />
          <CVETrendsSection days={days} limit={limit} data={state.cveTrends} />
          <MitreAttackSection days={days} limit={limit} data={state.mitreAttack} />
          <ThreatCorrelationSection
            days={days}
            limit={limit}
            data={state.correlations}
            onSelectPulse={onSelectPulse}
          />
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
  const [syncStatus, setSyncStatus] = useState(null);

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

  useEffect(() => {
    let activeController = null;
    const loadSyncStatus = () => {
      if (activeController) {
        activeController.abort();
      }
      const controller = new AbortController();
      activeController = controller;
      fetchCollectionStatus(controller.signal)
        .then((data) => {
          setSyncStatus(data);
        })
        .catch((err) => {
          if (err.name === "AbortError") return;
          setSyncStatus({
            status: "error",
            last_error: err.message || "Unable to load collection status",
          });
        });
    };

    loadSyncStatus();
    const timer = window.setInterval(loadSyncStatus, 30000);
    return () => {
      window.clearInterval(timer);
      if (activeController) activeController.abort();
    };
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
    returnScreen === "indicator-search"
      ? "Back to Search Results"
      : returnScreen === "analytics"
        ? "Back to Threat Analytics"
        : "Back to Pulses";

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
        syncStatus={syncStatus}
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
              onSelectPulse={(nextId) => openPulseDetail(nextId, returnScreen)}
              onOpenAIInvestigate={() => setAskPanelOpen(true)}
              onOpenInSearchTab={(val) => {
                setSearchInput(val);
                setSubmittedSearch(val);
                setSearchOffset(0);
                setScreen("indicator-search");
              }}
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
              onSelectPulse={(id) => openPulseDetail(id, "analytics")}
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
