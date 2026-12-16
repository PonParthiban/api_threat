import { useEffect, useState } from "react";
import {
  fetchHealth,
  fetchPulse,
  fetchPulseFilters,
  fetchPulseIndicators,
  fetchPulses,
  lookupIndicator,
} from "./api.js";

const EMPTY_FILTERS = {
  tag: "",
  country: "",
  industry: "",
  indicatorType: "",
  modifiedFrom: "",
  modifiedTo: "",
};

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

function PulseListView({
  limit,
  offset,
  filters,
  onLimitChange,
  onOffsetChange,
  onFilterChange,
  onClearFilters,
  onSelectPulse,
}) {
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

  const hasActiveFilters = Boolean(
    filters.tag ||
      filters.country ||
      filters.industry ||
      filters.indicatorType ||
      filters.modifiedFrom ||
      filters.modifiedTo,
  );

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

      <div className="filter-grid">
        <label className="filter-field">
          <span>Tag</span>
          <select
            className="select"
            value={filters.tag}
            onChange={(e) => onFilterChange("tag", e.target.value)}
          >
            <option value="">All tags</option>
            {filterOpts.data.tags.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.value} ({opt.count})
              </option>
            ))}
          </select>
        </label>

        <label className="filter-field">
          <span>Country</span>
          <select
            className="select"
            value={filters.country}
            onChange={(e) => onFilterChange("country", e.target.value)}
          >
            <option value="">All countries</option>
            {filterOpts.data.countries.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.value} ({opt.count})
              </option>
            ))}
          </select>
        </label>

        <label className="filter-field">
          <span>Industry</span>
          <select
            className="select"
            value={filters.industry}
            onChange={(e) => onFilterChange("industry", e.target.value)}
          >
            <option value="">All industries</option>
            {filterOpts.data.industries.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.value} ({opt.count})
              </option>
            ))}
          </select>
        </label>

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
            disabled={!hasActiveFilters}
            onClick={onClearFilters}
          >
            Clear Filters
          </button>
        </div>
      </div>

      {filterOpts.error && (
        <p className="filter-warning">
          Filter options unavailable: {filterOpts.error}
        </p>
      )}

      {state.loading && <div className="status-box">Loading pulses...</div>}
      {!state.loading && state.error && (
        <div className="status-box status-error">{state.error}</div>
      )}
      {!state.loading && !state.error && state.data.results.length === 0 && (
        <div className="status-box">
          {hasActiveFilters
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
                  <th>Name</th>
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
  const [pulseFilters, setPulseFilters] = useState(EMPTY_FILTERS);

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

  function handleFilterChange(field, value) {
    setPulseFilters((prev) => ({ ...prev, [field]: value }));
    setPulseOffset(0);
  }

  function handleClearFilters() {
    setPulseFilters(EMPTY_FILTERS);
    setPulseOffset(0);
  }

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
      </main>
    </div>
  );
}
