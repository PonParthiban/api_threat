import { useState } from "react";
import { GitBranch, Info, Layers, ShieldAlert } from "lucide-react";
import {
  formatBucketShortLabel,
  formatCorrelationSignals,
  formatWindowLabel,
  formatWindowPhrase,
  pickAxisTickIndices,
  summarizeIOCLifecycle,
} from "../analyticsHelpers.js";

const DONUT_PALETTE = [
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
  "var(--chart-6)",
];

export function TimelineBarChart({
  days,
  granularity,
  points,
  title = "Pulses Over Time",
  subtitle = "",
  emptyLabel = "No pulse activity recorded in this time window.",
  unitSingular = "pulse",
  unitPlural = "pulses",
  cardClassName = "ts-card ts-analytics-timeline-card",
}) {
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const maxCount = points.reduce((max, item) => Math.max(max, item.count), 0);
  const hoveredPoint = hoveredIdx !== null ? points[hoveredIdx] : null;
  const tickIndices = pickAxisTickIndices(points.length, 6);
  const showInlineCounts = points.length <= 14;
  const bucketLabel = granularity === "month" ? "Monthly" : "Daily";
  const resolvedSubtitle =
    subtitle || `${bucketLabel} collected pulse activity across ${formatWindowPhrase(days)}`;

  return (
    <article className={cardClassName}>
      <header className="ts-card-header">
        <div>
          <h2 className="ts-card-title">{title}</h2>
          <p className="ts-card-subtitle">{resolvedSubtitle}</p>
        </div>

        <div className="ts-chart-hover-readout" aria-live="polite">
          {hoveredPoint ? (
            <span className="ts-mono ts-readout-pill">
              {hoveredPoint.date}: {hoveredPoint.count.toLocaleString()}{" "}
              {hoveredPoint.count === 1 ? unitSingular : unitPlural}
            </span>
          ) : (
            <span className="ts-mono ts-readout-muted">Hover bar for details</span>
          )}
        </div>
      </header>

      {points.length === 0 ? (
        <div className="ts-empty-box">{emptyLabel}</div>
      ) : (
        <div className="ts-timeline-frame">
          <div className="ts-timeline-bars" role="list" aria-label={`${title} counts`}>
            {points.map((point, idx) => {
              const pct = maxCount > 0 ? Math.max(4, Math.round((point.count / maxCount) * 100)) : 0;
              const isHovered = hoveredIdx === idx;
              return (
                <div
                  key={point.date}
                  role="listitem"
                  tabIndex={0}
                  className={isHovered ? "ts-timeline-col ts-timeline-col-active" : "ts-timeline-col"}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onFocus={() => setHoveredIdx(idx)}
                  onBlur={() => setHoveredIdx(null)}
                  title={`${point.date}: ${point.count}`}
                  aria-label={`${point.date}: ${point.count} ${point.count === 1 ? unitSingular : unitPlural}`}
                >
                  {showInlineCounts && (
                    <span className="ts-timeline-count ts-mono">{point.count}</span>
                  )}
                  <div className="ts-timeline-bar-wrap" aria-hidden="true">
                    <div className="ts-timeline-bar" style={{ height: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="ts-timeline-xaxis" aria-hidden="true">
            {tickIndices.map((idx) => (
              <span key={points[idx].date} className="ts-timeline-date ts-mono">
                {formatBucketShortLabel(points[idx].date)}
              </span>
            ))}
          </div>
        </div>
      )}
    </article>
  );
}

export function IndicatorTypesDonutCard({ days, rows }) {
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const totalIndicators = rows.reduce((sum, item) => sum + item.count, 0);
  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  let cumulativeOffset = 0;
  const slices = rows.slice(0, 6).map((item, idx) => {
    const fraction = totalIndicators > 0 ? item.count / totalIndicators : 0;
    const dashLen = fraction * circumference;
    const slice = {
      name: item.name,
      count: item.count,
      pct: Math.round(fraction * 100),
      dashArray: `${dashLen} ${circumference}`,
      dashOffset: -cumulativeOffset,
      color: DONUT_PALETTE[idx % DONUT_PALETTE.length],
    };
    cumulativeOffset += dashLen;
    return slice;
  });

  const activeSlice = hoveredIdx !== null && hoveredIdx < slices.length ? slices[hoveredIdx] : null;
  const activeRow = hoveredIdx !== null ? rows[hoveredIdx] : null;

  return (
    <article className="ts-card ts-analytics-donut-card">
      <header className="ts-card-header">
        <div>
          <h2 className="ts-card-title">Indicator Types</h2>
          <p className="ts-card-subtitle">
            Active IOC breakdown ({formatWindowLabel(days)})
          </p>
        </div>
      </header>

      {rows.length === 0 ? (
        <div className="ts-empty-box">No active indicators available.</div>
      ) : (
        <div className="ts-donut-layout">
          <div className="ts-donut-svg-wrap">
            <svg
              viewBox="0 0 160 160"
              className="ts-donut-svg"
              role="img"
              aria-label="Indicator types donut chart"
            >
              <circle
                cx="80"
                cy="80"
                r={radius}
                fill="none"
                stroke="var(--surface-high)"
                strokeWidth="18"
              />
              {slices.map((slice, idx) => (
                <circle
                  key={slice.name}
                  cx="80"
                  cy="80"
                  r={radius}
                  fill="none"
                  stroke={slice.color}
                  strokeWidth={hoveredIdx === idx ? "22" : "18"}
                  strokeDasharray={slice.dashArray}
                  strokeDashoffset={slice.dashOffset}
                  transform="rotate(-90 80 80)"
                  className="ts-donut-segment"
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                />
              ))}
              <text
                x="80"
                y="76"
                textAnchor="middle"
                fill="var(--text-primary)"
                className="ts-donut-center-num"
              >
                {(activeSlice ? activeSlice.count : activeRow ? activeRow.count : totalIndicators).toLocaleString()}
              </text>
              <text
                x="80"
                y="95"
                textAnchor="middle"
                fill="var(--text-muted)"
                className="ts-donut-center-label"
              >
                {activeRow ? activeRow.name : "ACTIVE IOCS"}
              </text>
            </svg>
          </div>

          <div className="ts-donut-legend">
            {rows.map((item, idx) => {
              const pct = totalIndicators > 0 ? Math.round((item.count / totalIndicators) * 100) : 0;
              const swatchColor =
                idx < DONUT_PALETTE.length ? DONUT_PALETTE[idx] : "var(--text-muted)";
              return (
                <div
                  key={item.name}
                  className={
                    hoveredIdx === idx
                      ? "ts-legend-item ts-legend-item-active"
                      : "ts-legend-item"
                  }
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                >
                  <span className="ts-legend-label">
                    <span
                      className="ts-legend-swatch"
                      style={{ backgroundColor: swatchColor }}
                      aria-hidden="true"
                    />
                    <span className="ts-mono">{item.name}</span>
                  </span>
                  <span className="ts-legend-val ts-mono">
                    {item.count.toLocaleString()} ({pct}%)
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </article>
  );
}

export function RankedBarCard({
  title,
  subtitle,
  rows,
  emptyLabel,
  tone = "green",
}) {
  const [hoveredName, setHoveredName] = useState("");
  const maxCount = rows.reduce((max, item) => Math.max(max, item.count), 0);

  return (
    <article className="ts-card ts-analytics-bar-card">
      <header className="ts-card-header">
        <div>
          <h2 className="ts-card-title">{title}</h2>
          {subtitle && <p className="ts-card-subtitle">{subtitle}</p>}
        </div>
      </header>

      {rows.length === 0 ? (
        <div className="ts-empty-box">{emptyLabel}</div>
      ) : (
        <div className="ts-bar-list">
          {rows.map((item, idx) => {
            const pct = maxCount > 0 ? Math.max(4, Math.round((item.count / maxCount) * 100)) : 0;
            const isHovered = hoveredName === item.name;
            return (
              <div
                key={item.name}
                className={isHovered ? "ts-bar-row ts-bar-row-active" : "ts-bar-row"}
                onMouseEnter={() => setHoveredName(item.name)}
                onMouseLeave={() => setHoveredName("")}
                title={`${item.name}: ${item.count}`}
              >
                <div className="ts-bar-row-head">
                  <span className="ts-bar-label">
                    <span className="ts-bar-rank ts-mono">#{idx + 1}</span>
                    <span>{item.name}</span>
                  </span>
                  <span className="ts-bar-count ts-mono">{item.count.toLocaleString()}</span>
                </div>
                <div className="ts-bar-track" aria-hidden="true">
                  <div
                    className={`ts-bar-fill ts-bar-fill-${tone}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </article>
  );
}

export function CVETrendsSection({ days, limit, data }) {
  const topCVEs = data?.top_cves || [];
  const timeline = data?.timeline || [];
  const granularity = data?.granularity || (days === 0 || days > 90 ? "month" : "day");
  const cvssAvailable = Boolean(data?.cvss_available);
  const severityDistribution = data?.severity_distribution || [];
  const windowLabel = formatWindowLabel(days);

  return (
    <section className="ts-analytics-section" aria-label="CVE trends analytics">
      <div className="ts-analytics-section-head">
        <div>
          <h2 className="ts-section-heading">CVE Trends &amp; Vulnerability Telemetry</h2>
          <p className="ts-card-subtitle">
            Deduplicated CVE mentions across pulse tags, titles and active CVE indicators ({windowLabel})
          </p>
        </div>
        <div className="ts-mini-stat-pills">
          <span className="ts-stat-pill ts-mono">
            {(data?.pulses_with_cves || 0).toLocaleString()} pulses
          </span>
          <span className="ts-stat-pill ts-mono">
            {(data?.distinct_cve_count || 0).toLocaleString()} distinct CVEs
          </span>
        </div>
      </div>

      <div className="ts-analytics-cve-grid">
        <RankedBarCard
          title="Most Observed CVEs"
          subtitle={`Top ${limit} CVEs by pulse count (${windowLabel})`}
          rows={topCVEs}
          emptyLabel="No CVE references recorded in this window."
          tone="orange"
        />

        <TimelineBarChart
          days={days}
          granularity={granularity}
          points={timeline}
          title="CVE Activity Over Time"
          subtitle={`${granularity === "month" ? "Monthly" : "Daily"} pulses referencing CVEs across ${formatWindowPhrase(days)}`}
          emptyLabel="No CVE activity recorded in this window."
          unitSingular="CVE pulse"
          unitPlural="CVE pulses"
          cardClassName="ts-card ts-analytics-bar-card"
        />

        <article className="ts-card ts-analytics-bar-card">
          <header className="ts-card-header">
            <div>
              <h2 className="ts-card-title">CVSS Severity Distribution</h2>
              <p className="ts-card-subtitle">Official CVSS scoring coverage ({windowLabel})</p>
            </div>
            <ShieldAlert size={16} className="ts-kpi-icon" aria-hidden="true" />
          </header>

          {cvssAvailable && severityDistribution.length > 0 ? (
            <div className="ts-bar-list">
              {severityDistribution.map((row) => (
                <div className="ts-bar-row" key={row.name}>
                  <div className="ts-bar-row-head">
                    <span className="ts-bar-label">{row.name}</span>
                    <span className="ts-bar-count ts-mono">{row.count.toLocaleString()}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="ts-honest-notice" role="status">
              <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
              <div>
                <strong>CVSS scores not present in stored data</strong>
                <p>
                  {data?.cvss_note ||
                    "No official CVSS scores are stored in AlienVault OTX pulse or indicator records; showing observed CVE reference activity without fabricated severity ratings."}
                </p>
              </div>
            </div>
          )}
        </article>
      </div>
    </section>
  );
}

export function MitreAttackSection({ days, limit, data }) {
  const tactics = data?.tactics || [];
  const topTechniques = data?.top_techniques || [];
  const [selectedTactic, setSelectedTactic] = useState("");
  const windowLabel = formatWindowLabel(days);
  const maxTacticCount = tactics.reduce((max, item) => Math.max(max, item.pulse_count), 0);

  const activeTacticObj =
    selectedTactic ? tactics.find((t) => t.tactic === selectedTactic) || null : null;
  const displayedTechniques = activeTacticObj ? activeTacticObj.techniques || [] : topTechniques;
  const maxTechCount = displayedTechniques.reduce(
    (max, item) => Math.max(max, item.pulse_count),
    0,
  );

  return (
    <section className="ts-analytics-section" aria-label="MITRE ATT&CK analytics">
      <div className="ts-analytics-section-head">
        <div>
          <h2 className="ts-section-heading">MITRE ATT&amp;CK Analytics</h2>
          <p className="ts-card-subtitle">
            {data?.mapping_note ||
              "Techniques grouped by canonical primary MITRE ATT&CK Enterprise tactic"}
          </p>
        </div>
        <div className="ts-mini-stat-pills">
          <span className="ts-stat-pill ts-mono">
            {(data?.total_mapped_pulses || 0).toLocaleString()} mapped pulses
          </span>
          <span className="ts-stat-pill ts-mono">
            {(data?.distinct_techniques || 0).toLocaleString()} techniques
          </span>
        </div>
      </div>

      <div className="ts-analytics-two-col">
        <article className="ts-card ts-analytics-bar-card">
          <header className="ts-card-header">
            <div>
              <h2 className="ts-card-title">Techniques by Tactic</h2>
              <p className="ts-card-subtitle">
                Click a tactic to inspect its top techniques ({windowLabel})
              </p>
            </div>
            <Layers size={16} className="ts-kpi-icon" aria-hidden="true" />
          </header>

          {tactics.length === 0 ? (
            <div className="ts-empty-box">No MITRE ATT&amp;CK mappings recorded in this window.</div>
          ) : (
            <div className="ts-bar-list">
              {tactics.map((grp) => {
                const pct =
                  maxTacticCount > 0
                    ? Math.max(4, Math.round((grp.pulse_count / maxTacticCount) * 100))
                    : 0;
                const isSelected = activeTacticObj?.tactic === grp.tactic;
                return (
                  <button
                    type="button"
                    key={grp.tactic}
                    className={
                      isSelected
                        ? "ts-bar-row ts-bar-row-btn ts-bar-row-active"
                        : "ts-bar-row ts-bar-row-btn"
                    }
                    onClick={() =>
                      setSelectedTactic((prev) => (prev === grp.tactic ? "" : grp.tactic))
                    }
                  >
                    <div className="ts-bar-row-head">
                      <span className="ts-bar-label">
                        <span>{grp.tactic}</span>
                        <span className="ts-tactic-tech-badge ts-mono">
                          {grp.technique_count} tech
                        </span>
                      </span>
                      <span className="ts-bar-count ts-mono">
                        {grp.pulse_count.toLocaleString()} pulses
                      </span>
                    </div>
                    <div className="ts-bar-track" aria-hidden="true">
                      <div className="ts-bar-fill ts-bar-fill-sky" style={{ width: `${pct}%` }} />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </article>

        <article className="ts-card ts-analytics-bar-card">
          <header className="ts-card-header">
            <div>
              <h2 className="ts-card-title">
                {activeTacticObj
                  ? `${activeTacticObj.tactic} Techniques`
                  : "Top ATT&CK Techniques"}
              </h2>
              <p className="ts-card-subtitle">
                {activeTacticObj
                  ? "Top techniques inside selected tactic"
                  : `Top ${limit} ATT&CK IDs by associated pulses (${windowLabel})`}
              </p>
            </div>
            {activeTacticObj && (
              <button
                type="button"
                className="ts-btn-ghost ts-btn-compact"
                onClick={() => setSelectedTactic("")}
              >
                Show All Top
              </button>
            )}
          </header>

          {displayedTechniques.length === 0 ? (
            <div className="ts-empty-box">No ATT&amp;CK technique data in this window.</div>
          ) : (
            <div className="ts-bar-list">
              {displayedTechniques.map((tech, idx) => {
                const pct =
                  maxTechCount > 0
                    ? Math.max(4, Math.round((tech.pulse_count / maxTechCount) * 100))
                    : 0;
                return (
                  <div className="ts-bar-row" key={`${tech.tactic}-${tech.attack_id}`}>
                    <div className="ts-bar-row-head">
                      <span className="ts-bar-label">
                        <span className="ts-bar-rank ts-mono">#{idx + 1}</span>
                        <span className="ts-mono">{tech.attack_id}</span>
                        {tech.name && <span className="ts-tech-name">{tech.name}</span>}
                        {!activeTacticObj && (
                          <span className="ts-tactic-tech-badge">{tech.tactic}</span>
                        )}
                      </span>
                      <span className="ts-bar-count ts-mono">
                        {tech.pulse_count.toLocaleString()}
                      </span>
                    </div>
                    <div className="ts-bar-track" aria-hidden="true">
                      <div className="ts-bar-fill ts-bar-fill-green" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </article>
      </div>
    </section>
  );
}

export function IOCActivitySection({ days, limit, data }) {
  const lifecycle = summarizeIOCLifecycle(data);
  const topRecurring = data?.top_recurring || [];
  const windowLabel = formatWindowLabel(days);
  const newWindowDays = data?.new_window_days || 30;

  return (
    <section className="ts-analytics-section" aria-label="IOC activity lifecycle">
      <div className="ts-analytics-section-head">
        <div>
          <h2 className="ts-section-heading">IOC Activity &amp; Lifecycle</h2>
          <p className="ts-card-subtitle">
            {data?.activity_note ||
              `Deduplicated active and soft-deleted indicator distribution (${windowLabel})`}
          </p>
        </div>
        <div className="ts-mini-stat-pills">
          <span className="ts-stat-pill ts-mono">
            {(data?.total_active_records || 0).toLocaleString()} active indicator rows
          </span>
        </div>
      </div>

      <div className="ts-ioc-lifecycle-grid">
        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>Newly Observed ({newWindowDays}d)</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {lifecycle.newlyObserved.toLocaleString()}
            </span>
            <span className="ts-kpi-meta">{lifecycle.newlyObservedPct}% of distinct</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>Recurring IOCs (&gt;=2 Pulses)</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">{lifecycle.recurring.toLocaleString()}</span>
            <span className="ts-kpi-meta">{lifecycle.recurringPct}% cross-pulse</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>Single-Pulse IOCs</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">{lifecycle.singlePulse.toLocaleString()}</span>
            <span className="ts-kpi-meta">{lifecycle.singlePulsePct}% unique to 1 pulse</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>Inactive (Soft-Deleted)</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {lifecycle.inactiveSoftDeleted.toLocaleString()}
            </span>
            <span className="ts-kpi-meta">{windowLabel}</span>
          </div>
        </article>
      </div>

      <article className="ts-card">
        <header className="ts-card-header">
          <div>
            <h2 className="ts-card-title">Top Recurring Indicators</h2>
            <p className="ts-card-subtitle">
              Top {limit} active IOCs shared across multiple pulses (rendered as non-clickable text)
            </p>
          </div>
        </header>

        {topRecurring.length === 0 ? (
          <div className="ts-empty-box">No recurring indicators recorded in this window.</div>
        ) : (
          <div className="ts-table-wrap">
            <table className="ts-table">
              <thead>
                <tr>
                  <th scope="col">Indicator</th>
                  <th scope="col">Type</th>
                  <th scope="col">Pulses</th>
                  <th scope="col">First Seen</th>
                  <th scope="col">Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {topRecurring.map((item) => (
                  <tr key={`${item.type}-${item.indicator}`}>
                    <td className="ts-mono ts-ioc-cell">{item.indicator}</td>
                    <td className="ts-mono">{item.type}</td>
                    <td className="ts-mono">{item.pulse_count.toLocaleString()}</td>
                    <td className="ts-mono">{String(item.first_seen || "").slice(0, 10) || "—"}</td>
                    <td className="ts-mono">{String(item.last_seen || "").slice(0, 10) || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </section>
  );
}

export function ThreatCorrelationSection({ days, limit, data, onSelectPulse }) {
  const summary = data?.summary || {};
  const pairs = data?.top_pairs || [];
  const windowLabel = formatWindowLabel(days);

  return (
    <section className="ts-analytics-section" aria-label="Threat correlation analytics">
      <div className="ts-analytics-section-head">
        <div>
          <h2 className="ts-section-heading">Threat Correlation Analytics</h2>
          <p className="ts-card-subtitle">
            Cross-pulse relationships discovered via shared active IOCs, malware families, CVEs and
            ATT&amp;CK techniques ({windowLabel})
          </p>
        </div>
        <div className="ts-mini-stat-pills">
          <span className="ts-stat-pill ts-mono">
            {(summary.total_pairs || 0).toLocaleString()} correlated pairs
          </span>
        </div>
      </div>

      <div className="ts-ioc-lifecycle-grid">
        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>IOC-Linked Pulses</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {(summary.pulses_linked_by_iocs || 0).toLocaleString()}
            </span>
            <span className="ts-kpi-meta">Shared active IOCs</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>Malware-Linked Pulses</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {(summary.pulses_linked_by_malware || 0).toLocaleString()}
            </span>
            <span className="ts-kpi-meta">Shared malware</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>CVE-Linked Pulses</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {(summary.pulses_linked_by_cves || 0).toLocaleString()}
            </span>
            <span className="ts-kpi-meta">Shared CVEs</span>
          </div>
        </article>

        <article className="ts-card ts-kpi-card">
          <div className="ts-kpi-head">
            <span>ATT&amp;CK-Linked Pulses</span>
          </div>
          <div className="ts-kpi-value-row">
            <span className="ts-kpi-value ts-mono">
              {(summary.pulses_linked_by_attack || 0).toLocaleString()}
            </span>
            <span className="ts-kpi-meta">Shared techniques</span>
          </div>
        </article>
      </div>

      <article className="ts-card">
        <header className="ts-card-header">
          <div>
            <h2 className="ts-card-title">Strongest Correlated Pulse Pairs</h2>
            <p className="ts-card-subtitle">
              Top {limit} pulse relationships ranked by combined shared intelligence score
            </p>
          </div>
          <GitBranch size={16} className="ts-kpi-icon" aria-hidden="true" />
        </header>

        {pairs.length === 0 ? (
          <div className="ts-empty-box">
            No cross-pulse correlations detected in this window.
          </div>
        ) : (
          <div className="ts-correlation-list">
            {pairs.map((pair) => {
              const signals = formatCorrelationSignals(pair);
              return (
                <div
                  className="ts-correlation-row"
                  key={`${pair.pulse_a_id}-${pair.pulse_b_id}`}
                >
                  <div className="ts-correlation-pair-head">
                    <div className="ts-correlation-pulses">
                      <button
                        type="button"
                        className="ts-btn-link"
                        onClick={() => onSelectPulse?.(pair.pulse_a_id)}
                      >
                        {pair.pulse_a_name || pair.pulse_a_id}
                      </button>
                      <span className="ts-correlation-link-sep" aria-hidden="true">
                        &harr;
                      </span>
                      <button
                        type="button"
                        className="ts-btn-link"
                        onClick={() => onSelectPulse?.(pair.pulse_b_id)}
                      >
                        {pair.pulse_b_name || pair.pulse_b_id}
                      </button>
                    </div>
                    <span className="ts-stat-pill ts-mono">Score {pair.score}</span>
                  </div>

                  <div className="ts-correlation-signals">
                    {signals.map((sig) => (
                      <span className="ts-tactic-tech-badge" key={sig}>
                        {sig}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </article>
    </section>
  );
}
