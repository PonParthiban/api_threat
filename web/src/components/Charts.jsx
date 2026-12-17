import { useState } from "react";
import {
  formatBucketShortLabel,
  formatWindowLabel,
  formatWindowPhrase,
  pickAxisTickIndices,
} from "../analyticsHelpers.js";

const DONUT_PALETTE = [
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
  "var(--chart-6)",
];

export function TimelineBarChart({ days, granularity, points }) {
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const maxCount = points.reduce((max, item) => Math.max(max, item.count), 0);
  const hoveredPoint = hoveredIdx !== null ? points[hoveredIdx] : null;
  const tickIndices = pickAxisTickIndices(points.length, 6);
  const showInlineCounts = points.length <= 14;
  const bucketLabel = granularity === "month" ? "Monthly" : "Daily";

  return (
    <article className="ts-card ts-analytics-timeline-card">
      <header className="ts-card-header">
        <div>
          <h2 className="ts-card-title">Pulses Over Time</h2>
          <p className="ts-card-subtitle">
            {bucketLabel} collected pulse activity across {formatWindowPhrase(days)}
          </p>
        </div>

        <div className="ts-chart-hover-readout" aria-live="polite">
          {hoveredPoint ? (
            <span className="ts-mono ts-readout-pill">
              {hoveredPoint.date}: {hoveredPoint.count.toLocaleString()}{" "}
              {hoveredPoint.count === 1 ? "pulse" : "pulses"}
            </span>
          ) : (
            <span className="ts-mono ts-readout-muted">Hover bar for details</span>
          )}
        </div>
      </header>

      {points.length === 0 ? (
        <div className="ts-empty-box">No pulse activity recorded in this time window.</div>
      ) : (
        <div className="ts-timeline-frame">
          <div className="ts-timeline-bars" role="list" aria-label="Pulse timeline counts">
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
                  aria-label={`${point.date}: ${point.count} pulses`}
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
