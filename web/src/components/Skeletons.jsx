export function TableSkeleton({ rows = 6, cols = 5 }) {
  return (
    <div className="ts-skeleton-table" aria-busy="true" aria-label="Loading table data">
      {Array.from({ length: rows }).map((_, rowIdx) => (
        <div className="ts-skeleton-row" key={rowIdx}>
          {Array.from({ length: cols }).map((__, colIdx) => (
            <span
              key={colIdx}
              className={colIdx === 0 ? "ts-skeleton-bar ts-skeleton-wide" : "ts-skeleton-bar"}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

export function DetailSkeleton() {
  return (
    <div className="ts-skeleton-detail" aria-busy="true" aria-label="Loading pulse details">
      <div className="ts-meta-grid">
        {Array.from({ length: 6 }).map((_, idx) => (
          <div key={idx} className="ts-meta-cell">
            <span className="ts-skeleton-bar ts-skeleton-short" />
            <span className="ts-skeleton-bar" />
          </div>
        ))}
      </div>
      <div className="ts-skeleton-paragraph">
        <span className="ts-skeleton-bar" />
        <span className="ts-skeleton-bar ts-skeleton-wide" />
      </div>
    </div>
  );
}

export function AnalyticsSkeleton() {
  return (
    <div className="ts-analytics-skeleton" aria-busy="true" aria-label="Loading analytics">
      <div className="ts-kpi-grid">
        {Array.from({ length: 4 }).map((_, idx) => (
          <div key={idx} className="ts-card ts-kpi-card">
            <span className="ts-skeleton-bar ts-skeleton-short" />
            <span className="ts-skeleton-bar ts-skeleton-tall" />
          </div>
        ))}
      </div>
      <div className="ts-analytics-main-grid">
        <div className="ts-card ts-span-8 ts-skeleton-chart" />
        <div className="ts-card ts-span-4 ts-skeleton-chart" />
      </div>
    </div>
  );
}
