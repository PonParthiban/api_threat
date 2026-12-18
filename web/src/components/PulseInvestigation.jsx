import {
  AlertCircle,
  Clock,
  Crosshair,
  ExternalLink,
  GitBranch,
  Info,
  Layers,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  buildIndicatorRelevanceReasons,
  formatSeverityLabel,
  formatTimelinePrecisionLabel,
  formatTimestamp,
  formatTimestampSourceLabel,
  severityBadgeClass,
  tlpBadgeClass,
} from "../pulseDetailHelpers.js";
import { TableSkeleton } from "./Skeletons.jsx";

function MetadataBadgeList({ label, items, mono = false }) {
  const safe = Array.isArray(items) ? items : [];
  return (
    <div className="ts-detail-meta-group">
      <div className="ts-meta-label">{label}</div>
      {safe.length === 0 ? (
        <span className="ts-badge ts-badge-muted">None</span>
      ) : (
        <div className="ts-badges">
          {safe.map((item) => (
            <span className={mono ? "ts-badge ts-mono" : "ts-badge"} key={item}>
              {item}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function InvestigationOverviewTab({ pulse }) {
  const reasons =
    Array.isArray(pulse.severity_reasons) && pulse.severity_reasons.length > 0
      ? pulse.severity_reasons
      : ["Insufficient threat evidence on pulse record"];

  return (
    <div className="ts-inv-overview-stack">
      <section className="ts-card" aria-label="Pulse summary and description">
        <div className="ts-card-header">
          <div>
            <h2 className="ts-card-title">Executive Summary</h2>
            <p className="ts-card-subtitle">Collected pulse intelligence overview</p>
          </div>
        </div>
        <p className="ts-description">
          {pulse.description || "No description provided on this pulse record."}
        </p>

        <div className="ts-meta-grid ts-inv-overview-meta">
          <div>
            <div className="ts-meta-label">Pulse ID</div>
            <div className="ts-meta-value ts-mono ts-wrap-break">{pulse.id}</div>
          </div>
          <div>
            <div className="ts-meta-label">Author</div>
            <div className="ts-meta-value">{pulse.author_name || "—"}</div>
          </div>
          <div>
            <div className="ts-meta-label">Adversary</div>
            <div className="ts-meta-value">{pulse.adversary || "—"}</div>
          </div>
          <div>
            <div className="ts-meta-label">Active Indicators</div>
            <div className="ts-meta-value ts-mono">
              {Number(pulse.indicator_count || 0).toLocaleString()}
            </div>
          </div>
          <div>
            <div className="ts-meta-label">Created</div>
            <div className="ts-meta-value ts-mono">{formatTimestamp(pulse.created)}</div>
          </div>
          <div>
            <div className="ts-meta-label">Modified</div>
            <div className="ts-meta-value ts-mono">{formatTimestamp(pulse.modified)}</div>
          </div>
          <div>
            <div className="ts-meta-label">Feed Origin</div>
            <div className="ts-meta-value ts-mono">AlienVault OTX</div>
          </div>
        </div>
      </section>

      <div className="ts-inv-split-grid">
        <section className="ts-card" aria-label="Threat severity classification">
          <div className="ts-card-header">
            <div>
              <h2 className="ts-card-title">Threat Severity Classification</h2>
              <p className="ts-card-subtitle">
                Heuristic threat assessment (not an official CVSS score; excludes TLP)
              </p>
            </div>
            <ShieldAlert size={16} className="ts-kpi-icon" aria-hidden="true" />
          </div>

          <div className="ts-inv-sev-summary">
            <span className={severityBadgeClass(pulse.severity)}>
              {formatSeverityLabel(pulse.severity)}
            </span>
            <span className="ts-stat-pill ts-mono">
              Heuristic Score: {Number(pulse.severity_score || 0)} pts
            </span>
          </div>

          <ul className="ts-inv-reason-list">
            {reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </section>

        <section className="ts-card" aria-label="Sharing restriction and threat attribution">
          <div className="ts-card-header">
            <div>
              <h2 className="ts-card-title">TLP Marking &amp; Threat Attribution</h2>
              <p className="ts-card-subtitle">
                TLP indicates sharing boundaries separately from severity
              </p>
            </div>
          </div>

          <div className="ts-inv-tlp-row">
            <span className="ts-meta-label">Traffic Light Protocol (Sharing)</span>
            <span className={tlpBadgeClass(pulse.tlp)}>{pulse.tlp || "none"}</span>
          </div>

          <div className="ts-detail-meta-sections">
            <MetadataBadgeList label="Malware Families" items={pulse.malware_families} />
            <MetadataBadgeList label="Targeted Countries" items={pulse.targeted_countries} />
            <MetadataBadgeList label="Industries" items={pulse.industries} />
            <MetadataBadgeList label="Tags" items={pulse.tags} />
            <MetadataBadgeList label="MITRE ATT&CK IDs" items={pulse.attack_ids} mono />
          </div>
        </section>
      </div>
    </div>
  );
}

export function IndicatorsInvestigationTab({
  pulse,
  indState,
  limit,
  onLimitChange,
  onOffsetChange,
  PageSizeControl,
  PaginationBar,
  selectedIOC,
  iocLookupState,
  onSelectIOC,
  onClearIOC,
  onSelectPulse,
  onOpenInSearchTab,
}) {
  const rows = indState.data?.results || [];
  const relevanceReasons = selectedIOC
    ? buildIndicatorRelevanceReasons(iocLookupState.data, selectedIOC, pulse)
    : [];

  return (
    <div className="ts-inv-indicators-stack">
      <section className="ts-card" aria-label="Pulse active indicators">
        <div className="ts-card-header">
          <div>
            <h2 className="ts-card-title">Active Indicators</h2>
            <p className="ts-card-subtitle">
              Click any IOC value to inspect observation history, relevance and associated pulses
              (excluding soft-deleted rows)
            </p>
          </div>
          <PageSizeControl id="ind-limit" value={limit} onChange={onLimitChange} />
        </div>

        {indState.loading && <TableSkeleton rows={5} cols={5} />}
        {!indState.loading && indState.error && (
          <div className="ts-error-box">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{indState.error}</span>
          </div>
        )}
        {!indState.loading && !indState.error && rows.length === 0 && (
          <div className="ts-empty-box">No active indicators for this pulse.</div>
        )}
        {!indState.loading && !indState.error && rows.length > 0 && (
          <>
            <div className="ts-table-wrap">
              <table className="ts-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Indicator (Click to Investigate)</th>
                    <th scope="col">Type</th>
                    <th scope="col">Active</th>
                    <th scope="col">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((ind) => {
                    const isSelected =
                      selectedIOC &&
                      selectedIOC.id === ind.id &&
                      selectedIOC.indicator === ind.indicator;
                    return (
                      <tr key={ind.id} className={isSelected ? "ts-row-selected" : ""}>
                        <td className="ts-mono">{ind.id}</td>
                        <td>
                          <button
                            type="button"
                            className={
                              isSelected ? "ts-ioc-btn ts-ioc-btn-active ts-mono" : "ts-ioc-btn ts-mono"
                            }
                            onClick={() => onSelectIOC(ind)}
                          >
                            {ind.indicator}
                          </button>
                        </td>
                        <td className="ts-mono">{ind.type || "—"}</td>
                        <td>{ind.is_active ? "Yes" : "No"}</td>
                        <td className="ts-mono">{formatTimestamp(ind.created)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <PaginationBar
              total={indState.data.total}
              limit={indState.data.limit}
              offset={indState.data.offset}
              onPageChange={onOffsetChange}
            />
          </>
        )}
      </section>

      {selectedIOC && (
        <section className="ts-card ts-ioc-investigation-panel" aria-label="IOC investigation details">
          <header className="ts-card-header">
            <div>
              <h2 className="ts-card-title">
                IOC Investigation: <code className="ts-mono">{selectedIOC.indicator}</code>
              </h2>
              <p className="ts-card-subtitle">
                Factual database context for type <span className="ts-mono">{selectedIOC.type || "Unknown"}</span>{" "}
                (rendered as non-clickable text; external enrichment not invented)
              </p>
            </div>
            <div className="ts-inv-panel-actions">
              <button
                type="button"
                className="ts-btn ts-btn-compact"
                onClick={() => onOpenInSearchTab(selectedIOC.indicator)}
              >
                <Search size={13} aria-hidden="true" />
                <span>Open in Search Tab</span>
              </button>
              <button
                type="button"
                className="ts-btn-ghost ts-btn-compact"
                aria-label="Close IOC investigation"
                onClick={onClearIOC}
              >
                <X size={14} aria-hidden="true" />
                <span>Close</span>
              </button>
            </div>
          </header>

          {iocLookupState.loading && <TableSkeleton rows={3} cols={3} />}
          {!iocLookupState.loading && iocLookupState.error && (
            <div className="ts-error-box">
              <AlertCircle size={16} aria-hidden="true" />
              <span>{iocLookupState.error}</span>
            </div>
          )}

          {!iocLookupState.loading && !iocLookupState.error && iocLookupState.data && (
            <div className="ts-inv-ioc-grid">
              <div className="ts-meta-grid">
                <div>
                  <div className="ts-meta-label">IOC Type</div>
                  <div className="ts-meta-value ts-mono">
                    {selectedIOC.type ||
                      (iocLookupState.data.observed_types || []).join(", ") ||
                      "—"}
                  </div>
                </div>
                <div>
                  <div className="ts-meta-label">Associated Pulses</div>
                  <div className="ts-meta-value ts-mono">
                    {iocLookupState.data.distinct_pulses || iocLookupState.data.total || 0}
                  </div>
                </div>
                <div>
                  <div className="ts-meta-label">First Observed</div>
                  <div className="ts-meta-value ts-mono">
                    {iocLookupState.data.first_seen
                      ? formatTimestamp(iocLookupState.data.first_seen)
                      : "Unavailable"}
                  </div>
                </div>
                <div>
                  <div className="ts-meta-label">Last Observed</div>
                  <div className="ts-meta-value ts-mono">
                    {iocLookupState.data.last_seen
                      ? formatTimestamp(iocLookupState.data.last_seen)
                      : "Unavailable"}
                  </div>
                </div>
              </div>

              <div className="ts-honest-notice" role="status">
                <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
                <div>
                  <strong>Timestamp Provenance &amp; Why This IOC Matters</strong>
                  <p>{formatTimestampSourceLabel(iocLookupState.data.timestamp_source)}</p>
                  {relevanceReasons.length > 0 && (
                    <ul className="ts-inv-reason-list ts-inv-reason-compact">
                      {relevanceReasons.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div>
                <h3 className="ts-inv-subheading">
                  Pulses Containing This IOC ({iocLookupState.data.total})
                </h3>
                {(iocLookupState.data.results || []).length === 0 ? (
                  <div className="ts-empty-box">No active pulse occurrences found.</div>
                ) : (
                  <div className="ts-related-list">
                    {iocLookupState.data.results.map((match) => {
                      const isCurrent = match.pulse?.id === pulse.id;
                      return (
                        <div
                          className="ts-related-item"
                          key={`${match.indicator?.id}-${match.pulse?.id}`}
                        >
                          <div className="ts-related-item-head">
                            <div className="ts-correlation-pulses">
                              <button
                                type="button"
                                className="ts-btn-link"
                                onClick={() => onSelectPulse(match.pulse.id)}
                              >
                                {match.pulse.name || match.pulse.id}
                              </button>
                              {isCurrent && (
                                <span className="ts-tactic-tech-badge">Current pulse</span>
                              )}
                            </div>
                            <div className="ts-related-item-meta">
                              <span className={severityBadgeClass(match.pulse.severity)}>
                                {formatSeverityLabel(match.pulse.severity)}
                              </span>
                              <span className={tlpBadgeClass(match.pulse.tlp)}>
                                {match.pulse.tlp || "none"}
                              </span>
                              <span className="ts-mono ts-related-score">
                                Modified: {formatTimestamp(match.pulse.modified)}
                              </span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export function MitreAttackTab({ pulse }) {
  const details =
    Array.isArray(pulse.attack_details) && pulse.attack_details.length > 0
      ? pulse.attack_details
      : (pulse.attack_ids || []).map((id) => ({
          attack_id: String(id).trim().toUpperCase(),
          name: "",
          tactic: "Other / Unmapped",
          mapped: false,
          mitre_url: "",
        }));

  const mappedCount = details.filter((d) => d.mapped).length;
  const unmappedCount = details.length - mappedCount;

  return (
    <section className="ts-card" aria-label="MITRE ATT&CK investigation">
      <div className="ts-card-header">
        <div>
          <h2 className="ts-card-title">MITRE ATT&amp;CK Investigation</h2>
          <p className="ts-card-subtitle">
            Mapped Enterprise technique names and primary tactics vs unmapped IDs stored on this
            pulse
          </p>
        </div>
        <div className="ts-mini-stat-pills">
          <span className="ts-stat-pill ts-mono">{mappedCount} mapped</span>
          <span className="ts-stat-pill ts-mono">{unmappedCount} unmapped</span>
        </div>
      </div>

      {details.length === 0 ? (
        <div className="ts-empty-box">No MITRE ATT&amp;CK technique IDs recorded on this pulse.</div>
      ) : (
        <div className="ts-table-wrap">
          <table className="ts-table">
            <thead>
              <tr>
                <th scope="col">Technique ID</th>
                <th scope="col">Technique Name</th>
                <th scope="col">Primary Tactic</th>
                <th scope="col">Mapping Status</th>
                <th scope="col">Official Reference</th>
              </tr>
            </thead>
            <tbody>
              {details.map((item) => (
                <tr key={item.attack_id}>
                  <td className="ts-mono">{item.attack_id}</td>
                  <td>
                    {item.name ? (
                      item.name
                    ) : (
                      <span className="ts-muted-label">Name not in local ATT&amp;CK taxonomy</span>
                    )}
                  </td>
                  <td>
                    <span className="ts-tactic-tech-badge">{item.tactic || "Other / Unmapped"}</span>
                  </td>
                  <td>
                    <span className={item.mapped ? "ts-sev ts-sev-low" : "ts-sev ts-sev-unknown"}>
                      {item.mapped ? "Mapped" : "Unmapped"}
                    </span>
                  </td>
                  <td>
                    {item.mitre_url ? (
                      <a
                        href={item.mitre_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ts-mitre-link"
                      >
                        <span>attack.mitre.org</span>
                        <ExternalLink size={12} aria-hidden="true" />
                      </a>
                    ) : (
                      <span className="ts-muted-label">Unavailable (invalid ID format)</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function RelatedPulsesTab({ relatedState, onSelectPulse }) {
  const results = relatedState.data?.results || [];

  return (
    <section className="ts-card" aria-label="Related pulses investigation">
      <div className="ts-card-header">
        <div>
          <h2 className="ts-card-title">Related Pulses</h2>
          <p className="ts-card-subtitle">
            Connected campaigns sharing active IOCs, malware families, CVEs, or MITRE ATT&amp;CK
            techniques
          </p>
        </div>
        <GitBranch size={16} className="ts-kpi-icon" aria-hidden="true" />
      </div>

      {relatedState.loading && <TableSkeleton rows={4} cols={3} />}
      {!relatedState.loading && relatedState.error && (
        <div className="ts-error-box">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{relatedState.error}</span>
        </div>
      )}
      {!relatedState.loading && !relatedState.error && results.length === 0 && (
        <div className="ts-empty-box">
          No related pulses found sharing active IOCs, malware, CVEs, or ATT&amp;CK IDs.
        </div>
      )}
      {!relatedState.loading && !relatedState.error && results.length > 0 && (
        <div className="ts-related-list">
          {results.map((match) => (
            <div className="ts-related-item" key={match.pulse.id}>
              <div className="ts-related-item-head">
                <button
                  type="button"
                  className="ts-btn-link"
                  onClick={() => onSelectPulse(match.pulse.id)}
                >
                  {match.pulse.name || match.pulse.id}
                </button>
                <div className="ts-related-item-meta">
                  <span className={severityBadgeClass(match.pulse.severity)}>
                    {formatSeverityLabel(match.pulse.severity)}
                  </span>
                  <span className={tlpBadgeClass(match.pulse.tlp)}>{match.pulse.tlp || "none"}</span>
                  <span className="ts-stat-pill ts-mono">Score {match.score}</span>
                </div>
              </div>

              {Array.isArray(match.reasons) && match.reasons.length > 0 && (
                <ul className="ts-related-reasons">
                  {match.reasons.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
              )}

              <div className="ts-correlation-signals">
                {(match.shared_iocs || []).map((ioc) => (
                  <span className="ts-tactic-tech-badge ts-mono" key={`ioc-${ioc}`}>
                    IOC: {ioc}
                  </span>
                ))}
                {(match.shared_malware || []).map((m) => (
                  <span className="ts-tactic-tech-badge" key={`mal-${m}`}>
                    Malware: {m}
                  </span>
                ))}
                {(match.shared_cves || []).map((cve) => (
                  <span className="ts-tactic-tech-badge ts-mono" key={`cve-${cve}`}>
                    {cve}
                  </span>
                ))}
                {(match.shared_attack_ids || []).map((att) => (
                  <span className="ts-tactic-tech-badge ts-mono" key={`att-${att}`}>
                    {att}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export function TimelineTab({ timelineState }) {
  const tl = timelineState.data;
  const events = tl?.events || [];
  const missing = tl?.missing_timestamps || [];

  return (
    <section className="ts-card" aria-label="Chronological pulse timeline">
      <div className="ts-card-header">
        <div>
          <h2 className="ts-card-title">Chronological Activity Timeline</h2>
          <p className="ts-card-subtitle">
            Recorded pulse lifecycle and active indicator observation timestamps (no missing dates
            invented)
          </p>
        </div>
        <Clock size={16} className="ts-kpi-icon" aria-hidden="true" />
      </div>

      {timelineState.loading && <TableSkeleton rows={4} cols={2} />}
      {!timelineState.loading && timelineState.error && (
        <div className="ts-error-box">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{timelineState.error}</span>
        </div>
      )}

      {!timelineState.loading && !timelineState.error && tl && (
        <div className="ts-inv-timeline-stack">
          <div className="ts-meta-grid">
            <div>
              <div className="ts-meta-label">Pulse Created</div>
              <div className="ts-meta-value ts-mono">
                {tl.pulse_created ? formatTimestamp(tl.pulse_created) : "Missing / unavailable"}
              </div>
            </div>
            <div>
              <div className="ts-meta-label">First Indicator</div>
              <div className="ts-meta-value ts-mono">
                {tl.first_indicator_at
                  ? formatTimestamp(tl.first_indicator_at)
                  : "Unavailable"}
              </div>
            </div>
            <div>
              <div className="ts-meta-label">Last Indicator</div>
              <div className="ts-meta-value ts-mono">
                {tl.last_indicator_at
                  ? formatTimestamp(tl.last_indicator_at)
                  : "Unavailable"}
              </div>
            </div>
            <div>
              <div className="ts-meta-label">Pulse Modified</div>
              <div className="ts-meta-value ts-mono">
                {tl.pulse_modified ? formatTimestamp(tl.pulse_modified) : "Missing / unavailable"}
              </div>
            </div>
          </div>

          {missing.length > 0 && (
            <div className="ts-honest-notice" role="status">
              <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
              <div>
                <strong>Missing Timestamp Notice</strong>
                <ul className="ts-inv-reason-list ts-inv-reason-compact">
                  {missing.map((msg) => (
                    <li key={msg}>{msg}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {events.length === 0 ? (
            <div className="ts-empty-box">
              No timestamped pulse or indicator events are recorded on this pulse.
            </div>
          ) : (
            <ol className="ts-chronological-list">
              {events.map((ev, idx) => (
                <li
                  className="ts-chronological-item"
                  key={`${ev.source}-${ev.timestamp_label}-${ev.title}-${idx}`}
                >
                  <div className="ts-chronological-head">
                    <strong>{ev.title}</strong>
                    <div className="ts-related-item-meta">
                      <span className="ts-tactic-tech-badge">
                        {formatTimelinePrecisionLabel(ev.precision)}
                      </span>
                      <span className="ts-stat-pill ts-mono">{ev.timestamp_label}</span>
                    </div>
                  </div>
                  <p className="ts-chronological-detail">{ev.detail}</p>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </section>
  );
}
