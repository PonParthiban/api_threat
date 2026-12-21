import { CheckCircle2, Clock, Cpu, Database, FileCode2, ShieldCheck, Terminal } from "lucide-react";
import {
  formatTraceDuration,
  formatTraceTokens,
  getTraceVisibleSections,
} from "../askHelpers.js";

function prettyJSON(value) {
  if (value == null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function AskTraceInspector({ trace, sources = [], citedSources = [], onSelectPulse }) {
  if (!trace) return null;

  const visible = getTraceVisibleSections(trace);
  const llmCalls = Array.isArray(trace.llm_calls) ? trace.llm_calls : [];
  const citedSet = new Set(Array.isArray(citedSources) ? citedSources : []);

  // Map pulse_id -> { sourceNumber, cited } so retrieval rows clearly indicate LLM contribution.
  const sourceContributionByPulse = new Map();
  if (Array.isArray(sources)) {
    for (const src of sources) {
      if (src && src.pulse_id) {
        sourceContributionByPulse.set(src.pulse_id, {
          sourceNumber: src.source_number,
          cited: Boolean(src.cited || citedSet.has(src.source_number)),
        });
      }
    }
  }

  const req = trace.request || {};
  const cls = trace.classification || null;
  const ret = trace.retrieval || null;
  const ana = trace.analytics || null;
  const fin = trace.final || null;
  const timings = trace.timings || null;

  return (
    <div className="ts-trace-root" aria-label="AI Execution Trace Inspector">
      <div className="ts-trace-banner">
        <span className="ts-trace-banner-title">
          <Terminal size={13} aria-hidden="true" />
          <span>AI Trace Inspector</span>
        </span>
        <span className="ts-trace-duration ts-mono">
          <Clock size={11} aria-hidden="true" />
          <span>{formatTraceDuration(req.total_duration_ms)}</span>
        </span>
      </div>

      {/* 1. Request */}
      {visible.request && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">1. Request</span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-mono">{req.provider || "—"}</span>
              <span className="ts-trace-duration ts-mono">
                {formatTraceDuration(req.total_duration_ms)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            <dl className="ts-trace-kv">
              <dt>Question</dt>
              <dd>{req.question}</dd>
              <dt>Timestamp</dt>
              <dd className="ts-mono">{req.timestamp || "—"}</dd>
              <dt>Provider / Model</dt>
              <dd className="ts-mono">
                {req.provider || "—"} · {req.model || "—"}
              </dd>
              <dt>UI Filters</dt>
              <dd className="ts-mono">
                {[
                  req.country ? `country=${req.country}` : "",
                  req.industry ? `industry=${req.industry}` : "",
                  req.modified_from ? `from=${req.modified_from}` : "",
                  req.modified_to ? `to=${req.modified_to}` : "",
                ]
                  .filter(Boolean)
                  .join(" · ") || "none"}
              </dd>
              <dt>LLM Calls</dt>
              <dd className="ts-mono">{trace.llm_call_count ?? llmCalls.length}</dd>
            </dl>
            {timings && (
              <dl className="ts-trace-kv">
                <dt>External LLM API</dt>
                <dd className="ts-mono">{formatTraceDuration(timings.external_llm_api_wait_ms)}</dd>
                <dt>Go Processing</dt>
                <dd className="ts-mono">{formatTraceDuration(timings.go_request_processing_ms)}</dd>
                {timings.retrieval_ms > 0 && (
                  <>
                    <dt>Rust Retrieval</dt>
                    <dd className="ts-mono">{formatTraceDuration(timings.retrieval_ms)}</dd>
                  </>
                )}
                {timings.clickhouse_query_ms > 0 && (
                  <>
                    <dt>ClickHouse Query</dt>
                    <dd className="ts-mono">{formatTraceDuration(timings.clickhouse_query_ms)}</dd>
                  </>
                )}
                <dt>Parse &amp; Validation</dt>
                <dd className="ts-mono">{formatTraceDuration(timings.parse_and_validation_ms)}</dd>
                {timings.retry_backoff_wait_ms > 0 && (
                  <>
                    <dt>Retry Wait</dt>
                    <dd className="ts-mono">{formatTraceDuration(timings.retry_backoff_wait_ms)}</dd>
                  </>
                )}
              </dl>
            )}
          </div>
        </details>
      )}

      {/* 2. Classification */}
      {visible.classification && cls && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">2. Classification</span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-trace-pill-accent ts-mono">
                {cls.selected_path}
              </span>
              {cls.classification_source && (
                <span className="ts-trace-pill ts-mono">{cls.classification_source}</span>
              )}
              {cls.overridden_by_guard && (
                <span className="ts-trace-pill ts-trace-pill-warn">Guard Override</span>
              )}
              <span className="ts-trace-duration ts-mono">
                {formatTraceDuration(cls.duration_ms)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            <dl className="ts-trace-kv">
              <dt>Selected Path</dt>
              <dd className="ts-mono">{cls.selected_path}</dd>
              <dt>Source</dt>
              <dd className="ts-mono">{cls.classification_source || "—"}</dd>
              <dt>Normalized Intent</dt>
              <dd className="ts-mono">{cls.intent}</dd>
              {cls.metric && (
                <>
                  <dt>Metric</dt>
                  <dd className="ts-mono">
                    {cls.metric} (days={cls.days}, limit={cls.limit})
                  </dd>
                </>
              )}
              {(cls.extracted_country || cls.extracted_industry) && (
                <>
                  <dt>Extracted Scope</dt>
                  <dd className="ts-mono">
                    {[
                      cls.extracted_country ? `country=${cls.extracted_country}` : "",
                      cls.extracted_industry ? `industry=${cls.extracted_industry}` : "",
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </dd>
                </>
              )}
              <dt>Guard Override</dt>
              <dd>{cls.overridden_by_guard ? "Yes — deterministic guard adjusted path" : "No"}</dd>
              {cls.mixed_reason && (
                <>
                  <dt>Reason</dt>
                  <dd>{cls.mixed_reason}</dd>
                </>
              )}
            </dl>
          </div>
        </details>
      )}

      {/* 3. Retrieval Results (only on lookup / no_results paths) */}
      {visible.retrieval && ret && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">
              3. Retrieval Results ({ret.result_count} hit{ret.result_count === 1 ? "" : "s"})
            </span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-mono">
                <Database size={10} aria-hidden="true" />
                <span>{ret.total_candidates} candidate(s)</span>
              </span>
              <span className="ts-trace-duration ts-mono">
                {formatTraceDuration(ret.duration_ms)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            <p className="ts-trace-caption">
              Raw hits returned by Rust BM25/IOC retrieval before prompt truncation or LLM selection.
              Bounded JSON context actually sent to the LLM is shown separately in{" "}
              <strong>LLM Input</strong>.
            </p>
            <dl className="ts-trace-kv">
              <dt>Service URL</dt>
              <dd className="ts-mono">{ret.service_url || "in-memory / test double"}</dd>
              <dt>Query Sent</dt>
              <dd className="ts-mono">{ret.query}</dd>
              <dt>Returned / Candidates</dt>
              <dd className="ts-mono">
                {ret.result_count} / {ret.total_candidates}
              </dd>
            </dl>

            {Array.isArray(ret.hits) && ret.hits.length > 0 ? (
              <div className="ts-trace-table-wrap">
                <table className="ts-trace-table">
                  <thead>
                    <tr>
                      <th>Pulse</th>
                      <th>BM25</th>
                      <th>Matched</th>
                      <th>Contribution</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ret.hits.map((hit) => {
                      const contrib = sourceContributionByPulse.get(hit.pulse_id);
                      return (
                        <tr key={hit.pulse_id}>
                          <td>
                            <div className="ts-trace-hit-title">
                              {onSelectPulse ? (
                                <button
                                  type="button"
                                  className="ts-trace-link-btn"
                                  onClick={() => onSelectPulse(hit.pulse_id)}
                                >
                                  {hit.name || hit.pulse_id}
                                </button>
                              ) : (
                                <span>{hit.name || hit.pulse_id}</span>
                              )}
                            </div>
                            <div className="ts-mono ts-trace-sub">{hit.pulse_id}</div>
                            {(hit.tags?.length > 0 ||
                              hit.targeted_countries?.length > 0 ||
                              hit.industries?.length > 0) && (
                              <div className="ts-trace-meta-row">
                                {hit.tags?.slice(0, 4).map((t) => (
                                  <span key={`tag-${t}`} className="ts-trace-tag">
                                    #{t}
                                  </span>
                                ))}
                                {hit.targeted_countries?.slice(0, 2).map((c) => (
                                  <span key={`cty-${c}`} className="ts-trace-tag">
                                    {c}
                                  </span>
                                ))}
                                {hit.industries?.slice(0, 2).map((ind) => (
                                  <span key={`ind-${ind}`} className="ts-trace-tag">
                                    {ind}
                                  </span>
                                ))}
                              </div>
                            )}
                            {hit.snippet && <div className="ts-trace-snippet">{hit.snippet}</div>}
                          </td>
                          <td className="ts-mono">
                            {Number.isFinite(Number(hit.score)) ? Number(hit.score).toFixed(2) : "—"}
                          </td>
                          <td className="ts-mono">
                            {Array.isArray(hit.matched_on) && hit.matched_on.length > 0
                              ? hit.matched_on.join(", ")
                              : "—"}
                          </td>
                          <td>
                            {contrib?.cited ? (
                              <span className="ts-trace-pill ts-trace-pill-ok ts-mono">
                                [{contrib.sourceNumber}] Cited
                              </span>
                            ) : contrib ? (
                              <span className="ts-trace-pill ts-mono">
                                [{contrib.sourceNumber}] Sent (uncited)
                              </span>
                            ) : (
                              <span className="ts-trace-pill">Not sent</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="ts-trace-caption">No candidate pulses returned by Rust retrieval.</p>
            )}
          </div>
        </details>
      )}

      {/* 4. Analytics Data (only on count_or_rank path) */}
      {visible.analytics && ana && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">4. Analytics Data</span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-mono">{ana.metric}</span>
              {ana.deterministic_fallback_used && (
                <span className="ts-trace-pill ts-trace-pill-warn">Deterministic Fallback</span>
              )}
              <span className="ts-trace-duration ts-mono">
                {formatTraceDuration(ana.duration_ms)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            <dl className="ts-trace-kv">
              <dt>Query Method</dt>
              <dd className="ts-mono">{ana.query_method}</dd>
              <dt>Metric / Window</dt>
              <dd className="ts-mono">
                {ana.metric} · {ana.window} (days={ana.days})
              </dd>
              <dt>Primary Total</dt>
              <dd className="ts-mono">{Number(ana.total_result || 0).toLocaleString()}</dd>
              <dt>Fallback Used</dt>
              <dd>
                {ana.deterministic_fallback_used
                  ? "Yes — Go formatted verified ClickHouse counts"
                  : "No — verified LLM phrasing kept"}
              </dd>
            </dl>
            {Array.isArray(ana.items) && ana.items.length > 0 && (
              <div className="ts-trace-table-wrap">
                <table className="ts-trace-table">
                  <thead>
                    <tr>
                      <th>Item / Bucket</th>
                      <th>Count</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ana.items.map((item) => (
                      <tr key={item.name}>
                        <td>{item.name}</td>
                        <td className="ts-mono">{Number(item.count || 0).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </details>
      )}

      {/* 5. LLM Input */}
      {visible.llmInput && (
        <details className="ts-trace-section">
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">
              5. LLM Input ({llmCalls.length} call{llmCalls.length === 1 ? "" : "s"})
            </span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-mono">
                <Cpu size={10} aria-hidden="true" />
                <span>{llmCalls.map((c) => c.operation).join(" → ")}</span>
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            {llmCalls.map((call, idx) => (
              <div key={`${call.operation}-in-${idx}`} className="ts-trace-call-card">
                <div className="ts-trace-call-head">
                  <span className="ts-trace-pill ts-trace-pill-accent ts-mono">
                    {call.operation}
                  </span>
                  <span className="ts-mono ts-trace-sub">
                    {call.provider} · {call.model}
                  </span>
                  <span className="ts-trace-duration ts-mono">
                    {formatTraceDuration(call.duration_ms)}
                  </span>
                </div>

                <details className="ts-trace-code-details">
                  <summary>
                    <FileCode2 size={11} aria-hidden="true" />
                    <span>System Prompt</span>
                  </summary>
                  <pre className="ts-trace-pre">{call.system_prompt}</pre>
                </details>

                <details className="ts-trace-code-details" open={call.operation !== "classification"}>
                  <summary>
                    <FileCode2 size={11} aria-hidden="true" />
                    <span>
                      {call.context_payload
                        ? "Exact Bounded User Prompt & Context Sent to LLM"
                        : "User Prompt"}
                    </span>
                  </summary>
                  <pre className="ts-trace-pre">{call.context_payload || call.user_prompt}</pre>
                </details>
              </div>
            ))}
          </div>
        </details>
      )}

      {/* 6. LLM Output */}
      {visible.llmOutput && (
        <details className="ts-trace-section">
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">6. LLM Output</span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-mono">
                {formatTraceTokens(llmCalls[llmCalls.length - 1]?.token_usage)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            {llmCalls.map((call, idx) => (
              <div key={`${call.operation}-out-${idx}`} className="ts-trace-call-card">
                <div className="ts-trace-call-head">
                  <span className="ts-trace-pill ts-trace-pill-accent ts-mono">
                    {call.operation}
                  </span>
                  <span className="ts-mono ts-trace-sub">
                    Tokens: {formatTraceTokens(call.token_usage)}
                  </span>
                  <span className="ts-trace-duration ts-mono">
                    {formatTraceDuration(call.duration_ms)}
                  </span>
                </div>

                {Array.isArray(call.returned_citations) && call.returned_citations.length > 0 && (
                  <div className="ts-trace-inline-note ts-mono">
                    Returned citations: [{call.returned_citations.join("], [")}]
                  </div>
                )}

                <details className="ts-trace-code-details" open={call.operation !== "classification"}>
                  <summary>Raw Provider Response</summary>
                  <pre className="ts-trace-pre">
                    {call.raw_response || "(no raw response returned)"}
                  </pre>
                </details>

                {call.parsed_response != null && (
                  <details className="ts-trace-code-details">
                    <summary>Parsed JSON Struct</summary>
                    <pre className="ts-trace-pre">{prettyJSON(call.parsed_response)}</pre>
                  </details>
                )}
              </div>
            ))}
          </div>
        </details>
      )}

      {/* 7. Validation */}
      {visible.validation && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">7. Validation</span>
            <span className="ts-trace-badges">
              <span className="ts-trace-pill ts-trace-pill-ok">
                <ShieldCheck size={10} aria-hidden="true" />
                <span>Checked</span>
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            {llmCalls.length > 0 ? (
              <div className="ts-trace-validation-list">
                {llmCalls.map((call, idx) => {
                  const isWarn =
                    call.validation_result &&
                    call.validation_result !== "passed";
                  return (
                    <div key={`${call.operation}-val-${idx}`} className="ts-trace-call-card">
                      <div className="ts-trace-call-head">
                        <span className="ts-mono">{call.operation}</span>
                        <span
                          className={`ts-trace-pill ts-mono ${
                            isWarn ? "ts-trace-pill-warn" : "ts-trace-pill-ok"
                          }`}
                        >
                          {call.validation_result}
                        </span>
                      </div>
                      {Array.isArray(call.sanitization_notes) &&
                        call.sanitization_notes.length > 0 && (
                          <ul className="ts-trace-notes">
                            {call.sanitization_notes.map((note, nIdx) => (
                              <li key={nIdx}>{note}</li>
                            ))}
                          </ul>
                        )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="ts-trace-caption">No LLM validation steps were needed.</p>
            )}
          </div>
        </details>
      )}

      {/* 8. Final Answer */}
      {visible.finalAnswer && fin && (
        <details className="ts-trace-section" open>
          <summary className="ts-trace-summary">
            <span className="ts-trace-summary-title">8. Final Answer</span>
            <span className="ts-trace-badges">
              <span
                className={`ts-trace-pill ${
                  fin.ai_generated ? "ts-trace-pill-accent" : "ts-trace-pill-ok"
                }`}
              >
                <CheckCircle2 size={10} aria-hidden="true" />
                <span>{fin.ai_generated ? "AI Phrased" : "Deterministic"}</span>
              </span>
              <span className="ts-trace-duration ts-mono">
                {formatTraceDuration(fin.total_duration_ms)}
              </span>
            </span>
          </summary>
          <div className="ts-trace-body">
            <p className="ts-trace-final-text">{fin.final_answer}</p>
            <dl className="ts-trace-kv">
              <dt>Sources Used</dt>
              <dd className="ts-mono">
                {Array.isArray(fin.sources_used) && fin.sources_used.length > 0
                  ? fin.sources_used.join(" | ")
                  : "none"}
              </dd>
              <dt>Sources Cited</dt>
              <dd className="ts-mono">
                {Array.isArray(fin.sources_cited) && fin.sources_cited.length > 0
                  ? fin.sources_cited.map((n) => `[${n}]`).join(", ")
                  : "none"}
              </dd>
              <dt>Rejected Citations</dt>
              <dd className="ts-mono">
                {Array.isArray(fin.rejected_citations) && fin.rejected_citations.length > 0
                  ? fin.rejected_citations.map((n) => `[${n}]`).join(", ")
                  : "none"}
              </dd>
              <dt>Total Duration</dt>
              <dd className="ts-mono">{formatTraceDuration(fin.total_duration_ms)}</dd>
            </dl>
          </div>
        </details>
      )}
    </div>
  );
}
