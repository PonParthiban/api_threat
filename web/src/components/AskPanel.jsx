import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  Ban,
  Bot,
  Check,
  ExternalLink,
  Filter,
  Info,
  MessageSquareText,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import { AskTraceInspector } from "./AskTraceInspector.jsx";
import {
  aiAskQuestion,
  aiExplainPulse,
  aiSearchFilters,
  fetchAIStatus,
  fetchAITrace,
  fetchPulseFilters,
} from "../api.js";
import { EMPTY_PULSE_FILTERS } from "../pulseFilters.js";
import {
  buildEditableDraftChips,
  CLOUD_PROVIDER_DATA_NOTICE,
  computeBrowserAITimeoutMs,
  DRAFT_FIELD_DEFS,
  draftFromAIResponse,
  draftToPulseFiltersPatch,
  findProviderMeta,
  formatAskPathBadge,
  normalizeAvailableProviders,
  removeDraftChip,
  resolveSelectedProvider,
  updateDraftChipValue,
} from "../askHelpers.js";

const INITIAL_AI_STATUS = {
  configured: true,
  busy: false,
  model: "qwen3.5:4b",
  default_provider: "ollama",
  providers: [],
  timeout_seconds: 120,
  num_ctx: 4096,
};

export function AskPanel({
  open,
  onClose,
  screen,
  selectedPulseId,
  onApplyFilters,
  onSelectPulse,
}) {
  const [tab, setTab] = useState(screen === "pulse-detail" ? "explain" : "ask");
  const [aiStatus, setAiStatus] = useState(INITIAL_AI_STATUS);
  const [selectedProvider, setSelectedProvider] = useState("ollama");
  const [filterOptions, setFilterOptions] = useState({
    tags: [],
    countries: [],
    industries: [],
    indicator_types: [],
  });

  // Grounded Ask (RAG) state
  const [askQuestion, setAskQuestion] = useState("");
  const [askCountry, setAskCountry] = useState("");
  const [askIndustry, setAskIndustry] = useState("");
  const [askFrom, setAskFrom] = useState("");
  const [askTo, setAskTo] = useState("");
  const [askLoading, setAskLoading] = useState(false);
  const [askError, setAskError] = useState("");
  const [askResult, setAskResult] = useState(null);
  const [showTrace, setShowTrace] = useState(false);

  // Search state
  const [question, setQuestion] = useState("");
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [searchMeta, setSearchMeta] = useState(null);
  const [draftFilters, setDraftFilters] = useState(EMPTY_PULSE_FILTERS);
  const [addFieldKey, setAddFieldKey] = useState("");

  // Explain state
  const [explainLoading, setExplainLoading] = useState(false);
  const [explainError, setExplainError] = useState("");
  const [explainResult, setExplainResult] = useState(null);

  const activeAbortRef = useRef(null);
  const cancelReasonRef = useRef("");
  const lastAskParamsRef = useRef(null);

  useEffect(() => {
    if (screen === "pulse-detail" && selectedPulseId) {
      setTab("explain");
    } else if (screen === "pulses" && tab === "explain") {
      setTab("ask");
    }
  }, [screen, selectedPulseId]);

  useEffect(() => {
    setExplainResult(null);
    setExplainError("");
  }, [selectedPulseId]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const controller = new AbortController();
    fetchAIStatus(controller.signal)
      .then((data) => {
        if (data) {
          setAiStatus((prev) => ({ ...prev, ...data }));
          setSelectedProvider((prev) => resolveSelectedProvider(data, prev));
        }
      })
      .catch(() => {
        // Keep defaults if status check cannot complete; panel stays non-blocking.
      });

    fetchPulseFilters(controller.signal)
      .then((data) => {
        setFilterOptions({
          tags: Array.isArray(data?.tags) ? data.tags : [],
          countries: Array.isArray(data?.countries) ? data.countries : [],
          industries: Array.isArray(data?.industries) ? data.industries : [],
          indicator_types: Array.isArray(data?.indicator_types)
            ? data.indicator_types
            : [],
        });
      })
      .catch(() => {});

    return () => controller.abort();
  }, [open]);

  useEffect(() => {
    return () => {
      if (activeAbortRef.current) {
        cancelReasonRef.current = "user";
        activeAbortRef.current.abort();
      }
    };
  }, []);

  if (!open) {
    return null;
  }

  function handleCancelInFlight() {
    if (activeAbortRef.current) {
      cancelReasonRef.current = "user";
      activeAbortRef.current.abort();
    }
  }

  async function handleSubmitSearch(e) {
    e.preventDefault();
    const trimmed = question.trim();
    if (!trimmed || searchLoading || explainLoading) return;

    if (activeAbortRef.current) {
      cancelReasonRef.current = "replaced";
      activeAbortRef.current.abort();
    }

    const controller = new AbortController();
    activeAbortRef.current = controller;
    cancelReasonRef.current = "";

    const timeoutMs = computeBrowserAITimeoutMs(aiStatus.timeout_seconds);
    const timer = window.setTimeout(() => {
      cancelReasonRef.current = "timeout";
      controller.abort();
    }, timeoutMs);

    setSearchLoading(true);
    setSearchError("");

    try {
      const resp = await aiSearchFilters({
        question: trimmed,
        provider: selectedProvider,
        signal: controller.signal,
      });
      setDraftFilters(draftFromAIResponse(resp?.filters));
      setSearchMeta({
        model: resp?.model || activeProviderMeta.model || aiStatus.model,
        notes: resp?.notes || "",
        unapplied: Array.isArray(resp?.unapplied) ? resp.unapplied : [],
        aiGenerated: resp?.ai_generated !== false,
      });
    } catch (err) {
      if (err.name === "AbortError") {
        if (cancelReasonRef.current === "timeout") {
          setSearchError(
            `Browser waited ${Math.round(timeoutMs / 1000)}s and timed out before ${activeProviderMeta.label} finished.`,
          );
        } else {
          setSearchError("AI filter request cancelled.");
        }
      } else {
        setSearchError(err.message || "AI filter request failed.");
      }
    } finally {
      window.clearTimeout(timer);
      if (activeAbortRef.current === controller) {
        activeAbortRef.current = null;
      }
      setSearchLoading(false);
    }
  }

  async function handleRunExplain() {
    if (!selectedPulseId || explainLoading || searchLoading) return;

    if (activeAbortRef.current) {
      cancelReasonRef.current = "replaced";
      activeAbortRef.current.abort();
    }

    const controller = new AbortController();
    activeAbortRef.current = controller;
    cancelReasonRef.current = "";

    const timeoutMs = computeBrowserAITimeoutMs(aiStatus.timeout_seconds);
    const timer = window.setTimeout(() => {
      cancelReasonRef.current = "timeout";
      controller.abort();
    }, timeoutMs);

    setExplainLoading(true);
    setExplainError("");

    try {
      const resp = await aiExplainPulse({
        pulseId: selectedPulseId,
        provider: selectedProvider,
        signal: controller.signal,
      });
      setExplainResult(resp);
    } catch (err) {
      if (err.name === "AbortError") {
        if (cancelReasonRef.current === "timeout") {
          setExplainError(
            `Browser waited ${Math.round(timeoutMs / 1000)}s and timed out before ${activeProviderMeta.label} finished.`,
          );
        } else {
          setExplainError("Pulse explanation cancelled.");
        }
      } else {
        setExplainError(err.message || "AI pulse explanation failed.");
      }
    } finally {
      window.clearTimeout(timer);
      if (activeAbortRef.current === controller) {
        activeAbortRef.current = null;
      }
      setExplainLoading(false);
    }
  }

  async function executeAsk(params, includeTraceFlag) {
    if (!params?.question || askLoading || searchLoading || explainLoading) return;

    if (activeAbortRef.current) {
      cancelReasonRef.current = "replaced";
      activeAbortRef.current.abort();
    }

    const controller = new AbortController();
    activeAbortRef.current = controller;
    cancelReasonRef.current = "";

    const timeoutMs = computeBrowserAITimeoutMs(aiStatus.timeout_seconds);
    const timer = window.setTimeout(() => {
      cancelReasonRef.current = "timeout";
      controller.abort();
    }, timeoutMs);

    lastAskParamsRef.current = params;
    setAskLoading(true);
    setAskError("");

    try {
      const resp = await aiAskQuestion({
        question: params.question,
        provider: params.provider,
        country: params.country,
        industry: params.industry,
        modifiedFrom: params.modifiedFrom,
        modifiedTo: params.modifiedTo,
        includeTrace: Boolean(includeTraceFlag),
        signal: controller.signal,
      });
      setAskResult(resp);
    } catch (err) {
      if (err.name === "AbortError") {
        if (cancelReasonRef.current === "timeout") {
          setAskError(
            `Browser waited ${Math.round(timeoutMs / 1000)}s and timed out before ${activeProviderMeta.label} finished.`,
          );
        } else {
          setAskError("Ask request cancelled.");
        }
      } else {
        setAskError(err.message || "Ask request failed.");
      }
    } finally {
      window.clearTimeout(timer);
      if (activeAbortRef.current === controller) {
        activeAbortRef.current = null;
      }
      setAskLoading(false);
    }
  }

  async function handleSubmitAsk(e) {
    e.preventDefault();
    const trimmed = askQuestion.trim();
    if (!trimmed) return;
    await executeAsk(
      {
        question: trimmed,
        provider: selectedProvider,
        country: askCountry,
        industry: askIndustry,
        modifiedFrom: askFrom,
        modifiedTo: askTo,
      },
      showTrace,
    );
  }

  function handleToggleTrace() {
    const next = !showTrace;
    setShowTrace(next);
    if (!next || !askResult || askResult.trace || isBusy) {
      return;
    }
    if (askResult.trace_id) {
      fetchAITrace(askResult.trace_id)
        .then((cached) => {
          setAskResult((prev) =>
            prev && prev.trace_id === askResult.trace_id ? { ...prev, trace: cached } : prev,
          );
        })
        .catch(() => {
          if (lastAskParamsRef.current) {
            executeAsk(
              {
                ...lastAskParamsRef.current,
                provider: selectedProvider || lastAskParamsRef.current.provider,
              },
              true,
            );
          }
        });
      return;
    }
    if (lastAskParamsRef.current) {
      executeAsk(
        {
          ...lastAskParamsRef.current,
          provider: selectedProvider || lastAskParamsRef.current.provider,
        },
        true,
      );
    }
  }

  const availableProviders = normalizeAvailableProviders(aiStatus);
  const activeProviderMeta = findProviderMeta(aiStatus, selectedProvider);
  const editableChips = buildEditableDraftChips(draftFilters);
  const unusedDefs = DRAFT_FIELD_DEFS.filter(
    (def) => !String(draftFilters[def.key] || "").trim(),
  );
  const isBusy = askLoading || searchLoading || explainLoading;

  return (
    <>
      <div
        className="ts-ask-backdrop"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        id="ask-threatscope-panel"
        className="ts-ask-panel"
        aria-label="Ask ThreatScope AI Assistant"
      >
        <div className="ts-ask-header">
          <div className="ts-ask-title-row">
            <Sparkles size={16} aria-hidden="true" className="ts-ask-icon" />
            <div>
              <h2 className="ts-ask-title">Ask ThreatScope</h2>
              <div className="ts-ask-badges">
                <span className="ts-ai-badge">
                  <Bot size={11} aria-hidden="true" />
                  <span>AI-generated</span>
                </span>
                <span className="ts-ai-model-tag ts-mono">
                  {activeProviderMeta?.model || aiStatus.model || "qwen3.5:4b"}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            className="ts-icon-btn"
            onClick={onClose}
            aria-label="Close Ask ThreatScope panel"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className="ts-ask-provider-bar">
          <label className="ts-ask-provider-label" htmlFor="ask-provider-select">
            Provider
          </label>
          <select
            id="ask-provider-select"
            className="ts-select ts-select-compact"
            aria-label="AI provider"
            value={activeProviderMeta?.id || selectedProvider}
            onChange={(e) => setSelectedProvider(e.target.value)}
            disabled={isBusy}
          >
            {availableProviders.map((prov) => (
              <option key={prov.id} value={prov.id}>
                {prov.label}
              </option>
            ))}
          </select>
        </div>

        <div className="ts-ask-tabs" role="tablist" aria-label="AI Assistant modes">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "ask"}
            className={tab === "ask" ? "ts-ask-tab ts-ask-tab-active" : "ts-ask-tab"}
            onClick={() => setTab("ask")}
          >
            <MessageSquareText size={13} aria-hidden="true" />
            <span>Ask</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "search"}
            className={tab === "search" ? "ts-ask-tab ts-ask-tab-active" : "ts-ask-tab"}
            onClick={() => setTab("search")}
          >
            <Filter size={13} aria-hidden="true" />
            <span>Search</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "explain"}
            className={tab === "explain" ? "ts-ask-tab ts-ask-tab-active" : "ts-ask-tab"}
            onClick={() => setTab("explain")}
          >
            <ShieldAlert size={13} aria-hidden="true" />
            <span>Explain</span>
          </button>
        </div>

        <div className="ts-ask-body">
          {!aiStatus.configured && (
            <div className="ts-empty-box">
              AI assistant is disabled in server configuration. ThreatScope continues
              to operate normally without it.
            </div>
          )}

          {activeProviderMeta?.cloud && (
            <div className="ts-ask-cloud-notice" role="note">
              <Info size={14} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
              <span>{CLOUD_PROVIDER_DATA_NOTICE}</span>
            </div>
          )}

          {tab === "ask" && (
            <div className="ts-ask-section" role="tabpanel" aria-label="Grounded Threat Q&A">
              <p className="ts-ask-help">
                Ask questions about collected pulses, CVEs, ATT&CK IDs, or defanged IOCs.
                Answers cite only retrieved pulses from the local index.
              </p>

              <form className="ts-ask-form" onSubmit={handleSubmitAsk}>
                <label className="ts-field-label" htmlFor="ask-rag-question">
                  Question
                </label>
                <textarea
                  id="ask-rag-question"
                  className="ts-textarea"
                  rows={3}
                  maxLength={400}
                  value={askQuestion}
                  onChange={(e) => setAskQuestion(e.target.value)}
                  placeholder="e.g. Which pulses mention CVE-2026-142748 or 185[.]87[.]255[.]214?"
                  disabled={isBusy}
                />

                <div className="ts-ask-filter-grid">
                  <select
                    className="ts-select ts-select-compact"
                    aria-label="Filter Ask by Country"
                    value={askCountry}
                    onChange={(e) => setAskCountry(e.target.value)}
                    disabled={isBusy}
                  >
                    <option value="">All countries</option>
                    {filterOptions.countries.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.value} ({opt.count})
                      </option>
                    ))}
                  </select>

                  <select
                    className="ts-select ts-select-compact"
                    aria-label="Filter Ask by Industry"
                    value={askIndustry}
                    onChange={(e) => setAskIndustry(e.target.value)}
                    disabled={isBusy}
                  >
                    <option value="">All industries</option>
                    {filterOptions.industries.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.value} ({opt.count})
                      </option>
                    ))}
                  </select>

                  <input
                    type="date"
                    className="ts-input ts-input-compact ts-mono"
                    aria-label="Filter Ask modified from date"
                    value={askFrom}
                    onChange={(e) => setAskFrom(e.target.value)}
                    disabled={isBusy}
                  />
                  <input
                    type="date"
                    className="ts-input ts-input-compact ts-mono"
                    aria-label="Filter Ask modified to date"
                    value={askTo}
                    onChange={(e) => setAskTo(e.target.value)}
                    disabled={isBusy}
                  />
                </div>

                <div className="ts-ask-actions">
                  <button
                    type="submit"
                    className="ts-btn ts-btn-primary"
                    disabled={isBusy || !askQuestion.trim()}
                  >
                    <Sparkles size={14} aria-hidden="true" />
                    <span>{askLoading ? "Retrieving & Answering..." : "Ask ThreatScope"}</span>
                  </button>

                  {askLoading && (
                    <button
                      type="button"
                      className="ts-btn ts-btn-danger"
                      onClick={handleCancelInFlight}
                    >
                      <Ban size={13} aria-hidden="true" />
                      <span>Cancel</span>
                    </button>
                  )}
                </div>
              </form>

              {askError && (
                <div className="ts-error-box" role="alert">
                  <AlertCircle size={15} aria-hidden="true" />
                  <span>{askError}</span>
                </div>
              )}

              {askResult && (
                <div className="ts-ask-result-box">
                  <div className="ts-ask-result-head">
                    <span className="ts-ai-badge">
                      <Bot size={11} aria-hidden="true" />
                      <span>
                        {askResult.path === "mixed" || askResult.path === "no_results" || askResult.no_results
                          ? formatAskPathBadge(askResult)
                          : askResult.ai_generated
                            ? `AI-generated · ${askResult.model || aiStatus.model}`
                            : `ClickHouse · ${askResult.model || aiStatus.model}`}
                      </span>
                    </span>
                    {askResult.path && askResult.path !== "mixed" && askResult.path !== "no_results" && !askResult.no_results && (
                      <span className="ts-ask-path-tag">
                        {formatAskPathBadge(askResult)}
                      </span>
                    )}
                    <button
                      type="button"
                      className={`ts-btn ts-btn-compact ts-trace-toggle ${showTrace ? "is-active" : ""}`}
                      aria-pressed={showTrace}
                      aria-expanded={showTrace && Boolean(askResult.trace)}
                      disabled={isBusy}
                      onClick={handleToggleTrace}
                    >
                      <Terminal size={12} aria-hidden="true" />
                      <span>{showTrace ? "Hide AI Trace" : "Show AI Trace"}</span>
                    </button>
                  </div>

                  <p className="ts-ask-text">{askResult.answer}</p>

                  {Array.isArray(askResult.analytics_items) && askResult.analytics_items.length > 0 && (
                    <div className="ts-ask-block">
                      <h3 className="ts-ask-block-title">Live ClickHouse Counts</h3>
                      <div className="ts-ask-analytics-list">
                        {askResult.analytics_items.map((item) => (
                          <div key={item.name} className="ts-ask-analytics-row">
                            <span className="ts-ask-analytics-name">{item.name}</span>
                            <span className="ts-ask-analytics-count ts-mono">
                              {Number(item.count || 0).toLocaleString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {Array.isArray(askResult.sources) && askResult.sources.length > 0 && (
                    <div className="ts-ask-block">
                      <h3 className="ts-ask-block-title">Sources</h3>
                      <div className="ts-ask-sources">
                        {askResult.sources.map((src) => (
                          <div key={src.pulse_id} className="ts-ask-source-card">
                            <div className="ts-ask-source-head">
                              <span className="ts-ask-source-num ts-mono">
                                [{src.source_number}]
                              </span>
                              <span className="ts-ask-source-name">{src.name}</span>
                              {src.cited && <span className="ts-ai-badge">Cited</span>}
                            </div>

                            {src.snippet && <p className="ts-ask-note">{src.snippet}</p>}

                            <div className="ts-ask-source-foot">
                              <span className="ts-mono ts-ask-source-id">{src.pulse_id}</span>
                              <button
                                type="button"
                                className="ts-btn ts-btn-compact"
                                onClick={() => {
                                  if (onSelectPulse) {
                                    onSelectPulse(src.pulse_id);
                                  }
                                }}
                              >
                                <ExternalLink size={12} aria-hidden="true" />
                                <span>Inspect Pulse</span>
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {Array.isArray(askResult.caveats) && askResult.caveats.length > 0 && (
                    <div className="ts-ask-block">
                      <h3 className="ts-ask-block-title">Notes</h3>
                      <ul className="ts-ask-list">
                        {askResult.caveats.map((cav, idx) => (
                          <li key={idx}>{cav}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {showTrace && askLoading && !askResult.trace && (
                    <p className="ts-trace-caption">Loading execution trace...</p>
                  )}

                  {showTrace && askResult.trace && (
                    <AskTraceInspector
                      trace={askResult.trace}
                      sources={askResult.sources}
                      citedSources={askResult.cited_sources}
                      onSelectPulse={onSelectPulse}
                    />
                  )}
                </div>
              )}
            </div>
          )}

          {tab === "search" && (
            <div className="ts-ask-section" role="tabpanel" aria-label="AI Filter Search">
              <p className="ts-ask-help">
                Describe the pulses you want. Suggested filters are validated against stored
                ThreatScope values and can be edited before applying.
              </p>

              <form className="ts-ask-form" onSubmit={handleSubmitSearch}>
                <label className="ts-field-label" htmlFor="ask-search-question">
                  Question
                </label>
                <textarea
                  id="ask-search-question"
                  className="ts-textarea"
                  rows={3}
                  maxLength={400}
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder="e.g. Ransomware pulses targeting Healthcare in United States over the last 30 days"
                  disabled={isBusy}
                />

                <div className="ts-ask-actions">
                  <button
                    type="submit"
                    className="ts-btn ts-btn-primary"
                    disabled={isBusy || !question.trim()}
                  >
                    <Sparkles size={14} aria-hidden="true" />
                    <span>{searchLoading ? "Thinking..." : "Suggest Filters"}</span>
                  </button>

                  {searchLoading && (
                    <button
                      type="button"
                      className="ts-btn ts-btn-danger"
                      onClick={handleCancelInFlight}
                    >
                      <Ban size={13} aria-hidden="true" />
                      <span>Cancel</span>
                    </button>
                  )}
                </div>
              </form>

              {searchError && (
                <div className="ts-error-box" role="alert">
                  <AlertCircle size={15} aria-hidden="true" />
                  <span>{searchError}</span>
                </div>
              )}

              {searchMeta && (
                <div className="ts-ask-result-box">
                  <div className="ts-ask-result-head">
                    <span className="ts-ai-badge">
                      <Bot size={11} aria-hidden="true" />
                      <span>AI-generated filter draft · {searchMeta.model}</span>
                    </span>
                  </div>

                  {searchMeta.notes && (
                    <p className="ts-ask-note">{searchMeta.notes}</p>
                  )}

                  {editableChips.length === 0 ? (
                    <div className="ts-empty-box">
                      No matching pulse filters were produced from this question.
                    </div>
                  ) : (
                    <div className="ts-ask-chip-list">
                      {editableChips.map((chip) => {
                        const rawOptions = chip.optionKey
                          ? filterOptions[chip.optionKey] || []
                          : [];
                        const hasExactOption = rawOptions.some(
                          (o) =>
                            String(o.value).toLowerCase() ===
                            String(chip.value).toLowerCase(),
                        );

                        return (
                          <div key={chip.key} className="ts-ask-chip">
                            <div className="ts-ask-chip-top">
                              <span className="ts-ask-chip-label">{chip.label}</span>
                              <button
                                type="button"
                                className="ts-ask-chip-remove"
                                aria-label={`Remove ${chip.label} filter`}
                                onClick={() =>
                                  setDraftFilters((prev) => removeDraftChip(prev, chip.key))
                                }
                              >
                                <X size={12} aria-hidden="true" />
                              </button>
                            </div>

                            {chip.type === "select" ? (
                              <select
                                className="ts-select ts-select-compact"
                                aria-label={`Edit ${chip.label} filter value`}
                                value={chip.value}
                                onChange={(e) =>
                                  setDraftFilters((prev) =>
                                    updateDraftChipValue(prev, chip.key, e.target.value),
                                  )
                                }
                              >
                                {!hasExactOption && (
                                  <option value={chip.value}>{chip.value}</option>
                                )}
                                {rawOptions.map((opt) => (
                                  <option key={opt.value} value={opt.value}>
                                    {opt.value} ({opt.count})
                                  </option>
                                ))}
                              </select>
                            ) : chip.type === "date" ? (
                              <input
                                type="date"
                                className="ts-input ts-input-compact ts-mono"
                                aria-label={`Edit ${chip.label} filter value`}
                                value={chip.value}
                                onChange={(e) =>
                                  setDraftFilters((prev) =>
                                    updateDraftChipValue(prev, chip.key, e.target.value),
                                  )
                                }
                              />
                            ) : (
                              <input
                                type="text"
                                className="ts-input ts-input-compact"
                                aria-label={`Edit ${chip.label} filter value`}
                                value={chip.value}
                                onChange={(e) =>
                                  setDraftFilters((prev) =>
                                    updateDraftChipValue(prev, chip.key, e.target.value),
                                  )
                                }
                              />
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {unusedDefs.length > 0 && (
                    <div className="ts-ask-add-row">
                      <select
                        className="ts-select ts-select-compact"
                        aria-label="Add draft filter field"
                        value={addFieldKey}
                        onChange={(e) => {
                          const key = e.target.value;
                          setAddFieldKey("");
                          if (!key) return;
                          const def = DRAFT_FIELD_DEFS.find((d) => d.key === key);
                          if (!def) return;
                          let defaultVal = "";
                          if (def.optionKey && filterOptions[def.optionKey]?.length > 0) {
                            defaultVal = filterOptions[def.optionKey][0].value;
                          } else if (def.type === "date") {
                            defaultVal = new Date().toISOString().slice(0, 10);
                          } else {
                            defaultVal = question.trim().slice(0, 40) || "keyword";
                          }
                          setDraftFilters((prev) =>
                            updateDraftChipValue(prev, def.key, defaultVal),
                          );
                        }}
                      >
                        <option value="">+ Add filter chip...</option>
                        {unusedDefs.map((def) => (
                          <option key={def.key} value={def.key}>
                            {def.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  <div className="ts-ask-actions">
                    <button
                      type="button"
                      className="ts-btn ts-btn-primary"
                      disabled={editableChips.length === 0}
                      onClick={() => onApplyFilters(draftToPulseFiltersPatch(draftFilters))}
                    >
                      <Check size={14} aria-hidden="true" />
                      <span>Apply to Pulses</span>
                    </button>
                    <button
                      type="button"
                      className="ts-btn ts-btn-compact"
                      onClick={() => {
                        setDraftFilters(EMPTY_PULSE_FILTERS);
                        setSearchMeta(null);
                      }}
                    >
                      <RotateCcw size={13} aria-hidden="true" />
                      <span>Clear Draft</span>
                    </button>
                  </div>

                  {searchMeta.unapplied.length > 0 && (
                    <div className="ts-ask-unapplied" role="status">
                      <div className="ts-ask-subhead">
                        <Info size={13} aria-hidden="true" />
                        <span>Parts of your question could not be applied</span>
                      </div>
                      <ul className="ts-ask-list">
                        {searchMeta.unapplied.map((item, idx) => (
                          <li key={idx}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === "explain" && (
            <div className="ts-ask-section" role="tabpanel" aria-label="AI Pulse Explanation">
              {screen !== "pulse-detail" || !selectedPulseId ? (
                <div className="ts-empty-box">
                  Open any pulse details view to summarize that pulse and generate suggested
                  defensive checks with the selected AI provider.
                </div>
              ) : (
                <>
                  <p className="ts-ask-help">
                    Generates a bounded plain-text summary and defensive triage checklist for pulse{" "}
                    <code className="ts-mono">{selectedPulseId}</code>.
                  </p>

                  <div className="ts-ask-actions">
                    <button
                      type="button"
                      className="ts-btn ts-btn-primary"
                      disabled={isBusy}
                      onClick={handleRunExplain}
                    >
                      <Sparkles size={14} aria-hidden="true" />
                      <span>{explainLoading ? "Analyzing..." : "Explain Pulse"}</span>
                    </button>

                    {explainLoading && (
                      <button
                        type="button"
                        className="ts-btn ts-btn-danger"
                        onClick={handleCancelInFlight}
                      >
                        <Ban size={13} aria-hidden="true" />
                        <span>Cancel</span>
                      </button>
                    )}
                  </div>

                  {explainError && (
                    <div className="ts-error-box" role="alert">
                      <AlertCircle size={15} aria-hidden="true" />
                      <span>{explainError}</span>
                    </div>
                  )}

                  {explainResult && (
                    <div className="ts-ask-result-box">
                      <div className="ts-ask-result-head">
                        <span className="ts-ai-badge">
                          <Bot size={11} aria-hidden="true" />
                          <span>
                            AI-generated · {explainResult.model || aiStatus.model}
                          </span>
                        </span>
                      </div>

                      <p className="ts-ask-scope ts-mono">
                        Prompt input: metadata + {explainResult.indicators_sent} of{" "}
                        {explainResult.total_indicators} active indicators
                        {explainResult.truncated ? " (truncated)" : ""}.
                      </p>

                      <div className="ts-ask-block">
                        <h3 className="ts-ask-block-title">Summary</h3>
                        <p className="ts-ask-text">{explainResult.summary}</p>
                      </div>

                      {Array.isArray(explainResult.key_themes) &&
                        explainResult.key_themes.length > 0 && (
                          <div className="ts-ask-block">
                            <h3 className="ts-ask-block-title">Observed Themes</h3>
                            <ul className="ts-ask-list">
                              {explainResult.key_themes.map((theme, idx) => (
                                <li key={idx}>{theme}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                      {Array.isArray(explainResult.suggested_checks) &&
                        explainResult.suggested_checks.length > 0 && (
                          <div className="ts-ask-block">
                            <h3 className="ts-ask-block-title">Suggested Defensive Checks</h3>
                            <ul className="ts-ask-list">
                              {explainResult.suggested_checks.map((chk, idx) => (
                                <li key={idx}>{chk}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                      {Array.isArray(explainResult.caveats) &&
                        explainResult.caveats.length > 0 && (
                          <div className="ts-ask-block">
                            <h3 className="ts-ask-block-title">Caveats</h3>
                            <ul className="ts-ask-list">
                              {explainResult.caveats.map((cav, idx) => (
                                <li key={idx}>{cav}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
