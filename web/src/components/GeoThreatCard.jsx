import { useMemo, useState } from "react";
import { Globe, X } from "lucide-react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import worldAtlas from "world-atlas/countries-110m.json";
import {
  buildCountryActivityIndex,
  buildIntensityScale,
  REGION_DEFS,
  resolveCountryFilterMatch,
} from "../geoHelpers.js";

const MAP_WIDTH = 760;
const MAP_HEIGHT = 380;

// Build and project Natural Earth 110m country polygons once at module initialization.
const WORLD_COUNTRY_PATHS = (() => {
  const geo = feature(worldAtlas, worldAtlas.objects.countries);
  const inhabitedFeatures = (geo.features || []).filter(
    (f) => f && f.id !== "010" && f.properties?.name !== "Antarctica",
  );
  const projection = geoNaturalEarth1().fitExtent(
    [
      [10, 10],
      [MAP_WIDTH - 10, MAP_HEIGHT - 10],
    ],
    {
      type: "FeatureCollection",
      features: inhabitedFeatures,
    },
  );
  const pathGen = geoPath(projection);
  return inhabitedFeatures
    .map((f) => ({
      id: String(f.id || f.properties?.name || ""),
      name: String(f.properties?.name || "Unknown"),
      d: pathGen(f) || "",
    }))
    .filter((item) => item.d !== "");
})();

const WORLD_COUNTRY_NAMES = WORLD_COUNTRY_PATHS.map((c) => c.name);

export function GeoThreatCard({
  countries,
  activeCountry,
  onSelectCountry,
  loading,
}) {
  const [expanded, setExpanded] = useState(true);
  const [hoveredCountry, setHoveredCountry] = useState(null);

  const index = useMemo(
    () => buildCountryActivityIndex(countries, WORLD_COUNTRY_NAMES),
    [countries],
  );
  const scale = useMemo(
    () => buildIntensityScale(index.maxMapCount),
    [index.maxMapCount],
  );

  const activeLower = String(activeCountry || "").trim().toLowerCase();
  const topCountries = index.sortedCountries.slice(0, 10);
  const maxRankedCountry = topCountries.length > 0 ? topCountries[0].count : 1;

  return (
    <section className="ts-card ts-geo-card" aria-label="Geographical threat distribution">
      <header className="ts-card-header">
        <div className="ts-geo-title-wrap">
          <Globe size={16} className="ts-geo-icon" aria-hidden="true" />
          <div>
            <h2 className="ts-card-title">Geographical Threat Distribution</h2>
            <p className="ts-card-subtitle">
              Targeted country pulse mentions across collected OTX pulses ({index.sortedCountries.length} active territories; pulse mentions, not unique attacks)
            </p>
          </div>
        </div>

        <div className="ts-geo-header-actions">
          {activeCountry && (
            <button
              type="button"
              className="ts-btn ts-btn-compact ts-geo-clear-btn"
              onClick={() => onSelectCountry("")}
            >
              <X size={12} aria-hidden="true" />
              <span>Clear filter: {activeCountry}</span>
            </button>
          )}
          <button
            type="button"
            className="ts-btn ts-btn-compact"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
          >
            {expanded ? "Collapse Geo Map" : "Show Geo Map"}
          </button>
        </div>
      </header>

      {expanded && (
        <>
          {loading ? (
            <div className="ts-empty-box">Loading geographical threat distribution...</div>
          ) : index.sortedCountries.length === 0 ? (
            <div className="ts-empty-box">
              No targeted country metadata recorded in collected pulses.
            </div>
          ) : (
            <div className="ts-geo-content">
              <div className="ts-geo-regions-strip" aria-label="Regional pulse mentions summary">
                {REGION_DEFS.map((reg) => {
                  const val = index.regionTotals[reg.id] || 0;
                  return (
                    <div className="ts-geo-region-card" key={reg.id}>
                      <span className="ts-geo-region-label">{reg.label}</span>
                      <span className="ts-geo-region-val ts-mono">
                        {val.toLocaleString()}
                      </span>
                      <span className="ts-geo-region-sub">pulse mentions</span>
                    </div>
                  );
                })}
                {index.regionTotals.other > 0 && (
                  <div className="ts-geo-region-card">
                    <span className="ts-geo-region-label">Other Regions</span>
                    <span className="ts-geo-region-val ts-mono">
                      {index.regionTotals.other.toLocaleString()}
                    </span>
                    <span className="ts-geo-region-sub">pulse mentions</span>
                  </div>
                )}
              </div>

              <div className="ts-geo-grid">
                <div className="ts-geo-map-panel">
                  <div className="ts-geo-hover-bar" aria-live="polite">
                    {hoveredCountry ? (
                      <span className="ts-mono ts-readout-pill">
                        {hoveredCountry.displayName}:{" "}
                        {hoveredCountry.count > 0
                          ? `${hoveredCountry.count.toLocaleString()} pulse mentions`
                          : "No pulse mentions"}
                        {hoveredCountry.count > 0 ? " · Click to filter" : ""}
                      </span>
                    ) : activeCountry ? (
                      <span className="ts-mono ts-readout-pill">
                        Selected country: {activeCountry}
                      </span>
                    ) : (
                      <span className="ts-mono ts-readout-muted">
                        Hover a country for pulse mentions · Click any shaded country to filter
                      </span>
                    )}
                  </div>

                  <div className="ts-geo-map-frame">
                    <svg
                      viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
                      className="ts-geo-svg"
                      role="img"
                      aria-label="World country choropleth of targeted pulse mentions"
                    >
                      <rect
                        x="0"
                        y="0"
                        width={MAP_WIDTH}
                        height={MAP_HEIGHT}
                        fill="var(--geo-ocean)"
                      />
                      <g>
                        {WORLD_COUNTRY_PATHS.map((countryPoly) => {
                          const entry = index.countryByMapName.get(countryPoly.name);
                          const count = entry ? entry.totalMentions : 0;
                          const isSelected =
                            Boolean(activeLower) &&
                            Boolean(entry) &&
                            entry.variants.some((v) => v.value.toLowerCase() === activeLower);
                          const displayName = entry ? entry.primaryValue : countryPoly.name;
                          const fill = scale.fillForCount(count);
                          const isInteractive = count > 0;

                          const handleActivate = () => {
                            if (!entry) return;
                            onSelectCountry(resolveCountryFilterMatch(entry, activeCountry));
                          };

                          return (
                            <path
                              key={`${countryPoly.id}-${countryPoly.name}`}
                              d={countryPoly.d}
                              fill={fill}
                              className={[
                                "ts-geo-country-path",
                                isInteractive ? "ts-geo-country-clickable" : "",
                                isSelected ? "ts-geo-country-selected" : "",
                              ]
                                .filter(Boolean)
                                .join(" ")}
                              tabIndex={isInteractive ? 0 : -1}
                              role={isInteractive ? "button" : undefined}
                              aria-pressed={isInteractive ? isSelected : undefined}
                              aria-label={
                                isInteractive
                                  ? `${displayName}: ${count.toLocaleString()} pulse mentions`
                                  : `${displayName}: No pulse mentions`
                              }
                              onMouseEnter={() =>
                                setHoveredCountry({ displayName, count })
                              }
                              onMouseLeave={() => setHoveredCountry(null)}
                              onFocus={() =>
                                setHoveredCountry({ displayName, count })
                              }
                              onBlur={() => setHoveredCountry(null)}
                              onClick={handleActivate}
                              onKeyDown={(e) => {
                                if (!isInteractive) return;
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  handleActivate();
                                }
                              }}
                            >
                              <title>
                                {count > 0
                                  ? `${displayName}: ${count.toLocaleString()} pulse mentions`
                                  : `${displayName}: No pulse mentions`}
                              </title>
                            </path>
                          );
                        })}
                      </g>
                    </svg>
                  </div>

                  <div className="ts-geo-legend-row">
                    <div className="ts-geo-legend-scale" aria-label="Pulse intensity scale">
                      {scale.tiers.map((tier) => (
                        <span className="ts-geo-legend-item" key={tier.level}>
                          <span
                            className="ts-geo-legend-swatch"
                            style={{ backgroundColor: tier.cssFill }}
                            aria-hidden="true"
                          />
                          <span className="ts-mono">{tier.label}</span>
                        </span>
                      ))}
                    </div>
                    <span className="ts-geo-legend-note">
                      Intensity shows pulse mentions per country
                    </span>
                  </div>
                </div>

                <div className="ts-geo-bars-panel">
                  <div className="ts-geo-bars-head">Top Targeted Countries (click to filter)</div>
                  <div className="ts-geo-country-list">
                    {topCountries.map((item) => {
                      const isSelected =
                        activeLower && activeLower === item.value.toLowerCase();
                      const pct = Math.max(6, Math.round((item.count / maxRankedCountry) * 100));
                      return (
                        <button
                          key={item.value}
                          type="button"
                          className={
                            isSelected
                              ? "ts-geo-country-btn ts-geo-country-btn-active"
                              : "ts-geo-country-btn"
                          }
                          onClick={() => onSelectCountry(item.value)}
                        >
                          <div className="ts-geo-country-row">
                            <span className="ts-geo-country-name">{item.value}</span>
                            <span className="ts-mono ts-geo-country-count">
                              {item.count.toLocaleString()}
                            </span>
                          </div>
                          <div className="ts-bar-track" aria-hidden="true">
                            <div
                              className="ts-bar-fill ts-bar-fill-green"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  {index.unmappedTerritories.length > 0 && (
                    <div className="ts-geo-unmapped-box">
                      <div className="ts-geo-unmapped-title">
                        Small / non-polygon territories included in totals (click to filter):
                      </div>
                      <div className="ts-geo-unmapped-chips">
                        {index.unmappedTerritories.slice(0, 8).map((item) => {
                          const isSelected =
                            activeLower && activeLower === item.value.toLowerCase();
                          return (
                            <button
                              key={item.value}
                              type="button"
                              className={
                                isSelected
                                  ? "ts-geo-territory-chip ts-geo-territory-chip-active ts-mono"
                                  : "ts-geo-territory-chip ts-mono"
                              }
                              onClick={() => onSelectCountry(item.value)}
                            >
                              {item.value} ({item.count})
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
