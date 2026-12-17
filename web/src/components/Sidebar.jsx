import { BarChart3, Crosshair, Database, ShieldAlert, X } from "lucide-react";
import { ThreatScopeLogo } from "./ThreatScopeLogo.jsx";

const NAV_ITEMS = [
  { id: "pulses", label: "Pulses", icon: ShieldAlert },
  { id: "indicator-search", label: "Indicator Search", icon: Crosshair },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
];

export function Sidebar({
  activeTab,
  onNavigate,
  health,
  mobileOpen,
  onCloseMobile,
}) {
  const dotClass =
    health.status === "ok"
      ? "ts-status-dot ts-dot-ok"
      : health.status === "down"
        ? "ts-status-dot ts-dot-err"
        : "ts-status-dot ts-dot-warn";

  const statusToneClass =
    health.status === "ok"
      ? "ts-health-pill ts-health-ok"
      : health.status === "down"
        ? "ts-health-pill ts-health-err"
        : "ts-health-pill ts-health-warn";

  return (
    <>
      {mobileOpen && (
        <div
          className="ts-sidebar-backdrop"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      <aside
        className={mobileOpen ? "ts-sidebar ts-sidebar-open" : "ts-sidebar"}
        aria-label="Sidebar navigation"
      >
        <div className="ts-sidebar-top">
          <div className="ts-brand-row">
            <div className="ts-brand-lockup">
              <ThreatScopeLogo size={34} />
              <div className="ts-brand-copy">
                <span className="ts-brand-name">ThreatScope</span>
                <span className="ts-brand-subtitle">Threat Intelligence Dashboard</span>
              </div>
            </div>

            <button
              type="button"
              className="ts-icon-btn ts-mobile-close"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>

          <nav className="ts-nav" aria-label="Primary sections">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={isActive ? "ts-nav-item ts-nav-item-active" : "ts-nav-item"}
                  aria-current={isActive ? "page" : undefined}
                  onClick={() => {
                    onNavigate(item.id);
                    onCloseMobile();
                  }}
                >
                  <Icon size={17} aria-hidden="true" className="ts-nav-icon" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="ts-sidebar-footer">
          <div className={statusToneClass} role="status" aria-live="polite">
            <span className={dotClass} aria-hidden="true" />
            <span className="ts-health-label">{health.label}</span>
          </div>

          <div className="ts-source-note">
            <Database size={13} aria-hidden="true" />
            <span>Source: AlienVault OTX</span>
          </div>
        </div>
      </aside>
    </>
  );
}
