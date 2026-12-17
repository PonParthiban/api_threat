import { Menu, Moon, Sparkles, Sun } from "lucide-react";

export function Topbar({
  title,
  subtitle,
  theme,
  onToggleTheme,
  onOpenMobileMenu,
  controls,
  askOpen,
  onToggleAsk,
}) {
  const isDark = theme === "dark";

  return (
    <header className="ts-topbar">
      <div className="ts-topbar-left">
        <button
          type="button"
          className="ts-icon-btn ts-mobile-menu-btn"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
        >
          <Menu size={18} aria-hidden="true" />
        </button>

        <div className="ts-topbar-heading">
          <h1 className="ts-page-title">{title}</h1>
          {subtitle && <span className="ts-page-subtitle">{subtitle}</span>}
        </div>
      </div>

      <div className="ts-topbar-right">
        {controls && <div className="ts-topbar-controls">{controls}</div>}

        <button
          type="button"
          className={askOpen ? "ts-btn ts-btn-compact ts-btn-primary" : "ts-btn ts-btn-compact"}
          onClick={onToggleAsk}
          aria-expanded={askOpen}
          aria-controls="ask-threatscope-panel"
        >
          <Sparkles size={14} aria-hidden="true" />
          <span>Ask ThreatScope</span>
        </button>

        <button
          type="button"
          className="ts-theme-toggle"
          onClick={onToggleTheme}
          aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
          title={isDark ? "Switch to light mode" : "Switch to dark mode"}
        >
          {isDark ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
          <span>{isDark ? "Light" : "Dark"}</span>
        </button>
      </div>
    </header>
  );
}
