export function ThreatScopeLogo({ size = 32 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className="ts-logo-svg"
    >
      <rect
        width="32"
        height="32"
        rx="7"
        fill="var(--logo-bg)"
        stroke="var(--border-subtle)"
        strokeWidth="1"
      />
      <path
        d="M16 4.5L25.5 8.5V15.3C25.5 21.3 21.4 26.3 16 27.9C10.6 26.3 6.5 21.3 6.5 15.3V8.5L16 4.5Z"
        stroke="var(--accent-primary)"
        strokeWidth="1.9"
        strokeLinejoin="round"
      />
      <circle
        cx="16"
        cy="15.8"
        r="4.9"
        stroke="var(--accent-primary)"
        strokeOpacity="0.65"
        strokeWidth="1.4"
      />
      <circle cx="16" cy="15.8" r="1.9" fill="var(--accent-primary)" />
      <line x1="16" y1="9" x2="16" y2="11.8" stroke="var(--accent-primary)" strokeWidth="1.4" strokeLinecap="round" />
      <line x1="16" y1="19.8" x2="16" y2="22.6" stroke="var(--accent-primary)" strokeWidth="1.4" strokeLinecap="round" />
      <line x1="9.2" y1="15.8" x2="12" y2="15.8" stroke="var(--accent-primary)" strokeWidth="1.4" strokeLinecap="round" />
      <line x1="20" y1="15.8" x2="22.8" y2="15.8" stroke="var(--accent-primary)" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  );
}
