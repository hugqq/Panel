export function PanelLogo({
  size = 28,
  className = '',
}: {
  size?: number
  className?: string
}) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      <rect x="0.5" y="0.5" width="31" height="31" rx="8.5" fill="var(--accent-bg)" />
      <rect
        x="1.25"
        y="1.25"
        width="29.5"
        height="29.5"
        rx="7.75"
        fill="none"
        stroke="var(--accent-fg)"
        strokeOpacity="0.12"
        strokeWidth="1"
      />
      <rect x="7.75" y="7" width="4.2" height="18" rx="1.5" fill="var(--accent-fg)" />
      <path
        d="M13.85 7 H18.6 C22.15 7 24.45 9.25 24.45 12.5 C24.45 15.75 22.15 18 18.6 18 H13.85 V14.25 H18.45 C19.9 14.25 20.8 13.55 20.8 12.5 C20.8 11.45 19.9 10.75 18.45 10.75 H13.85 Z"
        fill="var(--accent-fg)"
      />
      <circle cx="22.15" cy="22.7" r="2.3" fill="var(--accent-fg)" fillOpacity="0.55" />
    </svg>
  )
}
