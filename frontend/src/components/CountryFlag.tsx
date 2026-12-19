import { StatusDot } from './UiPrimitives'

type HBand = [string, string, string]
type VBand = [string, string, string]

const H3: Record<string, HBand> = {
  DE: ['#18181b', '#dd0000', '#ffce00'],
  NL: ['#ae1c28', '#ffffff', '#21468b'],
  RU: ['#ffffff', '#0039a6', '#d52b1e'],
  LU: ['#ea141d', '#ffffff', '#51adff'],
  AT: ['#ed2939', '#ffffff', '#ed2939'],
  HU: ['#cd2a3e', '#ffffff', '#436f4d'],
  BG: ['#ffffff', '#00966e', '#d62612'],
  EE: ['#0072ce', '#18181b', '#ffffff'],
  LT: ['#fdb913', '#006a44', '#c1272d'],
  LV: ['#9e3039', '#ffffff', '#9e3039'],
  CO: ['#fcd116', '#003893', '#ce1126'],
  SK: ['#ffffff', '#0b4ea2', '#ee1c25'],
  SI: ['#ffffff', '#003da5', '#ed1c24'],
  HR: ['#ff0000', '#ffffff', '#171796'],
  RS: ['#c6363c', '#0c4076', '#ffffff'],
  ES: ['#aa151b', '#f1bf00', '#aa151b'],
  IN: ['#ff9933', '#ffffff', '#138808'],
  AR: ['#74acdf', '#ffffff', '#74acdf'],
  EG: ['#ce1126', '#ffffff', '#18181b'],
}

const H2: Record<string, [string, string]> = {
  PL: ['#ffffff', '#dc143c'],
  UA: ['#0057b7', '#ffd700'],
  ID: ['#ce1126', '#ffffff'],
  MC: ['#ce1126', '#ffffff'],
}

const V3: Record<string, VBand> = {
  FR: ['#0055a4', '#ffffff', '#ef4135'],
  IT: ['#009246', '#ffffff', '#ce2b37'],
  BE: ['#18181b', '#fae042', '#ed2939'],
  IE: ['#169b62', '#ffffff', '#ff883e'],
  RO: ['#002b7f', '#fcd116', '#ce1126'],
  MD: ['#0046ae', '#ffd200', '#cc092f'],
  PE: ['#d91023', '#ffffff', '#d91023'],
  NG: ['#008751', '#ffffff', '#008751'],
  MX: ['#006847', '#ffffff', '#ce1126'],
  CA: ['#ff0000', '#ffffff', '#ff0000'],
}

function FlagSVG({ code }: { code: string }) {
  const c = code.toUpperCase()

  if (H3[c]) {
    const [t, m, b] = H3[c]
    return (
      <>
        <rect width="24" height="5.4" y="0" fill={t} />
        <rect width="24" height="5.4" y="5.3" fill={m} />
        <rect width="24" height="5.4" y="10.6" fill={b} />
      </>
    )
  }

  if (H2[c]) {
    const [t, b] = H2[c]
    return (
      <>
        <rect width="24" height="8" y="0" fill={t} />
        <rect width="24" height="8" y="8" fill={b} />
      </>
    )
  }

  if (V3[c]) {
    const [l, m, r] = V3[c]
    return (
      <>
        <rect width="8" height="16" x="0" fill={l} />
        <rect width="8" height="16" x="8" fill={m} />
        <rect width="8" height="16" x="16" fill={r} />
        {c === 'CA' && <path d="M12 4.5l1.1 2.2 2.1-.6-.8 2 1.6.9-2 .7.2 1.3h-4.4l.2-1.3-2-.7 1.6-.9-.8-2 2.1.6z" fill="#ff0000" />}
      </>
    )
  }

  switch (c) {
    case 'US':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          {[0, 2.46, 4.92, 7.38, 9.84, 12.3, 14.76].map((y) => (
            <rect key={y} width="24" height="1.23" y={y} fill="#b22234" />
          ))}
          <rect width="10.5" height="8.6" fill="#3c3b6e" />
          <g fill="#ffffff">
            <circle cx="2.5" cy="2.2" r="0.6" />
            <circle cx="5.2" cy="2.2" r="0.6" />
            <circle cx="7.9" cy="2.2" r="0.6" />
            <circle cx="3.8" cy="4.3" r="0.6" />
            <circle cx="6.6" cy="4.3" r="0.6" />
            <circle cx="2.5" cy="6.4" r="0.6" />
            <circle cx="5.2" cy="6.4" r="0.6" />
            <circle cx="7.9" cy="6.4" r="0.6" />
          </g>
        </>
      )
    case 'GB':
      return (
        <>
          <rect width="24" height="16" fill="#012169" />
          <path d="M0 0L24 16M24 0L0 16" stroke="#ffffff" strokeWidth="3.2" />
          <path d="M0 0L24 16M24 0L0 16" stroke="#c8102e" strokeWidth="1.6" />
          <path d="M12 0V16M0 8H24" stroke="#ffffff" strokeWidth="5.2" />
          <path d="M12 0V16M0 8H24" stroke="#c8102e" strokeWidth="3" />
        </>
      )
    case 'CN':
      return (
        <>
          <rect width="24" height="16" fill="#de2910" />
          <polygon points="5,2.2 5.9,4.9 8.7,4.9 6.4,6.5 7.3,9.2 5,7.5 2.7,9.2 3.6,6.5 1.3,4.9 4.1,4.9" fill="#ffde00" />
          <circle cx="10.2" cy="2.6" r="0.7" fill="#ffde00" />
          <circle cx="11.6" cy="4.4" r="0.7" fill="#ffde00" />
          <circle cx="11.6" cy="6.8" r="0.7" fill="#ffde00" />
          <circle cx="10.1" cy="8.5" r="0.7" fill="#ffde00" />
        </>
      )
    case 'HK':
      return (
        <>
          <rect width="24" height="16" fill="#de2910" />
          <circle cx="12" cy="8" r="3.4" fill="none" stroke="#ffffff" strokeWidth="1.3" strokeDasharray="2.2 1.8" />
          <circle cx="12" cy="8" r="1.1" fill="#ffffff" />
        </>
      )
    case 'TW':
      return (
        <>
          <rect width="24" height="16" fill="#fe0000" />
          <rect width="12" height="8.5" fill="#000095" />
          <circle cx="6" cy="4.25" r="2.1" fill="#ffffff" />
        </>
      )
    case 'JP':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          <circle cx="12" cy="8" r="4.5" fill="#bc002d" />
        </>
      )
    case 'KR':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          <circle cx="12" cy="8" r="4.1" fill="#cd2e3a" />
          <path d="M7.9 8A4.1 4.1 0 0 0 16.1 8A2.05 2.05 0 0 1 12 8A2.05 2.05 0 0 0 7.9 8Z" fill="#0047a0" />
          <path d="M4 3.5L6.5 2M17.5 2L20 3.5M4 12.5L6.5 14M17.5 14L20 12.5" stroke="#18181b" strokeWidth="1.2" />
        </>
      )
    case 'SG':
      return (
        <>
          <rect width="24" height="8" y="0" fill="#ef3340" />
          <rect width="24" height="8" y="8" fill="#ffffff" />
          <circle cx="5.2" cy="4" r="2.4" fill="#ffffff" />
          <circle cx="6.2" cy="4" r="2.0" fill="#ef3340" />
        </>
      )
    case 'VN':
      return (
        <>
          <rect width="24" height="16" fill="#da251d" />
          <polygon points="12,3.4 13.3,7.3 17.4,7.3 14.1,9.7 15.3,13.6 12,11.2 8.7,13.6 9.9,9.7 6.6,7.3 10.7,7.3" fill="#ffff00" />
        </>
      )
    case 'BR':
      return (
        <>
          <rect width="24" height="16" fill="#009c3b" />
          <polygon points="12,2 21.5,8 12,14 2.5,8" fill="#ffdf00" />
          <circle cx="12" cy="8" r="3.1" fill="#002776" />
        </>
      )
    case 'AU':
    case 'NZ':
      return (
        <>
          <rect width="24" height="16" fill="#012169" />
          <path d="M0 0L11 7.5M11 0L0 7.5" stroke="#ffffff" strokeWidth="1.6" />
          <path d="M5.5 0V7.5M0 3.75H11" stroke="#ffffff" strokeWidth="2.4" />
          <path d="M5.5 0V7.5M0 3.75H11" stroke="#c8102e" strokeWidth="1.4" />
          <circle cx="18" cy="4.5" r="0.9" fill={c === 'NZ' ? '#c8102e' : '#ffffff'} />
          <circle cx="19.5" cy="9" r="0.9" fill={c === 'NZ' ? '#c8102e' : '#ffffff'} />
          <circle cx="16.5" cy="11.5" r="0.9" fill={c === 'NZ' ? '#c8102e' : '#ffffff'} />
        </>
      )
    case 'CH':
      return (
        <>
          <rect width="24" height="16" fill="#ff0000" />
          <rect x="10.2" y="3.2" width="3.6" height="9.6" fill="#ffffff" />
          <rect x="7.2" y="6.2" width="9.6" height="3.6" fill="#ffffff" />
        </>
      )
    case 'SE':
      return (
        <>
          <rect width="24" height="16" fill="#006aa7" />
          <rect x="6.5" width="3.2" height="16" fill="#fecc00" />
          <rect y="6.4" width="24" height="3.2" fill="#fecc00" />
        </>
      )
    case 'FI':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          <rect x="6.5" width="3.6" height="16" fill="#003580" />
          <rect y="6.2" width="24" height="3.6" fill="#003580" />
        </>
      )
    case 'DK':
      return (
        <>
          <rect width="24" height="16" fill="#c60c30" />
          <rect x="7" width="2.6" height="16" fill="#ffffff" />
          <rect y="6.7" width="24" height="2.6" fill="#ffffff" />
        </>
      )
    case 'NO':
      return (
        <>
          <rect width="24" height="16" fill="#ba0c2f" />
          <rect x="6" width="4" height="16" fill="#ffffff" />
          <rect y="6" width="24" height="4" fill="#ffffff" />
          <rect x="7" width="2" height="16" fill="#00205b" />
          <rect y="7" width="24" height="2" fill="#00205b" />
        </>
      )
    case 'IS':
      return (
        <>
          <rect width="24" height="16" fill="#02529c" />
          <rect x="6" width="4" height="16" fill="#ffffff" />
          <rect y="6" width="24" height="4" fill="#ffffff" />
          <rect x="7" width="2" height="16" fill="#dc1e35" />
          <rect y="7" width="24" height="2" fill="#dc1e35" />
        </>
      )
    case 'TR':
      return (
        <>
          <rect width="24" height="16" fill="#e30a17" />
          <circle cx="9.5" cy="8" r="3.8" fill="#ffffff" />
          <circle cx="10.7" cy="8" r="3.0" fill="#e30a17" />
          <circle cx="15" cy="8" r="1.2" fill="#ffffff" />
        </>
      )
    case 'CZ':
      return (
        <>
          <rect width="24" height="8" y="0" fill="#ffffff" />
          <rect width="24" height="8" y="8" fill="#d7141a" />
          <polygon points="0,0 11,8 0,16" fill="#11457e" />
        </>
      )
    case 'AE':
      return (
        <>
          <rect width="18" height="5.4" x="6" y="0" fill="#00732f" />
          <rect width="18" height="5.4" x="6" y="5.3" fill="#ffffff" />
          <rect width="18" height="5.4" x="6" y="10.6" fill="#18181b" />
          <rect width="6" height="16" x="0" y="0" fill="#ff0000" />
        </>
      )
    case 'TH':
      return (
        <>
          <rect width="24" height="16" fill="#a51931" />
          <rect width="24" height="10.6" y="2.7" fill="#ffffff" />
          <rect width="24" height="5.4" y="5.3" fill="#2d2a4a" />
        </>
      )
    case 'MY':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          {[0, 2.3, 4.6, 6.9, 9.2, 11.5, 13.8].map((y) => (
            <rect key={y} width="24" height="1.15" y={y} fill="#cc0001" />
          ))}
          <rect width="12" height="9.2" fill="#010066" />
          <circle cx="5.2" cy="4.6" r="2.4" fill="#ffcc00" />
          <circle cx="6.2" cy="4.6" r="2.0" fill="#010066" />
        </>
      )
    case 'PT':
      return (
        <>
          <rect width="9.5" height="16" x="0" fill="#006600" />
          <rect width="14.5" height="16" x="9.5" fill="#ff0000" />
          <circle cx="9.5" cy="8" r="2.8" fill="#ffff00" />
        </>
      )
    case 'ZA':
      return (
        <>
          <rect width="24" height="8" y="0" fill="#e03c31" />
          <rect width="24" height="8" y="8" fill="#001489" />
          <polygon points="0,0 10.5,8 0,16" fill="#18181b" />
          <path d="M0 1L10 8H24M0 15L10 8" stroke="#007749" strokeWidth="3.2" fill="none" />
        </>
      )
    case 'GR':
      return (
        <>
          <rect width="24" height="16" fill="#0d5eaf" />
          {[1.8, 5.4, 9, 12.6].map((y) => (
            <rect key={y} width="24" height="1.8" y={y} fill="#ffffff" />
          ))}
          <rect width="9" height="9" fill="#0d5eaf" />
          <rect x="3.6" width="1.8" height="9" fill="#ffffff" />
          <rect y="3.6" width="9" height="1.8" fill="#ffffff" />
        </>
      )
    case 'IL':
      return (
        <>
          <rect width="24" height="16" fill="#ffffff" />
          <rect width="24" height="2.4" y="1.8" fill="#0038b8" />
          <rect width="24" height="2.4" y="11.8" fill="#0038b8" />
          <polygon points="12,4.8 14.8,9.8 9.2,9.8" fill="none" stroke="#0038b8" strokeWidth="0.9" />
          <polygon points="12,11.2 14.8,6.2 9.2,6.2" fill="none" stroke="#0038b8" strokeWidth="0.9" />
        </>
      )
    case 'SA':
      return (
        <>
          <rect width="24" height="16" fill="#006c35" />
          <rect x="6" y="7" width="12" height="1.4" rx="0.7" fill="#ffffff" />
          <rect x="7" y="10.2" width="10" height="1.1" rx="0.5" fill="#ffffff" />
        </>
      )
    case 'CL':
      return (
        <>
          <rect width="24" height="8" y="0" fill="#ffffff" />
          <rect width="24" height="8" y="8" fill="#d52b1e" />
          <rect width="8.5" height="8" x="0" y="0" fill="#0039a6" />
          <circle cx="4.25" cy="4" r="1.4" fill="#ffffff" />
        </>
      )
    case 'PH':
      return (
        <>
          <rect width="24" height="8" y="0" fill="#0038a8" />
          <rect width="24" height="8" y="8" fill="#ce1126" />
          <polygon points="0,0 10.5,8 0,16" fill="#ffffff" />
          <circle cx="3.8" cy="8" r="1.7" fill="#fcd116" />
        </>
      )
    case 'KZ':
      return (
        <>
          <rect width="24" height="16" fill="#00afca" />
          <circle cx="12" cy="8" r="3" fill="#fec50c" />
        </>
      )
    default:
      return (
        <>
          <rect width="24" height="16" fill="#27272a" />
          <text
            x="12"
            y="11"
            textAnchor="middle"
            fill="#f4f4f5"
            fontSize="8.5"
            fontWeight="700"
            fontFamily="ui-monospace, monospace"
          >
            {c}
          </text>
        </>
      )
  }
}

export function CountryFlag({ code, className = '' }: { code: string; className?: string }) {
  return (
    <svg
      viewBox="0 0 24 16"
      width="18"
      height="12"
      aria-label={code.toUpperCase()}
      className={`rounded-[2px] border border-black/15 dark:border-white/15 shrink-0 block ${className}`}
    >
      <FlagSVG code={code} />
    </svg>
  )
}

export function NodeFlagIcon({
  code,
  name,
  online,
}: {
  code?: string
  name?: string
  online: boolean
}) {
  if (!code) {
    return <StatusDot ok={online} />
  }
  const upper = code.toUpperCase()
  const label = name && name.toUpperCase() !== upper ? `${name} (${upper})` : upper
  return (
    <span
      className="relative inline-flex shrink-0 items-center"
      title={`${online ? '在线 / Online' : '离线 / Offline'} · ${label}`}
    >
      <CountryFlag code={upper} className={online ? '' : 'opacity-45 grayscale'} />
      <span
        className={`absolute -bottom-0.5 -right-0.5 w-1.5 h-1.5 rounded-full ring-1 ring-[var(--bg-elevated)] ${
          online ? 'bg-emerald-500' : 'bg-zinc-400'
        }`}
      />
    </span>
  )
}
