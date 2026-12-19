export function QrCodeSvg({
  matrix,
  size = 160,
  className = '',
  alt = 'QR Code',
}: {
  matrix?: boolean[][]
  size?: number
  className?: string
  alt?: string
}) {
  if (!matrix || matrix.length === 0) return null
  const quiet = 2
  const dim = matrix.length + quiet * 2
  let d = ''
  for (let y = 0; y < matrix.length; y++) {
    const row = matrix[y]
    if (!row) continue
    for (let x = 0; x < row.length; x++) {
      if (row[x]) {
        d += `M${x + quiet} ${y + quiet}h1v1h-1z`
      }
    }
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${dim} ${dim}`}
      role="img"
      aria-label={alt}
      className={`rounded-lg border border-[var(--border)] bg-white shrink-0 ${className}`}
    >
      <rect width={dim} height={dim} fill="#ffffff" />
      <path d={d} fill="#000000" shapeRendering="crispEdges" />
    </svg>
  )
}
