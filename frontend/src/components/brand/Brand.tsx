/** The Stratum layer mark in KAE cobalt. Decorative: pair it with the name. */
export function StratumMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M17.4 10L21 12L17.4 14M17.4 10L12 13L6.6 10M17.4 10L21 8L12 3L3 8L6.6 10M6.6 10L3 12L6.6 14M17.4 14L21 16L12 21L3 16L6.6 14M17.4 14L12 17L6.6 14"
        stroke="#2E4BD8"
        strokeWidth={2}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

export function KaeLabsCredit() {
  return (
    <span className="text-xs" style={{ color: 'var(--text-secondary)' }}>
      by{' '}
      <a
        href="https://kaelabs.dev"
        target="_blank"
        rel="noopener noreferrer"
        className="underline underline-offset-2"
        style={{ color: 'inherit' }}
      >
        KAE Labs
      </a>
    </span>
  )
}
