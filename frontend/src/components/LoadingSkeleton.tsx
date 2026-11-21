/** Placeholders describe layout only; they never imply observed data or progress. */
export default function LoadingSkeleton({ label, variant = 'list' }: { label: string; variant?: 'list' | 'result' | 'graph' | 'session' }) {
  return <div className={`loading-placeholder loading-${variant}`} aria-busy="true">
    <p aria-live="polite" className="visually-hidden">{label}</p>
    <div aria-hidden="true">
      {variant === 'session' ? <div className="session-placeholder"><div className="skeleton skeleton-emblem" /><div className="skeleton skeleton-title" /><div className="skeleton skeleton-input" /><div className="skeleton skeleton-input" /></div>
        : variant === 'graph' ? <div className="graph-placeholder"><div className="skeleton skeleton-title" /><div className="placeholder-network"><i className="skeleton" /><i className="skeleton" /><i className="skeleton" /></div></div>
          : variant === 'result' ? <><div className="skeleton skeleton-title" /><div className="skeleton skeleton-input" /><div className="placeholder-card"><div className="skeleton skeleton-title" /><div className="skeleton skeleton-line" /><div className="skeleton skeleton-line" /><div className="skeleton skeleton-line" /></div></>
            : <div className="placeholder-list">{[0, 1, 2].map(row => <div className="placeholder-row" key={row}><div className="skeleton skeleton-emblem" /><div><div className="skeleton skeleton-title" /><div className="skeleton skeleton-line" /></div><div className="skeleton skeleton-step" /></div>)}</div>}
    </div>
  </div>;
}
