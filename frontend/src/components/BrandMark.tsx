/** Shared project mark: a magnifying glass tracing dependency nodes. */
export default function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 88 88" aria-hidden="true" focusable="false">
      <circle cx="34" cy="34" r="27" fill="none" stroke="currentColor" strokeWidth="5" />
      <path d="M54 54 78 78" stroke="currentColor" strokeWidth="8" strokeLinecap="round" />
      <path d="M20 47 22 34 34 18 46 34 46 48" fill="none" stroke="#78b9ef" strokeWidth="2" />
      <g fill="#78b9ef">
        <circle cx="22" cy="34" r="4" />
        <circle cx="34" cy="18" r="4" />
        <circle cx="46" cy="34" r="4" />
      </g>
      <circle cx="46" cy="48" r="5" fill="#58d6aa" />
    </svg>
  );
}
