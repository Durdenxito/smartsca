import { useState, type ReactNode } from 'react';

/** Adds saved items in tens without making more requests. */
export default function LazyList<T>({ items, label, renderItem }: { items: T[]; label: string; renderItem: (item: T) => ReactNode }) {
  const [limit, setLimit] = useState(10);
  return <div className="lazy-list" role="region" aria-label={label} tabIndex={0} onScroll={event => {
    const panel = event.currentTarget;
    if (panel.scrollTop + panel.clientHeight >= panel.scrollHeight - 40) setLimit(value => Math.min(items.length, value + 10));
  }}>
    <ul>{items.slice(0, limit).map((item, index) => <li key={index}>{renderItem(item)}</li>)}</ul>
    <p className="lazy-count">{Math.min(limit, items.length)} de {items.length} registros</p>
    {limit < items.length && <button type="button" onClick={() => setLimit(value => Math.min(items.length, value + 10))}>Cargar 10 más</button>}
  </div>;
}
