import { useState } from 'react';
import { Search, ArrowUpRight, SlidersHorizontal, Fingerprint, Network } from 'lucide-react';
import type { FindingItem, FindingPage } from '../api/client';
import {
  useWorkspace,
  useRemote,
  DataState,
  ContextFilters,
  severityLabels,
} from '../components/Workspace';
import EvidencePanel from '../components/EvidencePanel';

export default function FindingsPage({ id }: { id: string }) {
  const { href, params, metrics, error: metricsError, refresh } = useWorkspace();
  const query = new URLSearchParams();
  for (const key of [
    'module',
    'scope',
    'severity',
    'cve',
    'component',
    'search',
    'fixed',
    'kev',
    'epssMin',
    'offset',
  ])
    if (params.get(key)) query.set(key, params.get(key)!);
  const signalView = ['kev', 'epss'].includes(params.get('signal') ?? '')
    ? params.get('signal')
    : null;
  const result = useRemote<FindingPage>(
    signalView ? null : `/analyses/${encodeURIComponent(id)}/findings?${query}`,
  );
  const [selected, setSelected] = useState<FindingItem>();
  const [text, setText] = useState(params.get('search') ?? '');
  function filter(key: string, value: string) {
    window.location.hash = href('/findings', { offset: null, [key]: value || null });
  }
  const active = [...query].filter(([key]) => !['module', 'scope', 'offset'].includes(key));
  if (signalView) {
    const threshold = Number(params.get('epssMin') ?? metrics?.epssThreshold ?? 0.1);
    const signals = (metrics?.signals ?? []).filter((s) =>
      signalView === 'kev' ? s.kev === true : s.epss != null && s.epss >= threshold,
    );
    return (
      <section>
        <div className="page-heading">
          <div>
            <h1>{signalView === 'kev' ? 'Señales KEV' : 'Señales EPSS'}</h1>
          </div>
          <a href={href('/findings', { signal: null, epssMin: null })}>Todos los hallazgos</a>
        </div>
        <ContextFilters />
        <DataState error={metricsError} retry={refresh} loading={!metrics} />
        {metrics && (
          <div className="panel">
            <div className="panel-heading">
              <h2>
                {signals.length} de {metrics.signals.length} CVE aplicables
              </h2>
              {signalView === 'epss' && <span>EPSS ≥ {threshold * 100} %</span>}
            </div>
            <ul className="signal-finding-list">
              {signals.map((s) => (
                <li key={s.cve}>
                  <div>
                    <strong>{s.cve}</strong>
                    <p>
                      KEV: {s.kev == null ? 'sin dato' : s.kev ? 'sí' : 'no'} · EPSS:{' '}
                      {s.epss == null ? 'sin dato' : (s.epss * 100).toFixed(2) + ' %'}
                    </p>
                    <small>
                      {s.collectedAt
                        ? new Date(s.collectedAt).toLocaleDateString('es-PE')
                        : 'Sin fecha EPSS guardada'}
                    </small>
                  </div>
                  <a
                    href={href('/findings', {
                      signal: null,
                      cve: s.cve,
                      epssMin: null,
                      offset: null,
                    })}
                  >
                    Hallazgos asociados
                    <ArrowUpRight />
                  </a>
                </li>
              ))}
            </ul>
            {!signals.length && (
              <div className="empty-state">
                <h2>Sin coincidencias</h2>
                <p>No se observaron CVE con esta señal.</p>
              </div>
            )}
          </div>
        )}
      </section>
    );
  }
  return (
    <section aria-labelledby="findings-title">
      <div className="page-heading">
        <div>
          <h1 id="findings-title">Hallazgos</h1>
        </div>
        <span className="small-tag">{result.data?.total ?? '—'} pares únicos</span>
      </div>
      <ContextFilters />
      <div className="panel list-panel">
        <div className="list-toolbar">
          <form
            className="search-field"
            onSubmit={(e) => {
              e.preventDefault();
              filter('search', text.trim());
            }}
          >
            <Search />
            <input
              aria-label="Buscar hallazgos"
              type="search"
              placeholder="Dependencia, CVE o descripción…"
              maxLength={256}
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <button type="submit">Buscar</button>
          </form>
          <label className="compact-select">
            <SlidersHorizontal />
            <span className="visually-hidden">Severidad</span>
            <select
              aria-label="Severidad"
              value={params.get('severity') ?? ''}
              onChange={(e) => filter('severity', e.target.value)}
            >
              <option value="">Todas las severidades</option>
              {Object.entries(severityLabels).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="compact-select">
            <span className="visually-hidden">Explotación conocida</span>
            <select
              aria-label="Explotación conocida"
              value={params.get('kev') ?? ''}
              onChange={(e) => filter('kev', e.target.value)}
            >
              <option value="">Todas las señales KEV</option>
              <option value="true">Incluido en KEV</option>
              <option value="false">Ausente del catálogo consultado</option>
            </select>
          </label>
        </div>
        {active.length > 0 && (
          <div className="filter-chips" aria-label="Filtros activos">
            {active.map(([key, value]) => (
              <a
                key={key}
                aria-label={`Quitar filtro ${key}`}
                href={href('/findings', { [key]: null, offset: null })}
              >
                {key === 'severity'
                  ? severityLabels[value]
                  : key === 'fixed'
                    ? value === 'true' ? 'Corrección publicada' : 'Sin corrección registrada'
                    : `${key}: ${value}`}{' '}
                ×
              </a>
            ))}
            <a href={href('/findings', Object.fromEntries(active.map(([k]) => [k, null])))}>
              Limpiar filtros
            </a>
          </div>
        )}
        <DataState error={result.error} retry={result.reload} loading={!result.data} />
        {result.data && (
          <>
            <div className="list-header">
              <span>Hallazgo / dependencia</span>
              <span>Severidad CVSS 3.1</span>
              <span>Corrección</span>
              <span>Evidencia</span>
            </div>
            {!result.data.items.length && (
              <div className="empty-state">
                <Search />
                <h2>Sin hallazgos en esta selección</h2>
                <p>
                  {metrics?.findings == null
                    ? 'No se obtuvo una instantánea de hallazgos.'
                    : 'No se observaron coincidencias. Esto no demuestra ausencia de vulnerabilidades.'}
                </p>
              </div>
            )}
            <ul className="finding-rows" aria-label="Hallazgos de vulnerabilidades">
              {result.data.items.map((item) => (
                <li key={item.component.purl + item.vulnerabilityId}>
                  <div className="finding-identity">
                    <span className={`severity-symbol ${item.severity}`}>!</span>
                    <div>
                      <button
                        className="text-button finding-title"
                        onClick={() => setSelected(item)}
                      >
                        {item.vulnerabilityId}
                      </button>
                      <p>
                        {item.component.name} <code>{item.component.version}</code>
                      </p>
                      <span className="finding-excerpt">{item.title}</span>
                    </div>
                  </div>
                  <span className={`severity-badge ${item.severity}`}>
                    {severityLabels[item.severity]}
                    {item.cvss != null && ` · ${item.cvss.toFixed(1)}`}
                  </span>
                  <span className="fix-cell">
                    {item.fixedVersions.length ? (
                      <>
                        <span className="status-dot" />
                        Publicada
                      </>
                    ) : (
                      'Sin dato'
                    )}
                  </span>
                  <div className="row-actions">
                    <button
                      type="button"
                      className="row-action row-action-primary"
                      onClick={() => setSelected(item)}
                    >
                      <Fingerprint aria-hidden="true" />
                      Evidencias
                    </button>
                    <a
                      className="row-action row-action-secondary"
                      aria-label={`Ver grafo de ${item.component.name}`}
                      href={href('/graph', { component: item.component.purl })}
                    >
                      <Network aria-hidden="true" />
                      Grafo
                    </a>
                  </div>
                </li>
              ))}
            </ul>
            <nav className="pagination" aria-label="Páginas de hallazgos">
              <span role="status">
                {result.data.total
                  ? `${result.data.offset + 1}–${result.data.offset + result.data.items.length} de ${result.data.total} hallazgos`
                  : '0 hallazgos'}
              </span>
              <button
                disabled={!result.data.offset}
                onClick={() => filter('offset', String(Math.max(0, result.data!.offset - 20)))}
              >
                Anterior
              </button>
              <button
                disabled={result.data.nextOffset == null}
                onClick={() => {
                  window.location.hash = href('/findings', {
                    offset: String(result.data!.nextOffset),
                  });
                }}
              >
                Siguiente
              </button>
            </nav>
          </>
        )}
      </div>
      {selected && <EvidencePanel item={selected} close={() => setSelected(undefined)} />}
    </section>
  );
}
