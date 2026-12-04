import { useState } from 'react';
import { Fingerprint, Search, Boxes, Network } from 'lucide-react';
import type { DependencyItem, SavedPage } from '../api/client';
import { useWorkspace, ContextFilters, DataState, useRemote } from '../components/Workspace';

export default function ComponentsPage({ id }: { id: string }) {
  const { params, metrics, href } = useWorkspace();
  const query = new URLSearchParams();
  for (const key of ['module', 'scope', 'search', 'direct', 'affected', 'offset'])
    if (params.get(key)) query.set(key, params.get(key)!);
  const result = useRemote<SavedPage<DependencyItem>>(
    `/analyses/${encodeURIComponent(id)}/dependencies?${query}`,
  );
  const [search, setSearch] = useState(params.get('search') ?? '');
  function filter(name: string, value: string) {
    window.location.hash = href('/components', {
      [name]: value || null,
      offset: null,
    });
  }
  return (
    <section aria-labelledby="components-title">
      <div className="page-heading">
        <div>
          <h1 id="components-title">Dependencias</h1>
        </div>
        <span className="small-tag">{result.data?.total ?? '—'} componentes</span>
      </div>
      <ContextFilters />
      <div className="panel list-panel">
        <div className="list-toolbar">
          <form
            className="search-field"
            onSubmit={(e) => {
              e.preventDefault();
              filter('search', search.trim());
            }}
          >
            <Search />
            <input
              aria-label="Buscar dependencias"
              type="search"
              value={search}
              maxLength={256}
              placeholder="Nombre, versión o PURL…"
              onChange={(e) => setSearch(e.target.value)}
            />
            <button>Buscar</button>
          </form>
          {(metrics?.ecosystem !== 'pypi' || metrics.direct != null) && (
            <select
              aria-label="Relación de dependencia"
              value={params.get('direct') ?? ''}
              onChange={(e) => filter('direct', e.target.value)}
            >
              <option value="">Todas las relaciones</option>
              <option value="true">Directas</option>
              <option value="false">Solo transitivas</option>
            </select>
          )}
          <select
            aria-label="Hallazgos en dependencias"
            value={params.get('affected') ?? ''}
            onChange={(e) => filter('affected', e.target.value)}
          >
            <option value="">Todos los componentes</option>
            <option value="true">Con hallazgos</option>
            <option value="false">Sin hallazgos observados</option>
          </select>
        </div>
        {[...query].filter(([key]) => !['module', 'scope', 'offset'].includes(key)).length > 0 && (
          <div className="filter-chips">
            <a
              href={href('/components', {
                search: null,
                direct: null,
                affected: null,
                offset: null,
              })}
            >
              Quitar filtros de dependencias ×
            </a>
          </div>
        )}
        <DataState error={result.error} retry={result.reload} loading={!result.data} />
        {result.data && (
          <>
            <div className="dependency-list-head">
              <span>Biblioteca / versión</span>
              <span>Contexto</span>
              <span>Exploración</span>
            </div>
            <ul className="dependency-rows" aria-label="Inventario de componentes">
              {result.data.items.map((item) => (
                <li key={item.component.purl}>
                  <div className="dependency-identity">
                    <span className="package-icon">
                      <Boxes />
                    </span>
                    <div>
                      <h2>{item.component.name}</h2>
                      <code>{item.component.version}</code>
                      <details>
                        <summary>Identidad y metadatos</summary>
                        <code className="wrap-code">{item.component.purl}</code>
                        <dl>
                          {Object.entries(item.component.metadata).map(([key, value]) => (
                            <div key={key}>
                              <dt>{key}</dt>
                              <dd>{value}</dd>
                            </div>
                          ))}
                        </dl>
                      </details>
                    </div>
                  </div>
                  <div className="dependency-context">
                    <span className="small-tag">
                      {item.component.ecosystem === 'pypi' &&
                      item.component.metadata.inventoryMethod !== 'python-pip-3.12-v1'
                        ? 'Declarada'
                        : item.contexts.some((c) => c.direct)
                          ? 'Directa'
                          : 'Transitiva'}
                    </span>
                    <span>{[...new Set(item.contexts.map((c) => c.scope))].join(' · ')}</span>
                    <details>
                      <summary>{new Set(item.contexts.map((c) => c.module)).size} módulos</summary>
                      <ul>
                        {item.contexts.map((c, i) => (
                          <li key={i}>
                            {c.module} · {c.scope}
                          </li>
                        ))}
                      </ul>
                    </details>
                  </div>
                  <div className="row-actions">
                    {item.affected === true && (
                      <a
                        className="row-action row-action-primary"
                        href={href('/findings', {
                          component: item.component.purl,
                        })}
                      >
                        <Fingerprint aria-hidden="true" />
                        Hallazgos
                      </a>
                    )}
                    <a
                      className="row-action row-action-secondary"
                      href={href('/graph', { component: item.component.purl })}
                    >
                      <Network aria-hidden="true" />
                      Grafo
                    </a>
                    {item.affected === null && <span>Sin instantánea de hallazgos</span>}
                  </div>
                </li>
              ))}
            </ul>
            {!result.data.items.length && (
              <div className="empty-state">
                <Boxes />
                <h2>Sin dependencias en esta selección</h2>
              </div>
            )}
            <nav className="pagination" aria-label="Páginas del inventario">
              <span>
                {result.data.total
                  ? `${result.data.offset + 1}–${result.data.offset + result.data.items.length} de ${result.data.total}`
                  : '0 componentes'}
              </span>
              <button
                disabled={!result.data.offset}
                onClick={() => {
                  window.location.hash = href('/components', {
                    offset: String(Math.max(0, result.data!.offset - 50)),
                  });
                }}
              >
                Anterior
              </button>
              <button
                disabled={result.data.nextOffset === null}
                onClick={() => {
                  window.location.hash = href('/components', {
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
    </section>
  );
}
