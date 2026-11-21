import { useState } from 'react';
import { Activity, ArrowUpRight, Plus, Search, GitBranch } from 'lucide-react';
import type { AnalysisHistory } from '../api/client';
import { DataState, useRemote } from '../components/Workspace';

export default function HistoryPage({ query }: { query: string }) {
  const params = new URLSearchParams(query),
    api = new URLSearchParams();
  for (const key of ['projectId', 'offset']) if (params.get(key)) api.set(key, params.get(key)!);
  const result = useRemote<AnalysisHistory>(`/analyses?${api}`);
  const [search, setSearch] = useState(params.get('projectId') ?? '');
  function navigate(offset: number) {
    const next = new URLSearchParams(api);
    next.set('offset', String(offset));
    window.location.hash = `history?${next}`;
  }
  const today = new Date(),
    yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  const groups = new Map<string, AnalysisHistory['items']>();
  for (const item of result.data?.items ?? []) {
    const date = new Date(item.createdAt),
      day =
        date.toDateString() === today.toDateString()
          ? 'Hoy'
          : date.toDateString() === yesterday.toDateString()
            ? 'Ayer'
            : date.toLocaleDateString('es-PE', { day: 'numeric', month: 'long', year: 'numeric' });
    groups.set(day, [...(groups.get(day) ?? []), item]);
  }
  return (
    <section aria-labelledby="executions-title">
      <div className="page-heading">
        <div>
          <h1 id="executions-title">Ejecuciones</h1>
        </div>
        <a className="primary action-link" href="#">
          <Plus />
          Nuevo análisis
        </a>
      </div>
      <form
        className="search-field history-filter"
        onSubmit={(e) => {
          e.preventDefault();
          const next = new URLSearchParams();
          if (search.trim()) next.set('projectId', search.trim());
          const hash = `#history${next.size ? '?' + next : ''}`;
          if (window.location.hash === hash) result.reload();
          else window.location.hash = hash;
        }}
      >
        <Search />
        <input
          type="search"
          aria-label="Filtrar por identificador de proyecto"
          placeholder="Identificador de proyecto"
          maxLength={64}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <button>Filtrar</button>
      </form>
      <DataState error={result.error} retry={result.reload} loading={!result.data} />
      {result.data && (
        <>
          <p className="execution-page-count" role="status">
            {result.data.items.length} ejecuciones en esta página.
          </p>
          {!result.data.items.length && (
            <div className="panel empty-state">
              <Activity />
              <h2>Aún no hay ejecuciones</h2>
              <p>Importa un proyecto para guardar tu primer análisis.</p>
              <a href="#">
                Nuevo análisis
                <ArrowUpRight />
              </a>
            </div>
          )}
          <div className="execution-groups">
            {[...groups].map(([day, items]) => (
              <section className="execution-day" aria-label={day} key={day}>
                <h2>{day}</h2>
                <ul className="execution-items">
                  {items.map((item) => {
                    const seconds = item.finishedAt
                      ? Math.max(
                          0,
                          Math.floor(
                            (Date.parse(item.finishedAt) - Date.parse(item.createdAt)) / 1000,
                          ),
                        )
                      : null;
                    return (
                      <li className="execution-item" key={item.id}>
                        <div className="execution-item-top">
                          <span className="package-icon">
                            <GitBranch />
                          </span>
                          <div>
                            <h3>{item.projectName}</h3>
                            <p>
                              <time dateTime={item.createdAt}>
                                {new Date(item.createdAt).toLocaleTimeString('es-PE', {
                                  hour: '2-digit',
                                  minute: '2-digit',
                                  hour12: false,
                                })}
                              </time>{' '}
                              ·{' '}
                              {seconds == null
                                ? 'Duración no disponible'
                                : `${Math.floor(seconds / 60)} min ${seconds % 60} s`}{' '}
                              · {item.configuration.scopes.join(', ')}
                            </p>
                          </div>
                          <a
                            href={`#analysis/${item.id}`}
                            aria-label={`Abrir análisis de ${item.projectName}`}
                          >
                            Abrir
                            <ArrowUpRight />
                          </a>
                        </div>
                        <details>
                          <summary>Referencia y configuración</summary>
                          <dl>
                            <dt>Identificador</dt>
                            <dd>
                              <code>{item.id}</code>
                            </dd>
                            <dt>Proyecto</dt>
                            <dd>{item.projectId}</dd>
                            <dt>Origen</dt>
                            <dd>
                              <code>{item.sourceReference}</code>
                            </dd>
                            <dt>Referencia</dt>
                            <dd>
                              <code>{item.analyzedReference}</code>
                            </dd>
                            <dt>Módulos</dt>
                            <dd>{item.configuration.modules.join(', ')}</dd>
                            <dt>Perfiles</dt>
                            <dd>{item.configuration.profiles.join(', ') || 'Sin perfiles'}</dd>
                          </dl>
                        </details>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))}
          </div>
          <nav className="pagination" aria-label="Páginas del historial">
            <span>
              {result.data.offset + 1}–{result.data.offset + result.data.items.length}
            </span>
            <button
              disabled={!result.data.offset}
              onClick={() => navigate(Math.max(0, result.data!.offset - 20))}
            >
              Anterior
            </button>
            <button
              disabled={result.data.nextOffset == null}
              onClick={() => navigate(result.data!.nextOffset!)}
            >
              Siguiente
            </button>
          </nav>
          {result.data.navigationLimited && (
            <p className="inline-note">
              Se alcanzó el límite de navegación. Filtra por un proyecto.
            </p>
          )}
        </>
      )}
    </section>
  );
}
