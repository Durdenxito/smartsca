import {
  createContext,
  useContext,
  useEffect,
  useState,
  useRef,
  useCallback,
  type ReactNode,
} from 'react';
import {
  Activity,
  ArrowUpRight,
  Boxes,
  ChevronRight,
  GitBranch,
  LayoutDashboard,
  LogOut,
  Network,
  Plus,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import {
  request,
  errorMessage,
  type Metrics,
  type Account,
  type AnalysisHistory,
} from '../api/client';
import LoadingSkeleton from './LoadingSkeleton';
import BrandMark from './BrandMark';

export function useRemote<T>(endpoint: string | null) {
  const [saved, setSaved] = useState<{ endpoint: string; value: T }>();
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const reload = useCallback(() => setRevision((v) => v + 1), []);
  useEffect(() => {
    const controller = new AbortController();
    setSaved(undefined);
    setError('');
    if (endpoint)
      void request<T>(endpoint, { signal: controller.signal })
        .then((value) => {
          if (!controller.signal.aborted) setSaved({ endpoint, value });
        })
        .catch((failure) => {
          if (!controller.signal.aborted) setError(errorMessage(failure));
        });
    return () => controller.abort();
  }, [endpoint, revision]);
  return {
    data: saved?.endpoint === endpoint ? saved.value : undefined,
    error,
    reload,
  };
}
type Context = {
  id: string;
  path: string;
  params: URLSearchParams;
  metrics?: Metrics;
  error: string;
  refresh: () => void;
  href: (path: string, patch?: Record<string, string | null>) => string;
};
const WorkspaceContext = createContext<Context | null>(null);
export function useWorkspace() {
  const value = useContext(WorkspaceContext);
  if (!value) throw new Error('Missing workspace');
  return value;
}
export const severityLabels: Record<string, string> = {
  critical: 'Crítica',
  high: 'Alta',
  moderate: 'Moderada',
  low: 'Baja',
  none: 'Cero',
  unknown: 'Sin CVSS 3.1',
};

export function DataState({
  error,
  retry,
  loading,
}: {
  error: string;
  retry: () => void;
  loading: boolean;
}) {
  return error ? (
    <div className="error-block" role="alert">
      <p>{error}</p>
      <button onClick={retry}>Reintentar</button>
    </div>
  ) : loading ? (
    <LoadingSkeleton label="Consultando instantánea…" />
  ) : null;
}
function SnapshotPicker() {
  const { id, path, metrics } = useWorkspace();
  const details = useRef<HTMLDetailsElement>(null);
  const [open, setOpen] = useState(false),
    [offset, setOffset] = useState(0);
  useEffect(() => {
    setOffset(0);
    setOpen(false);
    if (details.current) details.current.open = false;
  }, [id]);
  const history = useRemote<AnalysisHistory>(
    open && metrics
      ? `/analyses?projectId=${encodeURIComponent(metrics.projectId)}&offset=${offset}`
      : null,
  );
  return (
    <details
      ref={details}
      className="snapshot-picker"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>
        Instantánea <code>{id.slice(0, 8)}</code>
      </summary>
      <div className="snapshot-menu">
        <strong>Ejecuciones del proyecto</strong>
        <DataState error={history.error} retry={history.reload} loading={!history.data} />
        {history.data?.items.map((item) => (
          <a
            key={item.id}
            href={`#analysis/${item.id}${path}`}
            aria-current={id === item.id ? 'true' : undefined}
          >
            {new Date(item.createdAt).toLocaleString('es-PE')} <code>{item.id.slice(0, 8)}</code>
          </a>
        ))}
        {history.data && (
          <div className="button-row">
            <button disabled={!offset} onClick={() => setOffset((v) => Math.max(0, v - 20))}>
              Anteriores
            </button>
            <button
              disabled={history.data.nextOffset === null}
              onClick={() => setOffset(history.data!.nextOffset!)}
            >
              Más ejecuciones
            </button>
          </div>
        )}
      </div>
    </details>
  );
}
export function ContextFilters() {
  const { metrics, params, href, path } = useWorkspace();
  if (!metrics)
    return params.has('module') || params.has('scope') ? (
      <div className="context-filters">
        <a href={href(path, { module: null, scope: null, offset: null })}>
          Quitar contexto y volver a consultar
        </a>
      </div>
    ) : null;
  return (
    <div className="context-filters" aria-label="Contexto de la instantánea">
      <label>
        Módulo
        <select
          aria-label="Módulo"
          value={params.get('module') ?? ''}
          onChange={(e) => {
            window.location.hash = href(path, {
              module: e.target.value || null,
              offset: null,
            });
          }}
        >
          <option value="">Todos los módulos</option>
          {[...metrics.modules].sort().map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
      </label>
      <label>
        Scope
        <select
          aria-label="Scope"
          value={params.get('scope') ?? ''}
          onChange={(e) => {
            window.location.hash = href(path, {
              scope: e.target.value || null,
              offset: null,
            });
          }}
        >
          <option value="">Todos los scopes</option>
          {metrics.scopes.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      </label>
      {(params.has('module') || params.has('scope')) && (
        <a href={href(path, { module: null, scope: null, offset: null })}>Quitar contexto</a>
      )}
      <span className="context-caption">
        {metrics.ecosystem === 'pypi' && metrics.direct == null
          ? 'Python · requisitos declarados'
          : metrics.ecosystem === 'pypi'
            ? 'Python · resolución pip'
            : 'Java · resolución Maven'}
      </span>
    </div>
  );
}
export default function Workspace({
  id,
  path,
  query,
  account,
  signOut,
  busy,
  children,
}: {
  id: string;
  path: string;
  query: string;
  account: Account;
  signOut: () => void;
  busy: boolean;
  children: ReactNode;
}) {
  const params = new URLSearchParams(query),
    filters = new URLSearchParams();
  const accountLabel = account.username ?? 'Cuenta';
  for (const name of ['module', 'scope', 'epssThreshold'])
    if (params.get(name)) filters.set(name, params.get(name)!);
  const result = useRemote<Metrics>(
    id ? `/analyses/${encodeURIComponent(id)}/metrics?${filters}` : null,
  );
  function href(nextPath: string, patch: Record<string, string | null> = {}) {
    const next = new URLSearchParams(nextPath === path ? query : filters.toString());
    for (const [name, value] of Object.entries(patch))
      if (value === null) next.delete(name);
      else next.set(name, value);
    return `#analysis/${encodeURIComponent(id)}${nextPath}${next.size ? `?${next}` : ''}`;
  }
  const links = [
    { label: 'Panorama', path: '', icon: LayoutDashboard },
    { label: 'Hallazgos', path: '/findings', icon: ShieldAlert },
    { label: 'Dependencias', path: '/components', icon: Boxes },
    { label: 'Grafo', path: '/graph', icon: Network },
  ];
  return (
    <WorkspaceContext.Provider
      value={{
        id,
        path,
        params,
        metrics: result.data,
        error: result.error,
        refresh: result.reload,
        href,
      }}
    >
      <div className="workspace">
        <a
          href="#main-content"
          className="skip-link"
          onClick={(event) => {
            event.preventDefault();
            document.getElementById('main-content')?.focus();
          }}
        >
          Saltar al contenido
        </a>
        <aside className="workspace-sidebar">
          <a className="brand" href="#">
            <BrandMark />
            SmartSCA
          </a>
          <nav aria-label="Navegación principal">
            {links.map((link) => (
              <a
                key={link.label}
                href={id ? href(link.path) : '#'}
                aria-disabled={!id}
                aria-current={id && path === link.path ? 'page' : undefined}
              >
                <link.icon />
                {link.label}
                {link.path === '/findings' && result.data?.findings != null && (
                  <span className="nav-count">{result.data.findings}</span>
                )}
              </a>
            ))}
            <a href="#history" aria-current={!id && path === 'history' ? 'page' : undefined}>
              <Activity />
              Ejecuciones
            </a>
            {account.role === 'TECHNICAL' && (
              <a href="#telemetry" aria-current={!id && path === 'telemetry' ? 'page' : undefined}>
                <Activity />
                Telemetría
              </a>
            )}
          </nav>
          <a className="primary new-analysis-link" href="#">
            <Plus />
            Nuevo análisis
          </a>
          <div className="sidebar-account">
            <span className="avatar">{accountLabel.slice(0, 1).toUpperCase()}</span>
            <span>{accountLabel}</span>
            <button
              aria-label="Cerrar sesión"
              title="Cerrar sesión"
              disabled={busy}
              onClick={signOut}
            >
              <LogOut />
            </button>
          </div>
        </aside>
        <div className="workspace-body">
          <header className="workspace-topbar">
            <span className="breadcrumb">
              <ShieldCheck />
              Proyectos
              <ChevronRight />
              <span>
                {result.data?.projectName ??
                  (id
                    ? 'Análisis'
                    : path === 'history'
                      ? 'Ejecuciones'
                      : path === 'telemetry'
                        ? 'Telemetría'
                        : 'Nuevo análisis')}
              </span>
            </span>
            {id && <SnapshotPicker />}
          </header>
          {id && result.data && (
            <div className="project-context">
              <div>
                <GitBranch />
                <strong>{result.data.projectName}</strong>
                <span title={result.data.analyzedReference}>{result.data.analyzedReference}</span>
              </div>
              <a href={`#history?projectId=${encodeURIComponent(result.data.projectId)}`}>
                Ejecuciones del proyecto
                <ArrowUpRight />
              </a>
            </div>
          )}
          <main id="main-content" tabIndex={-1} className="workspace-main" key={id || path}>
            {children}
          </main>
        </div>
      </div>
    </WorkspaceContext.Provider>
  );
}
