import { lazy, Suspense, useEffect, useState } from 'react';
import {
  ArrowUpRight,
  Boxes,
  Fingerprint,
  ShieldAlert,
  Wrench,
  Download,
  Activity,
} from 'lucide-react';
import {
  request,
  errorMessage,
  type AnalysisStatusView,
  type AnalysisSources,
} from '../api/client';
import {
  useWorkspace,
  ContextFilters,
  DataState,
  severityLabels,
  useRemote,
} from '../components/Workspace';
import SbomDownload from '../components/SbomDownload';
import ArtifactDownload from '../components/ArtifactDownload';
import LoadingSkeleton from '../components/LoadingSkeleton';

const Charts = lazy(() => import('../components/OverviewCharts'));
const EvidenceLibrary = lazy(() => import('../components/EvidenceLibrary'));
function SourceDetails({ id }: { id: string }) {
  const source = useRemote<AnalysisSources>(`/analyses/${encodeURIComponent(id)}/sources`);
  return (
    <>
      <DataState error={source.error} retry={source.reload} loading={!source.data} />
      {source.data && (
        <Suspense fallback={<LoadingSkeleton label="Abriendo evidencias…" />}>
          <EvidenceLibrary snapshot={source.data.vulnerabilitySnapshot} />
        </Suspense>
      )}
    </>
  );
}
export default function AnalysisStatusPage({ id }: { id: string }) {
  const { metrics, error, refresh, href, params } = useWorkspace();
  const [status, setStatus] = useState<AnalysisStatusView>();
  const [statusError, setStatusError] = useState(''),
    [retry, setRetry] = useState(0);
  const [now, setNow] = useState(Date.now),
    [sourcesOpen, setSourcesOpen] = useState(false);
  const pending = status?.status === 'EN_COLA' || status?.status === 'EN_EJECUCION';
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let running = false;
    setStatus(undefined);
    setStatusError('');
    async function poll() {
      try {
        const value = await request<AnalysisStatusView>(
          `/analyses/${encodeURIComponent(id)}/status`,
          { signal: controller.signal },
        );
        if (controller.signal.aborted) return;
        setStatus(value);
        if (value.status === 'EN_COLA' || value.status === 'EN_EJECUCION') {
          running = true;
          timer = setTimeout(poll, 3000);
        } else if (running || !metrics || metrics.status !== value.status) refresh();
      } catch (failure) {
        if (!controller.signal.aborted) setStatusError(errorMessage(failure));
      }
    }
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [id, retry, refresh]);
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [pending]);
  const end = pending ? now : status?.finishedAt ? Date.parse(status.finishedAt) : NaN;
  const elapsed =
    status && Number.isFinite(end)
      ? Math.max(0, Math.floor((end - Date.parse(status.createdAt)) / 1000))
      : null;
  const duration =
    elapsed == null
      ? 'Duración no disponible'
      : `${Math.floor(elapsed / 60)} min ${elapsed % 60} s`;
  const signals = metrics?.signals ?? [];
  const threshold = metrics?.epssThreshold ?? 0.1;
  const observed = signals.filter((s) => s.epss != null).length;
  const kev = signals.filter((s) => s.kev === true).length;
  const epss = signals.filter((s) => s.epss != null && s.epss >= threshold).length;
  const cards = [
    {
      name: 'Dependencias observadas',
      value: metrics?.dependencies,
      icon: Boxes,
      to: href('/components'),
      note:
        metrics?.ecosystem === 'pypi'
          ? 'Requisitos declarados'
          : 'Bibliotecas únicas en la selección',
    },
    {
      name: 'Hallazgos observados',
      value: metrics?.findings,
      icon: ShieldAlert,
      to: href('/findings'),
      note: 'Pares dependencia y vulnerabilidad',
    },
    {
      name: 'Con corrección publicada',
      value: metrics?.fixable,
      icon: Wrench,
      to: href('/findings', { fixed: 'true' }),
      note: 'Consultar versiones y compatibilidad',
    },
  ];
  return (
    <section className="overview" aria-labelledby="overview-title">
      <div className="page-heading">
        <div>
          <h1 id="overview-title">Panorama del proyecto</h1>
        </div>
        <span className="run-duration" role="timer" aria-live="off">
          <Activity />
          {duration}
        </span>
      </div>
      {status && !pending && (
        <p role="status" className="execution-state">
          {status.status === 'FALLIDO'
            ? 'Fallido'
            : status.status === 'FINALIZADO'
              ? 'Finalizado'
              : 'Completado'}
        </p>
      )}
      <DataState error={error} retry={refresh} loading={!metrics && !error} />
      <DataState
        error={statusError === error ? '' : statusError}
        retry={() => setRetry((v) => v + 1)}
        loading={false}
      />
      {pending && (
        <div className="execution-progress" role="status">
          <span className="pulse-dot" />
          <div>
            <strong>
              {status?.status === 'EN_COLA' ? 'Análisis en cola' : 'Analizando el proyecto'}
            </strong>
          </div>
          <span>{duration}</span>
        </div>
      )}
      {status?.status === 'FALLIDO' && (
        <div role="alert" className="error-block">
          <strong>La ejecución no pudo terminar.</strong>
          {status.diagnostics.map((line, i) => (
            <p key={i}>{line}</p>
          ))}
        </div>
      )}
      <ContextFilters />
      {metrics && (
        <>
          <div className="metric-grid">
            {cards.map((card) => (
              <a
                className="metric-card"
                key={card.name}
                href={card.value == null ? undefined : card.to}
                aria-disabled={card.value == null}
              >
                <span className="metric-label">
                  {card.name}
                  <card.icon />
                </span>
                <strong className="metric-value">
                  {card.value == null ? '—' : card.value.toLocaleString('es-PE')}
                </strong>
                <span className="metric-footnote">
                  {card.value == null ? 'Sin datos guardados' : card.note}
                  <ArrowUpRight />
                </span>
              </a>
            ))}
          </div>
          {metrics.sourceCoverage &&
            Object.entries(metrics.sourceCoverage).some(
              ([status, count]) => status !== 'DISPONIBLE' && count > 0,
            ) && (
              <details className="source-coverage">
                <summary>
                  OSV · {metrics.sourceCoverage.DISPONIBLE ?? 0} de {metrics.dependencies}{' '}
                  dependencias con observación disponible
                </summary>
                <p>
                  Las cifras muestran lo obtenido; una consulta ausente o fallida no significa
                  ausencia de vulnerabilidades.
                </p>
                <dl>
                  {Object.entries(metrics.sourceCoverage)
                    .filter(([, n]) => n > 0)
                    .map(([status, n]) => (
                      <div key={status}>
                        <dt>
                          {(
                            {
                              DISPONIBLE: 'Con observación',
                              ERROR: 'Error de consulta',
                              NO_DISPONIBLE: 'Sin datos de la fuente',
                              NO_APLICABLE: 'No aplicable',
                              MISSING: 'Sin registro de consulta',
                            } as Record<string, string>
                          )[status] ?? status}
                        </dt>
                        <dd>{n}</dd>
                      </div>
                    ))}
                </dl>
              </details>
            )}
          {metrics.ecosystem === 'pypi' && (
            <p className="inline-note">
              Python · requirements.txt con versiones exactas. Las relaciones transitivas no se han
              resuelto.
            </p>
          )}
          <Suspense fallback={<LoadingSkeleton label="Cargando gráficos…" />}>
            <Charts />
          </Suspense>
          <section className="signal-panel" aria-label="Señales de explotación">
            <div className="panel-heading">
              <h2>Señales de explotación</h2>
              <span>CVE únicos · {signals.length} aplicables</span>
            </div>
            {metrics.findings == null ? (
              <p>Sin instantánea de hallazgos para consultar las señales.</p>
            ) : (
              <div className="signal-grid">
                <a className="signal-summary" href={href('/findings', { signal: 'kev' })}>
                  <span>Catálogo KEV</span>
                  <strong>
                    {kev}
                    <small> / {signals.length} CVE</small>
                  </strong>
                  <span>
                    {signals.filter((s) => s.kev === false).length} negativos ·{' '}
                    {signals.filter((s) => s.kev == null).length} sin dato
                    <ArrowUpRight />
                  </span>
                </a>
                <div className="signal-summary">
                  <div className="signal-threshold">
                    <span>EPSS</span>
                    <label>
                      Umbral EPSS
                      <select
                        value={threshold}
                        onChange={(e) => {
                          window.location.hash = href('', {
                            epssThreshold: e.target.value,
                          });
                        }}
                      >
                        {[0, 0.01, 0.1, 0.5].map((v) => (
                          <option value={v} key={v}>
                            {v * 100} %
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <a
                    href={href('/findings', {
                      signal: 'epss',
                      epssMin: String(threshold),
                    })}
                  >
                    <strong>
                      {epss}
                      <small> / {signals.length} CVE</small>
                    </strong>
                  </a>
                  <span>
                    {observed} con observación · {signals.length - observed} sin dato
                  </span>
                </div>
              </div>
            )}
            {signals.length > 0 && (
              <details className="signal-records">
                <summary>Consultar CVE y fechas</summary>
                <ul>
                  {signals.map((signal) => (
                    <li key={signal.cve}>
                      <a href={href('/findings', { cve: signal.cve })}>
                        {signal.cve}
                        <ArrowUpRight />
                      </a>
                      <span>KEV: {signal.kev == null ? 'sin dato' : signal.kev ? 'sí' : 'no'}</span>
                      <span>
                        EPSS:{' '}
                        {signal.epss == null ? 'sin dato' : `${(signal.epss * 100).toFixed(2)} %`}
                      </span>
                      <time>
                        {signal.collectedAt
                          ? new Date(signal.collectedAt).toLocaleDateString('es-PE')
                          : 'Sin fecha EPSS'}
                      </time>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </section>
        </>
      )}
      <div className="overview-bottom">
        <section className="panel">
          <div className="panel-heading">
            <h2>
              <Download />
              Documentos
            </h2>
          </div>
          {status && !pending ? (
            <SbomDownload id={id} />
          ) : (
            <p>El SBOM se podrá consultar cuando termine la ejecución.</p>
          )}
          <ArtifactDownload
            url={`/api/analyses/${encodeURIComponent(id)}/export`}
            filename={`smartsca-${id}-analysis-v1.json`}
            contentType="application/json"
            label="Descargar análisis JSON"
          />
        </section>
        <section className="panel evidence-entry">
          <Fingerprint />
          <h2>Evidencias guardadas</h2>
          <details onToggle={(e) => setSourcesOpen(e.currentTarget.open)}>
            <summary>Explorar evidencias</summary>
            {sourcesOpen && status && !pending && <SourceDetails id={id} />}
          </details>
        </section>
      </div>
      {status && (
        <details className="technical-details">
          <summary>Detalles de la ejecución</summary>
          <dl>
            <dt>Identificador</dt>
            <dd>
              <code>{id}</code>
            </dd>
            <dt>Estado original</dt>
            <dd>{status.status}</dd>
            <dt>Paso</dt>
            <dd>{status.currentStep}</dd>
            <dt>Registrado</dt>
            <dd>{new Date(status.createdAt).toLocaleString('es-PE')}</dd>
            <dt>Entorno</dt>
            <dd>{status.configuration.environmentId}</dd>
          </dl>
        </details>
      )}
    </section>
  );
}
