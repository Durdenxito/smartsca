import { useEffect } from 'react';
import { Activity, RefreshCw, Server, Timer, Workflow } from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { DataState, useRemote } from '../components/Workspace';

type Telemetry = {
  collectedAt: string;
  processStartedAt: string;
  analysesByStatus: Record<string, number>;
  analysesByEcosystem: Record<string, number>;
  averageDurationSeconds: number | null;
  dailyAnalyses: { date: string; analyses: number; failed: number }[];
  requests: number;
  serverErrors: number;
  averageRequestMs: number | null;
  heapUsedBytes: number;
  heapMaxBytes: number;
};
const number = (value: number) => value.toLocaleString('es-PE');
const date = (value: string) => new Date(value).toLocaleString('es-PE');
const statusLabels: Record<string, string> = {
  EN_COLA: 'En cola',
  EN_EJECUCION: 'En ejecución',
  FINALIZADO: 'Finalizados',
  COMPLETO: 'Completos históricos',
  PARCIAL: 'Parciales históricos',
  FALLIDO: 'Fallidos',
};

export default function TelemetryPage() {
  const { data, error, reload } = useRemote<Telemetry>('/telemetry');
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) reload();
    }, 15000);
    return () => window.clearInterval(timer);
  }, [reload]);
  const total = Object.values(data?.analysesByStatus ?? {}).reduce((sum, count) => sum + count, 0);
  return (
    <section aria-labelledby="telemetry-title" className="telemetry-view">
      <div className="page-heading">
        <h1 id="telemetry-title">Telemetría</h1>
        <button onClick={reload}>
          <RefreshCw aria-hidden="true" />
          Actualizar
        </button>
      </div>
      <DataState error={error} retry={reload} loading={!data} />
      {data && (
        <>
          <div className="telemetry-cards">
            <article className="panel">
              <Workflow aria-hidden="true" />
              <span>Análisis registrados</span>
              <strong>{number(total)}</strong>
            </article>
            <article className="panel">
              <Activity aria-hidden="true" />
              <span>Solicitudes HTTP</span>
              <strong>{number(data.requests)}</strong>
            </article>
            <article className="panel">
              <Server aria-hidden="true" />
              <span>Errores HTTP 5xx</span>
              <strong>{number(data.serverErrors)}</strong>
            </article>
          </div>
          <section className="panel telemetry-trend" aria-labelledby="usage-chart-title">
            <div className="panel-heading">
              <h2 id="usage-chart-title">Actividad de análisis</h2>
              <span>Últimos 30 días · UTC</span>
            </div>
            <div className="chart-canvas" aria-hidden="true">
              <ResponsiveContainer width="100%" height={270}>
                <AreaChart data={data.dailyAnalyses} margin={{ left: 0, right: 18, top: 16 }}>
                  <CartesianGrid vertical={false} stroke="#2a3947" />
                  <XAxis
                    dataKey="date"
                    tickFormatter={(value: string) => value.slice(5)}
                    minTickGap={32}
                    stroke="#9eafbe"
                  />
                  <YAxis allowDecimals={false} width={40} stroke="#9eafbe" />
                  <Tooltip
                    contentStyle={{
                      background: '#14212a',
                      borderColor: '#365045',
                      borderRadius: 10,
                    }}
                  />
                  <Area
                    name="Registrados"
                    type="monotone"
                    dataKey="analyses"
                    stroke="#68dfac"
                    fill="#68dfac"
                    fillOpacity={0.12}
                  />
                  <Area
                    name="Fallidos"
                    type="monotone"
                    dataKey="failed"
                    stroke="#f29b9b"
                    fill="#f29b9b"
                    fillOpacity={0.08}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
            <details>
              <summary>Datos del gráfico</summary>
              <div className="table-scroll">
                <table>
                  <caption className="visually-hidden">Actividad diaria de análisis en UTC</caption>
                  <thead>
                    <tr>
                      <th>Fecha</th>
                      <th>Registrados</th>
                      <th>Fallidos</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.dailyAnalyses.map((day) => (
                      <tr key={day.date}>
                        <th scope="row">{day.date}</th>
                        <td>{number(day.analyses)}</td>
                        <td>{number(day.failed)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </section>
          <div className="telemetry-details">
            <section className="panel">
              <h2>
                <Workflow aria-hidden="true" />
                Ejecuciones
              </h2>
              <dl>
                {Object.entries(data.analysesByStatus).map(([key, count]) => (
                  <div key={key}>
                    <dt>{statusLabels[key] ?? key}</dt>
                    <dd>{number(count)}</dd>
                  </div>
                ))}
              </dl>
              {!total && <p>No hay análisis registrados.</p>}
              <div className="context-chips">
                {Object.entries(data.analysesByEcosystem).map(([key, count]) => (
                  <span key={key}>
                    {key === 'pypi' ? 'Python' : 'Java'}: {number(count)}
                  </span>
                ))}
              </div>
            </section>
            <section className="panel">
              <h2>
                <Timer aria-hidden="true" />
                Rendimiento
              </h2>
              <dl>
                <div>
                  <dt>Duración media de análisis · 30 días</dt>
                  <dd>
                    {data.averageDurationSeconds == null
                      ? 'Sin ejecuciones finalizadas'
                      : `${number(Math.round(data.averageDurationSeconds))} s`}
                  </dd>
                </div>
                <div>
                  <dt>Respuesta HTTP media</dt>
                  <dd>
                    {data.averageRequestMs == null
                      ? 'Sin solicitudes completadas'
                      : `${number(Math.round(data.averageRequestMs))} ms`}
                  </dd>
                </div>
                <div>
                  <dt>Memoria del backend</dt>
                  <dd>
                    {number(Math.round(data.heapUsedBytes / 1048576))} MiB
                    {data.heapMaxBytes > 0
                      ? ` / ${number(Math.round(data.heapMaxBytes / 1048576))} MiB`
                      : ''}
                  </dd>
                </div>
              </dl>
            </section>
          </div>
          <p className="inline-note">
            HTTP desde el inicio del backend: {date(data.processStartedAt)}. Los contadores HTTP se
            reinician con el proceso; el histórico de análisis se conserva. Actualizado:{' '}
            {date(data.collectedAt)}.
          </p>
        </>
      )}
    </section>
  );
}
