import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import { ArrowUpRight } from 'lucide-react';
import { useWorkspace, severityLabels } from './Workspace';

const colors: Record<string, string> = {
  critical: '#f57888',
  high: '#f4a47b',
  moderate: '#f4be62',
  low: '#78b9ef',
  none: '#58d6aa',
  unknown: '#a6b5c8',
};
export default function OverviewCharts() {
  const { metrics: m, href } = useWorkspace();
  if (!m) return null;
  const severity = Object.entries(m.severity ?? {}).map(([key, value]) => ({
    key,
    name: severityLabels[key],
    value,
    fill: colors[key],
  }));
  const python = m.ecosystem === 'pypi' && m.direct == null;
  const distribution = python
    ? [{ name: 'Declaradas', value: m.dependencies ?? 0, fill: '#58d6aa', direct: null }]
    : [
        { name: 'Directas', value: m.direct ?? 0, fill: '#58d6aa', direct: 'true' },
        { name: 'Solo transitivas', value: m.transitive ?? 0, fill: '#78b9ef', direct: 'false' },
      ];
  return (
    <div className="chart-grid">
      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Severidad de los hallazgos</h2>
          <span className="small-tag">CVSS 3.1</span>
        </div>
        {m.severity ? (
          <>
            <div
              className="chart-canvas"
              role="img"
              aria-label="Distribución de severidad CVSS 3.1; los valores y filtros están a continuación"
            >
              <ResponsiveContainer width="100%" height={250} minWidth={0}>
                <BarChart
                  data={severity}
                  margin={{ left: -22, right: 8, top: 20, bottom: 4 }}
                  accessibilityLayer
                >
                  <CartesianGrid vertical={false} stroke="#283548" strokeDasharray="3 5" />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#a6b5c8', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#a6b5c8', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: '#ffffff08' }}
                    contentStyle={{
                      background: '#182332',
                      borderColor: '#344558',
                      borderRadius: 8,
                    }}
                  />
                  <Bar
                    dataKey="value"
                    name="Hallazgos"
                    radius={[4, 4, 0, 0]}
                    maxBarSize={46}
                    isAnimationActive={false}
                    onClick={(_, index) => {
                      if (severity[index])
                        window.location.hash = href('/findings', { severity: severity[index].key });
                    }}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="chart-legend">
              {severity.map((item) => (
                <a key={item.key} href={href('/findings', { severity: item.key })}>
                  <span className="legend-dot" style={{ backgroundColor: item.fill }} />
                  {item.name}
                  <strong>{item.value}</strong>
                </a>
              ))}
            </div>
          </>
        ) : (
          <p className="chart-empty">
            Sin instantánea de hallazgos. La severidad no se puede calcular.
          </p>
        )}
      </section>
      <section className="panel distribution-panel">
        <div className="panel-heading">
          <h2>{python ? 'Requisitos declarados' : 'Composición de dependencias'}</h2>
          <a href={href('/components')} aria-label="Explorar dependencias">
            <ArrowUpRight />
          </a>
        </div>
        {m.dependencies == null ? (
          <p className="chart-empty">Sin inventario guardado.</p>
        ) : (
          <>
            <div className="donut-canvas">
              <ResponsiveContainer width="100%" height={220} minWidth={0}>
                <PieChart>
                  <Pie
                    data={distribution}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={68}
                    outerRadius={89}
                    paddingAngle={distribution.every((d) => d.value > 0) ? 4 : 0}
                    stroke="none"
                    isAnimationActive={false}
                    onClick={(_, index) => {
                      if (distribution[index])
                        window.location.hash = href('/components', {
                          direct: distribution[index].direct,
                        });
                    }}
                  >
                    {distribution.map((d) => (
                      <Cell key={d.name} fill={d.fill} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-total">
                <strong>{m.dependencies}</strong>
                <span>dependencias</span>
              </div>
            </div>
            <div className="distribution-legend">
              {distribution.map((d) => (
                <a key={d.name} href={href('/components', { direct: d.direct })}>
                  <span className="legend-dot" style={{ backgroundColor: d.fill }} />
                  {d.name}
                  <strong>{d.value}</strong>
                </a>
              ))}
            </div>
            <a
              className="affected-link"
              href={
                m.affectedComponents == null ? undefined : href('/components', { affected: 'true' })
              }
            >
              {m.affectedComponents ?? '—'} componentes con hallazgos
              <ArrowUpRight />
            </a>
          </>
        )}
      </section>
    </div>
  );
}
