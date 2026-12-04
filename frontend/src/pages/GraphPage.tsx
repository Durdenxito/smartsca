import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import {
  ArrowLeft,
  ArrowUpRight,
  Crosshair,
  Minus,
  Plus,
  Network,
  RotateCcw,
  Move,
} from 'lucide-react';
import type { AnalysisResolution, Component, Neighborhood } from '../api/client';
import { useRemote, useWorkspace, DataState } from '../components/Workspace';

type Point = { x: number; y: number };
const colors: Record<string, string> = {
  compile: '#78b9ef',
  runtime: '#58d6aa',
  test: '#f4be62',
  provided: '#b8a1e8',
};
export default function GraphPage({ id }: { id: string }) {
  const { params, href } = useWorkspace();
  const resolution = useRemote<AnalysisResolution>(
    `/analyses/${encodeURIComponent(id)}/resolution`,
  );
  const snapshot = resolution.data?.dependencyGraph;
  const focusParam = params.get('component') ?? '';
  const matching =
    snapshot &&
    Object.keys(snapshot.rootsByModule).find(
      (m) =>
        snapshot.rootsByModule[m] === focusParam ||
        snapshot.edges.some(
          (e) =>
            e.context.module === m && (e.parentPurl === focusParam || e.childPurl === focusParam),
        ),
    );
  const module =
    params.get('module') || matching || Object.keys(snapshot?.rootsByModule ?? {}).sort()[0] || '';
  const purl = focusParam || snapshot?.rootsByModule[module] || '';
  const scope = params.get('scope') ?? '';
  const offset = Math.max(0, Number(params.get('neighborOffset')) || 0);
  const query = new URLSearchParams({ module, purl, offset: String(offset) });
  const view = useRemote<Neighborhood>(
    module && purl ? `/analyses/${encodeURIComponent(id)}/graph?${query}` : null,
  );
  const [search, setSearch] = useState(''),
    [limit, setLimit] = useState(10),
    [history, setHistory] = useState<string[]>([]);
  const [camera, setCamera] = useState({ x: 0, y: 0, scale: 1 });
  const [overrides, setOverrides] = useState<Record<string, Point>>({});
  const [hovered, setHovered] = useState('');
  const svg = useRef<SVGSVGElement>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 740, height: 510 });
  useEffect(() => {
    const element = viewport.current;
    if (!element) return;
    const observer = new ResizeObserver(() =>
      setSize({ width: element.clientWidth, height: element.clientHeight }),
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, [view.data]);
  const drag = useRef<{ node: string | null; start: Point; initial: Point; moved: boolean } | null>(
    null,
  );
  const dragged = useRef(false);
  const neighborhood = view.data;
  const root = snapshot?.rootsByModule[module];
  const available = useMemo(() => {
    if (!snapshot) return [];
    const keys = new Set([snapshot.rootsByModule[module]]);
    snapshot.edges
      .filter((e) => e.context.module === module)
      .forEach((e) => {
        keys.add(e.parentPurl);
        keys.add(e.childPurl);
      });
    return Object.values(snapshot.components)
      .filter((c) => keys.has(c.purl))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [snapshot, module]);
  const choices = available.filter((c) =>
    (c.name + c.version + c.purl).toLowerCase().includes(search.trim().toLowerCase()),
  );
  const selected = snapshot?.components[purl];
  const positions = new Map<string, Point>([[purl, { x: 500, y: 310 }]]);
  const neighbors = neighborhood?.neighbors ?? [];
  neighbors.forEach((c, index) => {
    if (neighbors.length > 10) {
      const rows = Math.ceil(neighbors.length / 2);
      positions.set(c.purl, {
        x: index % 2 ? 790 : 210,
        y: 310 + (Math.floor(index / 2) - (rows - 1) / 2) * 76,
      });
    } else {
      const angle = (2 * Math.PI * index) / Math.max(1, neighbors.length) - Math.PI / 2;
      positions.set(c.purl, { x: 500 + Math.cos(angle) * 330, y: 310 + Math.sin(angle) * 220 });
    }
  });
  Object.entries(overrides).forEach(([key, value]) => positions.set(key, value));
  useEffect(() => {
    setCamera({ x: 0, y: 0, scale: 1 });
    setOverrides({});
    setLimit(10);
  }, [module, purl, offset]);
  useEffect(() => {
    setHistory([]);
  }, [module, id]);
  useEffect(() => {
    const element = svg.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      setCamera((c) => ({
        ...c,
        scale: Math.min(2.2, Math.max(0.2, c.scale * (event.deltaY < 0 ? 1.1 : 0.9))),
      }));
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, [neighborhood]);
  function pick(value: string) {
    if (value === purl) return;
    setHistory((h) => [...h.slice(-29), purl]);
    window.location.hash = href('/graph', { component: value, neighborOffset: null, module });
  }
  function point(event: ReactPointerEvent): Point {
    const node = svg.current!,
      p = node.createSVGPoint();
    p.x = event.clientX;
    p.y = event.clientY;
    const matrix = node.getScreenCTM();
    const value = matrix ? p.matrixTransform(matrix.inverse()) : p;
    return { x: value.x, y: value.y };
  }
  function start(event: ReactPointerEvent, node: string | null) {
    if (event.button !== 0) return;
    event.stopPropagation();
    dragged.current = false;
    drag.current = {
      node,
      start: point(event),
      initial: node ? positions.get(node)! : { x: camera.x, y: camera.y },
      moved: false,
    };
    svg.current?.setPointerCapture(event.pointerId);
  }
  function move(event: ReactPointerEvent) {
    if (!drag.current) return;
    const p = point(event),
      d = drag.current,
      dx = p.x - d.start.x,
      dy = p.y - d.start.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) {
      d.moved = true;
      dragged.current = true;
    }
    if (d.node)
      setOverrides((values) => ({
        ...values,
        [d.node!]: { x: d.initial.x + dx / camera.scale, y: d.initial.y + dy / camera.scale },
      }));
    else setCamera((c) => ({ ...c, x: d.initial.x + dx, y: d.initial.y + dy }));
  }
  const edges = (neighborhood?.edges ?? []).filter(
    (e) => !scope || e.context.normalizedContext === scope,
  );
  const pairs = new Map<string, { parent: string; child: string; scopes: Set<string> }>();
  edges.forEach((e) => {
    const key = e.parentPurl + '|' + e.childPurl,
      p = pairs.get(key) ?? { parent: e.parentPurl, child: e.childPurl, scopes: new Set<string>() };
    p.scopes.add(e.context.normalizedContext);
    pairs.set(key, p);
  });
  const dependencies = available.filter((c) =>
    snapshot?.edges.some(
      (e) =>
        e.context.module === module &&
        e.parentPurl === purl &&
        e.childPurl === c.purl &&
        (!scope || e.context.normalizedContext === scope),
    ),
  );
  const nodes: Component[] = neighborhood ? [neighborhood.focus, ...neighbors] : [];
  const shownNodes = nodes.filter(
    (c) => c.purl === purl || edges.some((e) => e.parentPurl === c.purl || e.childPurl === c.purl),
  );
  const label = (c: Component) => `${c.name} @ ${c.version}`;
  return (
    <section aria-labelledby="graph-title">
      <div className="page-heading">
        <div>
          <h1 id="graph-title">Grafo de dependencias</h1>
        </div>
        <span className="small-tag">Relaciones guardadas</span>
      </div>
      <DataState error={resolution.error} retry={resolution.reload} loading={!resolution.data} />
      {snapshot && (
        <>
          {available.some((c) => c.ecosystem === 'pypi') &&
            !Object.values(snapshot.components).some((c) => c.metadata.inventoryMethod === 'python-pip-3.12-v1') && (
            <p className="inline-note">
              Python: dependencias declaradas en requirements.txt. No se incluyen relaciones
              transitivas inferidas.
            </p>
          )}
          <div className="graph-toolbar">
            <label>
              Módulo del grafo
              <select
                value={module}
                onChange={(e) => {
                  window.location.hash = href('/graph', {
                    module: e.target.value,
                    component: null,
                    neighborOffset: null,
                  });
                }}
              >
                {Object.keys(snapshot.rootsByModule)
                  .sort()
                  .map((m) => (
                    <option key={m}>{m}</option>
                  ))}
              </select>
            </label>
            <label>
              Buscar en el grafo
              <input
                type="search"
                maxLength={256}
                value={search}
                placeholder="Nombre o versión…"
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <label>
              Seleccionar componente
              <select value={purl} onChange={(e) => pick(e.target.value)}>
                {[
                  ...(selected && !choices.slice(0, 50).includes(selected) ? [selected] : []),
                  ...choices.slice(0, 50),
                ].map((c) => (
                  <option value={c.purl} key={c.purl}>
                    {label(c)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {choices.length > 50 && (
            <p className="muted">
              Primeras 50 de {choices.length} coincidencias. Precisa la búsqueda.
            </p>
          )}
          <div className="graph-layout">
            <section className="graph-stage panel" aria-label="Exploración del grafo">
              <div className="graph-stage-top">
                <div className="button-row">
                  <button
                    aria-label="Volver al componente anterior"
                    disabled={!history.length}
                    onClick={() => {
                      const previous = history.at(-1)!;
                      setHistory((h) => h.slice(0, -1));
                      window.location.hash = href('/graph', {
                        component: previous,
                        neighborOffset: null,
                        module,
                      });
                    }}
                  >
                    <ArrowLeft />
                  </button>
                  <button
                    onClick={() => {
                      window.location.hash = href('/graph', {
                        component: null,
                        neighborOffset: null,
                        module,
                      });
                    }}
                  >
                    <Crosshair />
                    Ir a la raíz del módulo
                  </button>
                </div>
                <span className="small-tag">
                  {neighborhood
                    ? `${offset + 1}–${offset + neighbors.length} de ${neighborhood.totalNeighbors} vecinos`
                    : 'Consultando vecinos…'}
                  {scope && ` · página sin filtrar, ${Math.max(0, shownNodes.length - 1)} visibles`}
                </span>
              </div>
              <DataState
                error={view.error}
                retry={view.reload}
                loading={!neighborhood && !view.error}
              />
              {neighborhood && (
                <div
                  className="graph-canvas"
                  ref={viewport}
                  tabIndex={0}
                  aria-label="Lienzo del grafo: flechas para desplazar"
                  onKeyDown={(event) => {
                    if (event.target !== event.currentTarget) return;
                    const delta: Record<string, [number, number]> = {
                      ArrowLeft: [45, 0],
                      ArrowRight: [-45, 0],
                      ArrowUp: [0, 45],
                      ArrowDown: [0, -45],
                    };
                    if (delta[event.key]) {
                      event.preventDefault();
                      const [dx, dy] = delta[event.key];
                      setCamera((c) => ({ ...c, x: c.x + dx, y: c.y + dy }));
                    }
                  }}
                >
                  <svg
                    ref={svg}
                    viewBox={`${500 - size.width / 2} ${310 - size.height / 2} ${size.width} ${size.height}`}
                    aria-label="Grafo interactivo de dependencias"
                    onPointerDown={(e) => start(e, null)}
                    onPointerMove={move}
                    onPointerUp={(e) => {
                      const d = drag.current;
                      drag.current = null;
                      svg.current?.releasePointerCapture(e.pointerId);
                      if (d?.node && !d.moved) {
                        dragged.current = true;
                        pick(d.node);
                      }
                    }}
                    onPointerCancel={() => {
                      drag.current = null;
                    }}
                  >
                    <defs>
                      <pattern id="graph-dots" width="24" height="24" patternUnits="userSpaceOnUse">
                        <circle cx="1" cy="1" r="1" fill="#293747" />
                      </pattern>
                      <marker
                        id="graph-arrow"
                        viewBox="0 0 10 10"
                        refX="9"
                        refY="5"
                        markerWidth="5"
                        markerHeight="5"
                        orient="auto-start-reverse"
                      >
                        <path d="M 0 0 L 10 5 L 0 10 z" fill="#a6b5c8" />
                      </marker>
                    </defs>
                    <rect width="1000" height="620" fill="url(#graph-dots)" />
                    <g
                      transform={`translate(${camera.x} ${camera.y}) translate(500 310) scale(${camera.scale}) translate(-500 -310)`}
                    >
                      {[...pairs].map(([key, pair]) => {
                        const a = positions.get(pair.parent),
                          b = positions.get(pair.child);
                        if (!a || !b) return null;
                        const color =
                          pair.scopes.size === 1
                            ? (colors[[...pair.scopes][0]] ?? '#a6b5c8')
                            : '#a6b5c8';
                        return (
                          <path
                            key={key}
                            d={`M ${a.x} ${a.y} C ${(a.x + b.x) / 2} ${a.y}, ${(a.x + b.x) / 2} ${b.y}, ${b.x} ${b.y}`}
                            fill="none"
                            stroke={color}
                            strokeWidth="1.7"
                            markerEnd="url(#graph-arrow)"
                            opacity={
                              hovered && pair.parent !== hovered && pair.child !== hovered
                                ? 0.25
                                : 0.75
                            }
                          >
                            <title>{[...pair.scopes].join(', ')}</title>
                          </path>
                        );
                      })}
                      {shownNodes.map((c) => {
                        const p = positions.get(c.purl)!;
                        return (
                          <g
                            key={c.purl}
                            role="button"
                            tabIndex={0}
                            aria-label={`Explorar ${label(c)}`}
                            aria-pressed={c.purl === purl}
                            data-graph-node={c.purl}
                            transform={`translate(${p.x} ${p.y})`}
                            onPointerDown={(e) => start(e, c.purl)}
                            onClick={() => {
                              if (!dragged.current) pick(c.purl);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                pick(c.purl);
                              }
                            }}
                            onMouseEnter={() => setHovered(c.purl)}
                            onMouseLeave={() => setHovered('')}
                            onFocus={(event) => {
                              setHovered(c.purl);
                              if (event.currentTarget.matches(':focus-visible'))
                                setCamera((camera) => ({
                                  ...camera,
                                  x: (500 - p.x) * camera.scale,
                                  y: (310 - p.y) * camera.scale,
                                }));
                            }}
                            onBlur={() => setHovered('')}
                          >
                            <rect
                              x="-78"
                              y="-25"
                              width="156"
                              height="50"
                              rx="8"
                              fill={c.purl === purl ? '#183b32' : '#182332'}
                              stroke={c.purl === purl ? '#58d6aa' : '#42566c'}
                              strokeWidth={c.purl === purl ? 2 : 1}
                            />
                            <circle
                              cx="-63"
                              cy="-5"
                              r="3"
                              fill={c.purl === root ? '#58d6aa' : '#78b9ef'}
                            />
                            <text x="-53" y="-1" fontSize="13" fill="#f0f5fa">
                              {c.name.length > 19 ? c.name.slice(0, 17) + '…' : c.name}
                            </text>
                            <text x="-53" y="13" fontSize="10" fill="#a6b5c8">
                              {c.version}
                              {c.purl === root ? ' · raíz' : ''}
                            </text>
                            <title>{label(c)}</title>
                          </g>
                        );
                      })}
                    </g>
                  </svg>
                </div>
              )}
              <div className="graph-stage-bottom">
                <span>
                  <Move />
                  Arrastra para mover · Ctrl + rueda para zoom
                </span>
                <div className="graph-zoom">
                  <button
                    aria-label="Alejar grafo"
                    onClick={() =>
                      setCamera((c) => ({ ...c, scale: Math.max(0.2, c.scale - 0.15) }))
                    }
                  >
                    <Minus />
                  </button>
                  <output aria-label="Nivel de zoom">{Math.round(camera.scale * 100)} %</output>
                  <button
                    aria-label="Acercar grafo"
                    onClick={() =>
                      setCamera((c) => ({ ...c, scale: Math.min(2.2, c.scale + 0.15) }))
                    }
                  >
                    <Plus />
                  </button>
                  <button
                    aria-label="Ajustar todos los nodos"
                    onClick={() => {
                      const points = [...positions.values()];
                      const left = Math.min(...points.map((p) => p.x)) - 90,
                        right = Math.max(...points.map((p) => p.x)) + 90,
                        top = Math.min(...points.map((p) => p.y)) - 35,
                        bottom = Math.max(...points.map((p) => p.y)) + 35;
                      const scale = Math.max(
                        0.2,
                        Math.min(
                          1,
                          (size.width - 40) / (right - left),
                          (size.height - 40) / (bottom - top),
                        ),
                      );
                      setCamera({
                        x: (500 - (left + right) / 2) * scale,
                        y: (310 - (top + bottom) / 2) * scale,
                        scale,
                      });
                    }}
                  >
                    Ajustar
                  </button>
                  <button
                    aria-label="Centrar grafo"
                    onClick={() => {
                      setCamera({ x: 0, y: 0, scale: 1 });
                      setOverrides({});
                    }}
                  >
                    <RotateCcw />
                  </button>
                </div>
              </div>
              <div className="graph-scopes" aria-label="Filtrar relaciones por scope">
                <button
                  aria-pressed={!scope}
                  onClick={() => {
                    window.location.hash = href('/graph', { scope: null });
                  }}
                >
                  Todos
                </button>
                {[
                  ...new Set(
                    snapshot.edges
                      .filter(
                        (e) =>
                          e.context.module === module &&
                          resolution.data?.scopes.includes(e.context.normalizedContext),
                      )
                      .map((e) => e.context.normalizedContext),
                  ),
                ]
                  .sort()
                  .map((s) => (
                    <button
                      key={s}
                      aria-pressed={scope === s}
                      onClick={() => {
                        window.location.hash = href('/graph', { scope: scope === s ? null : s });
                      }}
                    >
                      <span
                        className="legend-dot"
                        style={{ backgroundColor: colors[s] ?? '#a6b5c8' }}
                      />
                      {s}
                    </button>
                  ))}
              </div>
              {neighborhood && neighborhood.totalNeighbors > 24 && (
                <nav className="pagination" aria-label="Páginas de vecinos">
                  <button
                    disabled={!offset}
                    onClick={() => {
                      window.location.hash = href('/graph', {
                        neighborOffset: String(Math.max(0, offset - 24)),
                      });
                    }}
                  >
                    Vecinos anteriores
                  </button>
                  <button
                    disabled={neighborhood.nextOffset === null}
                    onClick={() => {
                      window.location.hash = href('/graph', {
                        neighborOffset: String(neighborhood.nextOffset),
                      });
                    }}
                  >
                    Más vecinos
                  </button>
                </nav>
              )}
            </section>
            <aside className="panel graph-detail">
              {selected && (
                <>
                  <h2>{selected.name}</h2>
                  <span className="version-label">{selected.version}</span>
                  <a href={href('/findings', { component: purl })}>
                    Consultar hallazgos
                    <ArrowUpRight />
                  </a>
                  <details>
                    <summary>Identidad y metadatos</summary>
                    <code className="wrap-code">{purl}</code>
                    <dl>
                      {Object.entries(selected.metadata).map(([key, value]) => (
                        <div key={key}>
                          <dt>{key}</dt>
                          <dd>{value}</dd>
                        </div>
                      ))}
                    </dl>
                  </details>
                  <h3>
                    Dependencias directas <span>{dependencies.length}</span>
                  </h3>
                  <div
                    className="graph-dependencies"
                    role="region"
                    aria-label="Dependencias directas desplazables"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'End') {
                        e.preventDefault();
                        setLimit((n) => n + 10);
                      }
                    }}
                    onScroll={(e) => {
                      const n = e.currentTarget;
                      if (n.scrollHeight - n.scrollTop - n.clientHeight < 35)
                        setLimit((v) => Math.min(dependencies.length, v + 10));
                    }}
                  >
                    <ul>
                      {dependencies.slice(0, limit).map((c) => (
                        <li key={c.purl}>
                          <button
                            aria-label={`Seleccionar ${label(c)}`}
                            onClick={() => pick(c.purl)}
                          >
                            <span>
                              {c.name}
                              <small>{c.version}</small>
                            </span>
                            <ArrowUpRight />
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {!dependencies.length && (
                    <p className="muted">
                      Este componente no tiene dependencias directas en el módulo seleccionado.
                    </p>
                  )}
                  {limit < dependencies.length && (
                    <button onClick={() => setLimit((n) => n + 10)}>
                      Cargar 10 dependencias más
                    </button>
                  )}
                </>
              )}
            </aside>
          </div>
          <details className="panel textual-graph">
            <summary>Relaciones en formato textual</summary>
            <div className="table-scroll">
              <table>
                <caption>Vecinos de la página actual</caption>
                <thead>
                  <tr>
                    <th>Origen</th>
                    <th>Destino</th>
                    <th>Scope</th>
                  </tr>
                </thead>
                <tbody>
                  {edges.map((e, i) => (
                    <tr key={i}>
                      <td>
                        <button className="text-button" onClick={() => pick(e.parentPurl)}>
                          {snapshot.components[e.parentPurl]?.name ?? e.parentPurl}
                        </button>
                      </td>
                      <td>
                        <button className="text-button" onClick={() => pick(e.childPurl)}>
                          {snapshot.components[e.childPurl]?.name ?? e.childPurl}
                        </button>
                      </td>
                      <td>{e.context.normalizedContext}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
      {resolution.data && !snapshot && (
        <p className="empty-state">El grafo todavía no está disponible.</p>
      )}
    </section>
  );
}
