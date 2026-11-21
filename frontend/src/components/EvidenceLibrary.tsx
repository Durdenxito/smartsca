import { useState, type ReactNode } from 'react';
import type { Evidence, VulnerabilitySnapshot } from '../api/client';
import LazyList from './LazyList';
import { Database, Fingerprint } from 'lucide-react';

export function EvidenceObservation<T>({
  evidence,
  children,
  sourceLabel = 'Fuente y registro',
}: {
  evidence: Evidence<T>;
  children?: ReactNode;
  sourceLabel?: string;
}) {
  const available = evidence.status === 'DISPONIBLE';
  return (
    <div className="evidence-observation">
      {available ? children : <p>{evidence.diagnostic || 'No se obtuvo esta evidencia.'}</p>}
      <details>
        <summary>{sourceLabel}</summary>
        <p>
          <code>{evidence.source}</code>
        </p>
        <p>
          Consultada: {new Date(evidence.collectedAt).toLocaleString('es-PE')}
          {evidence.sourceDate && ` · Publicada: ${evidence.sourceDate}`}
        </p>
      </details>
    </div>
  );
}

type Row = { subject: string; evidence: Evidence<unknown>; description?: string };
function SourceRecords({ name, rows }: { name: string; rows: Row[] }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const filtered = rows.filter((row) =>
    row.subject.toLowerCase().includes(search.trim().toLowerCase()),
  );
  return (
    <details
      className="evidence-source"
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
        if (!event.currentTarget.open) setSearch('');
      }}
    >
      <summary>
        <Database aria-hidden="true" />
        {name}
        <span>
          {rows.length} {rows.length === 1 ? 'registro' : 'registros'}
        </span>
      </summary>
      {open && (
        <div className="source-records">
          <label className="source-search">
            Buscar en {name}
            <input
              type="search"
              maxLength={256}
              value={search}
              placeholder="Dependencia o identificador"
              onChange={(event) => setSearch(event.target.value)}
            />
          </label>
          {search.trim() && (
            <p className="source-match-count" aria-live="polite">
              {filtered.length} de {rows.length} registros coinciden
            </p>
          )}
          {filtered.length ? (
            <LazyList
              key={search}
              items={filtered}
              label={`Registros de ${name}`}
              renderItem={(row) => (
                <>
                  <strong>{row.subject}</strong>
                  <EvidenceObservation evidence={row.evidence}>
                    {row.description && <p>{row.description}</p>}
                  </EvidenceObservation>
                </>
              )}
            />
          ) : (
            <p className="source-empty">No hay registros que coincidan con esta búsqueda.</p>
          )}
        </div>
      )}
    </details>
  );
}

export default function EvidenceLibrary({ snapshot }: { snapshot: VulnerabilitySnapshot | null }) {
  const osv: Row[] = Object.entries(snapshot?.componentQueries ?? {}).map(
    ([subject, evidence]) => ({ subject, evidence }),
  );
  for (const vulnerability of snapshot?.vulnerabilities ?? [])
    for (const [subject, evidence] of Object.entries(vulnerability.advisories))
      osv.push({ subject, evidence: evidence || 'Detalle del aviso conservado.' });
  const signals = (field: 'epssByCve' | 'kevByCve'): Row[] =>
    (snapshot?.vulnerabilities ?? []).flatMap((vulnerability) => {
      const outer = vulnerability[field];
      const rows = Object.entries(outer.value ?? {}).map(([subject, evidence]) => {
        const value = evidence.value;
        const description =
          typeof value === 'boolean'
            ? value
              ? 'Incluido en el catálogo de explotación conocida.'
              : 'Ausente del catálogo consultado; no demuestra ausencia de explotación.'
            : value
              ? `Probabilidad estimada: ${(value.probability * 100).toFixed(4)} % · Percentil: ${(value.percentile * 100).toFixed(4)} %.`
              : '';
        return { subject, evidence, description };
      });
      return rows.length ? rows : [{ subject: vulnerability.id, evidence: outer, description: '' }];
    });
  const sources = [
    { name: 'OSV', rows: osv },
    { name: 'FIRST EPSS', rows: signals('epssByCve') },
    { name: 'CISA KEV', rows: signals('kevByCve') },
  ];
  const available = sources
    .map((source) => ({
      ...source,
      rows: source.rows.filter((row) => row.evidence.status === 'DISPONIBLE'),
    }))
    .filter((source) => source.rows.length);
  const unavailable = sources
    .flatMap((source) =>
      source.rows
        .filter((row) => row.evidence.status !== 'DISPONIBLE')
        .map((row) => ({ ...row, subject: `${source.name} · ${row.subject}` })),
    )
    .sort((a, b) => Number(b.evidence.status === 'ERROR') - Number(a.evidence.status === 'ERROR'));
  return (
    <section className="evidence-library" aria-labelledby="evidence-library-title">
      <h2 id="evidence-library-title">
        <Fingerprint aria-hidden="true" />
        Evidencias
      </h2>
      {available.length ? (
        available.map((source) => <SourceRecords key={source.name} {...source} />)
      ) : (
        <p className="muted">No hay observaciones disponibles en esta instantánea.</p>
      )}
      {unavailable.length > 0 && (
        <SourceRecords name="Detalles de consultas sin datos" rows={unavailable} />
      )}
    </section>
  );
}
