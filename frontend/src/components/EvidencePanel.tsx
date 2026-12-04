import { lazy, Suspense, useEffect, useRef } from 'react';
import { X, ArrowUpRight, Fingerprint } from 'lucide-react';
import { type FindingItem, type Vulnerability } from '../api/client';
import { DataState, useRemote, useWorkspace, severityLabels } from './Workspace';
import LoadingSkeleton from './LoadingSkeleton';

const FindingEvidence = lazy(() => import('./FindingEvidence'));
export default function EvidencePanel({ item, close }: { item: FindingItem; close: () => void }) {
  const { id, href } = useWorkspace();
  const dialog = useRef<HTMLDialogElement>(null);
  const query = new URLSearchParams({
    component: item.component.purl,
    vulnerability: item.vulnerabilityId,
  });
  const result = useRemote<{
    finding: FindingItem;
    vulnerability: Vulnerability;
  }>(`/analyses/${encodeURIComponent(id)}/finding?${query}`);
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    const element = dialog.current!;
    element.showModal();
    return () => {
      element.close();
      if (opener?.isConnected) opener.focus();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      className="evidence-drawer"
      aria-labelledby="evidence-panel-title"
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
    >
      <div className="drawer-header">
        <span>
          <Fingerprint />
          Evidencias del hallazgo
        </span>
        <button autoFocus aria-label="Cerrar evidencias" onClick={close}>
          <X />
        </button>
      </div>
      <div className="drawer-body">
        {item.cvss != null && (
          <span className={`severity-badge ${item.severity}`}>
            {severityLabels[item.severity]} {item.cvss}
          </span>
        )}
        <h2 id="evidence-panel-title">{item.vulnerabilityId}</h2>
        {item.title.trim() && <p>{item.title}</p>}
        <div className="drawer-component">
          <strong>{item.component.name}</strong>
          <code>{item.component.version}</code>
          <a href={href('/graph', { component: item.component.purl })}>
            Explorar en el grafo
            <ArrowUpRight />
          </a>
        </div>
        {item.fixedVersions.length > 0 && (
          <section className="fix-summary">
            <h3>Correcciones publicadas</h3>
            <div className="version-chips">
              {item.fixedVersions.map((v) => (
                <code key={v}>{v}</code>
              ))}
            </div>
            <details>
              <summary>Compatibilidad</summary>
              <p>La publicación de una corrección no garantiza compatibilidad con tu proyecto.</p>
            </details>
          </section>
        )}
        {item.contexts.length > 0 && (
          <section>
            <h3>Contextos guardados</h3>
            <ul className="context-chips">
              {item.contexts.map((c, i) => (
                <li key={i}>
                  {c.module} · {c.scope} ·{' '}
                  {item.component.ecosystem === 'pypi' &&
                  item.component.metadata.inventoryMethod !== 'python-pip-3.12-v1'
                    ? 'Declarada'
                    : c.direct
                      ? 'Directa'
                      : 'Transitiva'}
                </li>
              ))}
            </ul>
          </section>
        )}
        <DataState error={result.error} retry={result.reload} loading={!result.data} />
        {result.data && (
          <Suspense fallback={<LoadingSkeleton label="Abriendo detalle…" />}>
            <FindingEvidence vulnerability={result.data.vulnerability} component={item.component} />
          </Suspense>
        )}
      </div>
    </dialog>
  );
}
