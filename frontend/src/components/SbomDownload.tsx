import { useEffect, useState } from 'react';
import { request, errorMessage } from '../api/client';
import ArtifactDownload from './ArtifactDownload';
import { FileBox } from 'lucide-react';

interface SbomStatus { available: boolean; schemaVersion: string | null; generatedAt: string | null; diagnostic: string | null }

/** Availability and download read stored bytes; failures leave the remaining results visible. */
export default function SbomDownload({ id }: { id: string }) {
  const [status, setStatus] = useState<SbomStatus>();
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setStatus(undefined); setError('');
    request<SbomStatus>(`/analyses/${encodeURIComponent(id)}/sbom/status`, { signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) setStatus(value); })
      .catch(error => { if (!controller.signal.aborted) setError(errorMessage(error)); });
    return () => controller.abort();
  }, [id, retry]);
  return <section aria-labelledby="sbom-title">
    <span className="download-emblem" aria-hidden="true"><FileBox /></span>
    <h2 id="sbom-title">Dependencias · SBOM</h2>
    <p>Inventario portable de bibliotecas, versiones y relaciones, en formato CycloneDX JSON.</p>
    {error && <p role="alert" className="error">No se pudo consultar o descargar el SBOM: {error}</p>}
    {!status && !error && <div aria-busy="true"><p>Consultando disponibilidad del SBOM guardado…</p>
      <div aria-hidden="true"><div className="skeleton skeleton-line" /><div className="skeleton skeleton-button" /></div></div>}
    {status?.available ? <>
      <p className="result-note">CycloneDX {status.schemaVersion} · Generado: {status.generatedAt ? new Date(status.generatedAt).toLocaleString('es-PE') : 'Fecha no disponible'}</p>
      <ArtifactDownload url={`/api/analyses/${encodeURIComponent(id)}/sbom`} filename={`smartsca-${id}-cyclonedx-1.6.json`}
        contentType="application/vnd.cyclonedx+json" label="Descargar SBOM CycloneDX JSON" />
    </> : status && <p>{status.diagnostic ?? 'SBOM no disponible: este análisis no tiene un documento validado guardado.'}</p>}
    {(error || status && !status.available) && <button type="button" onClick={() => setRetry(value => value + 1)}>Actualizar disponibilidad del SBOM</button>}
  </section>;
}
