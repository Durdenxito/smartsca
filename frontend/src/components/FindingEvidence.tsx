import type { Advisory, Component, Vulnerability } from '../api/client';
import { EvidenceObservation as Observation } from './EvidenceLibrary';
import { Tags, Activity, Crosshair, ExternalLink, Braces, Gauge, FileText } from 'lucide-react';
function safeUrl(value: string) {
  try {
    const url = new URL(value);
    return ['https:', 'http:'].includes(url.protocol) ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function CvssObservation({ evidence }: { evidence: Advisory['cvss'] }) {
  return (
    <Observation evidence={evidence}>
      {evidence.value?.length ? (
        <ul className="cvss-vectors">
          {evidence.value.map((cvss, index) => (
            <li key={index}>
              <span>CVSS {cvss.version}</span>
              <code>{cvss.vector}</code>
              <small>{cvss.source}</small>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">Sin vectores publicados.</p>
      )}
    </Observation>
  );
}

export default function VulnerabilityDetails({
  vulnerability,
  component,
}: {
  vulnerability: Vulnerability;
  component: Component;
}) {
  return (
    <div className="finding-evidence-sections">
      <details className="evidence-fold evidence-aliases">
        <summary>
          <Tags aria-hidden="true" />
          Identificadores relacionados
        </summary>
        <ul className="evidence-chips">
          {[...vulnerability.aliases].sort().map((alias) => (
            <li key={alias}>{alias}</li>
          ))}
        </ul>
      </details>
      {Object.entries(vulnerability.advisories)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([id, evidence]) => (
          <section className="advisory-evidence" key={id} aria-label={`Aviso ${id}`}>
            <h3>
              <FileText aria-hidden="true" />
              <span>{id}</span>
            </h3>
            <Observation evidence={evidence}>
              {evidence.value && (
                <>
                  <details className="evidence-fold">
                    <summary>
                      <FileText aria-hidden="true" />
                      Descripción del aviso
                    </summary>
                    <div className="evidence-reading">
                      <p>
                        <strong>{evidence.value.summary || 'Resumen no publicado'}</strong>
                      </p>
                      <p className="advisory-description">
                        {evidence.value.description || 'Descripción no publicada'}
                      </p>
                    </div>
                  </details>
                  {evidence.value.affected
                    .filter(
                      (affected) =>
                        affected.ecosystem ===
                          (component.ecosystem === 'pypi' ? 'PyPI' : 'Maven') &&
                        (component.ecosystem === 'pypi'
                          ? affected.name.toLowerCase().replace(/[-_.]+/g, '-') ===
                            component.name.toLowerCase().replace(/[-_.]+/g, '-')
                          : affected.name === component.name),
                    )
                    .map((affected, index) => (
                      <div className="affected-package" key={index}>
                        <div className="published-fixes">
                          <span>Versiones corregidas</span>
                          <strong>{affected.fixedVersions.join(', ') || 'No publicadas'}</strong>
                          <small>Compatibilidad no validada.</small>
                        </div>
                        <details className="evidence-fold">
                          <summary>
                            <Tags aria-hidden="true" />
                            Rangos y versiones afectadas
                          </summary>
                          <div className="evidence-reading">
                            <pre>{affected.ranges || 'Rangos no publicados'}</pre>
                            <p>
                              Versiones enumeradas:{' '}
                              {affected.versions.join(', ') || 'No publicadas'}
                            </p>
                          </div>
                        </details>
                        <details className="evidence-fold">
                          <summary>
                            <Gauge aria-hidden="true" />
                            CVSS del paquete
                          </summary>
                          <CvssObservation evidence={affected.cvss} />
                        </details>
                      </div>
                    ))}
                  <details className="evidence-fold">
                    <summary>
                      <Gauge aria-hidden="true" />
                      CVSS global del aviso
                    </summary>
                    <CvssObservation evidence={evidence.value.cvss} />
                    <p className="muted">
                      CVSS describe severidad; no demuestra explotabilidad de tu aplicación.
                    </p>
                  </details>
                  <details className="evidence-fold">
                    <summary>
                      <ExternalLink aria-hidden="true" />
                      Referencias
                      <span className="evidence-count">{evidence.value.references.length}</span>
                    </summary>
                    {evidence.value.references.length ? (
                      <ul className="evidence-links">
                        {evidence.value.references.map((reference, index) => (
                          <li key={index}>
                            {safeUrl(reference) ? (
                              <a
                                href={safeUrl(reference)}
                                target="_blank"
                                rel="noreferrer"
                                title={reference}
                              >
                                <span className="reference-url">{reference}</span>
                                <ExternalLink aria-hidden="true" />
                              </a>
                            ) : (
                              reference
                            )}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="muted">Sin referencias publicadas.</p>
                    )}
                  </details>
                  <details className="evidence-fold evidence-raw">
                    <summary>
                      <Braces aria-hidden="true" />
                      Respuesta OSV conservada
                    </summary>
                    <pre>{evidence.value.rawResponse}</pre>
                  </details>
                </>
              )}
            </Observation>
          </section>
        ))}
      <div className="finding-signals">
        <section className="finding-signal" aria-label="EPSS por CVE">
          <h3>
            <Activity aria-hidden="true" />
            EPSS por CVE
          </h3>
          <Observation evidence={vulnerability.epssByCve} sourceLabel="Consulta de EPSS">
            {Object.entries(vulnerability.epssByCve.value ?? {})
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([cve, evidence]) => (
                <div className="signal-record" key={cve}>
                  <h4>{cve}</h4>
                  <Observation evidence={evidence}>
                    {evidence.value && (
                      <dl className="signal-values">
                        <div>
                          <dt>Probabilidad estimada</dt>
                          <dd>{(evidence.value.probability * 100).toFixed(4)} %</dd>
                        </div>
                        <div>
                          <dt>Percentil</dt>
                          <dd>{(evidence.value.percentile * 100).toFixed(4)} %</dd>
                        </div>
                      </dl>
                    )}
                  </Observation>
                </div>
              ))}
          </Observation>
        </section>
        <section className="finding-signal" aria-label="CISA KEV por CVE">
          <h3>
            <Crosshair aria-hidden="true" />
            CISA KEV por CVE
          </h3>
          <Observation evidence={vulnerability.kevByCve} sourceLabel="Consulta de KEV">
            {Object.entries(vulnerability.kevByCve.value ?? {})
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([cve, evidence]) => (
                <div className="signal-record" key={cve}>
                  <h4>{cve}</h4>
                  <Observation evidence={evidence}>
                    {evidence.value !== null && (
                      <p className="kev-observation">
                        {evidence.value
                          ? 'Incluido en el catálogo de explotación conocida.'
                          : 'Ausente del catálogo consultado; no demuestra ausencia de explotación.'}
                      </p>
                    )}
                  </Observation>
                </div>
              ))}
          </Observation>
        </section>
      </div>
    </div>
  );
}
