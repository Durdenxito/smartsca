import type { Advisory, Component, Vulnerability, Evidence } from '../api/client';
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

// Missing evidence is hidden; a failed query remains inspectable.
function hasObservation(evidence: Evidence<unknown>) {
  if (evidence.status === 'ERROR') return true;
  if (evidence.status !== 'DISPONIBLE' || evidence.value == null) return false;
  if (Array.isArray(evidence.value)) return evidence.value.length > 0;
  if (typeof evidence.value === 'object') return Object.keys(evidence.value).length > 0;
  return true;
}

function hasSignal(evidence: Vulnerability['epssByCve'] | Vulnerability['kevByCve']) {
  return evidence.status === 'ERROR' ||
    (evidence.status === 'DISPONIBLE' && Object.values(evidence.value ?? {}).some(hasObservation));
}

function hasRanges(value: string) {
  return !!value.trim() && !['[]', '{}', 'null'].includes(value.trim());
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
      {vulnerability.aliases.length > 0 && (<details className="evidence-fold evidence-aliases">
        <summary>
          <Tags aria-hidden="true" />
          Identificadores relacionados
        </summary>
        <ul className="evidence-chips">
          {[...vulnerability.aliases].sort().map((alias) => (
            <li key={alias}>{alias}</li>
          ))}
        </ul>
      </details>)}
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
                  {(evidence.value.summary.trim() || evidence.value.description.trim()) && (<details className="evidence-fold">
                    <summary>
                      <FileText aria-hidden="true" />
                      Descripción del aviso
                    </summary>
                    <div className="evidence-reading">
                      <p hidden={!evidence.value.summary.trim()}>
                        <strong>{evidence.value.summary}</strong>
                      </p>
                      <p className="advisory-description" hidden={!evidence.value.description.trim()}>
                        {evidence.value.description}
                      </p>
                    </div>
                  </details>)}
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
                        {affected.fixedVersions.length > 0 && (<div className="published-fixes">
                          <span>Versiones corregidas</span>
                          <strong>{affected.fixedVersions.join(', ')}</strong>
                        </div>)}
                        {(hasRanges(affected.ranges) || affected.versions.length > 0) && (<details className="evidence-fold">
                          <summary>
                            <Tags aria-hidden="true" />
                            Rangos y versiones afectadas
                          </summary>
                          <div className="evidence-reading">
                            {hasRanges(affected.ranges) && <pre>{affected.ranges}</pre>}
                            {affected.versions.length > 0 && <p>
                              Versiones enumeradas:{' '}
                              {affected.versions.join(', ')}
                            </p>}
                          </div>
                        </details>)}
                        {hasObservation(affected.cvss) && (<details className="evidence-fold">
                          <summary>
                            <Gauge aria-hidden="true" />
                            CVSS del paquete
                          </summary>
                          <CvssObservation evidence={affected.cvss} />
                        </details>)}
                      </div>
                    ))}
                  {hasObservation(evidence.value.cvss) && (<details className="evidence-fold">
                    <summary>
                      <Gauge aria-hidden="true" />
                      CVSS global del aviso
                    </summary>
                    <CvssObservation evidence={evidence.value.cvss} />
                  </details>)}
                  {evidence.value.references.some((reference) => reference.trim()) && (<details className="evidence-fold">
                    <summary>
                      <ExternalLink aria-hidden="true" />
                      Referencias
                      <span className="evidence-count">{evidence.value.references.length}</span>
                    </summary>
                    {evidence.value.references.length ? (
                      <ul className="evidence-links">
                        {evidence.value.references.filter((reference) => reference.trim()).map((reference, index) => (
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
                  </details>)}
                  {evidence.value.rawResponse.trim() && (<details className="evidence-fold evidence-raw">
                    <summary>
                      <Braces aria-hidden="true" />
                      Respuesta OSV conservada
                    </summary>
                    <pre>{evidence.value.rawResponse}</pre>
                  </details>)}
                </>
              )}
            </Observation>
          </section>
        ))}
      <div className="finding-signals">
        {hasSignal(vulnerability.epssByCve) && (<section className="finding-signal" aria-label="EPSS por CVE">
          <h3>
            <Activity aria-hidden="true" />
            EPSS por CVE
          </h3>
          <Observation evidence={vulnerability.epssByCve} sourceLabel="Consulta de EPSS">
            {Object.entries(vulnerability.epssByCve.value ?? {})
              .filter(([, evidence]) => hasObservation(evidence))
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
        </section>)}
        {hasSignal(vulnerability.kevByCve) && (<section className="finding-signal" aria-label="CISA KEV por CVE">
          <h3>
            <Crosshair aria-hidden="true" />
            CISA KEV por CVE
          </h3>
          <Observation evidence={vulnerability.kevByCve} sourceLabel="Consulta de KEV">
            {Object.entries(vulnerability.kevByCve.value ?? {})
              .filter(([, evidence]) => hasObservation(evidence))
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
        </section>)}
      </div>
    </div>
  );
}
