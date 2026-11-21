import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, GitBranch, LoaderCircle, ScanLine } from 'lucide-react';
import { request, errorMessage, type Catalog, type Project } from '../api/client';
import ProjectImport from '../components/ProjectImport';
import { DataState } from '../components/Workspace';

export default function NewAnalysisPage() {
  const [options, setOptions] = useState<Pick<Catalog, 'defaults' | 'scopes'>>();
  const [project, setProject] = useState<Project>(),
    [step, setStep] = useState(1);
  const [modules, setModules] = useState(['.']),
    [profiles, setProfiles] = useState<string[]>([]),
    [scopes, setScopes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError('');
    request<Catalog>('/projects', { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) {
          setOptions({ defaults: value.defaults, scopes: value.scopes });
          setScopes(value.defaults.scopes);
        }
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(errorMessage(e));
      });
    return () => controller.abort();
  }, [retry]);
  function imported(value?: Project) {
    setProject(value);
    setModules(['.']);
    setProfiles([]);
    setError('');
    if (value?.ecosystem === 'pypi') setScopes(['runtime']);
    else if (project?.ecosystem === 'pypi') setScopes(options?.defaults.scopes ?? []);
    setStep(value ? 2 : 1);
  }
  async function submit() {
    if (!project || !options || !modules.length || !scopes.length || busy) return;
    setBusy(true);
    setError('');
    try {
      const accepted = await request<{ id: string }>('/analyses', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: project.id,
          configuration: {
            ...options.defaults,
            modules,
            profiles,
            scopes,
            environmentId:
              project.ecosystem === 'pypi' ? 'python-declared-v1' : options.defaults.environmentId,
            declaredDeployment: null,
          },
        }),
      });
      window.location.hash = `analysis/${accepted.id}`;
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  const toggle = (values: string[], value: string, checked: boolean) =>
    checked ? [...values, value] : values.filter((v) => v !== value);
  return (
    <section aria-labelledby="new-analysis-title">
      <div className="page-heading">
        <div>
          <h1 id="new-analysis-title">Analizar un proyecto</h1>
        </div>
        <ScanLine />
      </div>
      <ol className="import-steps" aria-label="Pasos del análisis">
        {['Origen y manifiesto', 'Configuración', 'Confirmación'].map((name, i) => (
          <li key={name} aria-current={step === i + 1 ? 'step' : undefined}>
            <span>{step > i + 1 ? <Check /> : i + 1}</span>
            {name}
          </li>
        ))}
      </ol>
      <DataState error={error} retry={() => setRetry((v) => v + 1)} loading={!options} />
      {options && (
        <div className="import-layout">
          <div className="panel import-main">
            <div hidden={step !== 1}>
              <ProjectImport disabled={busy} onProjectChange={imported} />
            </div>
            {step === 2 && project && (
              <>
                <h2>Selecciona el contexto</h2>
                <p role="status" className="import-notice">
                  Proyecto importado: {project.name}
                </p>
                <form
                  className="configuration-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (modules.length && scopes.length) setStep(3);
                  }}
                >
                  <fieldset>
                    <legend>{project.ecosystem === 'pypi' ? 'Manifiesto' : 'Módulos Maven'}</legend>
                    <div className="choice-grid">
                      {project.modules.map((module) => (
                        <label key={module}>
                          <input
                            type="checkbox"
                            aria-label={module === '.' ? 'Raíz y reactor completo' : module}
                            checked={modules.includes(module)}
                            onChange={(e) =>
                              setModules((v) =>
                                e.target.checked
                                  ? module === '.'
                                    ? ['.']
                                    : [...v.filter((m) => m !== '.'), module]
                                  : v.filter((m) => m !== module),
                              )
                            }
                          />
                          {module === '.' ? 'Raíz y reactor completo' : module}
                        </label>
                      ))}
                    </div>
                  </fieldset>
                  {!!project.profiles.length && (
                    <fieldset>
                      <legend>Perfiles</legend>
                      <div className="choice-grid">
                        {project.profiles.map((profile) => (
                          <label key={profile}>
                            <input
                              type="checkbox"
                              checked={profiles.includes(profile)}
                              onChange={(e) =>
                                setProfiles((v) => toggle(v, profile, e.target.checked))
                              }
                            />
                            {profile}
                          </label>
                        ))}
                      </div>
                    </fieldset>
                  )}
                  <fieldset>
                    <legend>Scopes incluidos</legend>
                    <div className="choice-grid">
                      {(project.ecosystem === 'pypi' ? ['runtime'] : options.scopes).map(
                        (scope) => (
                          <label key={scope}>
                            <input
                              aria-label={scope}
                              type="checkbox"
                              checked={scopes.includes(scope)}
                              onChange={(e) => setScopes((v) => toggle(v, scope, e.target.checked))}
                            />
                            {scope}
                          </label>
                        ),
                      )}
                    </div>
                  </fieldset>
                  {project.ecosystem === 'pypi' && (
                    <p className="inline-note">
                      Python · requirements.txt con versiones exactas. Se consultan requisitos
                      declarados; no se resuelven transitivas.
                    </p>
                  )}
                  <div className="form-actions">
                    <button type="button" onClick={() => setStep(1)}>
                      <ArrowLeft />
                      Cambiar origen
                    </button>
                    <button className="primary" disabled={!modules.length || !scopes.length}>
                      Revisar configuración
                      <ArrowRight />
                    </button>
                  </div>
                </form>
              </>
            )}
            {step === 3 && project && (
              <>
                <h2>Listo para analizar</h2>
                <div className="confirmation-identity">
                  <GitBranch />
                  <strong>{project.name}</strong>
                </div>
                <dl>
                  <dt>Origen</dt>
                  <dd>
                    <code>{project.sourceReference}</code>
                  </dd>
                  <dt>Referencia</dt>
                  <dd>
                    <code>{project.analyzedReference}</code>
                  </dd>
                  <dt>Módulos</dt>
                  <dd>{modules.join(', ')}</dd>
                  <dt>Scopes</dt>
                  <dd>{scopes.join(', ')}</dd>
                  <dt>Perfiles</dt>
                  <dd>{profiles.join(', ') || 'Sin perfiles'}</dd>
                </dl>
                <div className="form-actions">
                  <button disabled={busy} onClick={() => setStep(2)}>
                    <ArrowLeft />
                    Editar configuración
                  </button>
                  <button
                    className="primary"
                    disabled={busy || !modules.length || !scopes.length}
                    onClick={() => void submit()}
                  >
                    {busy ? <LoaderCircle className="icon-spin" /> : <ScanLine />}
                    {busy ? 'Guardando…' : 'Registrar análisis'}
                  </button>
                </div>
              </>
            )}
          </div>
          <aside className="panel import-summary" aria-label="Resumen del análisis">
            <h2>{project?.name ?? 'Tu próximo análisis'}</h2>
            <dl>
              <dt>Origen</dt>
              <dd>
                {project
                  ? project.sourceReference.startsWith('git+')
                    ? 'Repositorio GitHub'
                    : 'Archivo importado'
                  : 'Pendiente de importar'}
              </dd>
              <dt>Configuración</dt>
              <dd>{scopes.join(' · ') || 'Sin scopes seleccionados'}</dd>
            </dl>
            {project && (
              <details>
                <summary>Origen y huella</summary>
                <code className="wrap-code">{project.sourceReference}</code>
                <code className="wrap-code">{project.analyzedReference}</code>
              </details>
            )}
          </aside>
        </div>
      )}
    </section>
  );
}
