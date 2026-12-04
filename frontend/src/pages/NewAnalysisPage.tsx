import { useEffect, useState } from 'react';
import { Box, FileCheck2, LoaderCircle, ScanLine, SlidersHorizontal } from 'lucide-react';
import { request, errorMessage, type Catalog, type Project } from '../api/client';
import ProjectImport from '../components/ProjectImport';
import { DataState } from '../components/Workspace';

export default function NewAnalysisPage() {
  const [options, setOptions] = useState<Pick<Catalog, 'defaults' | 'scopes'>>();
  const [project, setProject] = useState<Project>();
  const [modules, setModules] = useState(['.']);
  const [profiles, setProfiles] = useState<string[]>([]);
  const [scopes, setScopes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);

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
      .catch((failure) => {
        if (!controller.signal.aborted) setError(errorMessage(failure));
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
              project.ecosystem === 'pypi' ? 'python-pip-3.12-v1' : options.defaults.environmentId,
            declaredDeployment: null,
          },
        }),
      });
      window.location.hash = `analysis/${accepted.id}`;
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  const toggle = (values: string[], value: string, checked: boolean) =>
    checked ? [...values, value] : values.filter((item) => item !== value);

  return (
    <section className="analysis-studio" aria-labelledby="new-analysis-title">
      <header className="studio-heading">
        <span className="studio-symbol" aria-hidden="true">
          <ScanLine />
        </span>
        <h1 id="new-analysis-title">Analizar un proyecto</h1>
      </header>
      <DataState
        error={!options ? error : ''}
        retry={() => setRetry((value) => value + 1)}
        loading={!options}
      />
      {options && (
        <>
          <ProjectImport disabled={busy} onProjectChange={imported} />
          {project ? (
            <form
              className="analysis-launch"
              onSubmit={(event) => {
                event.preventDefault();
                void submit();
              }}
            >
              <div className="imported-project">
                <FileCheck2 aria-hidden="true" />
                <div>
                  <h2>{project.name}</h2>
                  <span>
                    {project.ecosystem === 'pypi' ? 'Python · requirements.txt' : 'Java · Maven'}
                  </span>
                </div>
                <details>
                  <summary>Origen y huella</summary>
                  <code className="wrap-code">{project.sourceReference}</code>
                  <code className="wrap-code">{project.analyzedReference}</code>
                </details>
              </div>
              <fieldset disabled={busy} className="launch-settings">
                <legend className="visually-hidden">Configuración del análisis</legend>
                <div className="setting-section">
                  <h3>
                    <Box aria-hidden="true" />
                    {project.ecosystem === 'pypi' ? 'Manifiesto' : 'Módulos'}
                  </h3>
                  <div className="choice-grid">
                    {project.modules.map((module) => (
                      <label key={module}>
                        <input
                          type="checkbox"
                          checked={modules.includes(module)}
                          aria-label={module === '.' ? 'Raíz y reactor completo' : module}
                          onChange={(event) =>
                            setModules((values) =>
                              event.target.checked
                                ? module === '.'
                                  ? ['.']
                                  : [...values.filter((value) => value !== '.'), module]
                                : values.filter((value) => value !== module),
                            )
                          }
                        />
                        {module === '.'
                          ? project.ecosystem === 'pypi'
                            ? 'requirements.txt'
                            : 'Reactor completo'
                          : module}
                      </label>
                    ))}
                  </div>
                </div>
                <div className="setting-section">
                  <h3>
                    <SlidersHorizontal aria-hidden="true" />
                    Scopes incluidos
                  </h3>
                  <div className="choice-grid">
                    {(project.ecosystem === 'pypi' ? ['runtime'] : options.scopes).map((scope) => (
                      <label key={scope}>
                        <input
                          aria-label={scope}
                          type="checkbox"
                          checked={scopes.includes(scope)}
                          onChange={(event) =>
                            setScopes((values) => toggle(values, scope, event.target.checked))
                          }
                        />
                        {scope}
                      </label>
                    ))}
                  </div>
                </div>
                {!!project.profiles.length && (
                  <details className="profile-settings">
                    <summary>
                      Perfiles Maven {profiles.length ? `(${profiles.length})` : ''}
                    </summary>
                    <div className="choice-grid">
                      {project.profiles.map((profile) => (
                        <label key={profile}>
                          <input
                            type="checkbox"
                            checked={profiles.includes(profile)}
                            onChange={(event) =>
                              setProfiles((values) => toggle(values, profile, event.target.checked))
                            }
                          />
                          {profile}
                        </label>
                      ))}
                    </div>
                  </details>
                )}
              </fieldset>
              {project.ecosystem === 'pypi' && (
                <p className="inline-note">
                  Python 3.12 · Linux. Versiones exactas; resolución directa y transitiva mediante
                  wheels de PyPI. No se ejecuta el proyecto ni se comprueba su funcionamiento.
                </p>
              )}
              {error && (
                <p role="alert" className="error">
                  {error}
                </p>
              )}
              {(!modules.length || !scopes.length) && (
                <p role="status">Selecciona al menos un módulo y un scope.</p>
              )}
              <footer className="launch-bar">
                <div>
                  <strong>
                    {modules.length} {modules.length === 1 ? 'módulo' : 'módulos'}
                  </strong>
                  <span>{scopes.join(' · ') || 'Sin scopes'}</span>
                </div>
                <button
                  type="submit"
                  className="primary"
                  disabled={busy || !modules.length || !scopes.length}
                >
                  {busy ? (
                    <LoaderCircle className="icon-spin" aria-hidden="true" />
                  ) : (
                    <ScanLine aria-hidden="true" />
                  )}
                  {busy ? 'Guardando…' : 'Registrar análisis'}
                </button>
              </footer>
            </form>
          ) : (
            <div className="studio-placeholder" aria-hidden="true">
              <FileCheck2 />
              <span>Configuración disponible al importar el proyecto</span>
            </div>
          )}
        </>
      )}
    </section>
  );
}
