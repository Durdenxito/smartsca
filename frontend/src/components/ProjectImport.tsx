import { useState, type FormEvent } from 'react';
import { ApiError, request, errorMessage, type Project } from '../api/client';
import {
  FolderGit2,
  GitBranch,
  FileArchive,
  ArrowDownToLine,
  LoaderCircle,
  CircleCheck,
} from 'lucide-react';

/** The selected source must be imported before registering its analysis. */
export default function ProjectImport({
  onProjectChange,
  disabled,
}: {
  onProjectChange: (project?: Project) => void;
  disabled: boolean;
}) {
  const [kind, setKind] = useState('git');
  const [file, setFile] = useState<File>();
  const [url, setUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [pomPaths, setPomPaths] = useState<string[]>([]);
  const [pomPath, setPomPath] = useState('');
  function resetSelection() {
    setPomPaths([]);
    setPomPath('');
    setError('');
    setSuccess('');
    onProjectChange();
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || disabled) return;
    onProjectChange();
    setBusy(true);
    setError('');
    setSuccess('');
    try {
      let project: Project;
      if (kind === 'zip') {
        if (!file || !file.size || file.size > 10 * 1024 * 1024)
          throw new Error('Selecciona un ZIP no vacío de hasta 10 MiB.');
        const params = new URLSearchParams({ filename: file.name });
        if (pomPath) params.set('pomPath', pomPath);
        project = await request<Project>(`/projects/import/zip?${params}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/zip' },
          body: file,
        });
      } else {
        project = await request<Project>('/projects/import/git', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: url.trim(), ...(pomPath ? { pomPath } : {}) }),
        });
      }
      onProjectChange(project);
      setPomPaths([]);
      setPomPath('');
      setSuccess(
        `Proyecto importado: ${project.name}. Seleccionado para configurar y registrar el análisis.`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.pomPaths.length) {
        setPomPaths(error.pomPaths);
        setPomPath('');
      } else {
        if (error instanceof ApiError && error.status === 400 && pomPath) {
          setPomPaths([]);
          setPomPath('');
        }
        setError(errorMessage(error));
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="analysis-card project-import" aria-labelledby="project-import-title">
      <h2 id="project-import-title">
        <span className="section-emblem" aria-hidden="true">
          <FolderGit2 />
        </span>
        Proyecto a analizar
      </h2>
      <form onSubmit={submit}>
        <fieldset disabled={busy || disabled}>
          <legend className="visually-hidden">Origen del proyecto</legend>
          <div className="import-tabs" role="group" aria-label="Tipo de entrada">
            {['git', 'zip'].map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={kind === value}
                onClick={() => {
                  if (kind === value) return;
                  setKind(value);
                  setFile(undefined);
                  resetSelection();
                }}
              >
                {value === 'git' ? (
                  <GitBranch aria-hidden="true" />
                ) : (
                  <FileArchive aria-hidden="true" />
                )}
                {value === 'git' ? 'Repositorio Git' : 'Archivo ZIP'}
              </button>
            ))}
          </div>
          {kind === 'zip' ? (
            <>
              <label htmlFor="project-zip">Archivo ZIP del proyecto</label>
              <input
                key="zip"
                id="project-zip"
                type="file"
                accept=".zip,application/zip"
                required
                onChange={(event) => {
                  setFile(event.target.files?.[0]);
                  resetSelection();
                }}
              />
              <p className="analysis-hint">
                Admite pom.xml de Maven o requirements.txt de Python con versiones exactas. Máximo
                10 MiB comprimidos.
              </p>
            </>
          ) : (
            <>
              <label htmlFor="project-git">Ingresa la URL de tu Git</label>
              <div className="git-url">
                <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
                  <path fill="#f06a45" d="m12 1 11 11-11 11L1 12Z" />
                  <path d="m8 6 8 8M10 8v9" fill="none" stroke="#151d30" strokeWidth="1.8" />
                  <g fill="#151d30">
                    <circle cx="10" cy="8" r="2" />
                    <circle cx="16" cy="14" r="2" />
                    <circle cx="10" cy="17" r="2" />
                  </g>
                </svg>
                <input
                  key="git"
                  id="project-git"
                  type="url"
                  maxLength={255}
                  required
                  placeholder="https://github.com/propietario/repositorio"
                  value={url}
                  onChange={(event) => {
                    setUrl(event.target.value);
                    resetSelection();
                  }}
                />
              </div>
              <p className="analysis-hint">Repositorio público de GitHub, sin credenciales.</p>
            </>
          )}
          <details className="import-limits">
            <summary>Límites de importación</summary>
            <p>
              Hasta 25 MiB extraídos y 2048 entradas. Descarga Git de hasta 8 MiB. Prepara el ZIP
              sin target, node_modules, .git ni secretos; no se admiten enlaces ni submódulos.
            </p>
            <p>
              Sin extensiones activas ni opciones Maven/JVM del proyecto. Para Maven: padres con
              coordenadas literales. Máximo veinte importaciones guardadas.
            </p>
          </details>
          {pomPaths.length > 0 && (
            <>
              {!busy && (
                <p role="status">
                  Se encontraron varios manifiestos. Selecciona pom.xml o requirements.txt del
                  proyecto a analizar.
                </p>
              )}
              <label htmlFor="import-pom">Manifiesto del proyecto</label>
              <select
                id="import-pom"
                required
                value={pomPath}
                onChange={(event) => setPomPath(event.target.value)}
              >
                <option value="">Selecciona un manifiesto</option>
                {pomPaths.map((path) => (
                  <option key={path} value={path}>
                    {path}
                  </option>
                ))}
              </select>
            </>
          )}
          <button type="submit">
            {busy ? (
              <LoaderCircle className="icon-spin" aria-hidden="true" />
            ) : (
              <ArrowDownToLine aria-hidden="true" />
            )}
            {busy ? 'Importando proyecto…' : 'Importar proyecto'}
          </button>
        </fieldset>
      </form>
      {busy && (
        <>
          <p role="status">Validando y guardando el proyecto…</p>
          <div className="skeleton skeleton-input" aria-hidden="true" />
        </>
      )}
      {error && (
        <p role="alert" className="error">
          No se pudo importar: {error}
        </p>
      )}
      {success && (
        <p className="import-success" role="status">
          <CircleCheck aria-hidden="true" />
          {success}
        </p>
      )}
    </section>
  );
}
