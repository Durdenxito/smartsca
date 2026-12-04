export interface Project {
  ecosystem?: 'maven' | 'pypi';
  id: string;
  name: string;
  sourceReference: string;
  analyzedReference: string;
  modules: string[];
  profiles: string[];
}

export interface AnalysisConfiguration {
  modules: string[];
  profiles: string[];
  scopes: string[];
  environmentId: string;
  declaredDeployment: string | null;
}

export interface Catalog {
  projects: Project[];
  defaults: AnalysisConfiguration;
  scopes: string[];
}

export interface Analysis {
  id: string;
  project: Project;
  configuration: AnalysisConfiguration;
  status: 'EN_COLA' | 'EN_EJECUCION' | 'FINALIZADO' | 'COMPLETO' | 'PARCIAL' | 'FALLIDO';
  currentStep: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  engineVersion: string;
  diagnostics: string[];
  environmentVersions: Record<string, string>;
  dependencyGraph: {
    rootsByModule: Record<string, string>;
    components: Record<string, Component>;
    edges: DependencyEdge[];
  } | null;
  vulnerabilitySnapshot: VulnerabilitySnapshot | null;
  interpretationSnapshot: Interpretation | null;
}

export interface AnalysisHistory {
  items: {
    id: string;
    projectId: string;
    projectName: string;
    sourceReference: string;
    analyzedReference: string;
    configuration: AnalysisConfiguration;
    status: Analysis['status'];
    createdAt: string;
    startedAt: string | null;
    finishedAt: string | null;
  }[];
  offset: number;
  nextOffset: number | null;
  navigationLimited: boolean;
}

export type AnalysisStatusView = Pick<
  Analysis,
  | 'id'
  | 'configuration'
  | 'status'
  | 'currentStep'
  | 'createdAt'
  | 'startedAt'
  | 'finishedAt'
  | 'diagnostics'
  | 'environmentVersions'
> & { projectName: string; graphAvailable: boolean; vulnerabilitiesAvailable: boolean };
export type AnalysisSources = Pick<Analysis, 'vulnerabilitySnapshot'>;
export type AnalysisResolution = Pick<Analysis, 'status' | 'dependencyGraph'> & {
  projectName: string;
  scopes: string[];
};
export type AnalysisInventory = Pick<Analysis, 'status'> & {
  projectName: string;
  scopes: string[];
  rootsByModule: Record<string, string>;
  items: ComponentItem[];
  vulnerabilitiesAvailable: boolean;
};

export interface InterpretationExplanation {
  findingKey: string;
  explanation: string;
  evidenceIds: string[];
  actions: { text: string; fixedVersion: string; evidenceIds: string[] }[];
}
export interface Interpretation {
  schemaVersion: string;
  provider: string;
  model: string;
  promptVersion: string;
  generatedAt: string;
  inputSha256: string;
  summary: string;
  summaryEvidenceIds: string[];
  findings: InterpretationExplanation[];
  limitations: string[];
  inputTokens: number | null;
  outputTokens: number | null;
  evidence: {
    componentCount: number;
    findingCount: number;
    limitations: string[];
    observations: InterpretationFact[];
    findings: {
      key: string;
      componentPurl: string;
      name: string;
      version: string;
      contexts: string[];
      evidence: InterpretationFact[];
      fixedVersions: string[];
    }[];
  };
}
export interface InterpretationFact {
  id: string;
  kind: string;
  source: string;
  collectedAt: string;
  sourceDate: string | null;
  value: string;
}
export interface InterpretationView {
  report: Interpretation | null;
  diagnostics: string[];
}

export interface Evidence<T> {
  source: string;
  collectedAt: string;
  sourceDate: string | null;
  status: 'DISPONIBLE' | 'NO_DISPONIBLE' | 'NO_APLICABLE' | 'ERROR';
  value: T | null;
  diagnostic: string | null;
}
export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  description: string;
  references: string[];
  affected: {
    ecosystem: string;
    name: string;
    ranges: string;
    versions: string[];
    fixedVersions: string[];
    cvss: Advisory['cvss'];
  }[];
  cvss: Evidence<{ version: string; vector: string; source: string }[]>;
  rawResponse: string;
}
export interface Vulnerability {
  id: string;
  aliases: string[];
  advisories: Record<string, Evidence<Advisory>>;
  epssByCve: Evidence<Record<string, Evidence<{ probability: number; percentile: number }>>>;
  kevByCve: Evidence<Record<string, Evidence<boolean>>>;
}
export interface VulnerabilitySnapshot {
  findings: { componentPurl: string; vulnerabilityId: string }[];
  vulnerabilities: Vulnerability[];
  componentQueries: Record<string, Evidence<string[]>>;
}

export interface Component {
  purl: string;
  ecosystem: string;
  name: string;
  version: string;
  metadata: Record<string, string>;
}
export interface DependencyEdge {
  parentPurl: string;
  childPurl: string;
  context: { module: string; originalScope: string; normalizedContext: string };
}
export interface Neighborhood {
  module: string;
  root: Component;
  focus: Component;
  neighbors: Component[];
  edges: DependencyEdge[];
  offset: number;
  totalNeighbors: number;
  nextOffset: number | null;
}
export interface Routes {
  routes: { module: string; rootPurl: string; steps: DependencyEdge[] }[];
  components: Record<string, Component>;
  offset: number;
  nextOffset: number | null;
  searchLimited: boolean;
}
export interface ComponentItem {
  component: Component;
  contexts: { module: string; scope: string; originalScope: string; direct: boolean }[];
}

/** Same-origin API; unsuccessful responses use the server's public ProblemDetail. */
export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly pomPaths: string[] = [],
  ) {
    super(message);
  }
}

export async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (!['GET', 'HEAD', 'OPTIONS'].includes((options.method ?? 'GET').toUpperCase())) {
    const csrf = await request<{ headerName: string; token: string }>('/auth/csrf');
    headers.set(csrf.headerName, csrf.token);
  }
  const response = await fetch(`/api${path}`, { ...options, headers, credentials: 'same-origin' });
  if (!response.ok) {
    const problem = await response.json().catch(() => null);
    if (response.status === 401 && !path.startsWith('/auth/'))
      window.dispatchEvent(new Event('smartsca:session-expired'));
    const pomPaths =
      response.status === 409 &&
      Array.isArray(problem?.pomPaths) &&
      problem.pomPaths.length <= 2048 &&
      problem.pomPaths.every((path: unknown) => typeof path === 'string' && path.length <= 512)
        ? (problem.pomPaths as string[])
        : [];
    throw new ApiError(
      problem?.detail ?? `No se pudo completar la solicitud (${response.status}).`,
      response.status,
      pomPaths,
    );
  }
  return response.json() as Promise<T>;
}

export interface Account {
  role?: 'USER' | 'TECHNICAL';
  id: string;
  username: string | null;
  displayName: string;
  method: 'LOCAL' | 'GOOGLE';
  createdAt: string;
}
export interface Session {
  account: Account | null;
  googleAvailable: boolean;
}

export interface Metrics {
  projectName: string;
  projectId: string;
  ecosystem: string;
  sourceReference: string;
  analyzedReference: string;
  status: Analysis['status'];
  createdAt: string;
  finishedAt: string | null;
  modules: string[];
  scopes: string[];
  dependencies: number | null;
  findings: number | null;
  affectedComponents: number | null;
  fixable: number | null;
  direct: number | null;
  transitive: number | null;
  severity: Record<string, number> | null;
  epssThreshold: number;
  sourceCoverage: Record<string, number> | null;
  signals: { cve: string; kev: boolean | null; epss: number | null; collectedAt: string | null }[];
}
export interface FindingItem extends ComponentItem {
  vulnerabilityId: string;
  title: string;
  cvss: number | null;
  severity: string;
  fixedVersions: string[];
  cves: string[];
  kev: boolean | null;
  epss: number | null;
}
export interface FindingDetail {
  finding: FindingItem;
  vulnerability: Vulnerability;
}
export interface SavedPage<T> {
  items: T[];
  total: number;
  offset: number;
  nextOffset: number | null;
}
export interface DependencyItem extends ComponentItem {
  affected: boolean | null;
}
export type FindingPage = {
  items: FindingItem[];
  total: number;
  offset: number;
  nextOffset: number | null;
};

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'No se pudo conectar con el servidor.';
}
