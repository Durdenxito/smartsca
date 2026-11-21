import type { Page } from '@playwright/test';
import type {
  Component,
  ComponentItem,
  DependencyEdge,
  FindingItem,
  Metrics,
  Vulnerability,
} from '../src/api/client';

export const workspaceId = '99999999-9999-4999-8999-999999999999';
export const observedAt = '2026-11-20T09:00:00Z';
const cves = ['CVE-2026-11111', 'CVE-2026-22222'];
const evidence = <T>(value: T) => ({
  source: 'https://example.org/source',
  collectedAt: observedAt,
  sourceDate: '2026-11-19',
  status: 'DISPONIBLE' as const,
  value,
  diagnostic: null,
});

/** Explicit synthetic API responses for renderer/navigation tests; backend aggregation has PostgreSQL tests. */
export async function mockWorkspace(page: Page, python = false) {
  const requests: string[] = [];
  const component = (name: string): Component => ({
    purl: python ? `pkg:pypi/${name}@1.0` : `pkg:maven/demo/${name}@1.0`,
    ecosystem: python ? 'pypi' : 'maven',
    name: python ? name : `demo:${name}`,
    version: '1.0',
    metadata: {},
  });
  const root = component('root'),
    other = component('other-root');
  const libraries = Array.from({ length: 53 }, (_, i) =>
    component(`library-${String(i).padStart(2, '0')}`),
  );
  const edge = (
    parent: Component,
    child: Component,
    module = '.',
    scope = 'compile',
  ): DependencyEdge => ({
    parentPurl: parent.purl,
    childPurl: child.purl,
    context: { module, originalScope: scope, normalizedContext: scope },
  });
  const edges = libraries.map((c, i) =>
    edge(!python && i > 50 ? libraries[i - 51] : root, c, '.', i % 2 ? 'runtime' : 'compile'),
  );
  if (!python) edges.push(edge(other, libraries[0], 'lib'));
  const components = Object.fromEntries([root, other, ...libraries].map((c) => [c.purl, c]));
  const inventory: ComponentItem[] = libraries.map((c, i) => ({
    component: c,
    contexts: [
      {
        module: '.',
        scope: i % 2 ? 'runtime' : 'compile',
        originalScope: i % 2 ? 'runtime' : 'compile',
        direct: python || i <= 50,
      },
      ...(!python && i === 0
        ? [{ module: 'lib', scope: 'compile', originalScope: 'compile', direct: true }]
        : []),
    ],
  }));
  const findings: FindingItem[] = inventory.map((item, i) => ({
    ...item,
    vulnerabilityId: `OSV-${i + 1}`,
    title:
      i === 0 ? '<script>Resumen conservado</script>' : `Aviso observado en ${item.component.name}`,
    cvss: i === 0 ? 9.8 : i === 1 ? 7.5 : i === 2 ? 0 : i === 3 ? null : 5.3,
    severity:
      i === 0 ? 'critical' : i === 1 ? 'high' : i === 2 ? 'none' : i === 3 ? 'unknown' : 'moderate',
    fixedVersions: i === 0 ? ['2.0'] : [],
    cves: [cves[i < 27 ? 0 : 1]],
    kev: i < 27,
    epss: i < 27 ? 0.2 : 0,
  }));
  function vulnerability(item: FindingItem): Vulnerability {
    const cvss = evidence([
      {
        version: '3.1',
        vector:
          item.cvss === 0
            ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'
            : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        source: 'OSV',
      },
    ]);
    return {
      id: item.vulnerabilityId,
      aliases: [item.vulnerabilityId, ...item.cves],
      advisories: {
        [item.vulnerabilityId]: evidence({
          id: item.vulnerabilityId,
          aliases: item.cves,
          summary: item.title,
          description: 'Descripción guardada. '.repeat(35),
          references: ['https://example.org/advisory', 'javascript:alert(1)'],
          affected: [
            {
              ecosystem: python ? 'PyPI' : 'Maven',
              name: python
                ? item.component.name.replaceAll('-', '_').toUpperCase()
                : item.component.name,
              ranges: 'Rango publicado',
              versions: ['1.0'],
              fixedVersions: item.fixedVersions,
              cvss,
            },
            {
              ecosystem: python ? 'PyPI' : 'Maven',
              name: 'wrong-package',
              ranges: '',
              versions: [],
              fixedVersions: ['99.0'],
              cvss,
            },
          ],
          cvss,
          rawResponse: '{"original":true}',
        }),
      },
      epssByCve: evidence({ [item.cves[0]]: evidence({ probability: item.epss!, percentile: 0 }) }),
      kevByCve: evidence({ [item.cves[0]]: evidence(item.kev!) }),
    };
  }
  const graph = {
    rootsByModule: python ? { '.': root.purl } : { '.': root.purl, lib: other.purl },
    components,
    edges,
  };
  await page.route(`**/api/analyses/${workspaceId}**`, (route) => {
    const url = new URL(route.request().url()),
      p = url.searchParams,
      suffix = url.pathname.split(workspaceId)[1];
    requests.push(url.pathname + url.search);
    const selected = inventory
      .map((item) => ({
        ...item,
        contexts: item.contexts.filter(
          (c) =>
            (!p.get('module') || c.module === p.get('module')) &&
            (!p.get('scope') || c.scope === p.get('scope')),
        ),
      }))
      .filter((i) => i.contexts.length);
    const keys = new Set(selected.map((i) => i.component.purl));
    const rows = findings.filter((i) => keys.has(i.component.purl));
    const severity = Object.fromEntries(
      ['critical', 'high', 'moderate', 'low', 'none', 'unknown'].map((key) => [
        key,
        rows.filter((i) => i.severity === key).length,
      ]),
    );
    const signals = cves
      .filter((cve) => rows.some((i) => i.cves.includes(cve)))
      .map((cve, i) => ({ cve, kev: i === 0, epss: i === 0 ? 0.2 : 0, collectedAt: observedAt }));
    const metrics: Metrics = {
      projectName: 'Proyecto de referencia',
      projectId: 'maven-basic',
      ecosystem: python ? 'pypi' : 'maven',
      sourceReference: 'fixture:reference',
      analyzedReference: 'sha:1234567',
      status: 'FINALIZADO',
      createdAt: observedAt,
      finishedAt: '2026-11-20T09:01:05Z',
      modules: Object.keys(graph.rootsByModule),
      scopes: ['compile', 'runtime'],
      dependencies: selected.length,
      findings: rows.length,
      affectedComponents: rows.length,
      fixable: rows.filter((i) => i.fixedVersions.length).length,
      direct: python ? null : selected.filter((i) => i.contexts.some((c) => c.direct)).length,
      transitive: python ? null : selected.filter((i) => !i.contexts.some((c) => c.direct)).length,
      severity,
      signals,
      sourceCoverage: {
        DISPONIBLE: selected.length,
        ERROR: 0,
        NO_DISPONIBLE: 0,
        NO_APLICABLE: 0,
        MISSING: 0,
      },
      epssThreshold: Number(p.get('epssThreshold') ?? 0.1),
    };
    if (suffix === '/metrics') return route.fulfill({ json: metrics });
    if (suffix === '/status')
      return route.fulfill({
        json: {
          id: workspaceId,
          projectName: metrics.projectName,
          configuration: {
            modules: ['.'],
            profiles: [],
            scopes: ['compile', 'runtime'],
            environmentId: 'java-21',
            declaredDeployment: null,
          },
          status: metrics.status,
          currentStep: 'RESULTADOS_DISPONIBLES',
          createdAt: metrics.createdAt,
          startedAt: metrics.createdAt,
          finishedAt: metrics.finishedAt,
          diagnostics: [],
          environmentVersions: {},
          graphAvailable: true,
          vulnerabilitiesAvailable: true,
        },
      });
    if (suffix === '/findings') {
      const filtered = rows.filter(
        (i) =>
          (!p.get('severity') || i.severity === p.get('severity')) &&
          (!p.get('cve') || i.cves.includes(p.get('cve')!)) &&
          (!p.get('component') || i.component.purl === p.get('component')) &&
          (!p.has('fixed') || !!i.fixedVersions.length === (p.get('fixed') === 'true')) &&
          (!p.has('kev') || i.kev === (p.get('kev') === 'true')) &&
          (!p.has('epssMin') || (i.epss != null && i.epss >= Number(p.get('epssMin')))) &&
          (!p.get('search') ||
            JSON.stringify(i).toLowerCase().includes(p.get('search')!.toLowerCase())),
      );
      const offset = Number(p.get('offset') ?? 0);
      return route.fulfill({
        json: {
          items: filtered.slice(offset, offset + 20),
          total: filtered.length,
          offset,
          nextOffset: offset + 20 < filtered.length ? offset + 20 : null,
        },
      });
    }
    if (suffix === '/dependencies') {
      const filtered = selected
        .filter(
          (i) =>
            (!p.has('direct') ||
              i.contexts.some((c) => c.direct) === (p.get('direct') === 'true')) &&
            p.get('affected') !== 'false' &&
            (!p.get('search') ||
              JSON.stringify(i.component).toLowerCase().includes(p.get('search')!.toLowerCase())),
        )
        .map((i) => ({ ...i, affected: true }));
      const offset = Number(p.get('offset') ?? 0);
      return route.fulfill({
        json: {
          items: filtered.slice(offset, offset + 50),
          total: filtered.length,
          offset,
          nextOffset: offset + 50 < filtered.length ? offset + 50 : null,
        },
      });
    }
    if (suffix === '/finding') {
      const item = findings.find(
        (i) =>
          i.component.purl === p.get('component') && i.vulnerabilityId === p.get('vulnerability'),
      );
      return item
        ? route.fulfill({ json: { finding: item, vulnerability: vulnerability(item) } })
        : route.fulfill({ status: 404, json: { detail: 'Hallazgo no encontrado' } });
    }
    if (suffix === '/resolution')
      return route.fulfill({
        json: {
          projectName: metrics.projectName,
          status: metrics.status,
          scopes: metrics.scopes,
          dependencyGraph: graph,
        },
      });
    if (suffix === '/graph') {
      const module = p.get('module')!,
        focus = p.get('purl')!,
        offset = Number(p.get('offset') ?? 0);
      const local = edges.filter(
        (e) => e.context.module === module && (e.parentPurl === focus || e.childPurl === focus),
      );
      const neighbors = [...new Set(local.flatMap((e) => [e.parentPurl, e.childPurl]))].filter(
          (v) => v !== focus,
        ),
        keys = neighbors.slice(offset, offset + 24);
      return route.fulfill({
        json: {
          module,
          focus: components[focus],
          root: components[graph.rootsByModule[module as keyof typeof graph.rootsByModule]!],
          neighbors: keys.map((k) => components[k]),
          edges: local.filter((e) => keys.includes(e.parentPurl) || keys.includes(e.childPurl)),
          offset,
          totalNeighbors: neighbors.length,
          nextOffset: offset + 24 < neighbors.length ? offset + 24 : null,
        },
      });
    }
    if (suffix === '/sources')
      return route.fulfill({
        json: {
          vulnerabilitySnapshot: {
            findings: findings.map((i) => ({
              componentPurl: i.component.purl,
              vulnerabilityId: i.vulnerabilityId,
            })),
            vulnerabilities: findings.map(vulnerability),
            componentQueries: Object.fromEntries(
              findings.map((i) => [i.component.purl, evidence([i.vulnerabilityId])]),
            ),
          },
        },
      });
    if (suffix === '/sbom/status')
      return route.fulfill({ json: { available: false, diagnostic: 'Sin SBOM de referencia' } });
    return route.continue();
  });
  return { requests, libraries, root, findings, graph };
}
