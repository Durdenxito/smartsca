"""Collect native reports without turning missing, skipped or stale checks into passes."""
import argparse
from collections import Counter
from html import escape
import hashlib
import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

LEVELS = ('unit', 'mutation', 'integration', 'system', 'ui', 'acceptance')
MUTATION_SCOPE = ['PinnedRequirements', 'PackageEcosystem', 'CvssBase']


def input_paths(root):
    # Keep the scope aligned with run.fingerprint, including newly added files.
    files = [root / path for path in ['backend/pom.xml', 'frontend/package.json', 'frontend/package-lock.json',
             'frontend/playwright.config.ts', 'frontend/vite.config.ts', 'frontend/acceptance-criteria.json']]
    for directory in ['backend/src', 'frontend/src', 'frontend/tests', 'fixtures', 'infra', 'scripts/testing', '.github/workflows']:
        files.extend(p for p in (root / directory).rglob('*') if p.is_file() and not p.is_symlink()
                     and not set(p.parts) & {'__pycache__', 'target', 'node_modules', 'dist'})
    return {p.relative_to(root).as_posix() for p in files if p.is_file()}


def xml(path):
    text = path.read_text(encoding='utf-8-sig')
    if '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
        raise ValueError('DTD/entities are not admitted in generated test reports.')
    return ET.fromstring(text)


def junit(directory):
    cases = [case for path in sorted(directory.glob('TEST-*.xml')) for case in xml(path).iter('testcase')]
    counts = Counter(total=len(cases), failed=0, skipped=0, passed=0)
    for case in cases:
        status = 'skipped' if case.find('skipped') is not None else 'failed' if case.find('failure') is not None or case.find('error') is not None else 'passed'
        counts[status] += 1
    status = 'MISSING' if not cases else 'FAIL' if counts['failed'] else 'INCOMPLETE' if counts['skipped'] else 'PASS'
    return dict(status=status, counts=dict(counts))


def browser(path):
    if not path.exists():
        return dict(status='MISSING', counts={}, cases=[])
    data = json.loads(path.read_text(encoding='utf-8'))
    cases = []

    def visit(suite):
        for spec in suite.get('specs', []):
            for test in spec.get('tests', []):
                results = test.get('results', [])
                passed = test.get('status') == 'expected' and bool(results) and all(r.get('status') == 'passed' for r in results)
                cases.append(dict(title=spec['title'], file=spec.get('file', suite.get('file')), status='PASS' if passed else 'SKIPPED' if test.get('status') == 'skipped' else 'FAIL'))
        for child in suite.get('suites', []):
            visit(child)

    for suite in data.get('suites', []):
        visit(suite)
    status = 'MISSING' if not cases else 'FAIL' if data.get('errors') or any(c['status'] == 'FAIL' for c in cases) else 'INCOMPLETE' if any(c['status'] == 'SKIPPED' for c in cases) else 'PASS'
    return dict(status=status, counts=dict(total=len(cases), passed=sum(c['status'] == 'PASS' for c in cases), failed=sum(c['status'] == 'FAIL' for c in cases), skipped=sum(c['status'] == 'SKIPPED' for c in cases)), cases=cases)


def mutation(path):
    if not path.exists():
        return dict(status='MISSING', counts={}, scope=MUTATION_SCOPE)
    mutations = list(xml(path).iter('mutation'))
    counts = Counter(m.attrib.get('status', 'UNKNOWN') for m in mutations)
    detected = sum(m.attrib.get('detected') == 'true' for m in mutations)
    score = round(100 * detected / len(mutations), 2) if mutations else None
    status = 'MISSING' if not mutations else 'FAIL' if score < 80 or any(counts[k] for k in ['RUN_ERROR', 'MEMORY_ERROR', 'NON_VIABLE']) else 'PASS'
    return dict(status=status, counts=dict(total=len(mutations), **counts), detectedPercent=score, minimumPercent=80, scope=MUTATION_SCOPE)


def collect(root, output, run):
    results = {}
    raw = output / 'raw'
    raw.mkdir(exist_ok=True)
    for level in LEVELS:
        record = run.get('levels', {}).get(level)
        if not record:
            results[level] = dict(status='NOT_RUN', counts={})
            continue
        try:
            if level in ('unit', 'integration', 'system'):
                source = root / 'backend/target/test-reports' / level
                result = junit(source)
            elif level == 'mutation':
                source = root / 'backend/target/pit-reports'
                result = mutation(source / 'mutations.xml')
            else:
                source = root / 'frontend/test-results' / level
                result = browser(source / 'results.json')
        except (ValueError, ET.ParseError, KeyError, TypeError, OSError) as error:
            result = dict(status='INVALID', counts={}, error=type(error).__name__)
        if source.exists():
            shutil.copytree(source, raw / level, dirs_exist_ok=True)
        coverage = root / 'backend/target/coverage' / level
        if coverage.exists():
            shutil.copytree(coverage, raw / level / 'coverage', dirs_exist_ok=True)
        result.update(exitCode=record['exitCode'], seconds=record['seconds'])
        if record['exitCode'] != 0:
            result['status'] = 'FAIL'
        results[level] = result
    criteria = json.loads((root / 'frontend/acceptance-criteria.json').read_text(encoding='utf-8'))
    observed = {c['title']: c for c in results['acceptance'].get('cases', [])}
    traceability = [{**c, 'automatedStatus': observed.get(c['title'], {}).get('status', 'NOT_RUN')} for c in criteria['criteria']]
    if results['acceptance']['status'] == 'PASS' and any(c['automatedStatus'] != 'PASS' for c in traceability):
        results['acceptance']['status'] = 'INCOMPLETE'
    nonfunctional = root / 'backend/target/nonfunctional/history-load.json'
    measurements = json.loads(nonfunctional.read_text(encoding='utf-8')) if 'system' in run.get('levels', {}) and nonfunctional.exists() else None
    if 'integration' in run.get('levels', {}) and nonfunctional.parent.exists():
        shutil.copytree(nonfunctional.parent, raw / 'nonfunctional', dirs_exist_ok=True)
    requested = run['requestedLevels']
    inputs = run.get('sourceSha256', {})
    changed = {p for p, digest in inputs.items() if not (root / p).is_file() or hashlib.sha256((root / p).read_bytes()).hexdigest() != digest}
    changed.update(input_paths(root) - inputs.keys())
    reporting = {'scripts/testing/report.py', 'scripts/testing/test_report.py'}
    stale = sorted(p for p in changed if p not in reporting)
    freshness = dict(status='UNKNOWN' if not inputs else 'STALE' if stale else 'FRESH',
                     changedInputs=stale, reportingToolsChanged=sorted(p for p in changed if p in reporting),
                     generatorSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    success = bool(requested) and freshness['status'] == 'FRESH' and not run.get('sourceChanged') and not run.get('harnessError') and all(results[level]['status'] == 'PASS' for level in requested)
    report = dict(schemaVersion='1.0', technicalStatus='PASS' if success else 'FAIL', complete=set(requested) == set(LEVELS),
                  run=run, freshness=freshness, levels=results, acceptance=dict(applicationJarSha256=run.get('jarSha256'), criteria=traceability, humanApproval=criteria['humanApproval']),
                  nonfunctional=measurements, limitations=['Local reference workload is not production capacity.', 'Human acceptance remains pending until a real reviewer approves.', 'Mutation coverage is limited to the three explicitly named core classes.'])
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (output / 'acceptance-review.json').write_text(json.dumps(report['acceptance'], ensure_ascii=False, indent=2), encoding='utf-8')
    rows = ''.join(f'<tr><th>{escape(level)}</th><td>{escape(r["status"])}</td><td>{escape(str(r.get("counts",{})))}</td><td>{r.get("seconds", "—")}</td></tr>' for level, r in results.items())
    criteria_rows = ''.join(f'<tr><td>{escape(c["id"])}</td><td>{escape(c["requirements"])}</td><td>{escape(c["criterion"])}</td><td>{escape(c["automatedStatus"])}</td></tr>' for c in traceability)
    links = ''.join(f'<li><a href="raw/{level}/{"html/index.html" if level in ("ui","acceptance") else "index.html" if level == "mutation" else "coverage/index.html"}">{escape(level)}: informe nativo</a></li>' for level in requested)
    html = f'''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SmartSCA · Pruebas</title>
<style>body{{font:16px system-ui;background:#101827;color:#e4eaf5;max-width:1100px;margin:3rem auto;padding:1rem}}table{{width:100%;border-collapse:collapse}}td,th{{padding:.8rem;text-align:left;border-bottom:1px solid #334155}}a{{color:#abc4ff}}small{{color:#b5c2d6}}</style>
<h1>SmartSCA · Verificación técnica: {report['technicalStatus']}</h1><p>Aprobación humana UAT: PENDIENTE.</p><p>Alcance: {escape(', '.join(requested))}. Fechas, comandos, entorno y huellas: <a href="report.json">JSON</a>.</p>
<table><thead><tr><th>Nivel</th><th>Resultado</th><th>Conteos observados</th><th>Segundos</th></tr></thead><tbody>{rows}</tbody></table><ul>{links}</ul>
<h2>Aceptación: criterios y evidencia</h2><table><tr><th>Caso</th><th>Requisitos</th><th>Criterio</th><th>Ejecución</th></tr>{criteria_rows}</table><p><a href="acceptance-review.json">Formulario de revisión humana</a></p>
<h2>Aspectos no funcionales</h2><p>Sesiones y expiración real, aislamiento/historial, caché con reloj controlado, logs sin credenciales y métricas privadas: pruebas de integración. Carga de referencia: pruebas de sistema.</p><pre>{escape(json.dumps(measurements, ensure_ascii=False, indent=2))}</pre>
<p>Mutaciones: {escape(', '.join(MUTATION_SCOPE))}; umbral 80%. Supervivientes y timeouts se conservan en el informe nativo.</p><small>Estos resultados no certifican seguridad ni capacidad de producción. Los análisis externos reales se ejecutan aparte.</small></html>'''
    (output / 'index.html').write_text(html, encoding='utf-8')
    markdown = '# SmartSCA · Pruebas\n\n' + '\n'.join(f'- {level}: {r["status"]}, {r.get("counts",{})}' for level, r in results.items()) + '\n\nUAT humana: PENDIENTE. Mutaciones: tres clases del núcleo; no toda la aplicación.\n'
    (output / 'report.md').write_text(markdown, encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, default=Path('build/test-report'))
    args = parser.parse_args()
    record = args.output / 'run.json'
    run = json.loads(record.read_text(encoding='utf-8')) if record.exists() else dict(
        requestedLevels=list(LEVELS), levels={}, harnessError='No completed run metadata; execution may have been interrupted.')
    args.output.mkdir(parents=True, exist_ok=True)
    report = collect(Path(__file__).resolve().parents[2], args.output, run)
    return 0 if report['technicalStatus'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
