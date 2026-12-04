"""One reproducible local/CI entry point; tools keep native HTML/XML/JSON reports."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from report import LEVELS, collect

ROOT = Path(__file__).resolve().parents[2]


def fingerprint():
    files = [ROOT / 'backend/pom.xml', ROOT / 'frontend/package.json', ROOT / 'frontend/package-lock.json',
             ROOT / 'frontend/playwright.config.ts', ROOT / 'frontend/vite.config.ts', ROOT / 'frontend/acceptance-criteria.json']
    for directory in ['backend/src', 'frontend/src', 'frontend/tests', 'fixtures', 'infra', 'scripts/testing', '.github/workflows']:
        files.extend(p for p in (ROOT / directory).rglob('*') if p.is_file() and not p.is_symlink()
                     and not set(p.parts) & {'__pycache__', 'target', 'node_modules', 'dist'})
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(files))}


def execute(command, cwd, env, log, timeout):
    start = time.monotonic()
    try:
        with log.open('wb') as stream:
            result = subprocess.run(command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
        code = result.returncode
    except (OSError, subprocess.TimeoutExpired) as error:
        code = 124 if isinstance(error, subprocess.TimeoutExpired) else 127
        with log.open('ab') as stream:
            stream.write((f'\nHarness error: {type(error).__name__}\n').encode())
    return dict(exitCode=code, seconds=round(time.monotonic()-start, 3), command=command, log=log.name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--levels', default=','.join(LEVELS), help='Comma-separated levels; default runs the full assessment.')
    parser.add_argument('--output', type=Path, default=ROOT / 'build/test-report')
    args = parser.parse_args()
    requested = args.levels.split(',')
    if not requested or len(set(requested)) != len(requested) or set(requested)-set(LEVELS):
        parser.error('Unknown or duplicate level.')
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / 'build') or output == ROOT / 'build' or output.is_symlink():
        parser.error('Reports must stay under the workspace build directory.')
    target = ROOT / 'backend/target'
    if target.is_symlink() or not target.resolve().is_relative_to(ROOT / 'backend'):
        parser.error('The Maven target directory must stay inside backend.')
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    logs = output / 'logs'; logs.mkdir(exist_ok=True)
    before = fingerprint()
    env = os.environ.copy()
    env.update(SMARTSCA_TEST_EXTERNAL='false', SMARTSCA_TEST_DOCKER='true')
    command = str(ROOT / 'backend' / ('mvnw.cmd' if os.name == 'nt' else 'mvnw'))
    run = dict(startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), requestedLevels=requested,
               sourceSha256=before, levels={}, environment=dict(os=sys.platform, python=sys.version.split()[0],
               externalProviders='disabled', database='disposable Docker PostgreSQL 17', secretsOmitted=True))
    container = None
    password = secrets.token_hex(24)
    temporary = tempfile.TemporaryDirectory(prefix='smartsca-verification-')
    try:
        build = execute([command, '-B', '-ntp', '-DskipTests', 'clean', 'package'], ROOT / 'backend', env, logs / 'build.log', 300)
        run['build'] = build
        if build['exitCode']:
            raise RuntimeError('Build failed; see build.log.')
        jar = ROOT / 'backend/target/smartsca-0.0.1-SNAPSHOT.jar'
        digest = hashlib.sha256(jar.read_bytes()).hexdigest()
        runtime = ROOT / '.codex/runtime' / ('testing-' + digest + '.jar')
        runtime.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(jar, runtime)
        env['SMARTSCA_TEST_JAR'] = str(runtime)
        run['jarSha256'] = digest
        if set(requested) & {'integration', 'system', 'ui', 'acceptance'}:
            container = 'smartsca-testing-' + uuid.uuid4().hex[:12]
            result = subprocess.run(['docker', 'run', '-d', '--name', container, '--label', 'smartsca.task=testing-assessment',
                                     '-e', 'POSTGRES_USER=smartsca_testing', '-e', 'POSTGRES_PASSWORD=' + password,
                                     '-e', 'POSTGRES_DB=smartsca_testing', '-p', '127.0.0.1::5432', 'postgres:17-alpine'], capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError('Could not create disposable PostgreSQL; no development database was used.')
            info = json.loads(subprocess.check_output(['docker', 'inspect', container], text=True))[0]
            run['environment']['postgresImage'] = info['Image']
            port = info['NetworkSettings']['Ports']['5432/tcp'][0]['HostPort']
            for attempt in range(60):
                if subprocess.run(['docker', 'exec', container, 'pg_isready', '-U', 'smartsca_testing'], capture_output=True).returncode == 0:
                    break
                time.sleep(.5)
            else:
                raise RuntimeError('PostgreSQL startup timed out.')
            env.update(SMARTSCA_DB_USER='smartsca_testing', SMARTSCA_DB_PASSWORD=password)
            image = subprocess.run(['docker', 'image', 'inspect', 'smartsca-maven:3.9.9-jdk21-plugin3.11.0'], capture_output=True)
            if image.returncode:
                run['analysisImageBuild'] = execute(['docker', 'build', '-t', 'smartsca-maven:3.9.9-jdk21-plugin3.11.0', 'infra/analysis'],
                                                    ROOT, env, logs / 'analysis-image.log', 600)
                if run['analysisImageBuild']['exitCode']:
                    raise RuntimeError('Could not build isolated Maven runtime.')
            python_image = subprocess.run(['docker', 'image', 'inspect', 'smartsca-python:3.12-pip26.3'], capture_output=True)
            if python_image.returncode:
                run['pythonImageBuild'] = execute(['docker', 'build', '-t', 'smartsca-python:3.12-pip26.3', 'infra/python'],
                                                 ROOT, env, logs / 'python-image.log', 600)
                if run['pythonImageBuild']['exitCode']:
                    raise RuntimeError('Could not build isolated Python runtime.')
            run['pythonMetadataTests'] = execute(['docker', 'run', '--rm', '--read-only', '--network=none',
                '--cap-drop=ALL', '--security-opt=no-new-privileges', '--entrypoint=python',
                '--mount', 'type=bind,source=' + str(ROOT / 'infra/python') + ',target=/tests,readonly',
                'smartsca-python:3.12-pip26.3', '-B', '/tests/test_resolve.py'], ROOT, env, logs / 'python-metadata.log', 60)
            if run['pythonMetadataTests']['exitCode']:
                raise RuntimeError('Python metadata graph tests failed.')
        for level in requested:
            print('Running ' + level + '…', flush=True)
            env['SMARTSCA_IMPORTS'] = str(Path(temporary.name) / level)
            if container:
                name = 'testing_' + level
                subprocess.run(['docker', 'exec', container, 'createdb', '-U', 'smartsca_testing', name], check=True, capture_output=True)
                url = f'jdbc:postgresql://127.0.0.1:{port}/{name}'
                env.update(SMARTSCA_TEST_DB_URL=url, SMARTSCA_DB_URL=url)
            if level in ('unit', 'integration', 'system'):
                cmd = [command, '-B', '-ntp', '-P' + level, 'verify']
                cwd, timeout = ROOT / 'backend', 720
            elif level == 'mutation':
                cmd = [command, '-B', '-ntp', '-Pmutation', 'test-compile', 'org.pitest:pitest-maven:mutationCoverage']
                cwd, timeout = ROOT / 'backend', 600
            else:
                playwright = ROOT / 'frontend/node_modules/.bin' / ('playwright.cmd' if os.name == 'nt' else 'playwright')
                cmd = [str(playwright), 'test', '--project=' + level]
                cwd, timeout = ROOT / 'frontend', 1200
                env['SMARTSCA_TEST_SUITE'] = level
            run['levels'][level] = execute(cmd, cwd, env, logs / (level + '.log'), timeout)
            print(level + ': exit ' + str(run['levels'][level]['exitCode']), flush=True)
    except (RuntimeError, subprocess.SubprocessError, OSError) as error:
        run['harnessError'] = str(error)
        print('Harness: ' + str(error), file=sys.stderr)
    finally:
        if container:
            inspected = subprocess.run(['docker', 'inspect', container], capture_output=True, text=True)
            if inspected.returncode == 0:
                info = json.loads(inspected.stdout)[0]
                if info['Config'].get('Labels', {}).get('smartsca.task') == 'testing-assessment' and info['Name'] == '/' + container:
                    run['databaseCleanupExitCode'] = subprocess.run(['docker', 'rm', '-f', info['Id']], capture_output=True).returncode
                    if run['databaseCleanupExitCode']:
                        run['harnessError'] = 'Disposable database cleanup failed.'
        assert Path(temporary.name).resolve().parent == Path(tempfile.gettempdir()).resolve()
        temporary.cleanup()
        run['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        run['sourceChanged'] = before != fingerprint()
        (output / 'run.json').write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding='utf-8')
        report = collect(ROOT, output, run)
        print('Report: ' + str(output / 'index.html'), flush=True)
    return 0 if report['technicalStatus'] == 'PASS' and not run.get('harnessError') else 1


if __name__ == '__main__':
    raise SystemExit(main())
