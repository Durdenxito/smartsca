"""Resolve wheel metadata only. Never install packages or execute project/build code."""
import json
from pathlib import Path
import resource
import subprocess
import sys
from urllib.parse import urlsplit

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

MAX_PACKAGES = 1000
MAX_EDGES = 20000


def graph(report, declarations):
    if report.get('version') != '1' or len(report.get('install', [])) > MAX_PACKAGES:
        raise ValueError('Unsupported or oversized pip report')
    packages = {}
    for item in report['install']:
        metadata = item['metadata']
        name = canonicalize_name(metadata['name'], validate=True)
        version = str(Version(metadata['version']))
        url = urlsplit(item['download_info']['url'])
        if (name in packages or item['is_direct'] or url.scheme != 'https'
                or url.hostname != 'files.pythonhosted.org' or not url.path.endswith('.whl')):
            raise ValueError('Only indexed PyPI wheels are supported')
        packages[name] = dict(name=name, version=version, requested=name in declarations,
                              requirements=metadata.get('requires_dist', []))
    for name, version in declarations.items():
        if name not in packages or Version(packages[name]['version']) != Version(version):
            raise ValueError('Declared version missing from pip report')
    environment = default_environment()
    extras = {name: {''} for name in declarations}
    pending = list(declarations)
    edges = set()
    visited = set()
    while pending:
        parent = pending.pop()
        for extra in sorted(extras[parent]):
            if (parent, extra) in visited:
                continue
            visited.add((parent, extra))
            if len(visited) > MAX_EDGES:
                raise ValueError('Too many activated extras')
            for raw in packages[parent]['requirements']:
                requirement = Requirement(raw)
                if requirement.marker and not requirement.marker.evaluate({**environment, 'extra': extra}):
                    continue
                child = canonicalize_name(requirement.name)
                if (requirement.url or child not in packages
                        or not requirement.specifier.contains(packages[child]['version'], prereleases=True)):
                    raise ValueError('Incomplete or unsupported dependency relation')
                edges.add((parent, child))
                if len(edges) > MAX_EDGES:
                    raise ValueError('Too many dependency relations')
                active = {'', *requirement.extras}
                if not active.issubset(extras.get(child, set())):
                    extras.setdefault(child, set()).update(active)
                    pending.append(child)
    if set(packages) != set(extras):
        raise ValueError('Unreachable packages in pip report')
    return dict(packages=[{k: v for k, v in package.items() if k != 'requirements'}
                          for _, package in sorted(packages.items())],
                edges=sorted(edges), python=environment['python_full_version'],
                platform=environment['sys_platform'], pip=report['pip_version'])


def main():
    # Disk, memory, CPU and wall time are bounded again by the parent Docker runner.
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
    manifest = Path('/input/requirements.txt').read_text(encoding='utf-8-sig')
    declarations = {}
    for line in manifest.splitlines():
        line = line.split('#', 1)[0].strip()
        if line:
            requirement = Requirement(line)
            specifiers = list(requirement.specifier)
            if (requirement.url or requirement.marker or requirement.extras or len(specifiers) != 1
                    or specifiers[0].operator != '==' or '*' in specifiers[0].version):
                raise ValueError('Only exact package versions are supported')
            name = canonicalize_name(requirement.name, validate=True)
            if name in declarations:
                raise ValueError('Duplicate requirement')
            declarations[name] = specifiers[0].version
    if not 0 < len(declarations) <= MAX_PACKAGES:
        raise ValueError('Invalid manifest size')
    with Path('/tmp/pip.log').open('wb') as log:
        process = subprocess.run([
            sys.executable, '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check',
            'install', '--dry-run', '--ignore-installed', '--only-binary=:all:', '--no-cache-dir',
            '--no-input', '--retries=1', '--timeout=15', '--index-url=https://pypi.org/simple',
            '--report=/tmp/report.json', '-r', '/input/requirements.txt',
        ], stdout=log, stderr=subprocess.STDOUT, timeout=165, check=False)
    if process.returncode:
        raise ValueError('No compatible wheel resolution: check versions, conflicts and Python 3.12 support')
    path = Path('/tmp/report.json')
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Oversized pip report')
    result = graph(json.loads(path.read_text()), declarations)
    Path('/tmp/graph.json').write_text(json.dumps(result))
    Path('/tmp/ready').touch()
    # Keep the container alive until the parent retrieves its bounded result.
    import time
    time.sleep(210)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print('No se pudo resolver Python: revisa versiones exactas, conflictos y wheels para Python 3.12.', file=sys.stderr)
        raise SystemExit(1)
