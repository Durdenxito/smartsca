"""Export committed application sources and Docker configuration without local data."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('build/smartsca-source.zip'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    paths = ['backend', 'frontend', 'infra', 'fixtures', 'scripts', '.github',
             'README.md', '.gitignore', '.dockerignore']
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    content = subprocess.check_output(['git', 'archive', '--format=zip', revision, '--', *paths], cwd=root)
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        names = archive.namelist()
        required = {'README.md', 'backend/pom.xml', 'frontend/package-lock.json',
                    'infra/portable/compose.yml', 'infra/portable/backend.Dockerfile',
                    'infra/portable/frontend.Dockerfile', 'infra/analysis/Dockerfile'}
        if not required.issubset(names):
            raise ValueError('The committed version lacks required runtime files.')
        for name in names:
            parts = PurePosixPath(name).parts
            if any(p in {'..', '.git', '.codex', '.smartsca', 'node_modules', 'target',
                         'test-results', '__pycache__'} or p == '.env' or
                   (p.startswith('.env.') and p != '.env.example') for p in parts):
                raise ValueError('Private data or generated build files in archive: ' + name)
        if archive.testzip() is not None:
            raise ValueError('Archive integrity check failed.')
    destination = args.output.resolve()
    if destination == root or root in destination.parents and '.git' in destination.relative_to(root).parts:
        raise ValueError('Invalid output path.')
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation avoids overwriting an existing delivery or source file.
    with destination.open('xb') as output:
        output.write(content)
    print(json.dumps({'archive': str(destination), 'commit': revision, 'entries': len(names),
                      'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()}, indent=2))


if __name__ == '__main__':
    main()
