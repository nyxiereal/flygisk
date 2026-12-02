#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

out = Path('artifacts/android-arm64')
files = {
    'module.prop': Path('ksu/module.prop'),
    'customize.sh': Path('ksu/customize.sh'),
    'action.sh': Path('ksu/action.sh'),
    'skip_mount': Path('ksu/skip_mount'),
    'bin/flygisk-lab': out / 'flygisk-lab',
    'bin/libflygisk_sample.so': out / 'libflygisk_sample.so',
    'webroot/style.css': Path('web/style.css'),
    'webroot/app.js': Path('web/app.js'),
}
for path in files.values():
    if not path.is_file():
        raise SystemExit(f'Missing {path}; build Android artifacts first.')
html = Path('web/index.html').read_text()
marker = '<html lang="en">'
if html.count(marker) != 1:
    raise SystemExit('Expected one HTML root element.')
html = html.replace(marker, '<html lang="en" data-report-source="module">', 1)
archive = out / 'flygisk-lab-ksu.zip'
temporary = archive.with_suffix('.zip.tmp')
try:
    with ZipFile(temporary, 'w', compression=ZIP_DEFLATED) as package:
        for name, path in files.items():
            package.write(path, name)
        package.writestr('webroot/index.html', html)
    with ZipFile(temporary) as package:
        if package.testzip() is not None:
            raise SystemExit('Module archive checksum verification failed.')
    temporary.replace(archive)
finally:
    temporary.unlink(missing_ok=True)
print(archive)
PY
