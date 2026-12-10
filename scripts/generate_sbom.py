#!/usr/bin/env python3
"""Generate a reviewed source and declared runtime dependency inventory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BOM = ROOT / 'sbom.cdx.json'
SOURCE = 'CredExtractor.py'
# Review imports, runtime requirements, and inventory when changing this value.
REVIEWED_SOURCE_SHA256 = '6234ab5bd865a43395342ac106e5189a1a141a767677063465c872c853a28c78'
REVIEWED_README_SHA256 = 'fed3367d22f35b8afc90374597319d7be7c08d9a9b61517c17cdc807bb1f2009'
ALLOWED = {SOURCE, 'sbom.cdx.json', 'scripts/generate_sbom.py', '.github/workflows/sbom.yml'}


def generate():
    tracked = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=ROOT)
    for record in tracked.split(b'\0'):
        if not record:
            continue
        metadata, path = record.split(b'\t', 1)
        mode, _, stage = metadata.split()
        name = os.fsdecode(path)
        if mode != b'100644' or stage != b'0' or not (name.endswith('.md') or name in ALLOWED):
            raise ValueError(f'Unreviewed tracked file: {name!r}; update inventory and its scope.')
    digest = hashlib.sha256((ROOT / SOURCE).read_bytes()).hexdigest()
    if digest != REVIEWED_SOURCE_SHA256:
        raise ValueError('Source changed: review its imports and runtime requirements, then update the inventory generator and reviewed hash.')
    if hashlib.sha256((ROOT / 'README.md').read_bytes()).hexdigest() != REVIEWED_README_SHA256:
        raise ValueError('README changed: review its runtime requirements and update the reviewed hash.')
    root = 'repository:sodejm/ChromeCredExtractor'
    source = 'file:CredExtractor.py'
    pywin = 'pkg:pypi/pywin32'
    python = 'runtime:python-2.7'
    bom = {
        '$schema': 'https://cyclonedx.org/schema/bom-1.6.schema.json',
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
        'metadata': {'component': {'type': 'application', 'bom-ref': root,
            'name': 'ChromeCredExtractor', 'externalReferences': [{'type': 'vcs', 'url': 'https://github.com/sodejm/ChromeCredExtractor'}]}},
        'components': [
            {'type': 'file', 'bom-ref': source, 'name': SOURCE, 'hashes': [{'alg': 'SHA-256', 'content': digest}]},
            {'type': 'library', 'bom-ref': pywin, 'name': 'pywin32', 'purl': pywin,
             'description': 'Direct dependency declared in README; version and transitive dependencies are not pinned.'},
            {'type': 'framework', 'bom-ref': python, 'name': 'Python', 'version': '2.7',
             'description': 'External runtime required by README; patch version and distribution are not pinned.'},
        ],
        'dependencies': [{'ref': root, 'dependsOn': [source, pywin, python]}, {'ref': source, 'dependsOn': [pywin, python]}, {'ref': pywin}, {'ref': python}],
    }
    return (json.dumps(bom, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        expected = generate()
        if args.check:
            if not BOM.is_file() or BOM.read_bytes() != expected:
                raise ValueError('SBOM missing or stale; regenerate it after reviewing dependencies.')
        else:
            BOM.write_bytes(expected)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print('SBOM current' if args.check else 'SBOM generated')
    return 0


if __name__ == '__main__':
    sys.exit(main())
