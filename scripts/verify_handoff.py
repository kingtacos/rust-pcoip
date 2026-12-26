"""Verify every file in a packaged handoff against its SHA256SUMS manifest."""
from pathlib import Path
import hashlib
import os
import sys

root = Path(__file__).resolve().parents[1]
manifest = root / 'SHA256SUMS'
if not manifest.is_file():
    sys.exit('SHA256SUMS is absent; run this from the extracted handoff bundle.')
failures = []
count = 0
for line in manifest.read_text().splitlines():
    expected, relative = line.split('  ', 1)
    path = root / relative
    if not path.resolve().is_relative_to(root.resolve()):
        failures.append(relative + ': invalid path')
        continue
    if path.is_symlink():
        actual = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        if actual != expected:
            failures.append(relative + ': symlink checksum mismatch')
        count += 1
        continue
    if not path.is_file():
        failures.append(relative + ': missing')
        continue
    digest = hashlib.sha256()
    with path.open('rb') as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        failures.append(relative + ': checksum mismatch')
    count += 1
if failures:
    sys.exit('\n'.join(failures))
print(f'Verified {count} files against SHA256SUMS.')
