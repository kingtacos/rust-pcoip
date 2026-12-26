"""Package project work and selected build output, excluding reproducible caches.

Run from any directory. The ZIP includes all analysis, original client files,
Rust source/tests and vendor sources, plus a hash manifest and ARM64 executable.
The sole absolute extraction symlink is recorded in metadata instead of emitted.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import zipfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, default=root.parent / 'pcoip-codex-handoff.zip')
args = parser.parse_args()
output = args.output.resolve()
output.parent.mkdir(parents=True, exist_ok=True)
included = []
omitted_links = []
tool_metadata = {'README.md', 'ghidra-release.json', 'jdk-release.json', 'jdk-url.txt'}
for path in sorted(root.rglob('*')):
    relative = path.relative_to(root)
    if relative.parts[:2] == ('rust', 'target') or '__pycache__' in relative.parts:
        continue
    if relative.parts[0] == 'tools' and (len(relative.parts) != 2 or relative.name not in tool_metadata):
        continue
    if relative.parts[0] in {'handoff-output', '.git'} or path == output:
        continue
    if relative.name in {'SHA256SUMS', 'handoff-packaging.json'} or relative.suffix == '.pyc':
        continue
    if path.is_symlink():
        target = os.readlink(path)
        if os.path.isabs(target) or not path.resolve().is_relative_to(root):
            omitted_links.append({'path': relative.as_posix(), 'target': target, 'reason': 'absolute/outside-root extraction shortcut; recorded only'})
            continue
        included.append((relative.as_posix(), path, os.fsencode(target)))
    elif path.is_file():
        included.append((relative.as_posix(), path, None))
if not any(name == 'bin/macos-arm64/pcoip-rs' for name, _, _ in included):
    raise SystemExit('Copy the verified ARM64 executable into bin/macos-arm64 before packaging.')
symlink_record = root / 'analysis/handoff-omitted-symlinks.json'
symlink_record.write_text(json.dumps(omitted_links, indent=2) + '\n')
included = [(name, path, data) for name, path, data in included if path != symlink_record]
included.append((symlink_record.relative_to(root).as_posix(), symlink_record, None))
included.sort()
lines = []
for name, path, link_bytes in included:
    digest = hashlib.sha256()
    if link_bytes is not None:
        digest.update(link_bytes)
    else:
        with path.open('rb') as source:
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
    lines.append(digest.hexdigest() + '  ' + name)
manifest = root / 'SHA256SUMS'
manifest.write_text('\n'.join(lines) + '\n')
included.append(('SHA256SUMS', manifest, None))
prefix = 'pcoip-codex-handoff/'
print(f'Packaging {len(included)} entries to {output}', flush=True)
with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
    for name, path, link_bytes in included:
        if link_bytes is not None:
            info = zipfile.ZipInfo(prefix + name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, link_bytes)
            continue
        info = zipfile.ZipInfo.from_file(path, prefix + name, strict_timestamps=False)
        info.create_system = 3
        executable = bool(path.stat().st_mode & stat.S_IXUSR)
        info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
        info.compress_type = zipfile.ZIP_STORED if path.suffix == '.dmg' else zipfile.ZIP_DEFLATED
        with path.open('rb') as source, archive.open(info, 'w', force_zip64=True) as destination:
            while chunk := source.read(1024 * 1024):
                destination.write(chunk)
print('Checking every ZIP entry CRC...', flush=True)
with zipfile.ZipFile(output) as archive:
    failed = archive.testzip()
    if failed is not None:
        raise SystemExit('ZIP CRC failure: ' + failed)
digest = hashlib.sha256()
with output.open('rb') as source:
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
checksum = output.with_suffix(output.suffix + '.sha256')
checksum.write_text(digest.hexdigest() + '  ' + output.name + '\n')
print(json.dumps({'zip': str(output), 'bytes': output.stat().st_size, 'entries': len(included), 'sha256': digest.hexdigest(), 'crc_verified': True}, indent=2), flush=True)
