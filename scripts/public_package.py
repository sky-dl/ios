"""Inspect ordinary ZIP/DEX/resource/native entries only."""
import re

from native_protocol import inspect_native
from sky_package import dex_build_config, fnv, map_hash, ntcfgss_entries, read_entry, sha256


KEY_PREFIX = '1743442606-'
PLAIN_KEY = re.compile(rb'(?<![0-9])1743442606-[0-9a-fA-F]{64}(?![0-9a-fA-F])')
WIDE_KEY = re.compile(rb'(?<![0-9]\x00)' + re.escape(KEY_PREFIX.encode('utf-16le')) +
                      rb'(?:[0-9a-fA-F]\x00){64}(?![0-9a-fA-F]\x00)')


def scan_plain_ntcfgss_keys(archive, names):
    """Read numbered files in order and inspect only literal, unmodified bytes."""
    candidates, evidence, files = set(), [], []
    for ordinal, name in ntcfgss_entries(names):
        data = read_entry(archive, name, 64 * 1024 * 1024)
        local = set()
        for pattern, encoding in ((PLAIN_KEY, 'ascii'), (WIDE_KEY, 'utf-16le')):
            for match in pattern.finditer(data):
                key = match.group().decode(encoding)
                candidates.add(key)
                local.add(key)
                evidence.append(dict(entry=name, offset=match.start(), encoding=encoding,
                                     key_sha256=sha256(key.encode('ascii'))))
        files.append(dict(ordinal=ordinal, entry=name, bytes=len(data), source_sha256=sha256(data),
                          complete_keys=len(local), status='plaintext_key_found' if local else 'plaintext_key_not_found'))
    if len(candidates) > 1:
        raise ValueError('Conflicting complete plaintext build-access keys in numbered APK entries')
    return next(iter(candidates), None), evidence, dict(total=len(files), scanned=len(files), decoded=0,
        complete_keys=len(candidates), files=files, status='raw_plaintext_scan_complete')


def inspect_public_archive(archive):
    names = archive.namelist()
    plain_key, key_evidence, scan = scan_plain_ntcfgss_keys(archive, names)
    builds = []
    for name in sorted(n for n in names if re.fullmatch(r'classes(?:[0-9]+)?\.dex', n)):
        data = read_entry(archive, name, 64 * 1024 * 1024)
        values = dex_build_config(data)
        if values:
            builds.append(dict(values, dex=name, dex_sha256=sha256(data)))
    signatures = {tuple((key, value.get(key)) for key in ('APPLICATION_ID',
        'SKY_BUILD_ACCESS_KEY', 'SKY_VERSION', 'VERSION_CODE', 'VERSION_NAME')) for value in builds}
    if len(signatures) > 1:
        raise ValueError('Conflicting public BuildConfig definitions')
    build = builds[0] if builds else None
    if build:
        build['source_entries'] = [item['dex'] for item in builds]
        if plain_key and plain_key != build['SKY_BUILD_ACCESS_KEY']:
            raise ValueError('Plaintext file key disagrees with this APK BuildConfig')
    elif plain_key:
        build = dict(SKY_BUILD_ACCESS_KEY=plain_key, source_kind='plaintext_entry_scan',
                     source_entries=sorted({item['entry'] for item in key_evidence}),
                     version_fields_source='AndroidManifest.xml')
    if build and key_evidence:
        build['key_evidence'] = key_evidence
    patches = sorted(n for n in names if re.search(r'patchlevels?', n, re.I))
    rows = []
    for name in sorted(names):
        match = re.fullmatch(r'assets/Data/Levels/([^/]+)/Objects\.level\.bin', name)
        if not match:
            continue
        data = read_entry(archive, name, 64 * 1024 * 1024)
        row = dict(map_hash(data), scene=match[1], level_id=fnv([match[1].encode('utf-8')]),
                   source_sha256=sha256(data), entry=name, live_server_verified=False)
        if patches and row['status'] == 'base_resource_hash':
            row['base_short_hash'] = row.pop('short_hash')
            row['status'] = 'patch_override_unresolved'
        rows.append(row)
    if not rows:
        raise ValueError('APK has no inspectable map entries')
    native_name = 'lib/arm64-v8a/libBootloader.so'
    if native_name not in names:
        raise ValueError('APK lacks the AArch64 protocol library')
    native = inspect_native(read_entry(archive, native_name))
    if native['protocol_status'] != 'package_sv_cv_extracted':
        raise ValueError('SV/CV extraction unresolved; refusing source-table substitution')
    if native.get('tail_status') != 'complete_package_extraction':
        raise ValueError('Full NetVersion tail extraction unresolved; retaining last-good metadata: '
                         + native.get('tail_error', 'no complete package evidence'))
    return build, rows, patches, native, scan
