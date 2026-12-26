"""Inspect ordinary ZIP/DEX/resource/native entries only."""
import re

from native_protocol import inspect_native
from sky_package import dex_build_config, fnv, map_hash, ntcfgss_entries, read_entry, sha256


def inspect_public_archive(archive):
    names = archive.namelist()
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
    # Listing encoded containers does not read, decode or guess their keys.
    files = [dict(ordinal=ordinal, entry=name, status='not_processed')
             for ordinal, name in ntcfgss_entries(names)]
    return build, rows, patches, native, dict(total=len(files), decoded=0, files=files,
                                            status='public_entries_only')
