"""Update the download site and region-separated APK metadata atomically.

Only official package/version endpoints are called; no game login is performed.
"""
import argparse
import concurrent.futures
import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests
from sky_package import RemoteAPK, check_url, http, read_entry, sha256
from public_package import inspect_public_archive
from update_huawei import extract_app

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {'cn': 'com.netease.sky', 'intl': 'com.tgc.sky.android.huawei'}
HUAWEI_API = 'https://web-dra.hispace.dbankcloud.com/edge/single/filtered'


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def load_json(path, default=None):
    return json.loads(path.read_text('utf-8-sig')) if path.exists() else default


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', 'utf-8')
    os.replace(temp, path)


def appgallery(app_id, expected):
    with requests.Session() as session:
        response = http(session, 'POST', HUAWEI_API, json={
            'pkgName': 'com.huawei.appmarket', 'appId': app_id, 'zone': '', 'locale': 'zh-cn'})
        with response:
            data = response.json().get('appInfo') or {}
    if data.get('pkgName') != expected or not data.get('versionCode') or not data.get('version'):
        raise ValueError('AppGallery did not return the expected package/version')
    check_url(data['downUrl'])
    return data


def source(region):
    if region == 'intl':
        app = appgallery('C105091411', EXPECTED[region])
        return app['downUrl'], {'catalog_version': app['version'],
                                'catalog_version_code': str(app['versionCode']),
                                'catalog_apk_sha256': app.get('sha256')}
    with requests.Session() as session:
        response = http(session, 'GET', 'https://adl.netease.com/d/g/sky/c/gw')
        with response:
            html = response.text
    links = re.findall(r'https://ma75\.gdl\.netease\.com/[^"\s<>]+\.apk(?:\?[^"\s<>]*)?', html)
    links = list(dict.fromkeys(url.replace('&amp;', '&') for url in links))
    if len(links) != 1:
        raise ValueError('Official NetEase page has no unique Android APK link')
    return check_url(links[0]), {}


def manifest(archive, aapt):
    with tempfile.TemporaryDirectory(prefix='sky-manifest-') as tmp:
        path = Path(tmp) / 'manifest.apk'
        with zipfile.ZipFile(path, 'w') as dst:
            for name in ('AndroidManifest.xml', 'resources.arsc'):
                dst.writestr(name, read_entry(archive, name, 64 * 1024 * 1024))
        result = subprocess.run([aapt, 'dump', 'badging', str(path)], check=True,
                                capture_output=True, encoding='utf-8', errors='replace')
    line = next(line for line in result.stdout.splitlines() if line.startswith('package:'))
    fields = dict(re.findall(r"(\w+)='([^']*)'", line))
    if not all(fields.get(k) for k in ('name', 'versionCode', 'versionName')):
        raise ValueError('APK manifest lacks package/version')
    return {'package': fields['name'], 'version': fields['versionName'],
            'version_code': fields['versionCode'],
            'manifest_sha256': sha256(read_entry(archive, 'AndroidManifest.xml', 16 * 1024 * 1024))}


def version_core(value):
    return re.sub(r'\s*\([0-9]+\)\s*$', '', value)


def complete_protocol(region, metadata, native, source_text):
    """SV/CV and the complete descriptor/snapshot-derived tail come from this APK."""
    name = 'CN_FALLBACK' if region == 'cn' else 'INTL_FALLBACK'
    match = re.search(r'private\s+val\s+' + name +
                      r'\s*=\s*StaticProtocolFallback\((.*?)\n\s{4}\)', source_text, re.S)
    extracted = native['package_tail5']
    result = dict(native, tail5=list(extracted), live_server_verified=False,
        tail5_sources=['package' if value is not None else
                      'runtime_required' if index in native.get('runtime_fields', []) else 'unresolved'
                      for index, value in enumerate(extracted)],
        protocol_complete=(native.get('tail_status') == 'complete_package_extraction'
                           and len(extracted) == 5 and all(type(value) is int for value in extracted)),
        server_version_source='package', client_version_source='package',
        source_note=('SV/CV 与后五项均由本次原生库解析：RPC 描述符继承闭包排序后 FNV-1a32 折叠、构造器常量/清零、快照头写入；未使用外部已知值。'
                     if native.get('tail_status') == 'complete_package_extraction' else
                     '仅发布独立确认的字段；完整后五项尚未解析，不套用旧表。'))
    if native.get('protocol_status') != 'package_sv_cv_extracted':
        result.pop('server_version', None)
        result.pop('client_version', None)
        return dict(result, source_status='package_protocol_unresolved')
    if not match:
        return dict(result, source_status='source_protocol_not_found')
    body = match[1]
    def field(pattern):
        value = re.search(pattern, body)
        if not value:
            raise ValueError('Incomplete protocol source field in ' + name)
        return value[1]
    try:
        package_version = field(r'packageVersion\s*=\s*"([^"]+)"')
        if package_version != version_core(metadata['version']) + '.' + metadata['version_code']:
            return dict(result, source_status='source_package_version_mismatch')
        sv = int(field(r'serverVersion\s*=\s*([0-9]+)'))
        cv = int(field(r'clientVersion\s*=\s*([0-9]+)'))
        tail = [int(x.strip()) for x in field(r'netVersionTail\s*=\s*intArrayOf\(([^)]+)\)').split(',')]
        if len(tail) != 5 or any(not 0 <= x <= 65535 for x in tail) or not (1 <= sv <= 65535 and 1 <= cv <= 65535):
            return dict(result, source_status='source_reference_invalid')
    except ValueError:
        return dict(result, source_status='source_reference_unresolved')
    if any(v is not None and v != tail[i] for i, v in enumerate(extracted)):
        return dict(result, source_status='source_conflicts_with_package')
    return dict(result, reference_tail5=tail,
                reference_server_version=sv, reference_client_version=cv,
                source_status=('source_protocol_outdated' if
                    (sv, cv) != (native['server_version'], native['client_version'])
                    else 'source_reference_only'), source_package_version=package_version,
                protocol_source='source-protocol/JoinProtocolDefaults.kt',
                protocol_source_sha256=sha256(source_text.encode('utf-8')))


def inspect_region(region, output, aapt, force=False):
    url, catalog = source(region)
    destination = output / 'bese' / 'sky' / region
    old = load_json(destination / 'version.json', {})
    with RemoteAPK(url) as remote, zipfile.ZipFile(remote) as archive:
        metadata = manifest(archive, aapt)
        if metadata['package'] != EXPECTED[region]:
            raise ValueError('APK manifest belongs to the wrong server/package')
        if catalog and (metadata['version_code'] != catalog['catalog_version_code'] or
                        version_core(metadata['version']) != version_core(catalog['catalog_version'])):
            raise ValueError('Catalog and APK versions disagree')
        fingerprint = sha256(json.dumps(sorted((n, archive.getinfo(n).CRC, archive.getinfo(n).file_size)
            for n in archive.namelist() if n == 'AndroidManifest.xml' or n.startswith('classes') or
            n == 'lib/arm64-v8a/libBootloader.so' or
            re.search(r'(?:^|/)_ntcfgss[0-9]*\.dat$', n, re.I) or
            re.fullmatch(r'assets/Data/Levels/[^/]+/Objects\.level\.bin', n)), separators=(',', ':')).encode())
        protocol_text = (ROOT / 'source-protocol' / 'JoinProtocolDefaults.kt').read_text('utf-8-sig')
        identity = dict(metadata, region=region, apk_bytes=remote.size,
                        package_entries_sha256=fingerprint,
                        protocol_source_sha256=sha256(protocol_text.encode('utf-8')),
                        inspector_revision=3,
                        inspector_sha256=sha256(Path(__file__).read_bytes() +
                            b''.join((Path(__file__).parent / name).read_bytes() for name in
                                ('sky_package.py', 'public_package.py', 'native_protocol.py', 'native_tail.py'))),
                        download_url=url, **catalog)
        matching = all(old.get(k) == v for k, v in identity.items() if k != 'download_url')
        complete = all((destination / n).exists() for n in
                       ('version.json', 'build-config.json', 'map-hashes.json', 'map-hashes.csv', 'netversion.json', 'ntcfgss.json', 'client-parameters.json'))
        if matching and complete and not force:
            if old.get('download_url') != url:
                write_json(destination / 'version.json', dict(old, download_url=url))
            print(region, 'unchanged', metadata['version'], metadata['version_code'], flush=True)
            return dict(region=region, status='unchanged', checked_at=now(),
                        version=metadata['version'], version_code=metadata['version_code'],
                        package=metadata['package'], download_url=url, bytes_fetched=remote.fetched)
        print(region, 'extracting', metadata['version'], metadata['version_code'], flush=True)
        build, rows, patches, native, ntcfgss = inspect_public_archive(archive)
        if build is not None:
            if build.get('source_kind') == 'plaintext_entry_scan':
                build.update(APPLICATION_ID=metadata['package'], VERSION_CODE=int(metadata['version_code']),
                             VERSION_NAME=version_core(metadata['version']), SKY_VERSION=version_core(metadata['version']))
            if (str(build['VERSION_CODE']) != metadata['version_code'] or
                    version_core(build['VERSION_NAME']) != version_core(metadata['version']) or
                    version_core(build['SKY_VERSION']) != version_core(metadata['version'])):
                raise ValueError('Manifest and BuildConfig versions disagree')
            # Both official manifests use TGC's shared BuildConfig namespace.
            # The APK manifest, version/build and source are validated separately.
            allowed_app_ids = {metadata['package'], 'com.tgc.sky.android'}
            if build['APPLICATION_ID'] not in allowed_app_ids:
                raise ValueError('BuildConfig application ID does not match this region')
            if not re.fullmatch(r'[0-9]+-[a-fA-F0-9]{64}', build['SKY_BUILD_ACCESS_KEY']):
                raise ValueError('Unrecognized compiled Sky build-access-key format')
            build.update(status='extracted', source=(
                'literal plaintext access key in numbered APK entries; version fields from AndroidManifest.xml'
                if build.get('source_kind') == 'plaintext_entry_scan'
                else 'com.tgc.sky.BuildConfig static DEX fields'))
        else:
            previous_build = load_json(destination / 'build-config.json', {})
            same_package = all(previous_build.get(key) == value for key, value in
                dict(package=metadata['package'], version_code=metadata['version_code'],
                     package_entries_sha256=fingerprint).items())
            if same_package and previous_build.get('SKY_BUILD_ACCESS_KEY'):
                build = {key: value for key, value in previous_build.items()
                         if key.isupper() or key in ('dex', 'dex_sha256', 'source_entries')}
                build.update(status='retained_same_package', source='previous identical package fingerprint')
            else:
                build = dict(status='unavailable_in_public_entries', SKY_BUILD_ACCESS_KEY=None,
                             source='no complete plaintext build key in inspected APK entries')
        stamp = now()
        common = dict(region=region, package=metadata['package'], version=metadata['version'],
                      version_code=metadata['version_code'], generated_at=stamp,
                      package_entries_sha256=fingerprint)
        netversion = dict(common, **complete_protocol(region, metadata, native, protocol_text))
        maps = dict(common, algorithm='TGCL-record-type-order-signed-FNV1a32-xorfold16',
                    patch_entries=patches, live_server_verified=False, maps=rows,
                    total=len(rows), resolved=sum(x['status'] == 'base_resource_hash' for x in rows))
        # Complete every read/validation before replacing any previous region outputs.
        with tempfile.TemporaryDirectory(prefix='sky-output-') as tmp:
            stage = Path(tmp)
            version_output = dict(identity, generated_at=stamp, bytes_fetched=remote.fetched)
            build_output = dict(common, **build)
            write_json(stage / 'version.json', version_output)
            write_json(stage / 'build-config.json', build_output)
            write_json(stage / 'map-hashes.json', maps)
            write_json(stage / 'netversion.json', netversion)
            write_json(stage / 'ntcfgss.json', dict(common, **ntcfgss))
            write_json(stage / 'client-parameters.json', dict(schema_version=1,
                version=version_output, build_config=build_output, map_hashes=maps, netversion=netversion))
            with (stage / 'map-hashes.csv').open('w', encoding='utf-8', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=['scene', 'level_id', 'short_hash',
                    'base_short_hash', 'status', 'source_sha256'], extrasaction='ignore')
                writer.writeheader()
                writer.writerows(rows)
            destination.mkdir(parents=True, exist_ok=True)
            for file in stage.iterdir():
                target = destination / file.name
                temp = target.with_suffix(target.suffix + '.tmp')
                shutil.copyfile(file, temp)
                os.replace(temp, target)
        print(region, 'maps', len(rows), 'resolved', maps['resolved'], 'native', native['status'], flush=True)
        return dict(region=region, status='updated', checked_at=stamp, package=metadata['package'],
                    version=metadata['version'], version_code=metadata['version_code'],
                    maps=len(rows), resolved=maps['resolved'], netversion_status=native['status'],
                    server_version=netversion['server_version'], client_version=netversion['client_version'],
                    tail5=netversion['tail5'], protocol_status=netversion['protocol_status'],
                    protocol_complete=netversion['protocol_complete'],
                    ntcfgss_total=ntcfgss['total'], ntcfgss_scanned=ntcfgss['scanned'],
                    ntcfgss_decoded=ntcfgss['decoded'], access_key_status=build['status'],
                    download_url=url, bytes_fetched=remote.fetched)


def update_downloads(output, aapt, intl_result):
    path = output / 'bese' / 'com.tgc.sky.android'
    file = path / 'huawei.json'
    old = load_json(file, {})
    data = json.loads(json.dumps(old))
    data.setdefault('downloads', {})
    data.setdefault('apps', {})
    candidates = []
    if intl_result and intl_result['status'] in ('updated', 'unchanged'):
        candidates.append(('huawei', intl_result['download_url'], EXPECTED['intl']))
    hms = appgallery('C10132067', 'com.huawei.hwid')
    candidates.append(('hms', hms['downUrl'], 'com.huawei.hwid'))
    staged_icons = {}
    for key, url, package in candidates:
        old_app = data['apps'].get(key, {})
        if (data['downloads'].get(key) == url and old_app.get('version') and
                (path / (key + '-icon.png')).exists()):
            continue
        app, icon = extract_app(url, package, key, aapt)
        data['apps'][key], data['downloads'][key] = app, url
        staged_icons[key + '-icon.png'] = icon
    if data != old:
        data['last_updated'] = now()
        data['update_count'] = int(old.get('update_count', 0)) + 1
        path.mkdir(parents=True, exist_ok=True)
        for name, content in staged_icons.items():
            (path / name).write_bytes(content)
        write_json(file, data)


def compatibility(output):
    path = output / 'bese' / 'com.tgc.sky.android'
    build = load_json(output / 'bese' / 'sky' / 'intl' / 'build-config.json')
    if not build or not build.get('SKY_BUILD_ACCESS_KEY'):
        return
    path.mkdir(parents=True, exist_ok=True)
    key = build['SKY_BUILD_ACCESS_KEY']
    write_json(path / 'sky.json', {'class': 'com.tgc.sky.BuildConfig', 'dex': build['dex'],
        'SKY_BUILD_ACCESS_KEY': key, 'package': build['package'], 'version': build['version'],
        'version_code': build['version_code'], 'source': '../sky/intl/build-config.json'})
    fields = {k: v for k, v in build.items() if k.isupper()}
    (path / 'BuildConfig.txt').write_text('com.tgc.sky.BuildConfig\n' + '\n'.join(
        k + ' = ' + json.dumps(v, ensure_ascii=False) for k, v in sorted(fields.items())) + '\n', 'utf-8')
    old = load_json(path / 'status.json', {})
    old.update(package=build['package'], version=build['version'], version_code=build['version_code'],
               sky_build_access_key=key, last_checked=build['generated_at'],
               metadata_source='../sky/intl/build-config.json')
    write_json(path / 'status.json', old)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT)
    parser.add_argument('--aapt', default='aapt')
    parser.add_argument('--region', choices=('all', 'cn', 'intl'), default='all')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    regions = ['cn', 'intl'] if args.region == 'all' else [args.region]
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = {pool.submit(inspect_region, region, args.output, args.aapt, args.force): region
                   for region in regions}
        for future in concurrent.futures.as_completed(futures):
            region = futures[future]
            try:
                results[region] = future.result()
            except Exception as error:
                # Do not leak signed download query strings or other response data into logs.
                results[region] = {'region': region, 'status': 'failed', 'checked_at': now(),
                                   'error_type': type(error).__name__,
                                   'error': str(error).split('https://')[0][:220]}
                print(region, 'failed:', results[region]['error'], flush=True)
    if args.region in ('all', 'intl'):
        try:
            update_downloads(args.output, args.aapt, results.get('intl'))
            results['downloads'] = {'status': 'ok', 'checked_at': now()}
        except Exception as error:
            results['downloads'] = {'status': 'failed', 'error_type': type(error).__name__,
                                    'error': str(error).split('https://')[0][:220]}
    compatibility(args.output)
    index = args.output / 'bese' / 'sky' / 'manifest.json'
    previous = load_json(index, {'regions': {}})
    previous.update(schema_version=1, checked_at=now())
    for region in regions:
        result = results[region]
        saved = load_json(args.output / 'bese' / 'sky' / region / 'version.json')
        previous.setdefault('regions', {})[region] = dict(result, current=saved,
            files={name: region + '/' + name + '.json' for name in
                   ('version', 'build-config', 'map-hashes', 'netversion', 'ntcfgss', 'client-parameters')})
    if 'downloads' in results:
        previous['downloads'] = results['downloads']
    write_json(index, previous)
    print(json.dumps(results, ensure_ascii=True), flush=True)
    # Outputs and last-good data are deployed even when one upstream fails.
    failed = any(x['status'] == 'failed' for x in results.values())
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            stream.write('failed=' + str(failed).lower() + '\n')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
