"""Append the public, region-separated protocol report to the Actions summary."""
import argparse
import json
from pathlib import Path


def summary(root):
    manifest = root / 'bese' / 'sky' / 'manifest.json'
    checked = json.loads(manifest.read_text('utf-8-sig')).get('regions', {}) if manifest.exists() else {}
    lines = ['## Latest package protocol', '',
             '| Server | Package build | SV | CV | NetVersion tail (5) | Status |',
             '|---|---|---|---|---|---|']
    for region in ('cn', 'intl'):
        file = root / 'bese' / 'sky' / region / 'netversion.json'
        if not file.exists():
            lines.append(f'| {region} | unavailable | — | — | — | missing |')
            continue
        data = json.loads(file.read_text('utf-8-sig'))
        origins = data.get('tail5_sources', [])
        tail = ', '.join(('runtime' if index < len(origins) and origins[index] == 'runtime_required'
                          else 'unresolved') if value is None else str(value)
                         for index, value in enumerate(data.get('tail5', data.get('package_tail5', []))))
        status = data.get('protocol_status', 'unresolved')
        if checked.get(region, {}).get('status') == 'failed':
            status = 'check failed; retained ' + data.get('generated_at', 'previous data')
        lines.append(f"| {region} | {data['version_code']} | {data.get('server_version', '—')} | "
                     f"{data.get('client_version', '—')} | [{tail}] | {status} |")
    lines += ['', 'SV/CV and all five NetVersion tail fields are derived from the current package. '
              'RPC names and snapshot-header construction supply previously runtime-only values; '
              'source defaults and external known values are never substituted.', '']
    return '\n'.join(lines)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    content = summary(args.root)
    if args.output:
        with args.output.open('a', encoding='utf-8') as stream:
            stream.write(content)
    else:
        print(content)
