"""Append the public, region-separated protocol report to the Actions summary."""
import argparse
import json
from pathlib import Path


def summary(root):
    lines = ['## Latest package protocol', '',
             '| Server | Package build | SV | CV | NetVersion tail (5) | Status |',
             '|---|---|---|---|---|---|']
    for region in ('cn', 'intl'):
        file = root / 'bese' / 'sky' / region / 'netversion.json'
        if not file.exists():
            lines.append(f'| {region} | unavailable | — | — | — | missing |')
            continue
        data = json.loads(file.read_text('utf-8-sig'))
        tail = ', '.join('runtime' if value is None else str(value)
                         for value in data.get('tail5', data.get('package_tail5', [])))
        lines.append(f"| {region} | {data['version_code']} | {data.get('server_version', '—')} | "
                     f"{data.get('client_version', '—')} | [{tail}] | {data.get('protocol_status', 'unresolved')} |")
    lines += ['', 'SV/CV and fixed tail fields are read from the current package. '
              'Runtime-only fields are not copied from source defaults.', '']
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
