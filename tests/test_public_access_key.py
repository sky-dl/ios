import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from public_package import scan_plain_ntcfgss_keys
from update_sky import inspect_region
from test_public_protocol import apk_fixture


KEY = '1743442606-' + 'a' * 64


def files_archive(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        for name, data in files:
            archive.writestr(name, data)
    return zipfile.ZipFile(io.BytesIO(output.getvalue()))


class PlainAccessKeyTests(unittest.TestCase):
    def test_numeric_order_reads_all_files_and_finds_later_plaintext(self):
        with files_archive([('assets/_ntcfgss10.dat', b'last'), ('assets/_ntcfgss.dat', b'first'),
                            ('assets/_ntcfgss3.dat', b'prefix\0' + KEY.encode() + b'\0'),
                            ('assets/_ntcfgss2.dat', b'no key')]) as archive:
            key, evidence, scan = scan_plain_ntcfgss_keys(archive, archive.namelist())
        self.assertEqual(key, KEY)
        self.assertEqual([row['ordinal'] for row in scan['files']], [1, 2, 3, 10])
        self.assertEqual(scan['scanned'], 4)
        self.assertEqual(scan['decoded'], 0)
        self.assertEqual(evidence[0]['entry'], 'assets/_ntcfgss3.dat')
        self.assertEqual(evidence[0]['offset'], 7)

    def test_only_complete_key_with_exact_prefix_is_accepted(self):
        for data in (b'1743442606-', KEY[:-1].encode(), (KEY + 'a').encode(),
                     ('1' + KEY).encode(), ('1743442607-' + 'a'*64).encode()):
            with files_archive([('assets/_ntcfgss.dat', data)]) as archive:
                key, _, scan = scan_plain_ntcfgss_keys(archive, archive.namelist())
            self.assertIsNone(key)
            self.assertEqual(scan['complete_keys'], 0)

    def test_wide_literal_string_is_supported(self):
        with files_archive([('assets/_ntcfgss12.dat', b'\0\0' + KEY.encode('utf-16le') + b'\0\0')]) as archive:
            key, evidence, _ = scan_plain_ntcfgss_keys(archive, archive.namelist())
        self.assertEqual(key, KEY)
        self.assertEqual(evidence[0]['encoding'], 'utf-16le')

    def test_disagreeing_keys_are_rejected(self):
        with files_archive([('assets/_ntcfgss.dat', KEY.encode()),
                            ('assets/_ntcfgss2.dat', ('1743442606-' + 'b'*64).encode())]) as archive:
            with self.assertRaisesRegex(ValueError, 'Conflicting'):
                scan_plain_ntcfgss_keys(archive, archive.namelist())

    def test_matching_duplicate_literals_are_not_a_conflict(self):
        with files_archive([('assets/_ntcfgss.dat', KEY.encode()), ('assets/_ntcfgss2.dat', KEY.encode())]) as archive:
            key, evidence, scan = scan_plain_ntcfgss_keys(archive, archive.namelist())
        self.assertEqual(key, KEY)
        self.assertEqual(len(evidence), 2)
        self.assertEqual(scan['complete_keys'], 1)

    def test_manifest_version_and_plaintext_key_are_published_together(self):
        original = apk_fixture()
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(original)) as source, zipfile.ZipFile(output, 'w') as target:
            for item in source.infolist():
                target.writestr(item, source.read(item))
            target.writestr('assets/_ntcfgss3.dat', b'\0' + KEY.encode() + b'\0')
        payload = output.getvalue()
        class Remote(io.BytesIO):
            def __init__(self, url):
                super().__init__(payload)
                self.size = self.fetched = len(payload)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = dict(package='com.netease.sky', version='0.17.1', version_code='433999')
            with patch('update_sky.RemoteAPK', Remote), patch('update_sky.source', return_value=('https://example.invalid/a.apk', {})), patch('update_sky.manifest', return_value=metadata):
                inspect_region('cn', root, 'not-called', True)
            snapshot = json.loads((root/'bese/sky/cn/client-parameters.json').read_text('utf-8'))
        build = snapshot['build_config']
        self.assertEqual(build['SKY_BUILD_ACCESS_KEY'], KEY)
        self.assertEqual(build['VERSION_CODE'], 433999)
        self.assertEqual(build['SKY_VERSION'], '0.17.1')
        self.assertEqual(build['status'], 'extracted')
        self.assertEqual(build['source_entries'], ['assets/_ntcfgss3.dat'])
        self.assertEqual(len({value['package_entries_sha256'] for name, value in snapshot.items() if name != 'schema_version'}), 1)


if __name__ == '__main__':
    unittest.main()
