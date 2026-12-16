import json
import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from sky_package import check_url, fnv, map_hash, RemoteAPK, inspect_archive
from update_sky import version_reference


class PackageTests(unittest.TestCase):
    def test_exact_scene_long_code(self):
        self.assertEqual(fnv([b'CandleSpace']), 3526133726)
        self.assertEqual(fnv([b'MainStreet']), 1509719447)
        self.assertNotEqual(fnv([b'candlespace']), 3526133726)

    def test_signed_native_char_hash(self):
        # Native signed-char extension matters for non-ASCII type names.
        self.assertEqual(fnv([b'\xff'], signed=True), 4193493326)
        self.assertNotEqual(fnv([b'\xff'], signed=True), fnv([b'\xff']))

    def fixture(self):
        strings = b'Candle\0'
        blob = struct.pack('<I', 0) + b'BstNode_1\0'
        start = 56 + len(strings)
        return (b'TGCL' + struct.pack('<10I', 1, 1, 0, 1, 0, 44, 56, 56, start,
                start + len(blob)) + struct.pack('<III', 0, 0, 0) + strings + blob)

    def test_tgcl_requires_verified_record_walk(self):
        good = map_hash(self.fixture())
        self.assertEqual(good['status'], 'base_resource_hash')
        self.assertEqual(good['records'], 1)
        bad = bytearray(self.fixture())
        struct.pack_into('<I', bad, 16, 2)
        unresolved = map_hash(bad)
        self.assertEqual(unresolved['status'], 'record_walk_unverified')
        self.assertNotIn('short_hash', unresolved)
        self.assertEqual(map_hash(b'bad')['status'], 'not_TGCL')

    def test_no_private_or_nonofficial_source(self):
        for value in ('http://ma75.gdl.netease.com/a.apk', 'https://127.0.0.1/a.apk',
                      'https://netease.com.evil.example/a.apk', 'https://user:pass@netease.com/a.apk'):
            with self.assertRaises(ValueError):
                check_url(value)
        self.assertEqual(check_url('https://appdl-1-drcn.dbankcdn.com/a.apk'),
                         'https://appdl-1-drcn.dbankcdn.com/a.apk')

    def test_netease_maps_do_not_require_tgc_dex_class(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('assets/Data/Levels/CandleSpace/Objects.level.bin', self.fixture())
        buffer.seek(0)
        with zipfile.ZipFile(buffer) as archive:
            with self.assertRaises(ValueError):
                inspect_archive(archive)
            build, rows, patches, native = inspect_archive(archive, require_build=False)
        self.assertIsNone(build)
        self.assertEqual(rows[0]['status'], 'base_resource_hash')
        self.assertEqual(rows[0]['level_id'], 3526133726)
        self.assertEqual(native['status'], 'native_library_missing')

    def test_reference_never_crosses_region_or_version(self):
        profiles = json.loads((Path(__file__).resolve().parents[1] / 'config' /
                               'netversion-references.json').read_text('utf-8'))
        metadata = {'package': 'com.netease.sky', 'version': '0.17.0', 'version_code': '431999'}
        native = {'package_tail5': [None, 23568, 0, 0, None], 'status': 'partial_package_extraction'}
        good = version_reference('cn', metadata, native, profiles)
        self.assertEqual(good['reference_tail5'], [22993, 23568, 0, 0, 25536])
        self.assertIsNone(good['tail5'])
        self.assertFalse(good['live_server_verified'])
        self.assertNotIn('reference_tail5', version_reference('intl', metadata, native, profiles))
        newer = dict(metadata, version_code='432000')
        self.assertNotIn('reference_tail5', version_reference('cn', newer, native, profiles))
        changed = dict(native, package_tail5=[None, 24000, 0, 0, None])
        self.assertEqual(version_reference('cn', metadata, changed, profiles)['reference_status'],
                         'reference_rejected_package_mismatch')

    def test_range_reader_cache_and_boundaries(self):
        payload = b'PK\x03\x04' + bytes(range(256)) * 10000
        def fake_fetch(obj, start, end):
            obj.size = len(payload)
            obj.fetched += end - start + 1
            return payload[start:end + 1]
        with patch.object(RemoteAPK, 'fetch', fake_fetch):
            with RemoteAPK('https://ma75.gdl.netease.com/a.apk') as stream:
                stream.seek(1024 * 1024 - 10)
                self.assertEqual(stream.read(30), payload[1024 * 1024 - 10:1024 * 1024 + 20])
                before = stream.fetched
                stream.seek(1024 * 1024 - 5)
                self.assertEqual(stream.read(20), payload[1024 * 1024 - 5:1024 * 1024 + 15])
                self.assertEqual(stream.fetched, before)
                stream.seek(-5, 2)
                self.assertEqual(stream.read(20), payload[-5:])


if __name__ == '__main__':
    unittest.main()
