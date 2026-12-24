import json
import io
import hashlib
import re
import struct
import sys
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from sky_package import check_url, fnv, map_hash, RemoteAPK, inspect_archive, decode_ntcfgss, ntcfgss_entries
from update_sky import complete_protocol


class PackageTests(unittest.TestCase):
    def test_source_protocol_requires_exact_version_and_package_agreement(self):
        source = (Path(__file__).resolve().parents[1] / 'source-protocol' / 'JoinProtocolDefaults.kt').read_text('utf-8-sig')
        body = re.search(r'private\s+val\s+CN_FALLBACK\s*=\s*StaticProtocolFallback\((.*?)\n\s{4}\)', source, re.S)[1]
        full = re.search(r'packageVersion\s*=\s*"([^"]+)"', body)[1]
        version, code = full.rsplit('.', 1)
        source_tail = [int(x.strip()) for x in re.search(r'netVersionTail\s*=\s*intArrayOf\(([^)]+)\)', body)[1].split(',')]
        metadata = {'version': version, 'version_code': code}
        native = {'package_tail5': [None, *source_tail[1:4], None], 'runtime_fields': [0, 4],
                  'server_version': 443, 'client_version': 5131, 'protocol_status': 'package_sv_cv_extracted'}
        value = complete_protocol('cn', metadata, native, source)
        self.assertEqual(value['source_status'], 'source_reference_only')
        self.assertEqual(value['tail5_sources'], ['runtime_required', 'package', 'package', 'package', 'runtime_required'])
        self.assertEqual(len(value['tail5']), 5)
        self.assertEqual(complete_protocol('intl', metadata, native, source)['tail5'], native['package_tail5'])
        self.assertEqual(complete_protocol('cn', dict(metadata, version_code='999999'), native, source)['tail5'], native['package_tail5'])
        wrong = list(native['package_tail5']); wrong[1] = (source_tail[1] + 1) % 65536
        self.assertEqual(complete_protocol('cn', metadata, dict(native, package_tail5=wrong), source)['source_status'],
                         'source_conflicts_with_package')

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
            build, rows, patches, native, scan = inspect_archive(archive, require_build=False)
        self.assertIsNone(build)
        self.assertEqual(rows[0]['status'], 'base_resource_hash')
        self.assertEqual(rows[0]['level_id'], 3526133726)
        self.assertEqual(native['status'], 'native_library_missing')

    def test_numbered_container_discovery_is_numeric_and_not_fixed(self):
        names = ['assets/_ntcfgss10.dat', 'assets/_ntcfgss4.dat', 'classes.dex',
                 'assets/_ntcfgss.dat', 'assets/_ntcfgss2.dat', 'assets/_ntcfgss27.dat']
        self.assertEqual([x[0] for x in ntcfgss_entries(names)], [1, 2, 4, 10, 27])

    def test_dynamic_container_key_and_prefix_are_integrity_checked(self):
        raw = bytearray(bytes(range(256)) * 30)
        raw[:8] = b'dex\n038\0'
        struct.pack_into('<III', raw, 32, len(raw), 112, 0x12345678)
        raw[12:32] = hashlib.sha1(raw[32:]).digest()
        struct.pack_into('<I', raw, 8, zlib.adler32(raw[12:]) & 0xFFFFFFFF)
        raw = bytes(raw)
        for base, blocks in [(0x21, 1), (0x8B, 3), (0x42, 5), (ord('d'), 4), (ord('\n'), 2)]:
            encoded = bytearray(raw)
            for block in range(blocks):
                key = (base + 2 * block) & 255
                for pos in range(block * 1024, min((block + 1) * 1024, len(raw))):
                    if encoded[pos] not in (0, key):
                        encoded[pos] ^= key
            restored, info = decode_ntcfgss(bytes(encoded))
            self.assertEqual(restored, raw)
            self.assertEqual((info['xor_base'], info['encoded_blocks']), (base, blocks))
            self.assertTrue(info['sha1_verified'] and info['adler32_verified'])
            encoded[-1] ^= 1
            with self.assertRaises(ValueError):
                decode_ntcfgss(bytes(encoded))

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
