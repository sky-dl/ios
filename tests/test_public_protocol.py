import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from native_protocol import version_constants
from public_package import inspect_public_archive
from update_sky import complete_protocol, inspect_region
from protocol_summary import summary


def adrp(register, target, address):
    immediate = ((target & ~4095) - (address & ~4095)) >> 12
    return 0x90000000 | ((immediate & 3) << 29) | (((immediate >> 2) & 0x7FFFF) << 5) | register


def library(sv=443, cv=5131, shift=0, relocated=True, ambiguous=False):
    data = bytearray(0x6000)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 18, 183)
    struct.pack_into('<Q', data, 32, 64)
    struct.pack_into('<HH', data, 54, 56, 2)
    struct.pack_into('<II6Q', data, 64, 1, 5, 0, 0, 0, len(data), len(data), 4096)
    dynamic, rela, got, constants = (value + shift for value in (0x4000, 0x4100, 0x2800, 0x3000))
    struct.pack_into('<II6Q', data, 120, 2, 6, dynamic, dynamic, 0, 64, 64, 8)
    entries = [(7, rela), (8, 72 if ambiguous else 48), (9, 24), (0, 0)]
    for index, item in enumerate(entries):
        struct.pack_into('<qQ', data, dynamic + index * 16, *item)
    values = [(b'ServerVersion: %hu\0', sv), (b'ClientVersion: %hu\0', cv)]
    if ambiguous:
        values.append((b'ServerVersion: %hu\0', sv + 1))
    for index, (label, value) in enumerate(values):
        code, string = 0x1000 + shift + index * 0x100, 0x2000 + shift + index * 64
        slot, constant = got + index * 8, constants + index * 2
        data[string:string + len(label)] = label
        struct.pack_into('<H', data, constant, value)
        if relocated:
            struct.pack_into('<QQq', data, rela + index * 24, slot, 1027, constant)
        for at in range(code - 64, code + 64, 4):
            struct.pack_into('<I', data, at, 0xD503201F)  # NOP
        words = [adrp(8, slot, code), adrp(2, string, code + 4),
                 0x91000000 | ((string & 4095) << 10) | (2 << 5) | 2,
                 0xF9400000 | (((slot & 4095) // 8) << 10) | (8 << 5) | 8,
                 0x79400000 | (8 << 5) | 3, 0x94000001, 0xD65F03C0]
        for index2, word in enumerate(words):
            struct.pack_into('<I', data, code + index2 * 4, word)
    return bytes(data)


def map_fixture():
    strings, blob = b'Candle\0', struct.pack('<I', 0) + b'BstNode_1\0'
    start = 56 + len(strings)
    return (b'TGCL' + struct.pack('<10I', 1, 1, 0, 1, 0, 44, 56, 56, start,
            start + len(blob)) + struct.pack('<III', 0, 0, 0) + strings + blob)


def apk_fixture(native=None):
    from test_public_tail import tail_library
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('assets/Data/Levels/CandleSpace/Objects.level.bin', map_fixture())
        archive.writestr('lib/arm64-v8a/libBootloader.so', tail_library() if native is None else native)
        archive.writestr('assets/_ntcfgss4.dat', b'not-read-or-decoded')
    return buffer.getvalue()


class PublicProtocolTests(unittest.TestCase):
    def test_versions_are_read_through_relocations_at_changed_addresses(self):
        for sv, cv, shift in ((443, 5131, 0), (777, 6023, 0x800)):
            value = version_constants(library(sv, cv, shift))
            self.assertEqual((value['server_version'], value['client_version']), (sv, cv))
            self.assertEqual(value['protocol_status'], 'package_sv_cv_extracted')
            self.assertEqual(value['protocol_evidence']['server_version'][0]['constant_vma'], hex(0x3000 + shift))

    def test_missing_relocation_does_not_guess_versions(self):
        value = version_constants(library(relocated=False))
        self.assertEqual(value['protocol_status'], 'package_sv_cv_unresolved')
        self.assertNotIn('server_version', value)
        self.assertNotIn('client_version', value)

    def test_disagreeing_native_references_are_rejected(self):
        value = version_constants(library(ambiguous=True))
        self.assertEqual(value['protocol_status'], 'package_sv_cv_unresolved')
        self.assertNotIn('server_version', value)

    def test_old_source_sv_cv_cannot_override_package(self):
        source = (Path(__file__).resolve().parents[1] / 'source-protocol' / 'JoinProtocolDefaults.kt').read_text('utf-8-sig')
        native = dict(version_constants(library()), package_tail5=[None, 23536, 0, 0, None], runtime_fields=[0, 4])
        result = complete_protocol('intl', dict(version='0.35.6', version_code='433304'), native, source)
        self.assertEqual((result['server_version'], result['client_version']), (443, 5131))
        self.assertEqual(result['tail5'], [None, 23536, 0, 0, None])
        self.assertFalse(result['protocol_complete'])
        self.assertEqual(result['tail5_sources'], ['runtime_required', 'package', 'package', 'package', 'runtime_required'])

    def test_new_package_cannot_inherit_old_source_tail(self):
        native = dict(version_constants(library(800, 9000)), package_tail5=[None, 25000, 0, 0, None])
        result = complete_protocol('cn', dict(version='9.0.0', version_code='900000'), native, '')
        self.assertEqual((result['server_version'], result['client_version']), (800, 9000))
        self.assertEqual(result['tail5'], native['package_tail5'])
        self.assertNotIn('reference_tail5', result)

    def test_source_constant_references_cannot_block_native_protocol(self):
        source = '''private val INTL_FALLBACK = StaticProtocolFallback(
        packageVersion = "0.35.6.433304",
        serverVersion = BuiltinGameParams.INTL_SERVER_VERSION,
    )'''
        native = dict(version_constants(library()), package_tail5=[None, 23536, 0, 0, None])
        result = complete_protocol('intl', dict(version='0.35.6', version_code='433304'), native, source)
        self.assertEqual(result['source_status'], 'source_reference_unresolved')
        self.assertEqual((result['server_version'], result['client_version']), (443, 5131))

    def test_public_inspection_never_reads_encoded_containers(self):
        import public_package
        original = public_package.read_entry
        def read(archive, name, *args):
            self.assertNotIn('_ntcfgss', name)
            return original(archive, name, *args)
        with zipfile.ZipFile(io.BytesIO(apk_fixture())) as archive, patch.object(public_package, 'read_entry', read):
            build, maps, _, native, containers = inspect_public_archive(archive)
        self.assertIsNone(build)
        self.assertEqual(maps[0]['level_id'], 3526133726)
        self.assertEqual(native['server_version'], 443)
        self.assertEqual(containers['decoded'], 0)
        self.assertEqual(containers['files'][0]['status'], 'not_processed')

    def test_region_update_keeps_a_coherent_snapshot_and_no_old_build_key(self):
        class Remote(io.BytesIO):
            def __init__(self, url):
                super().__init__(apk_fixture())
                self.size, self.fetched = len(self.getvalue()), len(self.getvalue())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            destination = root / 'bese' / 'sky' / 'intl'
            destination.mkdir(parents=True)
            (destination / 'build-config.json').write_text(json.dumps(dict(package='other', SKY_BUILD_ACCESS_KEY='old')), 'utf-8')
            with patch('update_sky.RemoteAPK', Remote), patch('update_sky.source', return_value=('https://example.invalid/a.apk', {})), patch('update_sky.manifest', return_value=dict(package='com.tgc.sky.android.huawei', version='0.35.6', version_code='433304')):
                result = inspect_region('intl', root, 'not-called', True)
            snapshot = json.loads((destination / 'client-parameters.json').read_text('utf-8'))
            self.assertEqual((result['server_version'], result['client_version']), (443, 5131))
            self.assertIsNone(snapshot['build_config']['SKY_BUILD_ACCESS_KEY'])
            self.assertEqual(len({part['package_entries_sha256'] for key, part in snapshot.items() if key != 'schema_version'}), 1)
            self.assertIn('443 | 5131', summary(root))

    def test_unresolved_protocol_retains_last_good_output(self):
        class Remote(io.BytesIO):
            def __init__(self, url):
                super().__init__(apk_fixture(library(relocated=False)))
                self.size, self.fetched = len(self.getvalue()), 0
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'bese' / 'sky' / 'cn' / 'netversion.json'
            target.parent.mkdir(parents=True)
            target.write_text('{"retained":true}', 'utf-8')
            with patch('update_sky.RemoteAPK', Remote), patch('update_sky.source', return_value=('https://example.invalid/a.apk', {})), patch('update_sky.manifest', return_value=dict(package='com.netease.sky', version='0.17.0', version_code='431999')):
                with self.assertRaisesRegex(ValueError, 'SV/CV extraction unresolved'):
                    inspect_region('cn', root, 'not-called', True)
            self.assertEqual(target.read_text('utf-8'), '{"retained":true}')

    def test_summary_marks_retained_results_after_failed_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'bese' / 'sky' / 'cn' / 'netversion.json'
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps(dict(version_code='431999', server_version=443,
                client_version=5131, tail5=[None, 23568, 0, 0, None],
                generated_at='2026-12-25T00:00:00Z')), 'utf-8')
            (target.parent.parent / 'manifest.json').write_text(json.dumps(dict(
                regions=dict(cn=dict(status='failed')))), 'utf-8')
            self.assertIn('check failed; retained 2026-12-25T00:00:00Z', summary(root))

    def test_missing_complete_tail_does_not_publish_sv_only_snapshot(self):
        with zipfile.ZipFile(io.BytesIO(apk_fixture(library()))) as archive:
            with self.assertRaisesRegex(ValueError, 'Full NetVersion tail extraction unresolved'):
                inspect_public_archive(archive)


if __name__ == '__main__':
    unittest.main()
