"""Synthetic AArch64 constructors exercise package-derived tail extraction."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from native_tail import ELF, extract_complete_tail, extract_tail0, extract_tail1, extract_tail4, rpc_hash
from test_public_protocol import library


def adr(register, target, address):
    value = target - address
    return 0x10000000 | ((value & 3) << 29) | (((value >> 2) & 0x7FFFF) << 5) | register


def branch(target, address):
    return 0x94000000 | (((target - address) >> 2) & 0x3FFFFFF)


def tail_library(snapshot=25001, state=23001, bad_getter=False, duplicate_name=False):
    data = bytearray(library())
    def words(address, items):
        for offset, word in enumerate(items):
            struct.pack_into('<I', data, address + offset * 4, word)
    words(0x1400, [0x52800004 | (state << 5), 0x79401905, branch(0x1800, 0x1408)])
    words(0x1800, [0xD503201F, 0xD503201F, 0x79000804, 0xB800601F, 0x79001405, 0xD65F03C0])
    words(0x1600, [0x2A1F03E1, 0x52800002 | (0x2010 << 5), branch(0x1F00, 0x1608),
                   0x52800008 | (snapshot << 5), 0x790003E8])
    descriptor = [0xD503201F] * 15
    for offset, value in [(2, 0x6F07E7E0), (4, 0xA9028800), (9, 0xA901241F),
                          (10, 0xFD001C00), (12, 0xA9000408), (13, 0xAD020000)]:
        descriptor[offset] = value
    descriptor[-1] = 0xD65F03C0
    words(0x1900, descriptor)
    names = ['NetRpcBase', 'NetRpcEventBase', 'PlaySoundRpc', 'CandleLight']
    if duplicate_name:
        names[-1] = names[-2]
    for index, name in enumerate(names):
        at, string, desc = 0x3200 + index * 32, 0x2300 + index * 64, 0x3800 + index * 128
        raw = name.encode() + b'\0'
        data[string:string + len(raw)] = raw
        getter = 0 if index == 0 else 0x1A00 if index in (1, 2) else 0x1A10
        arg = 0xAA1F03E2 if getter == 0 else adr(2, getter, at + 8)
        words(at, [adr(0, desc, at), adr(1, string, at + 4), arg, branch(0x1900, at + 12)])
    # Parent getter addresses reference each descriptor's runtime self-pointer.
    for at, parent in [(0x1A00, 0x3800), (0x1A10, 0x3880)]:
        page, offset = parent & ~4095, (parent & 4095) + 0x28
        immediate = (page - (at & ~4095)) >> 12
        words(at, [0x90000008 | ((immediate & 3) << 29) | (((immediate >> 2) & 0x7FFFF) << 5),
                   0xF9400100 | ((offset // 8) << 10), 0xD65F03C0])
    if bad_getter:
        words(0x1A10, [0xD65F03C0])
    return bytes(data)


class PublicTailTests(unittest.TestCase):
    def extra_segment(self, data, words):
        result = bytearray(data)
        file_offset = len(result)
        result.extend(bytes(256))
        struct.pack_into('<H', result, 56, 3)
        struct.pack_into('<II6Q', result, 176, 1, 5, file_offset, 0x9000, 0,
                         256, 256, 4096)
        for index, word in enumerate(words):
            struct.pack_into('<I', result, file_offset + index * 4, word)
        return result

    def test_rpc_registration_in_second_executable_segment_is_included(self):
        data = self.extra_segment(tail_library(), [adr(0, 0x3980, 0x9000),
            adr(1, 0x23C0, 0x9004), adr(2, 0x1A10, 0x9008), branch(0x1900, 0x900C)])
        for address in range(0x3260, 0x3270, 4):
            struct.pack_into('<I', data, address, 0xD503201F)
        value = extract_complete_tail(bytes(data))
        self.assertEqual(value['package_tail5'][0], rpc_hash(['NetRpcEventBase', 'PlaySoundRpc', 'CandleLight']))
        self.assertEqual(len(value['tail5_evidence']['executable_segments']), 2)
        self.assertEqual(value['tail5_evidence']['rpc_closure']['descriptors'], 4)

    def test_second_segment_constructor_call_cannot_be_ignored(self):
        data = self.extra_segment(tail_library(), [branch(0x1800, 0x9000)])
        with self.assertRaisesRegex(ValueError, '调用点 2'):
            extract_complete_tail(bytes(data))

    def test_full_tail_is_built_from_constructor_and_descriptor_names(self):
        value = extract_complete_tail(tail_library())
        expected = rpc_hash(['NetRpcEventBase', 'PlaySoundRpc', 'CandleLight'])
        self.assertEqual(value['package_tail5'], [expected, 23001, 0, 0, 25001])
        self.assertEqual(value['tail5_evidence']['rpc_closure']['selected_count'], 3)
        self.assertEqual(value['tail5_evidence']['rpc_closure']['unresolved_sites'], 0)
        self.assertEqual(value['tail_status'], 'complete_package_extraction')
        self.assertNotIn('NetRpcBase', value['rpc_type_names'])

    def test_changed_size_constants_are_not_version_tables(self):
        value = extract_complete_tail(tail_library(snapshot=27007, state=24009))
        self.assertEqual(value['package_tail5'][1:], [24009, 0, 0, 27007])

    def test_broken_parent_getter_fails_closed(self):
        with self.assertRaisesRegex(ValueError, 'Unresolved descriptor'):
            extract_complete_tail(tail_library(bad_getter=True))

    def test_duplicate_descriptor_names_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'Ambiguous descriptor names'):
            extract_complete_tail(tail_library(duplicate_name=True))

    def test_snapshot_head_must_be_loaded_at_constructor_call(self):
        data = bytearray(tail_library())
        struct.pack_into('<I', data, 0x1404, 0xD503201F)
        with self.assertRaisesRegex(ValueError, 'snapshot-head'):
            extract_complete_tail(bytes(data))

    def test_snapshot_zero_fill_call_is_required(self):
        data = bytearray(tail_library())
        struct.pack_into('<I', data, 0x1608, 0xD503201F)
        with self.assertRaisesRegex(ValueError, 'Snapshot header'):
            extract_complete_tail(bytes(data))

    def test_fnv_uses_sorted_unique_concatenated_names(self):
        self.assertEqual(rpc_hash(['b', 'a', 'a']), rpc_hash(['a', 'b']))


if __name__ == '__main__':
    unittest.main()
