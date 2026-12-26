"""Read public AArch64 protocol constants; never infer cryptographic keys."""
import re
import struct

from sky_package import Elf64, native_netversion, sha256


def string_xrefs(elf, labels):
    targets = {}
    for label in labels:
        for match in re.finditer(re.escape(label + b'\0'), elf.data):
            targets[elf.address(match.start())] = label.decode('ascii')
    pages = {address & ~4095 for address in targets}
    for kind, flags, at, vma, _, size, _, _ in elf.segments:
        if kind != 1 or not flags & 1:
            continue
        view = memoryview(elf.data)[at:at + size]
        for offset in range(0, len(view) - 8, 4):
            word, following = struct.unpack_from('<II', view, offset)
            if word & 0x9F000000 != 0x90000000:
                continue
            immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            if immediate & (1 << 20):
                immediate -= 1 << 21
            address = vma + offset
            page = (address & ~4095) + (immediate << 12)
            if page not in pages or following & 0xFF000000 != 0x91000000:
                continue
            if (following >> 5) & 31 != word & 31:
                continue
            target = page + (((following >> 10) & 4095) <<
                             (12 if following & (1 << 22) else 0))
            if target in targets:
                yield address, targets[target]


class RelocatedElf(Elf64):
    """Resolve ordinary ELF RELA pointers without loading/executing the library."""
    def __init__(self, data):
        super().__init__(data)
        dynamic = {}
        for kind, _, at, _, _, size, _, _ in self.segments:
            if kind == 2:
                for offset in range(at, at + size, 16):
                    tag, value = struct.unpack_from('<qQ', data, offset)
                    if tag == 0:
                        break
                    dynamic[tag] = value
        self.relocations = {}
        if not all(tag in dynamic for tag in (7, 8, 9)):
            return
        stride = dynamic[9]
        if stride != 24 or dynamic[8] % stride or dynamic[8] // stride > 2000000:
            raise ValueError('Unsupported ELF RELA table')
        table = self.offset(dynamic[7])
        for offset in range(table, table + dynamic[8], stride):
            location, info, addend = struct.unpack_from('<QQq', data, offset)
            kind, symbol = info & 0xFFFFFFFF, info >> 32
            if kind == 1027:  # R_AARCH64_RELATIVE
                self.relocations[location] = addend
            elif kind in (257, 1025, 1026) and 6 in dynamic and dynamic.get(11) == 24:
                entry = self.read(dynamic[6] + symbol * 24, 24)
                _, _, _, section, value, _ = struct.unpack('<IBBHQQ', entry)
                if section:
                    self.relocations[location] = value + addend

    def pointer(self, address):
        value = self.relocations.get(address)
        if value is None:
            value = struct.unpack('<Q', self.read(address, 8))[0]
        if not value:
            raise ValueError('Unresolved ELF pointer')
        self.offset(value)
        return value


def version_constants(data):
    import capstone
    elf = RelocatedElf(data)
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    labels = {b'ServerVersion: %hu': 'server_version',
              b'ClientVersion: %hu': 'client_version'}
    found = {name: [] for name in labels.values()}
    for address, label in string_xrefs(elf, labels):
        registers = {}
        for ins in decoder.disasm(elf.read(address - 48, 96), address - 48):
            if ins.address > address and ins.mnemonic == 'bl':
                break
            if ins.mnemonic == 'bl' or ins.mnemonic.startswith('b.') or ins.mnemonic in ('b', 'cbz', 'cbnz', 'ret'):
                registers.clear()
                continue
            adrp = re.fullmatch(r'(x\d+), #(0x[0-9a-f]+|\d+)', ins.op_str)
            load = re.fullmatch(r'([xw]\d+), \[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]', ins.op_str)
            if ins.mnemonic == 'adrp' and adrp:
                registers[adrp[1]] = int(adrp[2], 0)
            elif ins.mnemonic in ('ldr', 'ldrh') and load:
                target, base, offset = load.groups()
                resolved = registers.get(base)
                if resolved is None:
                    registers.pop(target, None)
                    continue
                location = resolved + int(offset or '0', 0)
                try:
                    if ins.mnemonic == 'ldr' and target.startswith('x'):
                        registers[target] = elf.pointer(location)
                    elif ins.mnemonic == 'ldrh' and target == 'w3' and ins.address > address:
                        value = struct.unpack('<H', elf.read(location, 2))[0]
                        if value:
                            found[labels[label.encode()]].append(dict(value=value,
                                xref_vma=hex(address), constant_vma=hex(location),
                                load_vma=hex(ins.address)))
                except (ValueError, struct.error):
                    registers.pop(target, None)
            elif ins.mnemonic not in ('nop', 'str', 'stur', 'stp'):
                # Do not let an overwritten register retain an earlier pointer.
                destination = ins.op_str.split(',', 1)[0]
                registers.pop(destination, None)
    values, evidence = {}, {}
    for name, candidates in found.items():
        unique = {row['value'] for row in candidates}
        if len(unique) == 1:
            values[name] = unique.pop()
            evidence[name] = candidates
    return dict(values, protocol_status=('package_sv_cv_extracted' if len(values) == 2
                 else 'package_sv_cv_unresolved'), protocol_evidence=evidence,
                 native_sha256=sha256(data))


def inspect_native(data):
    from native_tail import extract_complete_tail
    fixed = native_netversion(data)
    result = dict(fixed, **version_constants(data))
    try:
        complete = extract_complete_tail(data)
        if any(value is not None and value != complete['package_tail5'][index]
               for index, value in enumerate(fixed['package_tail5'])):
            raise ValueError('Full tail constructor disagrees with string-xref extraction')
        result.update(complete, status='complete_package_extraction')
    except (ValueError, struct.error) as error:
        # Keep only independently established partial values. The caller rejects
        # publication of an incomplete protocol rather than filling source values.
        result.update(tail_status='package_tail_unresolved', tail_error=str(error)[:220])
    return result
