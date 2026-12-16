"""Version-bound Sky APK inspection. Never reads player credentials or sessions."""
import collections
import hashlib
import io
import re
import struct
import time
import zipfile
import zlib
from urllib.parse import urlparse

import requests


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fnv(parts, signed=False):
    value = 0x811C9DC5
    for part in parts:
        for byte in part:
            if signed and byte >= 128:
                byte -= 256
            value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def map_hash(data):
    """Recovered native TGCL type-order hash, including signed-char semantics."""
    if len(data) < 44 or data[:4] != b'TGCL':
        return {'status': 'not_TGCL'}
    ver, types_n, _, records_n, _, table, props, strings, blob, total = struct.unpack_from('<10I', data, 4)
    if not (ver == 1 and table == 44 and total == len(data) and
            0 < types_n <= 100000 and 0 <= records_n <= 1000000 and
            table + 12 * types_n <= props <= strings <= blob <= total):
        return {'status': 'unsupported_header'}
    types = []
    for index in range(types_n):
        name = struct.unpack_from('<I', data, table + index * 12)[0] + strings
        end = data.find(b'\0', name, blob)
        if not strings <= name < blob or end < 0:
            return {'status': 'invalid_type_string'}
        types.append(data[name:end])
    records = []
    for match in re.finditer(rb'(?:BstNode_[0-9]+|AutoClump[0-9]+)\0', data[blob:]):
        pos = blob + match.start() - 4
        if pos >= blob:
            kind = struct.unpack_from('<I', data, pos)[0]
            if kind < types_n:
                records.append((pos, kind))
    if len(records) != records_n or (records and records[0][0] != blob):
        return {'status': 'record_walk_unverified', 'records': records_n, 'walked': len(records)}
    value = fnv((types[kind] for _, kind in records), signed=True)
    return {'status': 'base_resource_hash', 'records': records_n, 'hash32': value,
            'short_hash': (value ^ (value >> 16)) & 0xFFFF}


def check_url(url):
    p = urlparse(url)
    host = (p.hostname or '').lower()
    allowed = ('netease.com', '163.com', 'huawei.com', 'dbankcloud.com', 'dbankcdn.com')
    if (p.scheme != 'https' or p.username or p.password or p.port not in (None, 443) or
            not any(host == h or host.endswith('.' + h) for h in allowed)):
        raise ValueError('Package source is outside the configured official HTTPS hosts')
    return url


def http(session, method, url, **kwargs):
    """Validate every redirect rather than forwarding arbitrary requests."""
    for _ in range(8):
        check_url(url)
        response = session.request(method, url, allow_redirects=False, timeout=(15, 90), **kwargs)
        if response.status_code in (301, 302, 303, 307, 308):
            from urllib.parse import urljoin
            target = urljoin(url, response.headers['Location'])
            response.close()
            url = target
            if response.status_code == 303:
                method = 'GET'
                kwargs.pop('json', None)
            continue
        response.raise_for_status()
        return response
    raise ValueError('Too many official-source redirects')


class RemoteAPK(io.RawIOBase):
    """Bounded, cached Range reads; pin ETag/size and check every response."""
    def __init__(self, url):
        self.url = check_url(url)
        self.pos = 0
        self.fetched = 0
        self.block = 1024 * 1024
        self.cache = collections.OrderedDict()
        self.session = requests.Session()
        self.etag = None
        self.size = None
        first = self.fetch(0, 3)
        if first != b'PK\x03\x04':
            raise ValueError('Download endpoint is not an APK ZIP')

    def fetch(self, start, end):
        last_error = None
        for attempt in range(3):
            try:
                headers = {'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity',
                           'User-Agent': 'Sky-Package-Metadata/1.0'}
                if self.etag:
                    headers['If-Range'] = self.etag
                with http(self.session, 'GET', self.url, headers=headers, stream=True) as r:
                    m = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', r.headers.get('Content-Range', ''))
                    if r.status_code != 206 or not m or (int(m[1]), int(m[2])) != (start, end):
                        raise ValueError('Server ignored Range or the source changed')
                    size = int(m[3])
                    if self.size is not None and size != self.size:
                        raise ValueError('APK size changed during inspection')
                    tag = r.headers.get('ETag')
                    if self.etag and tag != self.etag:
                        raise ValueError('APK ETag changed during inspection')
                    data = r.raw.read(end - start + 2, decode_content=False)
                    if len(data) != end - start + 1:
                        raise ValueError('Incomplete or oversized HTTP Range response')
                    self.size, self.etag, self.url = size, tag, check_url(r.url)
                    self.fetched += len(data)
                    return data
            except (requests.RequestException, ValueError) as error:
                last_error = error
                if attempt < 2:
                    time.sleep(attempt + 1)
        raise last_error

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        if self.pos < 0:
            raise ValueError('Negative ZIP offset')
        return self.pos

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else min(n, self.size - self.pos)
        if n > 64 * 1024 * 1024:
            raise ValueError('Unbounded APK read refused')
        out = bytearray()
        while len(out) < n:
            index = self.pos // self.block
            start = index * self.block
            if index not in self.cache:
                self.cache[index] = self.fetch(start, min(start + self.block, self.size) - 1)
                if len(self.cache) > 16:
                    self.cache.popitem(last=False)
            self.cache.move_to_end(index)
            value = self.cache[index]
            offset = self.pos - start
            take = min(n - len(out), len(value) - offset)
            out.extend(value[offset:offset + take])
            self.pos += take
        return bytes(out)

    def close(self):
        self.session.close()
        super().close()


def read_entry(archive, name, maximum=256 * 1024 * 1024):
    info = archive.getinfo(name)
    if info.file_size > maximum:
        raise ValueError('APK entry exceeds inspection limit: ' + name)
    with archive.open(info) as entry:
        data = entry.read(maximum + 1)
    if len(data) != info.file_size:
        raise ValueError('APK entry length mismatch: ' + name)
    return data


def uleb(data, pos):
    value = 0
    for shift in range(0, 35, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('Invalid DEX ULEB128')


def dex_integrity(data):
    if len(data) < 112 or not re.fullmatch(rb'dex\n[0-9]{3}\x00', data[:8]):
        return False
    size, header, endian = struct.unpack_from('<III', data, 32)
    return (size == len(data) and header == 112 and endian == 0x12345678 and
            hashlib.sha1(data[32:]).digest() == data[12:32] and
            zlib.adler32(data[12:]) & 0xFFFFFFFF == struct.unpack_from('<I', data, 8)[0])


def decode_ntcfgss(data):
    """Recover the key from the DEX magic; discover the encoded prefix length.

    The container uses 1 KiB blocks with a +2 key step and leaves 0/key bytes
    unchanged. Accept only the prefix length that restores both original DEX
    SHA1 and Adler32. Neither the XOR key nor the number of blocks is fixed.
    """
    if dex_integrity(data):
        return data, {'decoder': 'plain_dex', 'decoded_sha256': sha256(data)}
    if len(data) < 112:
        raise ValueError('NTCFGSS container is too short')
    keys = {cipher ^ plain for cipher, plain in zip(data[:4], b'dex\n') if cipher != plain}
    if len(keys) != 1:
        raise ValueError('NTCFGSS magic does not yield one consistent encoding key')
    base = keys.pop()
    prefix = bytearray()
    for block in range(min(64, (len(data) + 1023) // 1024)):
        key = (base + 2 * block) & 255
        translation = bytes(byte if byte in (0, key) else byte ^ key for byte in range(256))
        prefix.extend(data[block * 1024:(block + 1) * 1024].translate(translation))
        if block == 0:
            if (not re.fullmatch(rb'dex\n[0-9]{3}\x00', prefix[:8]) or
                    struct.unpack_from('<III', prefix, 32) != (len(data), 112, 0x12345678)):
                raise ValueError('Unsupported NTCFGSS header encoding')
        candidate = bytes(prefix) + data[len(prefix):]
        if dex_integrity(candidate):
            return candidate, {'decoder': 'ntcfgss-xor-prefix-blocks-v1',
                               'xor_base': base, 'encoded_blocks': block + 1,
                               'encoded_prefix_bytes': len(prefix),
                               'sha1_verified': True, 'adler32_verified': True,
                               'decoded_sha256': sha256(candidate)}
    raise ValueError('NTCFGSS original DEX checksums could not be restored')


def ntcfgss_entries(names):
    result = []
    for name in names:
        match = re.search(r'(?:^|/)_ntcfgss([0-9]*)\.dat$', name, re.I)
        if match:
            result.append((int(match[1]) if match[1] else 1, name))
    return sorted(result)


def dex_build_config(data):
    """Read exact BuildConfig static field names and their encoded values."""
    if not data.startswith(b'dex\n') or len(data) < 112:
        return None
    if struct.unpack_from('<I', data, 32)[0] != len(data):
        raise ValueError('DEX size mismatch')
    if struct.unpack_from('<I', data, 40)[0] != 0x12345678:
        raise ValueError('Unsupported DEX byte order')
    def table(at, stride):
        count, start = struct.unpack_from('<II', data, at)
        if count > 10000000 or start + count * stride > len(data):
            raise ValueError('Invalid DEX table')
        return count, start
    ns, strings_at = table(56, 4)
    nt, types_at = table(64, 4)
    nf, fields_at = table(80, 8)
    nc, classes_at = table(96, 32)
    strings = []
    for i in range(ns):
        at = struct.unpack_from('<I', data, strings_at + 4 * i)[0]
        _, at = uleb(data, at)
        end = data.index(b'\0', at)
        strings.append(data[at:end].decode('utf-8', 'replace'))
    def type_name(index):
        if index >= nt:
            raise ValueError('Invalid DEX type index')
        return strings[struct.unpack_from('<I', data, types_at + index * 4)[0]]
    def encoded(pos):
        tag = data[pos]
        pos += 1
        kind, width = tag & 31, (tag >> 5) + 1
        if kind == 0x1E:
            return None, pos
        if kind == 0x1F:
            return bool(tag >> 5), pos
        if kind == 0x1C:
            count, pos = uleb(data, pos)
            result = []
            for _ in range(count):
                val, pos = encoded(pos)
                result.append(val)
            return result, pos
        if kind == 0x1D:
            _, pos = uleb(data, pos)
            count, pos = uleb(data, pos)
            for _ in range(count):
                _, pos = uleb(data, pos)
                _, pos = encoded(pos)
            return None, pos
        if pos + width > len(data):
            raise ValueError('Truncated DEX encoded value')
        raw = data[pos:pos + width]
        value = int.from_bytes(raw, 'little', signed=kind in (0x00, 0x02, 0x04, 0x06))
        if kind == 0x17:
            value = strings[value]
        return value, pos + width
    found = []
    for i in range(nc):
        cls, _, _, _, _, _, class_data, static_values = struct.unpack_from('<8I', data, classes_at + i * 32)
        if type_name(cls) != 'Lcom/tgc/sky/BuildConfig;':
            continue
        if not class_data or not static_values:
            raise ValueError('BuildConfig has no encoded static fields')
        pos = class_data
        static_n, pos = uleb(data, pos)
        for _ in range(3):
            _, pos = uleb(data, pos)
        fields, index = [], 0
        for _ in range(static_n):
            diff, pos = uleb(data, pos)
            _, pos = uleb(data, pos)
            index += diff
            if index >= nf:
                raise ValueError('Invalid DEX field index')
            owner, _, name = struct.unpack_from('<HHI', data, fields_at + index * 8)
            if owner != cls:
                raise ValueError('DEX static field owner mismatch')
            fields.append(strings[name])
        n, pos = uleb(data, static_values)
        if n > len(fields):
            raise ValueError('DEX static field value count mismatch')
        values = {}
        for name in fields[:n]:
            values[name], pos = encoded(pos)
        required = ('APPLICATION_ID', 'SKY_BUILD_ACCESS_KEY', 'SKY_VERSION', 'VERSION_CODE', 'VERSION_NAME')
        if not all(name in values for name in required):
            raise ValueError('Required Sky BuildConfig fields were not resolved')
        allowed = required + ('SKY_BRANCH_NAME', 'SKY_STAGE_NAME', 'SKY_SERVER_HOSTNAME', 'PLATFORM')
        found.append({name: values[name] for name in allowed if name in values})
    if len(found) > 1:
        raise ValueError('Ambiguous BuildConfig definitions')
    return found[0] if found else None


class Elf64:
    def __init__(self, data):
        self.data = data
        if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 183:
            raise ValueError('Native inspection requires little-endian AArch64 ELF64')
        offset = struct.unpack_from('<Q', data, 32)[0]
        stride, count = struct.unpack_from('<HH', data, 54)
        self.segments = [struct.unpack_from('<II6Q', data, offset + i * stride) for i in range(count)]

    def offset(self, address):
        for kind, _, file_at, vma, _, size, _, _ in self.segments:
            if kind == 1 and vma <= address < vma + size:
                return file_at + address - vma
        raise ValueError('ELF address is not file-backed')

    def read(self, address, count):
        at = self.offset(address)
        return self.data[at:at + count]

    def address(self, offset):
        for kind, _, file_at, vma, _, size, _, _ in self.segments:
            if kind == 1 and file_at <= offset < file_at + size:
                return vma + offset - file_at
        raise ValueError('ELF offset is not loadable')


def native_netversion(data):
    """Recover the constructor constant/zero fields from string xrefs, not build offsets.

    Tail[0] folds a runtime manager hash and tail[4] reads a runtime u16.
    They intentionally remain null; this tool does not guess runtime values.
    """
    import capstone
    elf = Elf64(data)
    target_offsets = [m.start() for m in re.finditer(rb'NetVersion: \x00', data)]
    if not target_offsets:
        return {'status': 'native_pattern_unresolved', 'package_tail5': [None] * 5}
    targets = {elf.address(at) for at in target_offsets}
    pages = {a & ~4095 for a in targets}
    candidates = []
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for kind, flags, at, vma, _, size, _, _ in elf.segments:
        if kind != 1 or not flags & 1:
            continue
        view = memoryview(data)[at:at + size]
        for delta in range(0, len(view) - 8, 4):
            word = struct.unpack_from('<I', view, delta)[0]
            if word & 0x9F000000 != 0x90000000:
                continue
            imm = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            address = vma + delta
            page = (address & ~4095) + (imm << 12)
            if page not in pages:
                continue
            reg = word & 31
            next_word = struct.unpack_from('<I', view, delta + 4)[0]
            if (next_word & 0xFF000000 != 0x91000000 or (next_word >> 5) & 31 != reg):
                continue
            imm12 = (next_word >> 10) & 4095
            resolved = page + (imm12 << (12 if next_word & (1 << 22) else 0))
            if resolved not in targets:
                continue
            # The constructor call appears before the diagnostic string reference.
            instructions = list(md.disasm(elf.read(address - 512, 512), address - 512))
            for j, ins in enumerate(instructions):
                if ins.mnemonic != 'mov' or not ins.op_str.startswith('w4, #'):
                    continue
                constant = int(ins.op_str.split('#')[1], 0)
                nearby = instructions[j + 1:j + 5]
                if not nearby or not any(x.mnemonic == 'ldrh' and x.op_str.startswith('w5,') for x in nearby):
                    continue
                calls = [x for x in nearby if x.mnemonic == 'bl']
                if not calls:
                    continue
                constructor = int(calls[0].op_str.lstrip('#'), 0)
                body = list(md.disasm(elf.read(constructor, 160), constructor))
                body = body[:next((k + 1 for k, x in enumerate(body) if x.mnemonic == 'ret'), len(body))]
                has_constant = any(x.mnemonic == 'strh' and x.op_str == 'w4, [x0, #4]' for x in body)
                has_zeros = any(x.mnemonic in ('stur', 'str') and x.op_str == 'wzr, [x0, #6]' for x in body)
                has_last = any(x.mnemonic == 'strh' and x.op_str == 'w5, [x0, #0xa]' for x in body)
                if has_constant and has_zeros and has_last and 0 <= constant <= 65535:
                    candidates.append({'package_tail5': [None, constant, 0, 0, None],
                                       'xref_vma': hex(address), 'constant_vma': hex(ins.address),
                                       'constructor_vma': hex(constructor)})
    unique = {tuple(c['package_tail5']) for c in candidates}
    if len(unique) != 1:
        return {'status': 'native_pattern_ambiguous' if candidates else 'native_pattern_unresolved',
                'package_tail5': [None] * 5}
    return dict(candidates[0], status='partial_package_extraction',
                runtime_fields=[0, 4], sha256=sha256(data),
                first_field_formula='fold16(runtime_manager_hash)',
                last_field_formula='runtime_protocol_u16')


def inspect_archive(archive, require_build=True):
    names = archive.namelist()
    builds = []
    for name in sorted(n for n in names if re.fullmatch(r'classes(?:[0-9]+)?\.dex', n)):
        data = read_entry(archive, name, 64 * 1024 * 1024)
        values = dex_build_config(data)
        if values:
            builds.append(dict(values, dex=name, dex_sha256=sha256(data)))
    scan = []
    for ordinal, name in ntcfgss_entries(names):
        data = read_entry(archive, name, 64 * 1024 * 1024)
        row = {'entry': name, 'ordinal': ordinal, 'bytes': len(data), 'source_sha256': sha256(data)}
        try:
            decoded, details = decode_ntcfgss(data)
            values = dex_build_config(decoded)
            row.update(details, status='decoded', build_config_found=values is not None)
            if values:
                builds.append(dict(values, dex=name, dex_sha256=sha256(decoded),
                                   encoded_source_sha256=sha256(data)))
        except (ValueError, IndexError, struct.error) as error:
            # Inspect all subsequent files even when one numbered container fails.
            row.update(status='decode_failed', error=str(error)[:160])
        scan.append(row)
        print('ntcfgss', ordinal, name, row['status'],
              'build_config=' + str(row.get('build_config_found', False)).lower(), flush=True)
    ntcfgss = {'total': len(scan), 'decoded': sum(r['status'] == 'decoded' for r in scan),
               'files': scan}
    signatures = {tuple((key, b.get(key)) for key in ('APPLICATION_ID', 'SKY_BUILD_ACCESS_KEY',
        'SKY_VERSION', 'VERSION_CODE', 'VERSION_NAME')) for b in builds}
    if len(signatures) > 1:
        raise ValueError('Conflicting BuildConfig values across APK DEX containers')
    build = builds[0] if builds else None
    if build:
        build['source_entries'] = [b['dex'] for b in builds]
    if build is None and require_build:
        raise ValueError('com.tgc.sky.BuildConfig was not found in normal or numbered NTCFGSS DEX files')
    if any(row['status'] != 'decoded' for row in scan):
        raise ValueError('Not all numbered NTCFGSS files passed original DEX integrity checks')
    rows = []
    patches = sorted(n for n in names if re.search(r'patchlevels?', n, re.I))
    for name in sorted(names):
        match = re.fullmatch(r'assets/Data/Levels/([^/]+)/Objects\.level\.bin', name)
        if not match:
            continue
        data = read_entry(archive, name, 64 * 1024 * 1024)
        row = map_hash(data)
        row.update(scene=match[1], level_id=fnv([match[1].encode('utf-8')]),
                   source_sha256=sha256(data), entry=name,
                   live_server_verified=False)
        if patches and row['status'] == 'base_resource_hash':
            row['base_short_hash'] = row.pop('short_hash')
            row['status'] = 'patch_override_unresolved'
        rows.append(row)
    if not rows:
        raise ValueError('APK has no inspectable map entries')
    native_name = 'lib/arm64-v8a/libBootloader.so'
    native = native_netversion(read_entry(archive, native_name)) if native_name in names else {
        'status': 'native_library_missing', 'package_tail5': [None] * 5}
    return build, rows, patches, native, ntcfgss
