"""Public NetVersion descriptor-closure and snapshot metadata inspection. Based on the user supplied extract-tail-20261226.py; no external known values accepted."""
import hashlib
import struct
import sys
from array import array
try:
    import numpy as _np
except Exception:
    _np = None

class ELF:

    def __init__(self, data, source=''):
        self.data = data
        self.source = source
        d = data
        if len(d) < 64 or d[:4] != b'\x7fELF' or d[4] != 2 or d[5] != 1:
            raise ValueError('不是 ELF64 小端文件: %s' % source)
        e_machine, = struct.unpack_from('<H', d, 18)
        if e_machine != 183:
            raise ValueError('不是 AArch64 ELF (e_machine=%#x)' % e_machine)
        phoff, = struct.unpack_from('<Q', d, 32)
        phentsize, phnum = struct.unpack_from('<HH', d, 54)
        if phentsize != 56 or not 0 < phnum <= 256 or phoff + phnum * phentsize > len(d):
            raise ValueError('Invalid ELF program header bounds')
        self.segs = []
        for i in range(phnum):
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, _ms, _al = struct.unpack_from('<IIQQQQQQ', d, phoff + i * phentsize)
            if p_type == 1 and p_filesz:
                if p_offset + p_filesz > len(d):
                    raise ValueError('Truncated ELF segment')
                self.segs.append((p_offset, p_vaddr, p_filesz, p_flags))
        if not self.segs:
            raise ValueError('无 PT_LOAD 段')
        cand = [s for s in self.segs if s[3] & 1]
        if not cand:
            raise ValueError('无可执行段')
        self.exec_segments = sorted(cand, key=lambda segment: segment[1])
        for previous, following in zip(self.exec_segments, self.exec_segments[1:]):
            if previous[1] + previous[2] > following[1]:
                raise ValueError('Overlapping executable virtual addresses')
        if any(address % 4 or offset % 4 for offset, address, _, _ in cand):
            raise ValueError('Unaligned AArch64 executable segment')
        self.text_va = min(segment[1] for segment in cand)
        self.text_sz = max(segment[1] + segment[2] for segment in cand) - self.text_va
        if self.text_sz > 512 * 1024 * 1024:
            raise ValueError('Executable virtual span exceeds inspection bound')
        self.text_off = min(cand, key=lambda segment: segment[1])[0]
        self._words = None

    def va2off(self, va):
        for off, vaddr, sz, _fl in self.segs:
            if vaddr <= va < vaddr + sz:
                return va - vaddr + off
        return None

    def readva(self, va, n):
        for offset, vaddr, size, _ in self.segs:
            if n >= 0 and vaddr <= va and va + n <= vaddr + size:
                start = offset + va - vaddr
                return self.data[start:start + n]
        return None

    def u32va(self, va):
        b = self.readva(va, 4)
        return None if b is None or len(b) < 4 else struct.unpack('<I', b)[0]

    def cstr(self, va, maxn=256):
        o = self.va2off(va)
        if o is None:
            return None
        limit = next(offset + size for offset, address, size, _ in self.segs
                     if address <= va < address + size)
        e = self.data.find(b'\x00', o, min(o + maxn, limit))
        if e < 0:
            return None
        try:
            return self.data[o:e].decode('utf-8')
        except UnicodeDecodeError:
            return None

    def words(self):
        """All executable PT_LOAD segments, indexed by virtual address.

        Holes contain invalid zero instructions, not bytes from intervening data
        segments. BL destinations therefore retain their real PC-relative VA.
        """
        if self._words is None:
            raw = bytearray((self.text_sz + 3) // 4 * 4)
            for offset, address, size, _ in self.exec_segments:
                complete = size // 4 * 4
                at = address - self.text_va
                raw[at:at + complete] = self.data[offset:offset + complete]
            if _np is not None:
                self._words = _np.frombuffer(raw, dtype='<u4')
            else:
                a = array('I')
                a.frombytes(raw)
                if sys.byteorder == 'big':
                    a.byteswap()
                self._words = a
        return self._words

    def find_word(self, value):
        """text 段中等于 value 的指令下标列表"""
        w = self.words()
        if _np is not None:
            return [int(i) for i in _np.where(w == value)[0]]
        return [i for i, x in enumerate(w) if x == value]

    def bl_sites(self, target):
        """BL target 的全部调用点 VA"""
        w = self.words()
        va = self.text_va
        if _np is not None:
            if getattr(self, '_bl_cache', None) is None:
                imm = (w & 67108863).astype(_np.int64)
                imm = _np.where(imm & 1 << 25, imm - (1 << 26), imm)
                vas = va + _np.arange(len(w), dtype=_np.int64) * 4
                self._bl_cache = (vas, vas + imm * 4, w >> 26 == 37)
            vas, dests, is_bl = self._bl_cache
            return [int(x) for x in vas[is_bl & (dests == target)]]
        out = []
        for i, word in enumerate(w):
            if word >> 26 == 37:
                imm = word & 67108863
                if imm & 1 << 25:
                    imm -= 1 << 26
                site = va + i * 4
                if site + imm * 4 == target:
                    out.append(site)
        return out

    def word_at(self, va):
        o = self.va2off(va)
        if o is None or o + 4 > len(self.data):
            return None
        return struct.unpack_from('<I', self.data, o)[0]

def adrp_target(word, va):
    if word & 2667577344 != 2415919104:
        return None
    imm = (word >> 5 & 524287) << 2 | word >> 29 & 3
    if imm & 1 << 20:
        imm -= 1 << 21
    return ((va & ~4095) + (imm << 12), word & 31)

def adr_target(word, va):
    if word & 2667577344 != 268435456:
        return None
    imm = (word >> 5 & 524287) << 2 | word >> 29 & 3
    if imm & 1 << 20:
        imm -= 1 << 21
    return (va + imm, word & 31)

def b_target(word, va):
    if word & 4227858432 != 335544320:
        return None
    imm = word & 67108863
    if imm & 1 << 25:
        imm -= 1 << 26
    return va + imm * 4

def extract_tail1(e):
    """定位 NetVersion 构造器与其唯一调用点，读 mov w4,#imm。
    返回 (tail1, 证据dict)。提取不到抛错（fail-closed）。"""
    sites = []
    w = e.words()
    for i in e.find_word(3087032351):
        ctx = [int(x) for x in w[max(0, i - 4):i + 5]]
        if 2030045188 in ctx and 2030048261 in ctx:
            sites.append(e.text_va + i * 4)
    if len(sites) != 1:
        raise SystemExit('NetVersion 构造器签名命中 %d 处（应唯一），fail-closed' % len(sites))
    stur_va = sites[0]
    callers = []
    for back in range(0, 52, 4):
        for site in e.bl_sites(stur_va - back):
            callers.append((site, stur_va - back))
    if len(callers) != 1:
        raise SystemExit('NetVersion 构造器调用点 %d 处（应唯一）: %s，fail-closed' % (len(callers), [hex(c[0]) for c in callers]))
    call_va, ctor_va = callers[0]
    tail1 = None
    ldrh_ok = False
    for va in range(call_va - 32, call_va, 4):
        word = e.word_at(va)
        if word is None:
            continue
        if word & 4286578719 == 1384120320 | 4 and not word & (3 << 21):
            tail1 = word >> 5 & 65535
        if word == 2034243845:
            ldrh_ok = True
    if tail1 is None:
        raise SystemExit('调用点 %#x 前未找到 mov w4,#imm，fail-closed' % call_va)
    if not ldrh_ok:
        raise SystemExit('NetVersion call lacks the snapshot-head u16 load')
    return (tail1, {'ctor_va': hex(ctor_va), 'stur_va': hex(stur_va), 'call_va': hex(call_va), 'ldrh_w5_snapshot_head': ldrh_ok})

def extract_tail4(e):
    """Require one zero-fill call and a unique subsequently stored header u16."""
    from collections import Counter
    words = e.words()
    candidates, evidence = Counter(), {}
    for index in e.find_word(0x52800000 | (0x2010 << 5) | 2):
        if 0x2A1F03E1 not in [int(x) for x in words[max(0, index - 4):index]]:
            continue  # mov w1,wzr is the zero-fill byte argument.
        for immediate_index in range(index + 1, min(index + 30, len(words))):
            word = int(words[immediate_index])
            if word & 0xFFE00000 != 0x52800000:
                continue
            immediate, register = (word >> 5) & 0xFFFF, word & 31
            calls = [(j, int(words[j])) for j in range(index + 1, immediate_index)
                     if int(words[j]) >> 26 == 0b100101]
            if immediate <= 0x4000 or len(calls) != 1:
                continue
            call_index, call_word = calls[0]
            branch = call_word & 0x3FFFFFF
            if branch & (1 << 25):
                branch -= 1 << 26
            for store_index in range(immediate_index + 1, min(immediate_index + 8, len(words))):
                instruction = int(words[store_index])
                # Invalidate an overwritten source register before the store.
                if (instruction & 0xFFFFFC1F) == (0x79000000 | register):
                    candidates[immediate] += 1
                    evidence.setdefault(immediate, []).append(dict(
                        zero_fill_size_vma=hex(e.text_va + index * 4),
                        zero_fill_call_vma=hex(e.text_va + call_index * 4),
                        zero_fill_callee_vma=hex(e.text_va + (call_index + branch) * 4),
                        constant_vma=hex(e.text_va + immediate_index * 4),
                        header_store_vma=hex(e.text_va + store_index * 4)))
                    break
                if instruction & 31 == register and instruction & 0xFFC00000 in (
                        0xF9400000, 0xB9400000, 0x79400000, 0x39400000):
                    break
    if len(candidates) != 1:
        raise SystemExit('Snapshot header constants are missing or ambiguous')
    value = next(iter(candidates))
    if len({item['zero_fill_callee_vma'] for item in evidence[value]}) != 1:
        raise ValueError('Snapshot zero-fill call targets disagree')
    return value, dict(snapshot_sites=evidence[value], hits=candidates[value])


def find_desc_ctor(e):
    """描述符构造器签名（函数头固定序列，掩码匹配）：
    +0x08 movi v0.2d,#-1 ; +0x10 stp x0,x2,[x0,#0x28] ;
    +0x24 stp xzr,x9,[x0,#0x10] ; +0x28 str d0,[x0,#0x38] ;
    +0x30 stp x8,x1,[x0] ; +0x34 stp q0,q0,[x0,#0x40]"""
    w = e.words()
    sig = [(2, 1862789088), (4, 2835515392), (9, 2835424287), (10, 4244642816), (12, 2835350536), (13, 2902589440)]
    hits = []
    for i in e.find_word(2835515392):
        base = i - 4
        if base < 0 or base + 14 > len(w):
            continue
        if all((int(w[base + off]) == val for off, val in sig)):
            hits.append(e.text_va + base * 4)
    if len(hits) != 1:
        raise SystemExit('描述符构造器签名命中 %d 处（应唯一），fail-closed' % len(hits))
    return hits[0]

def resolve_call_args(e, call_va, window=1000):
    """调用点前窗口抽象解释：追 adrp/add/adr/mov reg，返回 x0/x1/x2 已知值。
    描述符静态初始化函数很长，参数常在数百条指令前装入 callee-saved 寄存器，
    故窗口取 1000；BL 使 caller-saved (x0-x18) 失效，其余写寄存器指令失效目标。"""
    w = e.words()
    end = (call_va - e.text_va) // 4
    regs = {}
    for i in range(max(0, end - window), end):
        word = int(w[i])
        va = e.text_va + i * 4
        if word == 0xD65F03C0 or word & 0xFC000000 == 0x14000000:
            regs.clear()
            continue
        if word >> 26 == 37:
            regs = {r: v for r, v in regs.items() if 19 <= r <= 28}
            continue
        t = adrp_target(word, va)
        if t:
            regs[t[1]] = t[0]
            continue
        t = adr_target(word, va)
        if t:
            regs[t[1]] = t[0]
            continue
        if word & 4290772992 == 2432696320:
            rd, rn, imm = (word & 31, word >> 5 & 31, word >> 10 & 4095)
            if rn in regs:
                regs[rd] = regs[rn] + imm
            else:
                regs.pop(rd, None)
            continue
        if word & 4292935648 == 2852127712:
            rd, rn = (word & 31, word >> 16 & 31)
            if rn == 31:
                regs[rd] = 0
            elif rn in regs:
                regs[rd] = regs[rn]
            else:
                regs.pop(rd, None)
            continue
        if word & 4290772992 in (4181721088, 3107979264, 2034237440, 960495616):
            regs.pop(word & 31, None)
        elif word & 4290772992 == 2839543808:
            regs.pop(word & 31, None)
            regs.pop(word >> 10 & 31, None)
        elif word & 4286578688 in (3531603968, 1384120320, 4068474880, 1920991232):
            regs.pop(word & 31, None)
        elif word & 4280287232 in (2332033024, 3405774848, 2852126720, 3925868544, 3388997632, 2315255808):
            regs.pop(word & 31, None)
    return (regs.get(0), regs.get(1), regs.get(2))

def resolve_parent_getter(e, getter_va, depth=0):
    """parentGetter：可能先 b 跳板，实体 adrp x8,page; ldr x0,[x8,#off]，
    off 处存描述符自指针（desc+0x28），父描述符 = 该地址-0x28。"""
    if getter_va is None or getter_va == 0 or depth > 4:
        return None
    regs = {}
    for va in range(getter_va, getter_va + 32, 4):
        word = e.word_at(va)
        if word is None:
            return None
        bt = b_target(word, va)
        if bt is not None:
            return resolve_parent_getter(e, bt, depth + 1)
        t = adrp_target(word, va)
        if t:
            regs[t[1]] = t[0]
            continue
        if word & 4290772992 == 4181721088:
            rt, rn, off = (word & 31, word >> 5 & 31, (word >> 10 & 4095) * 8)
            if rt == 0 and rn in regs:
                return regs[rn] + off - 40
    return None

def extract_descriptors(e):
    ctor = find_desc_ctor(e)
    descs = {}
    unresolved = 0
    for site in e.bl_sites(ctor):
        x0, x1, x2 = resolve_call_args(e, site)
        if x0 is None or x1 is None or x2 is None:
            x0, x1, x2 = resolve_call_args(e, site, window=4000)
        if x0 is None or x1 is None or x2 is None:
            x0, x1, x2 = resolve_call_args(e, site, window=16000)
        if x0 is None or x1 is None or x2 is None:
            unresolved += 1
            continue
        name = e.cstr(x1)
        if not name:
            unresolved += 1
            continue
        item = {'name': name, 'parentGetter': x2, 'parentAddr': resolve_parent_getter(e, x2)}
        if x0 in descs and descs[x0] != item:
            raise ValueError('Conflicting descriptor initialization')
        if x2 and item['parentAddr'] is None:
            unresolved += 1
            continue
        descs[x0] = item
    return (ctor, descs, unresolved)

def rpc_hash(names):
    h = 2166136261
    for name in sorted(set(names)):
        for b in name.encode():
            h = (h ^ b) * 16777619 & 4294967295
    return (h >> 16 ^ h & 65535) & 65535

def extract_tail0(e):
    ctor, descs, unresolved = extract_descriptors(e)
    if unresolved:
        raise ValueError('Unresolved descriptor initialization or parent getter: %d site(s)' % unresolved)
    by_addr = {addr: d['name'] for addr, d in descs.items()}
    if len(set(by_addr.values())) != len(by_addr):
        raise ValueError('Ambiguous descriptor names')
    roots = {name: address for address, name in by_addr.items()
             if name in ('NetRpcBase', 'NetRpcEventBase')}
    if set(roots) != {'NetRpcBase', 'NetRpcEventBase'}:
        raise ValueError('Required RPC descriptor roots are missing')
    external_root = descs[roots['NetRpcBase']]['parentAddr']
    for descriptor in descs.values():
        parent = descriptor['parentAddr']
        if parent is not None and parent not in descs and parent != external_root:
            raise ValueError('Unknown descriptor ancestry outside the RPC root')
    parent_name = {}
    for addr, d in descs.items():
        parent_name[d['name']] = by_addr.get(d['parentAddr'])

    def ancestors(name):
        seen, cur = ([], parent_name.get(name))
        while cur and cur not in seen:
            seen.append(cur)
            cur = parent_name.get(cur)
        if cur in seen:
            raise ValueError('Cyclic descriptor ancestry')
        return seen
    selected = []
    for name in by_addr.values():
        if name == 'NetRpcBase':
            continue
        anc = ancestors(name)
        if 'NetRpcBase' in anc or 'NetRpcEventBase' in anc or name == 'NetRpcEventBase':
            selected.append(name)
    names = sorted(set(selected))
    if not names or 'NetRpcEventBase' not in names or 'NetRpcBase' in names:
        raise ValueError('Incomplete RPC registration closure')
    return {'candidate': rpc_hash(names), 'selected_count': len(names), 'selected_names': names,
            'selected_names_sha256': hashlib.sha256('\n'.join(names).encode('utf-8')).hexdigest(),
            'desc_ctor_va': hex(ctor), 'descriptors': len(descs), 'unresolved_sites': unresolved,
            'fnv_basis': '0x811c9dc5', 'fnv_prime': '0x01000193',
            'order': 'strcmp-sorted unique names, concatenated without separator',
            'registration_rule': 'exclude NetRpcBase; descendants of NetRpcBase or NetRpcEventBase; include NetRpcEventBase'}


def extract_complete_tail(data):
    """Return only package-derived fields, with no known/live-value override."""
    elf = ELF(data)
    try:
        tail1, constructor = extract_tail1(elf)
        tail4, snapshot = extract_tail4(elf)
        rpc = extract_tail0(elf)
    except SystemExit as error:
        raise ValueError(str(error)) from error
    tail = [rpc['candidate'], tail1, 0, 0, tail4]
    if any(type(value) is not int or not 0 <= value <= 65535 for value in tail):
        raise ValueError('Invalid package tail values')
    return dict(package_tail5=tail, tail5_evidence=dict(constructor=constructor,
        snapshot_header=snapshot, rpc_closure={key: value for key, value in rpc.items()
                                              if key != 'selected_names'},
        executable_segments=[dict(file_offset=hex(offset), virtual_address=hex(address),
                                  bytes=size) for offset, address, size, _ in elf.exec_segments]),
        rpc_type_names=rpc['selected_names'],
        tail_extractor_source='user-extract-tail-20261226',
        tail_extractor_source_sha256='5bac2ef6d9caeb3bc117fe6be7e16d77a7ab47838c796e32b81d9a13f581bd41',
        tail_native_sha256=hashlib.sha256(data).hexdigest(),
        tail_status='complete_package_extraction', runtime_fields=[])
