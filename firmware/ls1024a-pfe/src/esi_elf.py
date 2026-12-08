#!/usr/bin/env python3
"""ELF files for the PFE processing engines: a writer, and a model of the 6.18 driver's loader to test it with.

The loader (drivers/net/ethernet/freescale/pfe/pfe_firmware.c, pfe_hw_lib.c: pfe_load_elf, pe_load_elf_section)
asks little of the file, and this is all of it:
  * ELF32, big-endian, ET_EXEC; only SECTION headers are read, program headers are ignored;
  * every section with one of the flags WRITE / ALLOC / EXECINSTR is loaded by address:
      0x00000000-0x00001fff  PE data memory      PROGBITS copied, NOBITS zeroed; address a multiple of 4
      0x00010000-0x00017fff  PE program memory   PROGBITS only; address and size even; not for the UTIL PE
      0xc3010000-0xc3017fff  class local memory  PROGBITS / NOBITS; class PEs only; address a multiple of 4
      DDR (the PFE's reserved memory)            PROGBITS copied (code: UTIL only, even address and size), NOBITS zeroed
    and for all but plain DDR data the data's offset in the file must equal the address modulo 4;
  * a section named `.version` whose string must be the same in the three files;
  * symbols `sync_mbox`, `msg_mbox` (every image) and `phy_port` (class) looked up in `.symtab` by name; the
    address of `.dmem_sh` and `.pe_lmem_sh` by section name.

write(...) produces such a file; load(...) is the loader as a function: file -> what each memory would hold.

Test (run as a program): each original image is taken apart with pyelftools into its loadable sections and
symbols - the code section is not copied but regenerated from text by esi_dis.py + esi_as.py - written out with
write(), and both files are put through load(): the memories, the version string and every symbol must agree.

usage: esi_elf.py [outdir]     (exit status 0 = the rebuilt files load exactly like the originals;
                                with outdir the rebuilt files are kept there as <image>_rebuilt.elf)
"""
import struct
import sys

SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 0, 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
EM_ESIRISC = 111


def write(sections, symbols, entry, e_flags=0x40005):
    """sections: [(name, sh_type, sh_flags, addr, data or size for NOBITS)]; symbols: [(name, value, size, info, section name or None)]"""
    names = [''] + [s[0] for s in sections] + ['.shstrtab', '.symtab', '.strtab']
    shstr = b'\0'
    name_off = {'': 0}
    for n in names[1:]:
        name_off[n] = len(shstr)
        shstr += n.encode() + b'\0'
    strtab = b'\0'
    symtab = bytes(16)
    index = {s[0]: i + 1 for i, s in enumerate(sections)}
    local = [s for s in symbols if s[3] >> 4 == 0]
    for name, value, size, info, sec in local + [s for s in symbols if s[3] >> 4 != 0]:
        symtab += struct.pack('>IIIBBH', len(strtab), value, size, info, 0, index.get(sec, 0xfff1 if sec is None else 0))
        strtab += name.encode() + b'\0'
    body = bytearray(52)
    hdrs = [struct.pack('>10I', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]

    def place(data, addr_mod4):
        while len(body) % 4 != addr_mod4:
            body.append(0)
        off = len(body)
        body.extend(data)
        return off
    for name, typ, flags, addr, data in sections:
        if typ == SHT_NOBITS:
            off, size = place(b'', addr % 4), data
        else:
            off, size = place(data, addr % 4), len(data)
        hdrs.append(struct.pack('>10I', name_off[name], typ, flags, addr, off, size, 0, 0, 4 if addr % 4 == 0 else 2, 0))
    o = place(shstr, 0)
    hdrs.append(struct.pack('>10I', name_off['.shstrtab'], SHT_STRTAB, 0, 0, o, len(shstr), 0, 0, 1, 0))
    o = place(symtab, 0)
    hdrs.append(struct.pack('>10I', name_off['.symtab'], SHT_SYMTAB, 0, 0, o, len(symtab), len(hdrs) + 1, len(local) + 1, 4, 16))
    o = place(strtab, 0)
    hdrs.append(struct.pack('>10I', name_off['.strtab'], SHT_STRTAB, 0, 0, o, len(strtab), 0, 0, 1, 0))
    shoff = place(b''.join(hdrs), 0)
    body[:52] = b'\x7fELF' + bytes((1, 2, 1, 0)) + bytes(8) + struct.pack('>HHIIIIIHHHHHH', 2, EM_ESIRISC, 1, entry, 0, shoff, e_flags,
                                                                           52, 0, 0, 40, len(hdrs), len(hdrs) - 3)
    return bytes(body)


def load(elf, kind):
    """the driver's loader as a function: returns (memories, version string, symbol table, section addresses) or raises"""
    assert elf[:4] == b'\x7fELF' and elf[4] == 1 and elf[5] == 2, 'magic / class / data'
    e_type, = struct.unpack_from('>H', elf, 16)
    assert e_type == 2, 'not ET_EXEC'
    shoff, = struct.unpack_from('>I', elf, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('>HHH', elf, 46)
    sh = [struct.unpack_from('>10I', elf, shoff + i * shentsize) for i in range(shnum)]
    stroff = sh[shstrndx][4]

    def cstr(off):
        return elf[off:elf.index(b'\0', off)].decode()
    mem, by_name = {}, {}
    for name_o, typ, flags, addr, off, size, link, _info, _al, _es in sh:
        name = cstr(stroff + name_o)
        by_name[name] = (typ, flags, addr, off, size, link)
        if not flags & (SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR):
            continue
        data = bytes(size) if typ == SHT_NOBITS else elf[off:off + size]
        aligned = off % 4 == addr % 4
        if addr + size <= 0x2000:
            assert aligned and addr % 4 == 0 and typ in (SHT_PROGBITS, SHT_NOBITS), 'dmem section %s' % name
            region = 'dmem'
        elif 0x10000 <= addr and addr + size <= 0x18000:
            assert kind != 'util' and aligned and addr % 2 == 0 and size % 2 == 0 and typ == SHT_PROGBITS, 'pmem section %s' % name
            region = 'pmem'
        elif 0xc3010000 <= addr and addr + size <= 0xc3018000:
            assert kind == 'class' and aligned and addr % 4 == 0 and typ in (SHT_PROGBITS, SHT_NOBITS), 'pe-lmem section %s' % name
            region = 'pe_lmem'
        elif addr < 0xc0000000:
            if typ == SHT_PROGBITS and flags & SHF_EXECINSTR:
                assert kind == 'util' and aligned and addr % 2 == 0 and size % 2 == 0, 'ddr code section %s' % name
            assert typ in (SHT_PROGBITS, SHT_NOBITS), 'ddr section %s' % name
            region = 'ddr'
        else:
            continue                                    # "unsupported memory range": reported, not loaded
        mem[(region, addr)] = data
    assert '.version' in by_name, 'no .version section'
    version = cstr(by_name['.version'][3])
    syms = {}
    typ, _f, _a, off, size, link = by_name['.symtab']
    soff = sh[link][4]
    for i in range(size // 16):
        n, value, _sz, _info, _other, _shndx = struct.unpack_from('>IIIBBH', elf, off + 16 * i)
        nm = cstr(soff + n)
        if nm and nm not in syms:                       # the driver takes the first symbol of that name
            syms[nm] = value
    return mem, version, syms, {n: v[2] for n, v in by_name.items()}


def main():
    import re
    from elftools.elf.elffile import ELFFile
    import esi_as
    import esi_asm
    import esi_dis
    U = 'vendor-ref/'
    outdir = sys.argv[1] if len(sys.argv) > 1 else None
    ok, versions = True, set()
    for kind, code_name in (('class', '.pmem'), ('tmu', '.pmem'), ('util', '.ddr_text')):
        orig = open(U + kind + '_c2000.elf', 'rb').read()
        ef = ELFFile(open(U + kind + '_c2000.elf', 'rb'))
        sections = []
        for s in ef.iter_sections():
            if not (s['sh_flags'] & 7 or s.name == '.version'):
                continue
            data = s['sh_size'] if s['sh_type'] == 'SHT_NOBITS' else s.data()
            if s.name == code_name:                     # regenerate the code from text instead of copying it
                base = s['sh_addr']
                lst = esi_dis.listing(data, base)
                inside = {a for a, _b, _t in lst}
                wanted, src = set(), []
                for a, b, t in lst:
                    if esi_as.TARGET.match(t):
                        tgt = int(t.replace('->', ' ').split()[-1], 16)
                        if tgt in inside:
                            wanted.add(tgt)
                            t = re.sub(r'0x[0-9a-f]+$', '@L%x' % tgt, t)
                        if len(b) == 4 and (t.startswith('CALL') and tgt <= a and -2048 <= (tgt - a) // 2
                                            or not t.startswith('CALL') and tgt in inside and -64 <= (tgt - a) // 2 <= 63):
                            t = re.sub(r'^(\w+)', r'\1!', t)
                    elif len(b) == 4 and len(esi_asm.encode(t, a) or b'....') == 2:
                        t = re.sub(r'^(\w+)', r'\1!', t)
                    src.append((a, t))
                lines = []
                for a, t in src:
                    if a in wanted:
                        lines.append('L%x:' % a)
                    lines.append(t)
                data, _labels = esi_as.assemble(lines, base)
            typ = {'SHT_NOBITS': SHT_NOBITS, 'SHT_PROGBITS': SHT_PROGBITS}[s['sh_type']]
            sections.append((s.name, typ, s['sh_flags'], s['sh_addr'], data))
        secname = {i: s.name for i, s in enumerate(ef.iter_sections())}
        symbols = []
        for sym in ef.get_section_by_name('.symtab').iter_symbols():
            if not sym.name or sym['st_info']['type'] in ('STT_SECTION', 'STT_FILE'):
                continue
            info = {'STB_LOCAL': 0, 'STB_GLOBAL': 1, 'STB_WEAK': 2}[sym['st_info']['bind']] << 4 | \
                {'STT_NOTYPE': 0, 'STT_OBJECT': 1, 'STT_FUNC': 2}.get(sym['st_info']['type'], 0)
            shndx = sym['st_shndx']
            symbols.append((sym.name, sym['st_value'], sym['st_size'], info, secname.get(shndx) if isinstance(shndx, int) else None))
        new = write(sections, symbols, ef['e_entry'], ef['e_flags'])
        if outdir:
            open('%s/%s_rebuilt.elf' % (outdir, kind), 'wb').write(new)
        a, b = load(orig, kind), load(new, kind)
        same_mem = a[0] == b[0]
        # every symbol of the rebuilt file must resolve as in the original (the original also carries FILE and
        # SECTION entries, which are not symbols anyone looks up and are not carried over)
        same_sym = all(a[2].get(n) == v for n, v in b[2].items()) and \
            all(n in b[2] for n in ('sync_mbox', 'msg_mbox') + (('phy_port',) if kind == 'class' else ()) + (('g_qm_context',) if kind == 'tmu' else ()))
        same_sec = all(a[3].get(n) == b[3].get(n) for n in ('.dmem_sh', '.pe_lmem_sh', '.version') if n in a[3])
        versions.add(b[1])
        good = same_mem and same_sym and same_sec and a[1] == b[1]
        ok &= good
        print('%-5s original %6d bytes, rebuilt %6d bytes: %d loadable sections (%d bytes to load), memories %s, %d symbols %s, '
              'version "%s" %s' % (kind, len(orig), len(new), len(a[0]), sum(len(v) for v in a[0].values()),
                                   'identical' if same_mem else 'DIFFERENT', len(b[2]), 'resolve identically' if same_sym else 'DIFFERENT',
                                   b[1], 'same' if a[1] == b[1] else 'DIFFERENT'))
        # the rebuilt file must also be an ELF other tools read
        chk = ELFFile(__import__('io').BytesIO(new))
        assert chk.num_sections() == len(sections) + 4 and chk['e_machine'] in ('EM_ESIRISC', 111, 'EM_EXCESS'), chk['e_machine']
    print('one version string across the three rebuilt files: %s' % (len(versions) == 1))
    return ok and len(versions) == 1


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
