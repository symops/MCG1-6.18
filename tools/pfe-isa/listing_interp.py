#!/usr/bin/env python3
"""Execute the decoded listing of one firmware image on fake memory and fake hardware registers.

It interprets the compact listing text (what show_fn.py prints) instruction by instruction, so it
tests the *decoded program*, independently of any prose description or of tmu_model.c.

usage as a module:
    m = Machine('tmu', pe_id=6)
    m.call('tmu_init')
    m.rd32(addr), m.hw (dict of hardware registers), m.hw_log (list of (addr, value) writes)

Data memory is big-endian; DMEM is initialised from the ELF's PROGBITS sections. Addresses at or
above 0xc0000000 are hardware registers kept in a dict (reads of unknown registers give 0).
"""
import atexit
import bisect
import json
import os
import re
import subprocess
import sys

from elftools.elf.elffile import ELFFile

ROOT = ''
M32 = 0xffffffff
RET_SENTINEL = 0xfffffff0


def s32(x):
    x &= M32
    return x - (1 << 32) if x & 0x80000000 else x


class Halt(Exception):
    pass


# Execution coverage: with LISTING_COV=<file> in the environment every executed instruction address
# is recorded per image and merged into that JSON file at exit (see listing_coverage.py).
COV = {}


def _save_cov():
    path = os.environ.get('LISTING_COV')
    if not path or not COV:
        return
    old = json.load(open(path)) if os.path.exists(path) else {}
    for fw, s in COV.items():
        old[fw] = sorted(set(old.get(fw, [])) | s)
    json.dump(old, open(path, 'w'))


atexit.register(_save_cov)


class Machine:
    def __init__(self, fw, pe_id=0, listing=None):
        self.fw = fw
        self.pe_id = pe_id
        self.r = [0] * 16
        self.cmp = (0, 0)
        self.mem = bytearray(0x4000)
        self.regions = []            # [(base, bytearray)]: memory reached directly besides DMEM
        self.direct_ext = 0          # number of direct stores into `regions`
        self.hw = {}
        self.hw_log = []
        self.steps = 0
        self.stubs = {}
        # Coverage is coverage of the ORIGINAL image. A listing passed in that does not contain the original (a stand-alone
        # replacement image, loaded at the same addresses) must not be counted: its instructions sit where the
        # original's do.
        original = listing is None or ('==== %s:%s_main @' % (fw, fw)) in listing
        self.cov = COV.setdefault(fw, set()) if os.environ.get('LISTING_COV') and original else set()
        self.hooks = {}
        self.hw_write = {}
        self.hw_read = {}
        self.hw_reads = {} if Machine.LOG_READS else None    # address -> number of hardware reads, when asked for
        elf = ELFFile(open(ROOT + '%s_c2000.elf' % fw, 'rb'))
        top = 0
        for s in elf.iter_sections():
            if s['sh_flags'] & 2 and s['sh_addr'] < 0x4000 and s['sh_size']:
                if s['sh_type'] == 'SHT_PROGBITS':
                    self.mem[s['sh_addr']:s['sh_addr'] + s['sh_size']] = s.data()
                if s.name == '.dmem_stack':
                    top = s['sh_addr'] + s['sh_size']
                if s.name == '.dmem_got':
                    self.r[7] = s['sh_addr']        # global pointer, used by `lea r, [got_base+N]`
        self.stack_top = top
        # allocated sections outside DMEM and below the register space (util: .ddr_text/.ddr_bss/.ddr_sh
        # at 0x03f80000) live in DDR and are reached directly: one region covering them all
        ext = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_size']
               and 0x4000 <= s['sh_addr']]
        for s in ext:                        # one region per section (never one span over all of them)
            buf = bytearray(s['sh_size'])
            if s['sh_type'] == 'SHT_PROGBITS':
                buf[:] = s.data()
            self.regions.append((s['sh_addr'], buf))
        self.sym = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        text = listing or self._listing(elf)
        self._listing_text = text
        self.ins = {}
        self.fn = {}
        for line in text.splitlines():
            m = re.match(r'==== %s:(\S+) @0x([0-9a-f]+)' % fw, line)
            if m:
                self.fn[m.group(1)] = int(m.group(2), 16)
                continue
            m = re.match(r' +([0-9a-f]+): (.*)$', line)
            if m:
                t = re.sub(r'\s+=> .*$', '', m.group(2))
                t = re.sub(r'\s*\((?!literal)[^)]*\)\s*$', '', t).strip()
                self.ins[int(m.group(1), 16)] = t
        self.addrs = sorted(self.ins)

    def _listing(self, elf):
        names = [s.name for s in elf.get_section_by_name('.symtab').iter_symbols()
                 if s['st_info']['type'] == 'STT_FUNC' and s.name]
        out = []
        for n in sorted(set(names)):
            out.append(subprocess.run([sys.executable, ROOT + 'show_fn.py', '%s:%s=' % (self.fw, n)],
                                      stdout=subprocess.PIPE).stdout.decode())
        return '\n'.join(out)

    LOG_READS = False                   # set Machine.LOG_READS = True before creating a machine to count hardware reads

    # ---- memory
    def rd(self, a, n):
        a &= M32
        if a >= 0xc0000000:
            for base, buf in reversed(self.regions):     # PE-local memory (.pe_lmem_sh at 0xc3010000)
                if base <= a and a + n <= base + len(buf):
                    return int.from_bytes(buf[a - base:a - base + n], 'big')
            if self.hw_reads is not None:
                self.hw_reads[a & ~3] = self.hw_reads.get(a & ~3, 0) + 1
            if (a & ~3) in self.hw_read:     # device model: hw_read[addr](machine) -> value
                v = self.hw_read[a & ~3](self) & M32
            else:
                v = self.hw.get(a & ~3, 0)
            return (v >> (8 * (4 - n - (a & 3)))) & ((1 << (8 * n)) - 1)
        for base, buf in reversed(self.regions):     # memory reached directly besides DMEM; newest first
            if base <= a and a + n <= base + len(buf):
                return int.from_bytes(buf[a - base:a - base + n], 'big')
        assert a + n <= len(self.mem), 'load outside DMEM at %#x' % a
        return int.from_bytes(self.mem[a:a + n], 'big')

    def wr(self, a, n, v):
        a &= M32
        v &= (1 << (8 * n)) - 1
        if a >= 0xc0000000:
            for base, buf in reversed(self.regions):
                if base <= a and a + n <= base + len(buf):
                    buf[a - base:a - base + n] = v.to_bytes(n, 'big')
                    return
            assert n == 4 and not a & 3, 'partial hardware write at %#x' % a
            self.hw[a] = v
            self.hw_log.append((a, v))
            if a in self.hw_write:           # device model: hw_write[addr](machine, value)
                self.hw_write[a](self, v)
            return
        for base, buf in reversed(self.regions):
            if base <= a and a + n <= base + len(buf):
                buf[a - base:a - base + n] = v.to_bytes(n, 'big')
                self.direct_ext += 1
                return
        assert a + n <= len(self.mem), 'store outside DMEM at %#x' % a
        self.mem[a:a + n] = v.to_bytes(n, 'big')

    def rd32(self, a):
        return self.rd(a, 4)

    # ---- operands
    def reg(self, t):
        if t == 'sp':
            return 0
        if t == 'got_base':
            return 7
        m = re.fullmatch(r'r(\d+)', t)
        assert m, 'not a register: ' + t
        return int(m.group(1))

    def imm(self, t):
        t = t.lstrip('#').replace('_', '')
        return int(t, 16) if t.lower().startswith(('0x', '-0x')) else int(t)

    def ea(self, t):
        """effective address of a memory operand; applies pre/post increment"""
        m = re.fullmatch(r'\[(\w+)\]\+(\d+)', t)                 # post-increment
        if m:
            b = self.reg(m.group(1))
            a = self.r[b]
            self.r[b] = (a + int(m.group(2))) & M32
            return a
        m = re.fullmatch(r'\[(\w+)\]-(\d+)', t)                 # post-decrement
        if m:
            b = self.reg(m.group(1))
            a = self.r[b]
            self.r[b] = (a - int(m.group(2))) & M32
            return a
        m = re.fullmatch(r'\[(\w+)([+-]\d+)\]!', t)              # pre-increment
        if m:
            b = self.reg(m.group(1))
            self.r[b] = (self.r[b] + int(m.group(2))) & M32
            return self.r[b]
        m = re.fullmatch(r'\[(\w+)\+(r\d+)\*(\d)\]', t)          # indexed, scaled
        if m:
            return (self.r[self.reg(m.group(1))] + self.r[self.reg(m.group(2))] * int(m.group(3))) & M32
        m = re.fullmatch(r'\[(\w+)([+-]\d+)?\]', t)
        assert m, 'memory operand: ' + t
        return (self.r[self.reg(m.group(1))] + int(m.group(2) or 0)) & M32

    def target(self, a):
        """a branch target may be the address of a prefix halfword the compact listing hides"""
        i = bisect.bisect_left(self.addrs, a)
        return self.addrs[i]

    def nxt(self, pc):
        i = bisect.bisect_right(self.addrs, pc)
        return self.addrs[i] if i < len(self.addrs) else pc + 2      # the image's last instruction

    COND = {'eq': lambda x, y: x == y, 'ne': lambda x, y: x != y,
            'hi': lambda x, y: x > y, 'hs': lambda x, y: x >= y,
            'lo': lambda x, y: x < y, 'ls': lambda x, y: x <= y,
            'gt': lambda x, y: s32(x) > s32(y), 'ge': lambda x, y: s32(x) >= s32(y),
            'lt': lambda x, y: s32(x) < s32(y), 'le': lambda x, y: s32(x) <= s32(y)}

    # ---- execution
    def call(self, name, *args, max_steps=2_000_000):
        self.r[0] = self.stack_top
        self.r[1] = RET_SENTINEL
        for i, a in enumerate(args):
            self.r[8 + i] = a & M32
        pc = self.target(self.fn[name])      # the entry may be a prefix halfword the listing hides
        while pc != RET_SENTINEL:
            self.steps += 1
            if self.steps > max_steps:
                raise RuntimeError('step limit at %#x' % pc)
            pc = self.step(pc)
        return self.r[8]

    def start(self, name, *args):
        """prepare a call without running it; returns the entry pc (use with run_to)"""
        self.r[0] = self.stack_top
        self.r[1] = RET_SENTINEL
        for i, a in enumerate(args):
            self.r[8 + i] = a & M32
        return self.target(self.fn[name])

    def run_to(self, pc, stop_pc, max_steps=2_000_000):
        """execute from pc (at least one instruction) until pc == stop_pc; for functions that never return"""
        n = 0
        while True:
            n += 1
            self.steps += 1
            if n > max_steps:
                raise RuntimeError('step limit at %#x' % pc)
            pc = self.step(pc)
            if pc == stop_pc:
                return pc

    def step(self, pc):
        if pc in self.stubs:                 # a function replaced by a Python callable: stub(machine)
            self.stubs[pc](self)
            return self.r[1]
        self.cov.add(pc)
        if pc in self.hooks:                 # observer called before the instruction: hook(machine)
            self.hooks[pc](self)
        t = self.ins[pc]
        nxt = self.nxt(pc)
        op, _, rest = t.partition(' ')
        a = [x.strip() for x in re.split(r',\s*(?![^\[]*\])', rest)] if rest else []
        R = self.r
        if op in ('lw', 'lhu', 'lbu', 'lh', 'lb'):
            d = self.reg(a[0])
            g = re.match(r'GOT\[\d+\] = (0x[0-9a-f]+)', a[1])
            if g:
                R[d] = int(g.group(1), 16)
                return nxt
            n = {'w': 4, 'h': 2, 'b': 1}[op[1]]
            v = self.rd(self.ea(a[1]), n)
            if op in ('lh', 'lb') and v >> (8 * n - 1):
                v -= 1 << (8 * n)
            R[d] = v & M32
        elif op in ('sw', 'sh', 'sb'):
            self.wr(self.ea(a[1]), {'w': 4, 'h': 2, 'b': 1}[op[1]], R[self.reg(a[0])])
        elif op == 'li':
            R[self.reg(a[0])] = self.imm(a[1]) & M32
        elif op in ('movhi', 'addhi', 'orhi', 'andhi') and a[1].startswith('#'):
            # the listing prints the full 32-bit operand (imm16 << 16)
            d, k = self.reg(a[0]), self.imm(a[1]) & M32
            R[d] = {'movhi': k, 'addhi': R[d] + k, 'orhi': R[d] | k, 'andhi': R[d] & k}[op] & M32
        elif op == 'lea':
            R[self.reg(a[0])] = self.ea(a[1])
        elif op in ('not', 'sext8', 'sext16'):
            x = R[self.reg(a[1])]
            if op == 'not':
                x = ~x
            else:
                n = 8 if op == 'sext8' else 16
                x &= (1 << n) - 1
                if x >> (n - 1):
                    x -= 1 << n
            R[self.reg(a[0])] = x & M32
        elif op in ('mins', 'minu'):
            x, y = R[self.reg(a[1])], R[self.reg(a[2])]
            R[self.reg(a[0])] = (x if s32(x) < s32(y) else y) if op == 'mins' else min(x, y)
        elif op == 'asr':
            y = self.imm(a[2]) if a[2].startswith('#') else R[self.reg(a[2])]
            R[self.reg(a[0])] = (s32(R[self.reg(a[1])]) >> (y & 31)) & M32
        elif op == 'call':
            R[1] = nxt
            return self.target(R[self.reg(a[0])])
        elif op == 'mov':
            R[self.reg(a[0])] = R[self.reg(a[1])]
        elif op == 'ADDSP':
            R[0] = (R[0] + self.imm(a[0])) & M32
        elif op in ('add', 'add3', 'sub', 'and', 'or', 'xor', 'bic', 'shl', 'shr'):
            d = self.reg(a[0])
            if len(a) == 2:
                x, y = R[d], a[1]
            else:
                x, y = R[self.reg(a[1])], a[2]
            y = self.imm(y) & M32 if y.startswith('#') else R[self.reg(y)]
            R[d] = {'add': x + y, 'add3': x + y, 'sub': x - y, 'and': x & y, 'or': x | y, 'xor': x ^ y,
                    'bic': x & ~y, 'shl': x << (y & 31), 'shr': x >> (y & 31)}[op] & M32
        elif op == 'neg':
            R[self.reg(a[0])] = (-R[self.reg(a[1])]) & M32
        elif op == 'cmp':
            if a[1].startswith('#'):
                y = self.imm(a[1])
                if re.fullmatch(r'#0x[89a-f][0-9a-f]{3}', a[1]):
                    y -= 0x10000        # the listing prints the 16 bits; the compare sign-extends them
                y &= M32
            else:
                y = R[self.reg(a[1])]
            self.cmp = (R[self.reg(a[0])], y)
        elif op in ('seteq', 'setne', 'setgt', 'sethi', 'seths'):
            x, y = R[self.reg(a[1])], R[self.reg(a[2])]
            R[self.reg(a[0])] = int({'seteq': x == y, 'setne': x != y, 'setgt': s32(x) > s32(y),
                                     'sethi': x > y, 'seths': x >= y}[op])
        elif op[:3] == 'mov' and op[3:] in self.COND:
            if self.COND[op[3:]](*self.cmp):
                R[self.reg(a[0])] = R[self.reg(a[1])]
        elif op in ('beqz', 'bnez'):
            m = re.match(r'(r\d+) -> (0x[0-9a-f]+)', rest)
            if (R[self.reg(m.group(1))] == 0) == (op == 'beqz'):
                return self.target(int(m.group(2), 16))
        elif op in ('beq', 'bne', 'bhi', 'bhs', 'blo', 'bls', 'bgt', 'bge', 'blt', 'ble'):
            if self.COND[op[1:]](*self.cmp):
                return self.target(int(a[0], 16))
        elif op == 'JMP':
            return self.target(int(a[0], 16))
        elif op == 'CALL':
            R[1] = nxt
            return self.target(int(a[0], 16))
        elif op == 'RETURN':
            return R[1]
        elif op == 'rcsr':
            R[self.reg(a[0])] = self.pe_id
        elif op == 'NOP?':
            pass
        elif op == 'wait/stop':
            raise Halt('stop instruction at %#x' % pc)
        else:
            raise NotImplementedError('%#x: %s' % (pc, t))
        return nxt


if __name__ == '__main__':
    fw = sys.argv[1] if len(sys.argv) > 1 else 'tmu'
    m = Machine(fw, pe_id=int(sys.argv[2]) if len(sys.argv) > 2 else 6)
    print('%s: %d functions, %d instructions' % (fw, len(m.fn), len(m.ins)))
    ops = {}
    for t in m.ins.values():
        ops[t.split(' ')[0]] = ops.get(t.split(' ')[0], 0) + 1
    print(' '.join('%s(%d)' % kv for kv in sorted(ops.items(), key=lambda kv: -kv[1])))
