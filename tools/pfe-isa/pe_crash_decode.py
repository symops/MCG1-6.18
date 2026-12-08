#!/usr/bin/env python3
"""Decode what a PFE PE leaves behind after an exception (see pe_exception_dump.md).

Input: the firmware ELF of that PE, the 32 bytes of pe_status and the 80 bytes of exception_dump,
both as the host reads them from the PE's data memory (big-endian words), given as hex strings or
as files. Output: the PE state, the interrupted function + offset, the caller, and the registers.

usage: pe_crash_decode.py <class|tmu|util>_c2000.elf <pe_status hex|file> <exception_dump hex|file>
       pe_crash_decode.py --where <elf>          print where to read the two areas
       pe_crash_decode.py --selftest <dir with the three ELF files>

Not tried on hardware: no PE of the board has been seen to take an exception.
"""
import os
import struct
import sys

from elftools.elf.elffile import ELFFile

# Exception numbers of the eSi-RISC core as OpenOCD names them (src/target/esirisc.h, esirisc.c; GPL)
EID = {0x00: 'Reset', 0x01: 'HardwareFailure', 0x02: 'NMI', 0x03: 'InstBreakpoint', 0x04: 'DataBreakpoint', 0x05: 'Unsupported',
       0x06: 'PrivilegeViolation', 0x07: 'InstBusError', 0x08: 'DataBusError', 0x09: 'AlignmentError', 0x0a: 'ArithmeticError',
       0x0b: 'SystemCall', 0x0c: 'MemoryManagement', 0x0d: 'Unrecoverable'}


def eid_name(n):
    if 0x20 <= n < 0x40:
        return 'Interrupt%d' % (n - 0x20)
    return EID.get(n, 'not a number OpenOCD knows')


def load(path):
    elf = ELFFile(open(path, 'rb'))
    sym, fns = {}, []
    for s in elf.get_section_by_name('.symtab').iter_symbols():
        if not s.name:
            continue
        sym[s.name] = s['st_value']
        if s['st_info']['type'] == 'STT_FUNC' or s.name in ('__pfe_entry', '__handle_exception'):
            fns.append((s['st_value'], s['st_size'], s.name))
    text = [(s['sh_addr'], s['sh_addr'] + s['sh_size']) for s in elf.iter_sections() if s['sh_flags'] & 4]
    return sym, sorted(fns), text


def where(fns, text, a):
    if not any(lo <= a < hi for lo, hi in text):
        return 'not a code address'
    best = None
    for v, size, name in fns:
        if v <= a:
            best = (v, size, name)
    if not best:
        return 'code, before the first symbol'
    v, size, name = best
    return '%s+%#x%s' % (name, a - v, '' if not size or a - v < size else ' (past its end: unnamed code after it)')


def blob(arg, n):
    b = open(arg, 'rb').read() if os.path.exists(arg) else bytes.fromhex(arg.replace(' ', '').replace(':', ''))
    if len(b) < n:
        raise SystemExit('need %d bytes, got %d' % (n, len(b)))
    return b[:n]


def decode(elf, status, dump, out=print):
    sym, fns, text = load(elf)
    state = status[:4]
    act = struct.unpack('>I', status[4:8])[0]
    w = struct.unpack('>20I', dump)
    epc, ecas, eid, ed = w[:4]
    reg = w[4:]
    out('pe_status: cpu_state %r, activity_counter %#010x' % (state.decode('latin1'), act))
    if state != b'STOP':
        out('  the PE is not stopped (%s); the dump area holds no exception record' %
            ('"RUN " is normal operation' if state == b'RUN ' else 'state as left by the loader or a start-up stage'))
        return 0
    if act >> 16 == 0xdead:
        why = {1: 'tmu:M_QM_process_packet: a queue is ready and has shaper credit, but none of the %d schedulers owns it' % (act & 0xff),
               2: 'tmu:M_QM_process_packet: scheduler %d was chosen but QM_get_packet found no queue in it' % (act & 0xff)}
        out('  stopped by the firmware itself with code %#010x (no exception, the dump is not meaningful)' % act)
        out('  ' + why.get((act >> 8) & 0xff, 'code not known from the decoded images'))
        return 1
    if act != epc or reg[7] != sym.get('exception_dump'):
        out('  "STOP", but the dump does not match what __handle_exception writes '
            '(EPC %#x vs counter %#x, slot r7 %#x vs &exception_dump %#x). The images write "STOP" only there and in the two '
            'TMU self-stops (a stop requested by the host leaves cpu_state alone): suspect the read-out, e.g. wrong PE or address' %
            (epc, act, reg[7], sym.get('exception_dump', 0)))
        return 2
    out('exception: EID %#x (%s), EPC %#010x = %s' % (eid, eid_name(eid), epc, where(fns, text, epc)))
    out('  ECAS %#010x (the status word at the time), ED %#010x (exception data%s)'
        % (ecas, ed, ': for a bus or alignment error presumably the address' if eid in (7, 8, 9) else ''))
    out('  return address r1 %#010x = %s' % (reg[1], where(fns, text, reg[1])))
    out('  stack pointer r0 %#010x' % reg[0])
    for i in range(0, 16, 4):
        out('  ' + '  '.join('r%-2d %08x' % (j, reg[j]) for j in range(i, i + 4)))
    out('  (r7 was overwritten before it was saved: the slot holds &exception_dump)')
    return 3


def selftest(d):
    ok = True
    for fw in ('class', 'tmu', 'util'):
        elf = os.path.join(d, fw + '_c2000.elf')
        sym, fns, text = load(elf)
        f = [x for x in fns if x[1] > 40 and x[2] != 'handle_exception'][len(fns) // 2]
        epc, ra = f[0] + 12, sym['handle_exception'] + 4
        reg = [0x1f00, ra] + [0x11110000 + i for i in range(2, 16)]
        reg[7] = sym['exception_dump']
        dump = struct.pack('>20I', epc, 0x55, 8, 0xc1234567, *reg)
        cases = (('exception', b'STOP' + struct.pack('>I', epc) + bytes(24), dump, 3, 'DataBusError), EPC %#010x = %s+0xc' % (epc, f[2])),
                 ('running', b'RUN ' + struct.pack('>I', 77) + bytes(24), bytes(80), 0, 'not stopped'),
                 ('firmware stop', b'STOP' + struct.pack('>I', 0xdead0103) + bytes(24), bytes(80), 1, 'none of the 3 schedulers'),
                 ('bad read-out', b'STOP' + struct.pack('>I', 5) + bytes(24), bytes(80), 2, 'suspect the read-out'),
                 ('firmware stop 2', b'STOP' + struct.pack('>I', 0xdead0201) + bytes(24), bytes(80), 1, 'scheduler 1 was chosen'))
        for name, st, dm, want, text_want in cases:
            lines = []
            got = decode(elf, st, dm, lines.append)
            good = got == want and text_want in '\n'.join(lines)
            ok &= good
            print('%-5s %-15s %s' % (fw, name, 'ok' if good else 'WRONG: %r' % lines))
        lines = []
        decode(elf, cases[0][1], cases[0][2], lines.append)
        print('\n'.join('      ' + x for x in lines[:4]))
    return ok


def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == '--selftest':
        sys.exit(0 if selftest(a[1]) else 1)
    if len(a) == 2 and a[0] == '--where':
        sym, _, _ = load(a[1])
        print('pe_status: DMEM %#06x, 32 bytes; exception_dump: DMEM %#06x, 80 bytes' % (sym['pe_status'], sym['exception_dump']))
        return
    if len(a) != 3:
        sys.exit(__doc__)
    decode(a[0], blob(a[1], 8) + bytes(24), blob(a[2], 80))


if __name__ == '__main__':
    main()
