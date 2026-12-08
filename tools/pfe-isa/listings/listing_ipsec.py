#!/usr/bin/env python3
"""IPsec on the PFE, executed. Part 1 (2026-11-11): the class side of the outbound path - a routed IPv4
flow marked "to be encrypted" gets its tunnel-mode outer header and is handed to the UTIL PE.

Host model on the class PE: an IPv4 connection entry with status bit 0x800 and an SA handle in
hSAEntry[0]; `sa_cache_by_h[handle & 0xf]` (DMEM) pointing at a `_tSAEntry` in DDR (layout from
the DWARF): outer IPv4 header template at +0, handle +96, family +104 = 0, header_len +105 = 20,
mode +106 = 1 (tunnel), flags +107 = 0x10 (usable).

The keys never reach the PEs: the ESP transform is done later by a crypto engine the UTIL PE
drives. What the class PE itself must get right is checked against RFC 4301 section 5.1.2
(tunnel-mode header construction): outer header = the SA's template with the inner TOS copied,
DF copied from the inner header (or cleared when the SA says so), protocol 4 for an IPv4 inner
packet, total length = inner + 20, valid header checksum; the inner packet is the forwarded one
(TTL - 1). The hand-off to the UTIL PE is decoded with `util_rx_hdr_t`.

usage: listing_ipsec.py     (exit status 0 = as expected)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, PARSE_IPV4_HASHED, TABLE, Bench, fold, wsum
from listing_rtp import MAGIC, UtilBench, class_from_util, class_unit_to_ddr, decode_util_hdr

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SA = DDR_BASE + 0xf0000


def add_sa(b, slot, handle, src, dst, clear_df=False, usable=True, tos=0, ttl=64, elp_sa=0, spi=None, tunnel=True):
    m = b.m
    a = SA + 0x80 * slot
    e = bytearray(0x80)
    struct.pack_into('>BBHHHBBHII', e, 0, 0x45, tos, 0, 0, 0, ttl, 50, 0, src, dst)      # outer header template
    struct.pack_into('>III', e, 80, 1, a, 0)                                               # hw_sa_flags, dma_addr, next_h
    struct.pack_into('>HHH', e, 96, handle, 1500, 1500)
    struct.pack_into('>BBBBB', e, 104, 0, 20 if tunnel else 0, 1 if tunnel else 0,
                     (0x10 if usable else 0) | (4 if clear_df else 0), 3)                  # family, header_len, mode, flags, state
    struct.pack_into('>I', e, 120, elp_sa)                                                 # the engine's own SA index (UTIL view +40)
    if spi is not None:                                         # inbound SA: found by (destination, SPI, protocol)
        struct.pack_into('>I', e, 40, dst)
        struct.pack_into('>IB', e, 72, spi, 50)
        h = dst ^ spi
        h = (h + 50 + (h >> 16)) & 0xffff
        m.wr(m.sym['sa_cache_by_spi'] + 4 * ((h ^ (h >> 8)) & 0xf), 4, a)
    b.ddr[a - DDR_BASE:a - DDR_BASE + 0x80] = e
    m.wr(m.sym['sa_cache_by_h'] + 4 * (handle & 0xf), 4, a)
    return a


class Engine:
    """A stand-in for the ESP/AH engine the UTIL PE drives. Registers, as the code uses them (offsets from
    g_ipsec_hw_ctx.base): outbound +32 source list, +36 destination list, +40 control, +48 SA index (the
    write that starts a request), +56 pop, +60 status; a "result waiting" bit per direction in the UTIL
    PE's 0xc1020000 (bit 1 = outbound). Lists are little-endian {address, length} pairs ended by a zero pair.

    What it does with a request is ESP as RFC 4303 describes it for the IPv4 packet it is given, in
    place: the IP header stays in front with protocol 50, the new length and checksum; behind it SPI,
    sequence number, IV, the encrypted payload + padding + pad length + next header (the old protocol),
    and a 96-bit HMAC-SHA1 ICV. AES-128-CBC; keys per SA index, known only to this model."""

    BASE = 0xc2000000

    def __init__(self, u):
        self.u, self.sas, self.results, self.requests = u, {}, [], []
        m = u.m
        m.hw_write[self.BASE + 48] = self.out_request
        m.hw_write[self.BASE + 56] = self.out_pop
        m.hw_read[0xc1020000] = lambda mm: (2 if self.results else 0) | (1 if self.in_results else 0)
        self.in_results, self.in_requests = [], []
        m.hw_write[self.BASE + 80] = self.in_request             # inbound group: +64 source, +68 destination, +72 control, +80 SA index
        m.hw_write[self.BASE + 88] = self.in_pop                 # +88 pop, +92 status
        g = m.sym['g_ipsec_hw_ctx']
        ring = DDR_BASE + 0xf8000                               # request slots: 48 bytes each, in DDR
        m.wr(g, 4, self.BASE)
        for off, base in ((16, ring), (32, ring + 0x400)):      # inbound ring, outbound ring: free, first, last, next
            m.wr(g + off, 4, 8)
            m.wr(g + off + 4, 4, base)
            m.wr(g + off + 8, 4, base + 48 * 7)
            m.wr(g + off + 12, 4, base)

    def lst(self, addr):
        out = []
        while True:
            a, n = struct.unpack('<II', bytes(self.u.ddr[addr - DDR_BASE:addr - DDR_BASE + 8]))
            if not a and not n:
                return out
            out.append((a, n))
            addr += 8

    def out_request(self, m, v):
        idx = int.from_bytes(v.to_bytes(4, 'big'), 'little')
        src = self.lst(int.from_bytes(m.hw[self.BASE + 32].to_bytes(4, 'big'), 'little'))
        dst = self.lst(int.from_bytes(m.hw[self.BASE + 36].to_bytes(4, 'big'), 'little'))
        self.requests.append((idx, src, dst, m.hw.get(self.BASE + 40, 0)))
        if idx not in self.sas:
            self.results.append(1 << 24)                         # error code 1, no output
            return
        sa = self.sas[idx]
        pkt = b''.join(bytes(self.u.ddr[a - DDR_BASE:a - DDR_BASE + n]) for a, n in src)
        sa['seq'] += 1
        iv = bytes((sa['seq'] * 7 + i) & 0xff for i in range(16))
        body = pkt[20:]
        pad = (-(len(body) + 2)) % 16
        plain = body + bytes(range(1, pad + 1)) + bytes([pad, pkt[9]])
        enc = Cipher(algorithms.AES(sa['key']), modes.CBC(iv)).encryptor()
        esp = struct.pack('>II', sa['spi'], sa['seq']) + iv + enc.update(plain) + enc.finalize()
        mac = hmac.HMAC(sa['auth'], hashes.SHA1())
        mac.update(esp)
        esp += mac.finalize()[:12]
        hdr = pkt[:2] + struct.pack('>H', 20 + len(esp)) + pkt[4:9] + bytes([50]) + b'\0\0' + pkt[12:20]
        hdr = hdr[:10] + struct.pack('>H', (~fold(wsum(hdr))) & 0xffff) + hdr[12:]
        res = hdr + esp
        room = sum(n for _, n in dst)
        assert len(res) <= room, 'result %d bytes, destination list %d' % (len(res), room)
        pos = 0
        for a, n in dst:
            k = min(n, len(res) - pos)
            self.u.ddr[a - DDR_BASE:a - DDR_BASE + k] = res[pos:pos + k]
            pos += k
        self.results.append(len(res))                           # status: code 0 in bits 24-27, length in the low half

    def out_pop(self, m, v):
        st = self.results.pop(0)
        m.hw[self.BASE + 60] = int.from_bytes(st.to_bytes(4, 'little'), 'big')

    def seal(self, idx, pkt):
        """what the far end of the tunnel sends: ESP (RFC 4303) around the IPv4 packet `pkt`, whose header is the outer one"""
        sa = self.sas[idx]
        sa['seq'] += 1
        iv = bytes((sa['seq'] * 11 + i) & 0xff for i in range(16))
        body = pkt[20:]
        pad = (-(len(body) + 2)) % 16
        enc = Cipher(algorithms.AES(sa['key']), modes.CBC(iv)).encryptor()
        esp = struct.pack('>II', sa['spi'], sa['seq']) + iv + enc.update(body + bytes(range(1, pad + 1)) + bytes([pad, pkt[9]])) + enc.finalize()
        mac = hmac.HMAC(sa['auth'], hashes.SHA1())
        mac.update(esp)
        esp += mac.finalize()[:12]
        hdr = pkt[:2] + struct.pack('>H', 20 + len(esp)) + pkt[4:9] + bytes([50]) + b'\0\0' + pkt[12:20]
        return hdr[:10] + struct.pack('>H', (~fold(wsum(hdr))) & 0xffff) + hdr[12:] + esp

    def in_request(self, m, v):
        """inbound: authenticate and decrypt in place; the IP header stays in front with the protocol that was
        in the ESP trailer, the new length and checksum. Status: code 0 and the output length, or code 1."""
        idx = int.from_bytes(v.to_bytes(4, 'big'), 'little')
        src = self.lst(int.from_bytes(m.hw[self.BASE + 64].to_bytes(4, 'big'), 'little'))
        dst = self.lst(int.from_bytes(m.hw[self.BASE + 68].to_bytes(4, 'big'), 'little'))
        self.in_requests.append((idx, src, dst, m.hw.get(self.BASE + 72, 0)))
        pkt = b''.join(bytes(self.u.ddr[a - DDR_BASE:a - DDR_BASE + n]) for a, n in src)
        nh, clear = self.open(idx, pkt) if idx in self.sas else (None, None)
        if nh is None:
            self.in_results.append(1 << 24)
            return
        hdr = pkt[:2] + struct.pack('>H', 20 + len(clear)) + pkt[4:9] + bytes([nh]) + b'\0\0' + pkt[12:20]
        res = hdr[:10] + struct.pack('>H', (~fold(wsum(hdr))) & 0xffff) + hdr[12:] + clear
        shift = (m.hw.get(self.BASE + 72, 0) >> 8) & 7            # "espah_in_offset": where in the destination the result starts
        a0, n0 = dst[0]
        assert len(dst) == 1 and shift + len(res) <= n0
        self.u.ddr[a0 + shift - DDR_BASE:a0 + shift - DDR_BASE + len(res)] = res
        self.in_results.append(len(res))

    def in_pop(self, m, v):
        st = self.in_results.pop(0)
        m.hw[self.BASE + 92] = int.from_bytes(st.to_bytes(4, 'little'), 'big')

    def open(self, idx, pkt):
        """the receiving end of the tunnel: check the ICV, decrypt, return (next header, clear payload)"""
        sa = self.sas[idx]
        esp, icv = pkt[20:-12], pkt[-12:]
        mac = hmac.HMAC(sa['auth'], hashes.SHA1())
        mac.update(esp)
        if mac.finalize()[:12] != icv:
            return None, None
        dec = Cipher(algorithms.AES(sa['key']), modes.CBC(esp[8:24])).decryptor()
        plain = dec.update(esp[24:]) + dec.finalize()
        return plain[-1], plain[:-2 - plain[-2]]


def main():
    rnd = random.Random(2026111119)
    b = Bench()
    m = b.m
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)
    mask = m.rd32(m.sym['class_route_table_hash_mask'])
    pp = m.sym['phy_port']
    macs = [bytes([2, 0, 0, 0, 0, 0x10 + i]) for i in range(3)]
    for i in range(3):
        m.mem[pp + 16 * i + 8:pp + 16 * i + 14] = macs[i]
        m.wr(pp + 16 * i + 14, 1, i)
    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 6:
            bad.append('%s: %s' % (key, what))

    def flow(handle, df=True, proto=17, plen=None, status=0x800, outp=1, queue=0):
        sa, da, sp, dp, hsh = rnd.getrandbits(32), rnd.getrandbits(32), rnd.randrange(1024, 65536), rnd.randrange(1, 65536), rnd.getrandbits(20)
        ttl, tos = rnd.randrange(2, 255), rnd.getrandbits(8)
        payload = bytes(rnd.getrandbits(8) for _ in range(plen if plen is not None else rnd.choice((0, 40, 300, 1000))))
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0)
        ip = struct.pack('>BBHHHBBHII', 0x45, tos, 28 + len(payload), rnd.getrandbits(16), 0x4000 if df else 0, ttl, proto, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        nip = ip[:8] + bytes([ttl - 1]) + ip[9:10] + b'\0\0' + ip[12:]
        nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, proto, 0, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw, 1500)
        struct.pack_into('>HH', e, 64, queue, status)
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        struct.pack_into('>HH', e, 92, handle, 0)                           # hSAEntry[0], [1]
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x08\x00' + ip + l4 + payload
        return frame, nip + l4 + payload, gw, hsh, tos

    words_seen = set()
    for case in range(160):
        handle = rnd.randrange(1, 0xfff)
        clear_df, df = rnd.getrandbits(1), rnd.getrandbits(1)
        tsrc, tdst = rnd.getrandbits(32), rnd.getrandbits(32)
        base = m.sym['sa_cache_by_h']
        m.mem[base:base + 64] = bytes(64)
        add_sa(b, 0, handle, tsrc, tdst, clear_df=bool(clear_df))
        outp, queue = rnd.randrange(3), rnd.randrange(16)
        frame, inner, gw, hsh, tos = flow(handle, df=bool(df), outp=outp, queue=queue)
        inp = (outp + 1) % 3
        out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
        ok = out is not None and 'M_IPS_OUT_process_packet' in seen and 'M_PKT_TX_util_process_packet' in seen
        note('handed to the UTIL PE for encryption', ok, 'out %s; %s' % (out and out[:2], sorted(x for x in seen if x.startswith(('M_', 'out')))))
        if not ok:
            continue
        phy, q, unit = out
        h, fr = decode_util_hdr(unit)
        note('sent on TMU-3 queue 1 with packet_type 1 (IPsec outbound), rcv_phyno = input port, magic number',
             (phy, q, h['packet_type'], h['rcv_phyno'], h['magic']) == (3, 1, 1, inp, MAGIC), 'phy %d q %d %s' % (phy, q, h))
        w = b''.join(struct.pack('>I', x) for x in h['words'])
        words_seen.add((w[0], w[1], w[7]))
        note('hand-off words: clear-text length 14 for the SA, saved output port and queue, SA handle',
             (w[0], w[2], w[3]) == (14, outp, queue) and struct.unpack('>H', w[8:10])[0] == handle,
             'words %s (port %d queue %d handle %#x)' % (w.hex(), outp, queue, handle))
        note('frame: Ethernet header of the route in front (to stay in clear)', fr[:14] == gw + macs[outp] + b'\x08\x00', fr[:14].hex())
        o = fr[14:34]
        vihl, otos, tot, oid, frag, ottl, proto, chk, osrc, odst = struct.unpack('>BBHHHBBHII', o)
        want_df = 0 if clear_df else (0x4000 if df else 0)
        note('outer header (RFC 4301): template addresses, protocol 4, TOS = inner TOS, total length = inner + 20, valid checksum',
             (vihl, otos, tot, proto, osrc, odst) == (0x45, tos, len(inner) + 20, 4, tsrc, tdst) and fold(wsum(o)) == 0xffff, o.hex())
        note('outer DF: copied from the inner header, or cleared when the SA says so', frag == want_df, 'frag %#x want %#x' % (frag, want_df))
        note('inner packet = the forwarded packet (TTL - 1, valid checksum, payload)', fr[34:] == inner, '%d vs %d bytes' % (len(fr) - 34, len(inner)))
    print('(clear-text length, second length, index of the last SA) seen in the hand-off words: %s' % sorted(words_seen))

    # ---- part 2: the UTIL PE queues such a unit to the crypto engine and sends what comes back
    print('part 2: the UTIL PE and the crypto engine')
    u = UtilBench(b.ddr)
    um = u.m
    eng = Engine(u)
    right_port = [0]
    for case in range(80):
        handle, elp = rnd.randrange(1, 0xfff), rnd.randrange(8)
        tsrc, tdst = rnd.getrandbits(32), rnd.getrandbits(32)
        eng.sas = {elp: dict(spi=rnd.getrandbits(32), seq=rnd.getrandbits(16), key=rnd.randbytes(16), auth=rnd.randbytes(20))}
        seq0 = eng.sas[elp]['seq']
        base = m.sym['sa_cache_by_h']
        m.mem[base:base + 64] = bytes(64)
        a = add_sa(b, 0, handle, tsrc, tdst, elp_sa=elp)
        ub = um.sym['sa_cache_by_h']
        um.mem[ub:ub + 64] = bytes(64)
        um.wr(ub + 4 * (handle & 0xf), 4, a)                    # the UTIL PE uses the same record, from offset 80 on
        um.wr(um.sym['g_dmem_out_sa'] + 16, 2, 0)               # forget the SA cached from the previous round
        outp, queue = rnd.randrange(3), rnd.randrange(16)
        frame, inner, gw, hsh, tos = flow(handle, outp=outp, queue=queue)
        slot = m.rd32(m.sym['pbuf_i'])
        out, seen = b.rx(frame, (outp + 1) % 3, PARSE_IPV4_HASHED, hsh)
        h, fr = decode_util_hdr(out[2])
        clear_packet = fr[14:]                                  # outer header + inner packet, as the class PE built them
        da = class_unit_to_ddr(b, slot)
        u.to_tmu, eng.requests = [], []
        drop0 = um.rd32(um.sym['pe_status'] + 16)
        u.rxq.append(da)
        for _ in range(6):
            u.one_pass()
            if u.to_tmu:
                break
        ok = len(eng.requests) == 1 and len(u.to_tmu) == 1 and um.rd32(um.sym['pe_status'] + 16) == drop0
        note('UTIL: one request to the engine, one unit sent, nothing dropped', ok,
             'requests %d, sent %d, drops +%d' % (len(eng.requests), len(u.to_tmu), um.rd32(um.sym['pe_status'] + 16) - drop0))
        if not ok:
            continue
        idx, src, dst, ctl = eng.requests[0]
        pkt_addr = da + 32 + h['data_offset'] + 14
        note('UTIL: request = the engine\'s SA index, source list = the packet behind the 14 clear bytes, destination = same place + 128 bytes of room',
             idx == elp and src == [(pkt_addr, len(clear_packet))] and dst == [(pkt_addr, len(clear_packet) + 128)] and ctl == 0,
             'idx %d src %s dst %s' % (idx, [(hex(x), n) for x, n in src], [(hex(x), n) for x, n in dst]))
        addr, off, ln, port, q = u.to_tmu[0]
        sent = bytes(b.ddr[addr + off - DDR_BASE:addr + off - DDR_BASE + ln])
        # README defect item 2: the two images disagree on the order of the two saved bytes
        note('UTIL, as coded: sent to PHY = the flow\'s QUEUE number and queue = the flow\'s PORT number', (port, q) == (queue, outp),
             'port %d queue %d (flow: port %d queue %d)' % (port, q, outp, queue))
        right_port[0] += (port, q) == (outp, queue)
        note('sent frame: the clear Ethernet header, then exactly the engine\'s output (length from its status word)',
             sent[:14] == gw + macs[outp] + b'\x08\x00' and len(sent) == 14 + struct.unpack('>H', sent[16:18])[0], '%d bytes' % len(sent))
        esp_pkt = sent[14:]
        note('sent packet: IPv4, protocol 50 (ESP), tunnel end points, valid header checksum; SPI of the SA, next sequence number',
             esp_pkt[9] == 50 and esp_pkt[12:20] == struct.pack('>II', tsrc, tdst) and fold(wsum(esp_pkt[:20])) == 0xffff
             and struct.unpack('>II', esp_pkt[20:28]) == (eng.sas[elp]['spi'], seq0 + 1))
        nh, clear = eng.open(elp, esp_pkt)
        note('the tunnel\'s far end authenticates and decrypts it to next header 4 + the forwarded inner packet (RFC 4303 / 4301)',
             nh == 4 and clear == inner, 'next header %s, %s bytes' % (nh, clear and len(clear)))

    print('   encrypted packets that leave on the port and queue of their flow: %d of 80 (only when the two numbers are equal)' % right_port[0])
    # ---- inbound: an ESP packet for a local tunnel end point arrives; the inner packet must come out routed
    print('inbound: class (SA by SPI) -> UTIL -> engine -> UTIL -> class -> fast path')
    stages = {}
    for case in range(80):
        handle, elp = rnd.randrange(1, 0xfff), rnd.randrange(8)
        remote, local = rnd.getrandbits(32), rnd.getrandbits(32)
        spi = rnd.getrandbits(32) | 0x100
        eng.sas = {elp: dict(spi=spi, seq=rnd.getrandbits(16), key=rnd.randbytes(16), auth=rnd.randbytes(20))}
        for name in ('sa_cache_by_h', 'sa_cache_by_spi'):
            base = m.sym[name]
            m.mem[base:base + 64] = bytes(64)
        a = add_sa(b, 0, handle, remote, local, elp_sa=elp, spi=spi)
        ub = um.sym['sa_cache_by_h']
        um.mem[ub:ub + 64] = bytes(64)
        um.wr(ub + 4 * (handle & 0xf), 4, a)
        um.wr(um.sym['g_dmem_in_sa'] + 16, 2, 0)
        outp, queue = rnd.randrange(3), 0
        inp = (outp + 1) % 3
        # the inner flow and its connection entry (marked "comes out of IPsec" with the same SA handle)
        frame, inner_fwd, gw, hsh, tos = flow(handle, outp=outp, queue=queue)
        inner = frame[14:]
        outer = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(inner), rnd.getrandbits(16), 0, 64, 4, 0, remote, local)
        esp_pkt = eng.seal(elp, outer + inner)
        wire = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x08\x00' + esp_pkt
        slot = m.rd32(m.sym['pbuf_i'])
        out, seen = b.rx(wire, inp, PARSE_IPV4_HASHED, hsh)
        ok = out is not None and 'M_IPS_IN_process_packet' in seen and 'M_PKT_TX_util_process_packet' in seen
        note('in 1, class: ESP packet found by SPI and handed to the UTIL PE (TMU 3 queue 0, packet_type 0, SA handle)',
             ok and out[:2] == (3, 0) and decode_util_hdr(out[2])[0]['packet_type'] == 0
             and struct.unpack('>H', struct.pack('>I', decode_util_hdr(out[2])[0]['words'][2])[:2])[0] == handle,
             'out %s; %s' % (out and out[:2], sorted(x for x in seen if x.startswith('M_'))))
        if not ok:
            continue
        da = class_unit_to_ddr(b, slot)
        u.to_class, u.to_tmu, eng.in_requests = [], [], []
        drop0 = um.rd32(um.sym['pe_status'] + 16)
        u.rxq.append(da)
        for _ in range(6):
            u.one_pass()
            if u.to_class or u.to_tmu:
                break
        ok = len(eng.in_requests) == 1 and len(u.to_class) == 1 and um.rd32(um.sym['pe_status'] + 16) == drop0
        note('in 2, UTIL: one request to the engine for the packet behind the 14 clear bytes, one message back to the class PE', ok,
             'requests %d, to class %d, to host %d, drops +%d' % (len(eng.in_requests), len(u.to_class), len(u.to_tmu),
                                                                    um.rd32(um.sym['pe_status'] + 16) - drop0))
        if not ok:
            continue
        idx, src, dst, ctl = eng.in_requests[0]
        note('in 2, UTIL: the request names the engine\'s SA index and the ESP packet in place', idx == elp and src == dst
             and src[0][1] == len(esp_pkt), 'idx %d src %s ctl %#x' % (idx, [(hex(x), n) for x, n in src], ctl))
        lb = u.to_class[0]
        msg = bytes(u.lmem[lb - u.LMEM:lb - u.LMEM + 128])
        out3, seen3 = class_from_util(b, msg, parse=PARSE_IPV4_HASHED, hsh=hsh)   # parser result for the inner packet
        key = 'PHY %s%s' % (out3 and out3[0], '' if out3 is None or out3[0] != 3 else ' queue %d' % out3[1])
        stages[key] = stages.get(key, 0) + 1
        ok = out3 is not None and out3[0] == outp
        note('in 3, class: the decrypted inner packet is routed to its flow\'s port', ok,
             'sent %s; %s' % (key, sorted(x for x in seen3 if x.startswith(('M_', 'CT4')))))
        if ok:
            note('in 3, class: frame = the route\'s Ethernet header + the inner packet with TTL - 1 (RFC 4301 inbound, then forwarding)',
                 out3[2] == gw + macs[outp] + b'\x08\x00' + inner_fwd, '\n      got %s\n      exp %s' % (out3[2][:40].hex(), (gw + macs[outp] + b'\x08\x00' + inner_fwd)[:40].hex()))
    print('   where the class PE sent the decrypted packet: %s' % stages)

    # ---- transport mode, both directions (SA with mode 0 and no tunnel header)
    print('transport mode:')
    for case in range(80):
        outbound = case < 40
        handle, elp = rnd.randrange(1, 0xfff), rnd.randrange(8)
        spi = rnd.getrandbits(32) | 0x100
        eng.sas = {elp: dict(spi=spi, seq=rnd.getrandbits(16), key=rnd.randbytes(16), auth=rnd.randbytes(20))}
        outp, queue = rnd.randrange(3), 5
        frame, inner_fwd, gw, hsh, tos = flow(handle, outp=outp, queue=queue)
        pkt = frame[14:]
        fsrc, fdst = struct.unpack('>II', pkt[12:20])
        for name in ('sa_cache_by_h', 'sa_cache_by_spi'):
            base = m.sym[name]
            m.mem[base:base + 64] = bytes(64)
        a = add_sa(b, 0, handle, fsrc, fdst, elp_sa=elp, spi=None if outbound else spi, tunnel=False)
        ub = um.sym['sa_cache_by_h']
        um.mem[ub:ub + 64] = bytes(64)
        um.wr(ub + 4 * (handle & 0xf), 4, a)
        um.wr(um.sym['g_dmem_out_sa'] + 16, 2, 0)
        um.wr(um.sym['g_dmem_in_sa'] + 16, 2, 0)
        slot = m.rd32(m.sym['pbuf_i'])
        u.to_class, u.to_tmu, eng.requests, eng.in_requests = [], [], [], []
        if outbound:
            seq0 = eng.sas[elp]['seq']
            out, seen = b.rx(frame, (outp + 1) % 3, PARSE_IPV4_HASHED, hsh)
            h, fr = decode_util_hdr(out[2])
            note('transport out, class: the forwarded packet itself (no outer header) is handed to the UTIL PE',
                 h['packet_type'] == 1 and fr == gw + macs[outp] + b'\x08\x00' + inner_fwd, fr[:40].hex())
            u.rxq.append(class_unit_to_ddr(b, slot))
            for _ in range(6):
                u.one_pass()
                if u.to_tmu:
                    break
            if len(u.to_tmu) != 1:
                note('transport out, UTIL: one unit sent', False, 'sent %d' % len(u.to_tmu))
                continue
            addr, off, ln, port, q = u.to_tmu[0]
            esp_pkt = bytes(b.ddr[addr + off - DDR_BASE:addr + off - DDR_BASE + ln])[14:]
            nh, clear = eng.open(elp, esp_pkt)
            note('transport out: ESP packet between the flow\'s own addresses; opens to next header 17 + the UDP datagram (RFC 4303)',
                 esp_pkt[9] == 50 and esp_pkt[12:20] == inner_fwd[12:20] and esp_pkt[8] == inner_fwd[8] and fold(wsum(esp_pkt[:20])) == 0xffff
                 and struct.unpack('>I', esp_pkt[24:28])[0] == seq0 + 1 and nh == 17 and clear == inner_fwd[20:])
        else:
            esp_pkt = eng.seal(elp, pkt)
            wire = frame[:14] + esp_pkt
            out, seen = b.rx(wire, (outp + 1) % 3, PARSE_IPV4_HASHED, hsh)
            ok = out is not None and 'M_IPS_IN_process_packet' in seen and out[:2] == (3, 0)
            note('transport in, class: ESP packet handed to the UTIL PE', ok, 'out %s' % (out and out[:2],))
            if not ok:
                continue
            u.rxq.append(class_unit_to_ddr(b, slot))
            for _ in range(6):
                u.one_pass()
                if u.to_class or u.to_tmu:
                    break
            if len(u.to_class) != 1:
                note('transport in, UTIL: one message back to the class PE', False, 'to class %d, to host %d' % (len(u.to_class), len(u.to_tmu)))
                continue
            lb = u.to_class[0]
            out3, seen3 = class_from_util(b, bytes(u.lmem[lb - u.LMEM:lb - u.LMEM + 128]), parse=PARSE_IPV4_HASHED, hsh=hsh)
            note('transport in: the decrypted packet is routed - route\'s Ethernet header + the original packet with TTL - 1',
                 out3 is not None and out3[0] == outp and out3[2] == gw + macs[outp] + b'\x08\x00' + inner_fwd,
                 'sent %s; %s' % (out3 and out3[:2], sorted(x for x in seen3 if x.startswith(('M_', 'CT4')))))

    # ---- the engine reports an error
    print('engine errors (report):')
    for direction in ('inbound, ICV does not verify', 'outbound, engine has no such SA'):
        handle, elp, spi = 0x155, 3, 0x1000 + len(direction)
        eng.sas = {elp: dict(spi=spi, seq=1, key=bytes(16), auth=bytes(20))}
        frame, inner_fwd, gw, hsh, tos = flow(handle, outp=1, queue=0)
        for name in ('sa_cache_by_h', 'sa_cache_by_spi'):
            base = m.sym[name]
            m.mem[base:base + 64] = bytes(64)
        remote, local = 0x0a0a0a01, 0x0a0a0a02
        a = add_sa(b, 0, handle, remote, local, elp_sa=elp, spi=spi)
        ub = um.sym['sa_cache_by_h']
        um.mem[ub:ub + 64] = bytes(64)
        um.wr(ub + 4 * (handle & 0xf), 4, a)
        um.wr(um.sym['g_dmem_out_sa'] + 16, 2, 0)
        um.wr(um.sym['g_dmem_in_sa'] + 16, 2, 0)
        slot = m.rd32(m.sym['pbuf_i'])
        if direction.startswith('inbound'):
            outer = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(frame) - 14, 1, 0, 64, 4, 0, remote, local)
            esp_pkt = bytearray(eng.seal(elp, outer + frame[14:]))
            esp_pkt[-1] ^= 0x55                                  # damage the ICV
            out, seen = b.rx(frame[:14] + bytes(esp_pkt), 0, PARSE_IPV4_HASHED, hsh)
        else:
            out, seen = b.rx(frame, 0, PARSE_IPV4_HASHED, hsh)
            eng.sas = {}
        u.to_class, u.to_tmu, u.freed = [], [], []
        drop0 = um.rd32(um.sym['pe_status'] + 16)
        da = class_unit_to_ddr(b, slot)
        u.rxq.append(da)
        for _ in range(6):
            u.one_pass()
        dropped = um.rd32(um.sym['pe_status'] + 16) - drop0
        print('   %-34s -> to the class PE %d, to the wire/host %d, UTIL drop counter +%d, buffer returned to BMU2: %s'
              % (direction, len(u.to_class), len(u.to_tmu), dropped, (da & ~0x7ff) in u.freed))
        note('engine error: the packet is dropped and its buffer freed, nothing is sent',
             not u.to_class and not u.to_tmu and dropped == 1 and (da & ~0x7ff) in u.freed, direction)

    print('cases that must not be handed over:')
    base = m.sym['sa_cache_by_h']
    for name, kw in (('SA handle not in the table', dict(present=False)), ('SA present but not usable (flag 0x10 clear)', dict(usable=False)),
                     ('connection marked blocked (status 0x400)', dict(status=0xc00))):
        m.mem[base:base + 64] = bytes(64)
        if kw.get('present', True):
            add_sa(b, 0, 0x123, 1, 2, usable=kw.get('usable', True))
        frame, inner, gw, hsh, tos = flow(0x123, status=kw.get('status', 0x800))
        out, seen = b.rx(frame, 0, PARSE_IPV4_HASHED, hsh)
        host = out is not None and out[0] == 3 and out[1] != 1
        got = out[2][6:6 + len(frame)] if host else b''
        what = 'unchanged' if got == frame else 'with the TTL already decremented (and the checksum fixed)' if got == frame[:14] + inner \
            else 'altered otherwise'
        print('   %-48s -> %s' % (name, 'to the host, %s' % what if host else 'other: %s' % (out and out[:2],)))
        note('not handed over: goes to the host, not to the UTIL PE', host and what != 'altered otherwise', name)

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-112s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
