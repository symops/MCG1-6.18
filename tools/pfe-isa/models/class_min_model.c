/*
 * class_min_model.c - the smallest useful class-PE behaviour, re-expressed as portable C.
 *
 * Scope: what the class PE of the WD My Cloud Gen1 does with the 6.18 GPL driver, where nothing
 * is configured by the host - a frame from a GEM port is passed to the host with a struct hif_hdr
 * in front (class_min_rx_gem), and a frame from the host is passed to its GEM port (class_min_rx_host).
 * Written from class_behaviour.md (M_RX_process_packet, __M_RX_process_packet, _M_Rx_put_channel,
 * the miss path of M_BRIDGE_process_packet, the exception exits of M_IPV4_process_packet and
 * M_IPV6_process_packet, M_EXPT_process_packet, M_PKT_TX_process_packet, tx_hdr_add); names are the image's DWARF names.
 *
 * It is a model and a starting point for a replacement, not an image: there is no eSi-RISC tool
 * chain here. It is checked against the decoded firmware by ../listing_class_model.py, which runs
 * the same input through the listing interpreter and compares the PBUF slot, the DDR buffer, the
 * counters and the register writes byte for byte.
 *
 * Not modelled (the test avoids these inputs): congestion control (pfe_icc), statistics, the
 * bridge bit of the parse word, bridging switched on, connection entries, local sockets, LRO,
 * IPsec, IPv6 extension headers, the multicast / PPPoE / VLAN handlers, frames from the UTIL PE,
 * VAP ports 3/4.
 *
 * Build for the differential test:  cc -shared -fPIC -O1 -Wall -Wextra class_min_model.c -o class_min_model.so
 */
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

/* Where things are. For the differential test these are the addresses of the original image. */
struct class_min_layout {
	u32 pe_status;		/* +8 rx, +12 tx (32-bit counters) */
	u32 class_rx_hdr_addr;	/* u32[4]: RX header of each PBUF slot */
	u32 class_tx_desc_addr;	/* u32[4]: TX descriptor of each PBUF slot */
	u32 regMask;		/* u32[4]: status/acknowledge bit of each slot */
	u32 pbuf_i;		/* u32: slot the next frame is expected in */
	u32 DSCP_to_Q;		/* u8[64] */
	u32 CTRL_to_Q;		/* u8 */
	u32 ddr_base;		/* address of ddr[0] */
	u32 g_qos_enable;	/* u8[5]: per output port, written by the host */
	u32 msg_mbox;		/* { u32 dst, src, len, request } */
	u32 sync_mbox;		/* { u32 stop, stopped } */
	u32 ddr_size;		/* bytes behind ddr[0] (the test hands over a window) */
	u32 gFppGlobals;	/* +32: FG_g_mc6_mode (u32) */
	u32 icctab;		/* 696 bytes: +0 bmu1_threshold, +4 bmu2_threshold, +8 + 32 * port: protected IP protocols */
};

struct class_min_io {
	u8 *dmem;		/* PE data memory, big-endian */
	u8 *ddr;
	u32 *wr_addr, *wr_val;	/* log of register writes */
	int wr_n, wr_max;
	u32 icc_bmu1, icc_bmu2;	/* what registers 0xc1020020 / 0xc1020024 read: free buffers of BMU1 / BMU2 */
};

#define CLASS_RX_ACK	0xc1020008u
#define CLASS_TX_KICK	0xc102000cu
#define CLASS_RX_RELEASE	0xc1020010u
#define BMU2_FREE_CTRL	0xc0250034u

static u16 be16(const u8 *p) { return (u16)(p[0] << 8 | p[1]); }
static u32 be32(const u8 *p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static void put16(u8 *p, u16 v) { p[0] = v >> 8; p[1] = (u8)v; }
static void put32(u8 *p, u32 v) { p[0] = v >> 24; p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }

static void reg_write(struct class_min_io *io, u32 addr, u32 val)
{
	if (io->wr_n < io->wr_max) {
		io->wr_addr[io->wr_n] = addr;
		io->wr_val[io->wr_n] = val;
	}
	io->wr_n++;
}

/* EFET block, DMEM -> DDR direction: the original does this in pieces of at most 128 bytes */
static void efet_to_ddr(struct class_min_io *io, const struct class_min_layout *L, u32 ddr, u32 dmem, u32 len)
{
	memcpy(io->ddr + (ddr - L->ddr_base), io->dmem + dmem, len);
}

/* tx_hdr_add (pfe/pe.h): 6 bytes at an 8-aligned address in front of the unit; returns the distance to it */
static u32 tx_hdr_add(u8 *dmem, u32 p, u32 ddr, u32 len, u32 port, u32 queue, u32 flags)
{
	u32 h, off;

	if (port <= 2 && len + 8 <= 0x48)
		h = p + len - 73;		/* short frame to a GEM port: AS CODED */
	else
		h = p - 8;
	h &= ~7u;
	off = p - h;
	dmem[h + 0] = (u8)off;
	dmem[h + 1] = (u8)(ddr - off);
	put16(dmem + h + 2, (u16)len);
	dmem[h + 4] = (u8)((flags & 0xf0) | (port & 0x0f));
	dmem[h + 5] = (u8)queue;
	return off & 0xffff;
}

/*
 * pfe_icc and its helpers, for the tables pfe_icc_init leaves: "may this frame be dropped while
 * buffers are short?" 1 = yes, 0 = protected, -1 = the host has filled in tables this model does
 * not implement (DSCP, address, port, VLAN and ethertype rules: everything from icctab + 104 on),
 * or the walk leaves data memory. Protected by default: ARP, PPPoE discovery, EAPOL, PPPoE
 * sessions that carry neither IPv4 nor IPv6, and IP protocols 1, 2 and 58 (ICMP, IGMP, ICMPv6).
 */
static int icc_proto(const u8 *m, const struct class_min_layout *L, u32 port, u32 proto)
{
	return (m[L->icctab + 8 + 32 * port + (proto >> 3)] >> (proto & 7)) & 1;
}

static int icc_ipv6(const u8 *m, const struct class_min_layout *L, u32 port, u32 ip6)
{
	u32 nh = m[ip6 + 6], n = 40;

	while (nh == 0 || nh == 43 || nh == 60) {		/* hop-by-hop, routing, destination options */
		if (ip6 + n + 1 >= 0x2000)
			return -1;
		nh = m[ip6 + n];
		n += ((u32)m[ip6 + n + 1] + 1) << 3;
	}
	return !icc_proto(m, L, port, nh);
}

static int icc_ipv4(const u8 *m, const struct class_min_layout *L, u32 port, u32 ip)
{
	u32 proto = m[ip + 9];

	if (icc_proto(m, L, port, proto))
		return 0;
	if (proto == 41) {					/* IPv6 in IPv4: the inner answer is inverted. AS CODED */
		int r = icc_ipv6(m, L, port, ip + 20);

		return r < 0 ? r : r == 0;
	}
	return 1;
}

static int class_min_icc(const u8 *m, const struct class_min_layout *L, u32 port, u32 p)
{
	u32 q = p + 12, et, i;

	for (i = 104; i < 696; i++)
		if (m[L->icctab + i])
			return -1;
	et = be16(m + q);
	while (et == 0x8100 || et == 0x88a8) {			/* tags, nested or not */
		q += 4;
		if (q >= 0x2000)
			return -1;
		et = be16(m + q);
	}
	q += 2;
	if (et == 0x0800)
		return icc_ipv4(m, L, port, q);
	if (et == 0x86dd)
		return icc_ipv6(m, L, port, q);
	if (et == 0x8864) {
		u32 ppp = be16(m + q + 6);

		if (ppp == 0x0021)
			return icc_ipv4(m, L, port, q + 8);
		if (ppp == 0x0057)
			return icc_ipv6(m, L, port, q + 8);
		return 0;
	}
	if (et == 0x0806 || et == 0x8863 || et == 0x888e)
		return 0;
	return 1;
}

/* free_packet and the exit of M_RX_process_packet: slot released, DDR buffer back to BMU2, drop counter */
static void drop_frame(struct class_min_io *io, const struct class_min_layout *L, u32 mask, u32 ddr_buf, u32 slot)
{
	u8 *m = io->dmem;

	reg_write(io, CLASS_RX_RELEASE, mask);
	if (ddr_buf)
		reg_write(io, BMU2_FREE_CTRL, ddr_buf);
	put32(m + L->pe_status + 16, be32(m + L->pe_status + 16) + 1);
	reg_write(io, CLASS_RX_ACK, mask);
	put32(m + L->pbuf_i, slot == 3 ? 0 : slot + 1);
}

/*
 * One frame from a GEM port, sitting in PBUF slot pbuf_i. Returns 0, or -1 for an input the
 * model does not cover (nothing is changed then).
 */
int class_min_rx_gem(struct class_min_io *io, const struct class_min_layout *L)
{
	u8 *m = io->dmem;
	u32 slot = be32(m + L->pbuf_i);
	u32 hdr = be32(m + L->class_rx_hdr_addr + 4 * slot);
	u32 mask = be32(m + L->regMask + 4 * slot);
	u32 desc = be32(m + L->class_tx_desc_addr + 4 * slot);
	u32 ddr_buf = be32(m + hdr);
	u32 rxlen = be16(m + hdr + 4);			/* with the 4 FCS bytes */
	u32 port = be16(m + hdr + 6);
	u32 status = be32(m + hdr + 8);
	u32 hw = (hdr & ~0xffu) + 16;			/* hardware parse result of this buffer */
	u32 parse = be32(m + hw + 12);
	u32 p = hdr + 16;				/* frame start in the DMEM window (data + 96) */
	u32 rx_dmem_end = p + (rxlen < 112 ? rxlen : 112);
	u32 len, flags, queue, et, ctrl, unit, ddr, off, h, n, q, l2;
	int is_ip;

	if (port > 2)
		return -1;
	if (status & 0x10010000u) {
		/*
		 * M_RX_process_packet: a frame the receive hardware marked with one of these two status
		 * bits is not processed at all - counted as received, then freed and counted as dropped.
		 */
		put32(m + L->pe_status + 8, be32(m + L->pe_status + 8) + 1);
		drop_frame(io, L, mask, ddr_buf, slot);
		return 0;
	}
	/*
	 * Ingress congestion control: while either buffer pool is below its threshold (64 BMU1 /
	 * 128 BMU2 buffers by default) every frame that is not protected is freed right here.
	 */
	if ((io->icc_bmu1 & 0xffff) < be32(m + L->icctab) || (io->icc_bmu2 & 0xffff) < be32(m + L->icctab + 4)) {
		int r = class_min_icc(m, L, port, p);

		if (r < 0)
			return -1;
		if (r) {
			put32(m + L->pe_status + 8, be32(m + L->pe_status + 8) + 1);
			drop_frame(io, L, mask, ddr_buf, slot);
			return 0;
		}
	}
	/*
	 * _M_Rx_put_channel: the parser says IP for us. __M_RX_process_packet sends a frame with parser
	 * bit 0x40000000 to M_BRIDGE_process_packet whatever else the parser found.
	 */
	is_ip = (parse & 0x01000010u) && (parse & 0x60) && !(parse & 0x40000000u);
	l2 = 0;
	if (is_ip && (parse & 2))
		l2 = 1;					/* M_VLAN_process_packet */
	else if (is_ip && (parse & 0x10))
		l2 = 3;					/* M_MC4_process_packet / M_MC6_process_packet */
	else if (is_ip && (parse & 4))
		l2 = 2;					/* M_PPPOE_process_packet */
	et = (parse & 2) ? be16(m + p + 16) : be16(m + p + 12);

	put32(m + L->pe_status + 8, be32(m + L->pe_status + 8) + 1);
	len = rxlen - 4;						/* M_RX_process_packet: drop the FCS */
	/*
	 * __M_RX_process_packet: "checksum verified" unless the parser's top bit says otherwise - and
	 * never for a frame it sends to the bridge on parser bit 0x40000000 (that branch comes first).
	 */
	flags = (parse & 0xc0000000u) ? 0 : 0x200;

	/*
	 * _M_Rx_put_channel (FG_ff_enable is 1 after class_init): without the parser's IP bits the frame
	 * goes to M_BRIDGE_process_packet; bridging is off for the port (L2bridge_enabled), so it is a
	 * miss, and the miss path picks the host queue class: control protocols get CTRL_to_Q.
	 */
	queue = 0;
	if (l2) {
		/*
		 * The parser saw a VLAN tag, a PPPoE session or a multicast destination in front of the IP
		 * packet. With no VLAN and no PPPoE interface configured both handlers miss and hand the
		 * frame to the exception exit as it is: no cut to the IP length, no DSCP queue class. The
		 * only queue information is what __M_RX_process_packet took from the parser for a tagged
		 * frame: the three priority bits of the tag (parser word +8), so the host queue class is
		 * "priority not 0". AS CODED.
		 */
		if (parse & 2) {
			queue = be16(m + hw + 8) >> 13;
		} else if (l2 == 3 && !(parse & 0x40)) {
			/*
			 * M_MC4_process_packet with an empty group table: every packet is a miss and goes to
			 * the host with the DSCP queue class (IGMP takes the same exit by itself).
			 */
			queue = m[L->DSCP_to_Q + (m[p + 15] >> 2)];
		} else if (l2 == 3) {
			/*
			 * M_MC6_process_packet: a group without the "transient" flag (second address byte,
			 * bit 0x10 - all well-known groups: neighbour discovery, MLD, mDNS) is not looked up
			 * and goes to the host. A transient group is looked up, misses, and is then DROPPED
			 * unless the host has set gFppGlobals.FG_g_mc6_mode. AS CODED.
			 */
			queue = m[L->DSCP_to_Q + ((be16(m + p + 14) >> 6) & 0x3f)];
			if ((m[p + 14 + 25] & 0x10) && !be32(m + L->gFppGlobals + 32)) {
				drop_frame(io, L, mask, ddr_buf, slot);
				return 0;
			}
		}
	} else if (is_ip && !(parse & 0x40)) {
		/*
		 * M_IPV4_process_packet with no connection entry, no local socket and LRO off: every way
		 * out is the exception exit, queue class from the DSCP. Before anything else the length
		 * is cut to the IPv4 total length (link padding dropped) - also for a header that then
		 * fails the checks. AS CODED.
		 */
		u32 tot = be16(m + p + 16);

		if (len - 14 > tot)
			len = tot + 14;
		queue = m[L->DSCP_to_Q + (m[p + 15] >> 2)];
		/*
		 * ESP or AH addressed to this host in a sound, unfragmented header with a TTL above 1 goes
		 * to M_IPS_IN_process_packet before the queue class is set. No SA is configured, so it is
		 * handed to the host too - with queue class 0 whatever the DSCP says. AS CODED. (IPv6
		 * packets with extension headers, ESP or AH take the ordinary IPv6 exit.)
		 */
		if (m[p + 14] == 0x45 && !(be16(m + p + 20) & 0xbfff) && m[p + 22] > 1 && (m[p + 23] == 50 || m[p + 23] == 51))
			queue = 0;
	} else if (is_ip) {
		/* M_IPV6_process_packet, likewise: the exception exit, queue class from the traffic class */
		queue = m[L->DSCP_to_Q + ((be16(m + p + 14) >> 6) & 0x3f)];
	} else if (et == 0x8864) {
		u32 ppp = be16(m + p + ((parse & 2) ? 24 : 20));

		if (ppp == 0xc223 || ppp == 0xc023 || ppp == 0xc021 || ppp == 0x8021)	/* CHAP, PAP, LCP, IPCP */
			queue = m[L->CTRL_to_Q];
	} else if (et == 0x8863 || et == 0x0806 || et == 0x888e) {		/* PPPoE discovery, ARP, EAPOL */
		queue = m[L->CTRL_to_Q];
	}

	/* M_EXPT_process_packet: struct hif_hdr { client_id, qNo, client_ctrl, client_ctrl1 } in front */
	ctrl = (flags & 0x200) ? 0x04000000u : 0;			/* __swab32(HIF_CTRL_RX_CHECKSUMMED) */
	m[p - 6] = (u8)port;
	m[p - 5] = (u8)(queue & 1);
	put16(m + p - 4, (u16)(ctrl >> 16));
	put16(m + p - 2, (u16)ctrl);
	q = (port == 1 ? 8 : port == 2 ? 10 : 6) + (queue != 0);	/* TMU-3 queue towards the host */
	unit = p - 6;
	len += 6;

	/* M_PKT_TX_process_packet */
	ddr = ddr_buf + (unit & 0xff);					/* the same position in the DDR buffer */
	if (len < 60) {							/* host units are padded to 60 bytes */
		u32 pad = 60 - len;

		memset(m + unit + len, 0, pad);
		len = 60;
		rx_dmem_end += pad;
	}
	off = tx_hdr_add(m, unit, ddr, len, 3, q, 0);
	h = unit - off;
	m[desc + 0] = 1;						/* num_cpy */
	put16(m + desc + 2, (u16)h);					/* src_addr */
	put32(m + desc + 4, ddr - off);					/* dst_addr */
	n = (rx_dmem_end - h) & 0xff;					/* bytes the hardware takes from DMEM */
	if (n > 0x80) {
		efet_to_ddr(io, L, ddr - off + 128, h + 128, n - 128);
		n = 0x80;
	}
	m[desc + 1] = (u8)n;						/* dma_len */
	reg_write(io, CLASS_TX_KICK, mask);
	put32(m + L->pe_status + 12, be32(m + L->pe_status + 12) + 1);

	/* M_RX_process_packet, exit */
	reg_write(io, CLASS_RX_ACK, mask);
	put32(m + L->pbuf_i, slot == 3 ? 0 : slot + 1);
	return 0;
}

/*
 * One unit from the host interface (RX status 3) in PBUF slot pbuf_i: struct hif_hdr { client_id, qNo,
 * client_ctrl, client_ctrl1 } and the frame. M_RX_process_packet (host branch) ->
 * M_EXPT_rx_process_packet -> M_PKT_TX_process_packet. Returns 0, or -1 for an input the model does
 * not cover: the IPsec control bit, client ids 3-5.
 */
int class_min_rx_host(struct class_min_io *io, const struct class_min_layout *L)
{
	u8 *m = io->dmem;
	u32 slot = be32(m + L->pbuf_i);
	u32 hdr = be32(m + L->class_rx_hdr_addr + 4 * slot);
	u32 mask = be32(m + L->regMask + 4 * slot);
	u32 desc = be32(m + L->class_tx_desc_addr + 4 * slot);
	u32 ddr_buf = be32(m + hdr);
	u32 rxlen = be16(m + hdr + 4);
	u32 p = hdr + 16;				/* the hif_hdr */
	u32 client = m[p], qno = m[p + 1];
	u32 ctrl = be32(m + p + 2);			/* the host's little-endian control word, read big-endian */
	u32 rx_dmem_end = p + (rxlen < 112 ? rxlen : 112);
	u32 unit, len, ddr, off, h, n, q, f;

	if (be16(m + hdr + 6) != 3)
		return -1;
	if (client <= 5 && (client > 2 || (ctrl & 0x80000000u)))	/* clients 3-5, HIF_CTRL_TX_IPSEC_OUT */
		return -1;

	put32(m + L->pe_status + 8, be32(m + L->pe_status + 8) + 1);
	if (client > 5) {						/* no such port: free_packet */
		reg_write(io, CLASS_RX_RELEASE, mask);
		if (ddr_buf)
			reg_write(io, BMU2_FREE_CTRL, ddr_buf);
		put32(m + L->pe_status + 16, be32(m + L->pe_status + 16) + 1);
	} else {
		unit = p + 6;						/* the frame */
		len = rxlen - 6;
		if (ctrl & 0x18000000u) {				/* HIF_CTRL_TX_TSO (8) / _TSO6 (16) */
			/*
			 * struct hif_tso_hdr behind the hif_hdr, all little-endian: ip_off, ip_id, ip_len,
			 * tcp_off (u16 each), tcp_seq (u32). The host sends finished segments that all carry
			 * the same header copy; this fixes the per-segment fields. The TCP checksum is not
			 * touched (the hardware inserts it when HIF_CTRL_TX_CHECKSUM is set as well).
			 */
			u32 ip, tcp;

			unit += 12;
			len -= 12;
			ip = unit + (m[p + 6] | m[p + 7] << 8);
			if (ctrl & 0x10000000u) {			/* IPv6: payload length only */
				m[ip + 4] = m[p + 11];
				m[ip + 5] = m[p + 10];
			} else {					/* IPv4: id, total length, header checksum */
				u32 i, s = 0, ihl = m[ip] & 0xf;

				m[ip + 4] = m[p + 9];
				m[ip + 5] = m[p + 8];
				m[ip + 2] = m[p + 11];
				m[ip + 3] = m[p + 10];
				put16(m + ip + 10, 0);
				for (i = 0; i < ihl * 2; i++)
					s += be16(m + ip + 2 * i);
				while (s >> 16)
					s = (s & 0xffff) + (s >> 16);
				put16(m + ip + 10, (u16)~s);
			}
			tcp = unit + (m[p + 12] | m[p + 13] << 8);
			m[tcp + 4] = m[p + 17];				/* sequence number */
			m[tcp + 5] = m[p + 16];
			m[tcp + 6] = m[p + 15];
			m[tcp + 7] = m[p + 14];
			if (!(ctrl & 0x20000000u))			/* not HIF_CTRL_TX_TSO_END: clear FIN and PSH */
				put16(m + tcp + 12, be16(m + tcp + 12) & 0xfff6);
		}
		f = (ctrl & 0x04000000u) ? 64 : 0;			/* HIF_CTRL_TX_CHECKSUM -> TCPCHKSUM_REPLACE (action bit 2 = 0x40 of act_phyno) */
		q = m[L->g_qos_enable + client] ? qno : 0;		/* TMU queue: the host's only if QoS is on for the port */
		ddr = ddr_buf + (unit & 0xff);
		off = tx_hdr_add(m, unit, ddr, len, client, q, f);
		h = unit - off;
		m[desc + 0] = 1;
		put16(m + desc + 2, (u16)h);
		put32(m + desc + 4, ddr - off);
		n = (rx_dmem_end - h) & 0xff;
		if (n > 0x80) {
			efet_to_ddr(io, L, ddr - off + 128, h + 128, n - 128);
			n = 0x80;
		}
		m[desc + 1] = (u8)n;
		reg_write(io, CLASS_TX_KICK, mask);
		put32(m + L->pe_status + 12, be32(m + L->pe_status + 12) + 1);
	}
	reg_write(io, CLASS_RX_ACK, mask);
	put32(m + L->pbuf_i, slot == 3 ? 0 : slot + 1);
	return 0;
}

/*
 * Start-up (class_main, hw_timer_init, the visible part of class_init): the timer block gets its
 * period, the EFET block its mode word, pe_status says "INIT" and then "RUN ".
 */
void class_min_init(struct class_min_io *io, const struct class_min_layout *L)
{
	u8 *m = io->dmem;

	put32(m + L->pe_status, 0x494e4954);		/* "INIT" */
	reg_write(io, 0xc1000004u, 0xffffffffu);	/* timer: clear status */
	reg_write(io, 0xc1000008u, 13);			/* timer: config */
	reg_write(io, 0xc1000010u, 2500000000u);	/* timer: period = max_cycle_count (10 s at 250 MHz) */
	reg_write(io, 0xc1000014u, 2500000000u - 1);
	reg_write(io, 0xc1000004u, 0x100);
	reg_write(io, 0xc1040010u, 3);			/* EFET */
	put32(m + L->pe_status, 0x52554e20);		/* "RUN " */
}

/*
 * pe_request_handler: copy len bytes between DMEM and DDR for the host. Result 0 done, 1 the two
 * addresses differ in their low three bits, 2 destination not acceptable, 3 source not acceptable;
 * -1 = a register window or an address outside what the model was given.
 */
static int class_min_request(struct class_min_io *io, const struct class_min_layout *L)
{
	u8 *m = io->dmem;
	u32 dst = be32(m + L->msg_mbox), src = be32(m + L->msg_mbox + 4), len = be32(m + L->msg_mbox + 8);
	uint64_t se = (uint64_t)src + len, de = (uint64_t)dst + len;
	int s_dmem = se <= 0x2000, d_dmem = de <= 0x2000;
	int s_ddr = src > 0x1ffff && se <= 0x86000000ull, d_ddr = dst > 0x1ffff && de <= 0x86000000ull;
	int s_win = (src > 0xc02fffffu && se <= 0xc0310000ull) || (src > 0xc300ffffu && se <= 0xc3018000ull);
	int d_win = (dst > 0xc02fffffu && de <= 0xc0310000ull) || (dst > 0xc300ffffu && de <= 0xc3018000ull);

	if ((src & 7) != (dst & 7))
		return 1;
	if (s_dmem) {
		if (!d_ddr)
			return 2;
		if (dst < L->ddr_base || de > (uint64_t)L->ddr_base + L->ddr_size)
			return -1;
		memcpy(io->ddr + (dst - L->ddr_base), m + src, len);
		return 0;
	}
	if (s_ddr) {
		if (d_win)
			return -1;
		if (!d_dmem)
			return 2;
		if (src < L->ddr_base || se > (uint64_t)L->ddr_base + L->ddr_size)
			return -1;
		memcpy(m + dst, io->ddr + (src - L->ddr_base), len);
		return 0;
	}
	if (s_win)
		return d_ddr ? -1 : 2;
	return 3;
}

/*
 * One pass of class_scheduler. rx_status is the value of the RX status register (0xc1020000): one
 * bit per PBUF slot. Returns 0, or -1 when the pass meets something outside the model.
 */
int class_min_scheduler_pass(struct class_min_io *io, const struct class_min_layout *L, u32 rx_status)
{
	u8 *m = io->dmem;
	u32 slot, hdr;

	put32(m + L->pe_status + 4, be32(m + L->pe_status + 4) + 1);		/* heartbeat */
	if (be32(m + L->msg_mbox + 12) & 1) {					/* a request from the host */
		int r = class_min_request(io, L);

		if (r < 0)
			return -1;
		put32(m + L->msg_mbox + 12, (u32)r << 16);
	}
	if (be32(m + L->sync_mbox)) {						/* stop: answer, take no packet */
		put32(m + L->sync_mbox + 4, 1);
		return 0;
	}
	put32(m + L->sync_mbox + 4, 0);
	slot = be32(m + L->pbuf_i);
	if (!(rx_status & be32(m + L->regMask + 4 * slot)))
		return 0;
	hdr = be32(m + L->class_rx_hdr_addr + 4 * slot);
	switch (be16(m + hdr + 6)) {
	case 0: case 1: case 2:
		return class_min_rx_gem(io, L);
	case 3:
		return class_min_rx_host(io, L);
	case 4:
		return -1;			/* M_MSP_rx_process_packet: not in this model */
	default:
		if (be16(m + hdr + 6) & 0x8000)
			return -1;		/* a packet coming back from the UTIL PE: not in this model */
		/* any other source number: counted as received, freed, counted as dropped */
		put32(m + L->pe_status + 8, be32(m + L->pe_status + 8) + 1);
		drop_frame(io, L, be32(m + L->regMask + 4 * slot), be32(m + hdr), slot);
		return 0;
	}
}
