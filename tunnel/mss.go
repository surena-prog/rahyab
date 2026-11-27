// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import "encoding/binary"

// DefaultH3MSS keeps TCP segments inside one QUIC DATAGRAM before path MTU
// discovery has raised the packet size: a 1280-byte QUIC packet carries an
// IP packet of about 1230 bytes (short header with 20-byte connection id,
// AEAD tag, frame and context-id overhead). 1160 leaves margin for IPv6
// (40-byte header) and TCP options.
const DefaultH3MSS = 1160

// ClampMSS lowers the MSS option of a TCP SYN / SYN-ACK in an IPv4 or IPv6
// packet to mss and fixes the TCP checksum incrementally (RFC 1624). It
// returns true if the packet was changed. Packets with IPv6 extension
// headers or IPv4 fragments are left alone.
func ClampMSS(pkt []byte, mss uint16) bool {
	if len(pkt) < 20 {
		return false
	}
	var tcp []byte
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 || pkt[9] != 6 {
			return false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 { // MF or fragment offset
			return false
		}
		tcp = pkt[ihl:]
	case 6:
		if len(pkt) < 60 || pkt[6] != 6 {
			return false
		}
		tcp = pkt[40:]
	default:
		return false
	}
	if tcp[13]&0x02 == 0 { // not SYN
		return false
	}
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return false
	}
	opts := tcp[20:off]
	for i := 0; i < len(opts); {
		switch kind := opts[i]; kind {
		case 0:
			return false
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) {
			return false
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			return false
		}
		if opts[i] == 2 && l == 4 {
			old := binary.BigEndian.Uint16(opts[i+2:])
			if old <= mss {
				return false
			}
			binary.BigEndian.PutUint16(opts[i+2:], mss)
			// HC' = ~(~HC + ~m + m')
			sum := uint32(^binary.BigEndian.Uint16(tcp[16:18])) + uint32(^old) + uint32(mss)
			for sum>>16 != 0 {
				sum = sum&0xffff + sum>>16
			}
			binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
			return true
		}
		i += l
	}
	return false
}
