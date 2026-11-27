// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package censorlab

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/rahyab/rahyab-core/quicx"
	"github.com/rahyab/rahyab-core/tlsx"
)

// Profile selects the filtering model.
type Profile int

const (
	// Off forwards everything.
	Off Profile = iota
	// Segment matches the TLS ClientHello server name per TCP segment, with
	// no reassembly, and silently drops the flow (both directions).
	Segment
	// SegmentRST is Segment, but resets the connection with forged RSTs.
	SegmentRST
	// Stream reassembles the client's TCP stream in order and matches the
	// server name in the first TLS record once that record is complete.
	Stream
	// UDPFirst classifies a UDP flow by its first client packet: a QUIC v1
	// Initial whose (decrypted) server name matches, or a WireGuard
	// handshake initiation, black-holes the flow; anything else is allowed
	// for the rest of the flow.
	UDPFirst
)

func (p Profile) String() string {
	switch p {
	case Off:
		return "off"
	case Segment:
		return "tcp-segment"
	case SegmentRST:
		return "tcp-segment-rst"
	case Stream:
		return "tcp-stream"
	case UDPFirst:
		return "udp-first-packet"
	}
	return fmt.Sprintf("profile(%d)", int(p))
}

// inspectPackets is how many client data packets of a TCP flow are looked
// at before the flow is let through.
const inspectPackets = 8

type verdict uint8

const (
	pending verdict = iota
	allowed
	blocked
)

type flow struct {
	verdict  verdict
	client   string // "ip:port" of the side that sent the first packet
	inspects int
	next     uint32 // Stream: next expected client sequence number
	haveNext bool
	buf      []byte // Stream: reassembled client bytes
}

// Censor is the middlebox. Configure the exported fields before Run.
type Censor struct {
	Blocked    []string // server-name suffixes to block
	ServerHops int      // client packets with TTL < ServerHops never reach the server
	Logf       func(format string, args ...any)

	profile atomic.Int32
	mu      sync.Mutex
	flows   map[string]*flow
	stats   Stats
}

// Stats counts what the censor did since the last SetProfile.
type Stats struct {
	Forwarded, Blocked, Resets, Expired int
}

// SetProfile switches the model and forgets all flows.
func (c *Censor) SetProfile(p Profile) {
	c.mu.Lock()
	c.flows = map[string]*flow{}
	c.stats = Stats{}
	c.mu.Unlock()
	c.profile.Store(int32(p))
}

// Stats returns the counters.
func (c *Censor) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *Censor) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func (c *Censor) blockedName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, b := range c.Blocked {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

// link is one side of the bridge.
type link struct {
	fd      int
	ifindex int
}

func openLink(name string) (*link, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Do not see our own transmissions.
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	tv := unix.NsecToTimeval(int64(200 * time.Millisecond))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return &link{fd: fd, ifindex: ifi.Index}, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Open creates the bridge sockets on the client-side and server-side links.
// Call it from inside the router's network namespace (see InNetns); the
// sockets keep working from any thread afterwards.
func (c *Censor) Open(clientIf, serverIf string) (*Bridge, error) {
	a, err := openLink(clientIf)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", clientIf, err)
	}
	b, err := openLink(serverIf)
	if err != nil {
		unix.Close(a.fd)
		return nil, fmt.Errorf("%s: %w", serverIf, err)
	}
	if c.flows == nil {
		c.flows = map[string]*flow{}
	}
	return &Bridge{c: c, client: a, server: b}, nil
}

// Bridge forwards frames between the two links through the censor.
type Bridge struct {
	c              *Censor
	client, server *link
	stop           atomic.Bool
	wg             sync.WaitGroup
}

// Start runs the forwarding loops.
func (br *Bridge) Start() {
	br.wg.Add(2)
	go br.loop(br.client, br.server, true)
	go br.loop(br.server, br.client, false)
}

// Close stops forwarding and closes the sockets.
func (br *Bridge) Close() {
	br.stop.Store(true)
	br.wg.Wait()
	unix.Close(br.client.fd)
	unix.Close(br.server.fd)
}

func (br *Bridge) loop(in, out *link, fromClient bool) {
	defer br.wg.Done()
	buf := make([]byte, 65536)
	for !br.stop.Load() {
		n, _, err := unix.Recvfrom(in.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			br.c.logf("recv: %v", err)
			return
		}
		frame := buf[:n]
		fwd, inject := br.c.decide(frame, fromClient)
		for _, j := range inject {
			l := br.client
			if !j.toClient {
				l = br.server
			}
			if _, err := unix.Write(l.fd, j.frame); err != nil {
				br.c.logf("inject: %v", err)
			}
		}
		if fwd {
			if _, err := unix.Write(out.fd, frame); err != nil {
				br.c.logf("forward %d bytes: %v", len(frame), err)
			}
		}
	}
}

type injection struct {
	frame    []byte
	toClient bool
}

// packet is a parsed Ethernet/IPv4 TCP or UDP frame.
type packet struct {
	frame          []byte
	ipOff, l4Off   int
	proto          uint8
	ttl            uint8
	src, dst       net.IP
	sport, dport   uint16
	seq, ack       uint32
	flags          uint8
	payload        []byte
	payloadOff     int
	srcKey, dstKey string
}

func parse(frame []byte) (*packet, bool) {
	if len(frame) < 14+20 || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return nil, false
	}
	ip := frame[14:]
	if ip[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < 20 || total < ihl || len(ip) < total {
		return nil, false
	}
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 { // fragments: not inspected
		return nil, false
	}
	p := &packet{frame: frame, ipOff: 14, l4Off: 14 + ihl, proto: ip[9], ttl: ip[8],
		src: net.IP(ip[12:16]), dst: net.IP(ip[16:20])}
	l4 := ip[ihl:total]
	switch p.proto {
	case unix.IPPROTO_TCP:
		if len(l4) < 20 {
			return nil, false
		}
		doff := int(l4[12]>>4) * 4
		if doff < 20 || doff > len(l4) {
			return nil, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.seq, p.ack = binary.BigEndian.Uint32(l4[4:8]), binary.BigEndian.Uint32(l4[8:12])
		p.flags = l4[13]
		p.payload = l4[doff:]
		p.payloadOff = p.l4Off + doff
	case unix.IPPROTO_UDP:
		if len(l4) < 8 {
			return nil, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.payload = l4[8:]
		p.payloadOff = p.l4Off + 8
	default:
		return nil, false
	}
	p.srcKey = net.JoinHostPort(p.src.String(), fmt.Sprint(p.sport))
	p.dstKey = net.JoinHostPort(p.dst.String(), fmt.Sprint(p.dport))
	return p, true
}

func (p *packet) flowKey() string {
	a, b := p.srcKey, p.dstKey
	if a > b {
		a, b = b, a
	}
	return fmt.Sprintf("%d|%s|%s", p.proto, a, b)
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// decide returns whether to forward frame and what to inject.
func (c *Censor) decide(frame []byte, fromClient bool) (bool, []injection) {
	prof := Profile(c.profile.Load())
	p, ok := parse(frame)
	if !ok || prof == Off {
		if ok && fromClient && int(p.ttl) < c.ServerHops {
			return false, nil
		}
		return true, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	key := p.flowKey()
	f := c.flows[key]
	if f == nil {
		if p.proto == unix.IPPROTO_TCP && p.flags&tcpSYN == 0 {
			// Mid-stream packet of a flow we never saw: let it through.
			f = &flow{verdict: allowed, client: p.srcKey}
		} else {
			f = &flow{client: p.srcKey}
		}
		c.flows[key] = f
	}
	clientSide := p.srcKey == f.client
	var inject []injection

	if f.verdict == pending && clientSide && len(p.payload) > 0 {
		switch {
		case p.proto == unix.IPPROTO_TCP && (prof == Segment || prof == SegmentRST):
			f.inspects++
			if host, ok := helloHost(p.payload); ok && c.blockedName(host) {
				f.verdict = blocked
				c.logf("%s: %s blocked (sni %s in one segment)", prof, key, host)
				if prof == SegmentRST {
					inject = resets(p)
					c.stats.Resets++
				}
			}
		case p.proto == unix.IPPROTO_TCP && prof == Stream:
			f.inspects++
			if !f.haveNext || p.seq == f.next {
				f.buf = append(f.buf, p.payload...)
				f.next = p.seq + uint32(len(p.payload))
				f.haveNext = true
			}
			if host, done := firstRecordHost(f.buf); done {
				if host != "" && c.blockedName(host) {
					f.verdict = blocked
					c.logf("%s: %s blocked (sni %s in first record)", prof, key, host)
				} else {
					f.verdict = allowed
				}
			}
		case p.proto == unix.IPPROTO_UDP && prof == UDPFirst:
			f.inspects++
			f.verdict = allowed
			if host, ok := quicHost(p.payload); ok && c.blockedName(host) {
				f.verdict = blocked
				c.logf("%s: %s blocked (quic sni %s)", prof, key, host)
			} else if isWireGuardInit(p.payload) {
				f.verdict = blocked
				c.logf("%s: %s blocked (wireguard handshake)", prof, key)
			}
		default:
			f.verdict = allowed
		}
		if f.verdict == pending && f.inspects >= inspectPackets {
			f.verdict = allowed
		}
	}
	if p.proto == unix.IPPROTO_TCP && p.flags&(tcpFIN|tcpRST) != 0 && f.verdict != blocked {
		defer delete(c.flows, key)
	}

	if f.verdict == blocked {
		c.stats.Blocked++
		return false, inject
	}
	if fromClient && int(p.ttl) < c.ServerHops {
		c.stats.Expired++
		return false, inject
	}
	c.stats.Forwarded++
	return true, inject
}

// helloHost extracts the server name when b holds a ClientHello record
// whose server_name is complete within b itself.
func helloHost(b []byte) (string, bool) {
	if !tlsx.IsClientHello(b) || b[0] != tlsx.ContentTypeHandshake {
		return "", false
	}
	ch, err := tlsx.ParseClientHello(b)
	if err != nil || ch.HostOff < 0 || ch.HostEnd > len(b) || ch.Host == "" {
		return "", false
	}
	// The name must be complete inside the first record, too.
	recEnd := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if ch.HostEnd > recEnd {
		return "", false
	}
	return ch.Host, true
}

// firstRecordHost reports done=true once the first TLS record of the stream
// is complete (or the stream is not TLS), and the server name if that
// record alone carries all of it.
func firstRecordHost(s []byte) (host string, done bool) {
	if len(s) < 5 {
		return "", false
	}
	if s[0] != tlsx.ContentTypeHandshake {
		return "", true
	}
	end := 5 + int(binary.BigEndian.Uint16(s[3:5]))
	if len(s) < end {
		return "", false
	}
	rec := s[:end]
	ch, err := tlsx.ParseClientHello(rec)
	if err != nil || ch.HostOff < 0 || ch.HostEnd > len(rec) {
		return "", true
	}
	return ch.Host, true
}

func quicHost(b []byte) (string, bool) {
	if !quicx.IsInitial(b) {
		return "", false
	}
	in, err := quicx.ParseInitial(b)
	if err != nil {
		return "", false
	}
	ch, err := tlsx.ParseClientHello(in.Crypto)
	if err != nil || ch.HostOff < 0 || ch.HostEnd > len(in.Crypto) || ch.Host == "" {
		return "", false
	}
	return ch.Host, true
}

// isWireGuardInit matches a WireGuard handshake initiation (type 1, 148 B).
func isWireGuardInit(b []byte) bool {
	return len(b) == 148 && b[0] == 1 && b[1] == 0 && b[2] == 0 && b[3] == 0
}

// resets forges an RST towards each end of p's connection (p was sent by
// the client).
func resets(p *packet) []injection {
	n := uint32(len(p.payload))
	toClient := forgeRST(p, true, p.ack)    // from server: its seq is what the client acked
	toServer := forgeRST(p, false, p.seq+n) // from client: after this segment
	return []injection{{frame: toClient, toClient: true}, {frame: toServer, toClient: false}}
}

func forgeRST(p *packet, toClient bool, seq uint32) []byte {
	f := make([]byte, 14+20+20)
	srcMAC, dstMAC := p.frame[6:12], p.frame[0:6]
	src, dst, sport, dport := p.src.To4(), p.dst.To4(), p.sport, p.dport
	if toClient {
		srcMAC, dstMAC = dstMAC, srcMAC
		src, dst, sport, dport = dst, src, dport, sport
	}
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 64
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))
	tcp := f[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = tcpRST
	var pseudo uint32
	pseudo += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	pseudo += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	pseudo += unix.IPPROTO_TCP + 20
	binary.BigEndian.PutUint16(tcp[16:18], checksum(tcp, pseudo))
	return f
}

func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
