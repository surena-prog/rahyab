// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/warp"
)

// State of a tunnel.
type State string

const (
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateReconnecting State = "reconnecting"
	StateStopped      State = "stopped"
)

// StateFunc receives state changes. err is set for reconnecting/stopped.
type StateFunc func(s State, detail string, err error)

// MasqueConfig configures a MASQUE tunnel.
type MasqueConfig struct {
	// Dial creates a new session; it is called for the first connection and
	// for every reconnection (so it can rotate endpoints / strategies).
	Dial      func(ctx context.Context) (*warp.MasqueSession, error)
	Device    tun.Device
	Reconnect bool
	// MaxBackoff caps the delay between reconnection attempts (default 30s).
	MaxBackoff time.Duration
	OnState    StateFunc
	// ClampMSS for HTTP/3 sessions: 0 = DefaultH3MSS, -1 = off. Avoids the
	// "packet too big" round trips while QUIC path MTU discovery is still
	// probing (slow first requests).
	ClampMSS int
}

// Masque pumps packets between Device and the current MASQUE session.
type Masque struct {
	cfg      MasqueConfig
	ctx      context.Context
	cancel   context.CancelFunc
	cur      atomic.Pointer[warp.MasqueSession]
	failed   chan *warp.MasqueSession
	done     chan struct{}
	err      error
	stopOnce sync.Once
	wg       sync.WaitGroup
	rx, tx   atomic.Uint64
	icmp     chan []byte
}

// StartMasque performs the first connection synchronously and then keeps the
// tunnel running in the background until Close or (without Reconnect) the
// first failure.
func StartMasque(parent context.Context, cfg MasqueConfig) (*Masque, error) {
	if cfg.Dial == nil || cfg.Device == nil {
		return nil, errors.New("tunnel: Dial and Device are required")
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.OnState == nil {
		cfg.OnState = func(State, string, error) {}
	}
	ctx, cancel := context.WithCancel(parent)
	t := &Masque{cfg: cfg, ctx: ctx, cancel: cancel, failed: make(chan *warp.MasqueSession, 4), done: make(chan struct{}), icmp: make(chan []byte, 64)}
	cfg.OnState(StateConnecting, "", nil)
	s, err := cfg.Dial(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	t.attach(s)
	cfg.OnState(StateConnected, s.Endpoint.String(), nil)
	t.wg.Add(3)
	go t.deviceLoop()
	go t.icmpLoop()
	go t.supervise()
	return t, nil
}

func (t *Masque) attach(s *warp.MasqueSession) {
	t.cur.Store(s)
	t.wg.Add(1)
	go t.sessionLoop(s)
}

func (t *Masque) fail(s *warp.MasqueSession) {
	select {
	case t.failed <- s:
	default:
	}
}

// deviceLoop: device -> tunnel.
func (t *Masque) deviceLoop() {
	defer t.wg.Done()
	batch := t.cfg.Device.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, bufOffset+65535)
	}
	sizes := make([]int, batch)
	for {
		n, err := t.cfg.Device.Read(bufs, sizes, bufOffset)
		if err != nil {
			if t.ctx.Err() == nil {
				t.stop(err)
			}
			return
		}
		s := t.cur.Load()
		for i := 0; i < n; i++ {
			if s == nil || sizes[i] == 0 {
				continue // reconnecting: drop, TCP inside will retransmit
			}
			pkt := bufs[i][bufOffset : bufOffset+sizes[i]]
			if mss := t.mss(s); mss > 0 {
				ClampMSS(pkt, mss)
			}
			icmp, err := s.IP.WritePacket(pkt)
			if err != nil {
				t.fail(s)
				break
			}
			t.tx.Add(uint64(len(pkt)))
			if len(icmp) > 0 {
				// Never write to the device from its reader goroutine: a
				// userspace stack (netstack) may block on its own output
				// queue, which only this goroutine drains.
				select {
				case t.icmp <- append([]byte(nil), icmp...):
				default:
				}
			}
		}
	}
}

// sessionLoop: tunnel -> device, one per session.
func (t *Masque) sessionLoop(s *warp.MasqueSession) {
	defer t.wg.Done()
	buf := make([]byte, bufOffset+65535)
	for {
		n, err := s.IP.ReadPacket(buf[bufOffset:], true)
		if err != nil {
			t.fail(s)
			return
		}
		t.rx.Add(uint64(n))
		if mss := t.mss(s); mss > 0 {
			ClampMSS(buf[bufOffset:bufOffset+n], mss)
		}
		t.writeDevice(buf[bufOffset : bufOffset+n])
	}
}

// mss returns the MSS clamp for a session: HTTP/3 carries packets in QUIC
// datagrams of limited size, HTTP/2 capsules have no such limit.
func (t *Masque) mss(s *warp.MasqueSession) uint16 {
	if s.HTTP2 || t.cfg.ClampMSS < 0 {
		return 0
	}
	if t.cfg.ClampMSS == 0 {
		return DefaultH3MSS
	}
	return uint16(t.cfg.ClampMSS)
}

// icmpLoop delivers ICMP errors (e.g. "packet too big" while QUIC path MTU
// discovery has not yet raised the datagram size) to the device.
func (t *Masque) icmpLoop() {
	defer t.wg.Done()
	for {
		select {
		case <-t.ctx.Done():
			return
		case p := <-t.icmp:
			t.writeDevice(p)
		}
	}
}

func (t *Masque) writeDevice(pkt []byte) {
	b := make([]byte, bufOffset+len(pkt))
	copy(b[bufOffset:], pkt)
	_, _ = t.cfg.Device.Write([][]byte{b}, bufOffset)
}

func (t *Masque) supervise() {
	defer t.wg.Done()
	for {
		select {
		case <-t.ctx.Done():
			return
		case s := <-t.failed:
			if t.cur.Load() != s {
				continue // stale failure of an old session
			}
			t.cur.Store(nil)
			s.Close()
			if !t.cfg.Reconnect {
				t.stop(errors.New("tunnel: connection lost"))
				return
			}
			if !t.reconnect() {
				return
			}
		}
	}
}

func (t *Masque) reconnect() bool {
	backoff := time.Second
	for attempt := 1; ; attempt++ {
		t.cfg.OnState(StateReconnecting, "", nil)
		s, err := t.cfg.Dial(t.ctx)
		if err == nil {
			if t.ctx.Err() != nil {
				s.Close()
				return false
			}
			t.attach(s)
			t.cfg.OnState(StateConnected, s.Endpoint.String(), nil)
			return true
		}
		if errors.Is(err, warp.ErrAccessDenied) {
			t.stop(err)
			return false
		}
		t.cfg.OnState(StateReconnecting, "", err)
		select {
		case <-t.ctx.Done():
			return false
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, t.cfg.MaxBackoff)
	}
}

func (t *Masque) stop(err error) {
	t.stopOnce.Do(func() {
		t.err = err
		t.cancel()
		if s := t.cur.Swap(nil); s != nil {
			s.Close()
		}
		close(t.done)
		t.cfg.OnState(StateStopped, "", err)
	})
}

// Close stops the tunnel (the Device is closed too).
func (t *Masque) Close() {
	t.stop(nil)
	_ = t.cfg.Device.Close()
	t.wg.Wait()
}

// Done is closed when the tunnel stops.
func (t *Masque) Done() <-chan struct{} { return t.done }

// Err returns why the tunnel stopped.
func (t *Masque) Err() error { return t.err }

// Stats returns received / sent IP bytes.
func (t *Masque) Stats() (rx, tx uint64) { return t.rx.Load(), t.tx.Load() }
