//go:build linux

package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

type relaySession struct {
	client, name string
	address      netip.Addr
	mark         int
	in, out      net.Conn
	cancel       context.CancelFunc
}

type relaySessions struct {
	mu     sync.Mutex
	active *atomic.Pointer[workerConfig]
	live   map[*relaySession]struct{}
}

func (s *relaySessions) publish(next *workerConfig) {
	s.mu.Lock()
	s.active.Store(next)

	var closed []*relaySession

	for session := range s.live {
		if !next.ClientACL[session.client] {
			delete(s.live, session)
			closed = append(closed, session)
		}
	}
	s.mu.Unlock()

	for _, session := range closed {
		session.cancel()

		_ = session.in.Close()
		if session.out != nil {
			_ = session.out.Close()
		}
	}
}

func (s *relaySessions) add(session *relaySession) (*workerConfig, Decision, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.active.Load()

	decision := next.Decide(session.client, session.name, session.address)
	if !next.ClientACL[session.client] {
		return next, decision, false
	}

	if decision.Mark != BlockMark {
		session.mark = decision.Mark
		if upstream := next.SOCKS[decision.Mark]; session.name != "" && upstream.URL != "" {
			session.mark = upstream.Mark
		}

		s.live[session] = struct{}{}
	}

	return next, decision, true
}

func (s *relaySessions) marks() []int {
	s.mu.Lock()

	marks := make([]int, 0, len(s.live))
	for session := range s.live {
		marks = append(marks, session.mark)
	}
	s.mu.Unlock()

	return marks
}

func (s *relaySessions) attach(session *relaySession, out net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.live[session]; !ok {
		return false
	}

	session.out = out

	return true
}

func (s *relaySessions) remove(session *relaySession) {
	s.mu.Lock()
	delete(s.live, session)
	s.mu.Unlock()
}
