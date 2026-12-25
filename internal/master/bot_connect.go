package master

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

type botDial struct {
	gateway  uuid.UUID
	exit     uuid.UUID
	done     <-chan struct{}
	result   chan net.Conn
	assigned atomic.Pointer[botPeer]
}

type botPeer struct {
	pin      string
	epoch    int
	revision int
}

// Only the TLS client on the master sees Telegram credentials and documents.
func (n *Master) dialBot(ctx context.Context, gateway uuid.UUID, exit uuid.UUID) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()

	id := uuid.NewV7()
	pending := &botDial{gateway: gateway, exit: exit, done: ctx.Done(), result: make(chan net.Conn)}

	n.botDials.Store(id, pending)
	defer n.botDials.Delete(id)

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case conn := <-pending.result:
		if conn == nil {
			return nil, domain.ErrInvalid
		}

		return conn, nil
	}
}

func (n *Master) pendingBot(h syncwire.Hello, pin []byte) *syncwire.BotDial {
	if h.Report == nil || h.Report.Applied != h.Report.Revision {
		return nil
	}

	var ticket *syncwire.BotDial

	n.botDials.Range(func(key, value any) bool {
		d, ok := value.(*botDial)

		id, valid := key.(uuid.UUID)
		if !ok || !valid || d.gateway != h.ID || d.assigned.Load() != nil {
			return true
		}

		for _, s := range h.Report.Status {
			if s.ID != d.exit {
				continue
			}

			if s.State != domain.StateRunning || s.Missing {
				select {
				case d.result <- nil:
				default:
				}

				return true
			}

			if d.assigned.CompareAndSwap(nil, &botPeer{string(pin), h.Epoch, h.Report.Revision}) {
				ticket = &syncwire.BotDial{ID: id, Exit: d.exit, Revision: h.Report.Revision}
				return false
			}
		}

		return true
	})

	return ticket
}

func (n *Master) botConnect(w http.ResponseWriter, r *http.Request) {
	id, valid := domain.ParseID(r.Header.Get(syncwire.BotTicketHeader))
	value, _ := n.botDials.Load(id)

	d, ok := value.(*botDial)
	if !valid || !ok || !agentTLS(r) || r.ContentLength != 0 || r.ProtoMajor != 1 {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	peer := d.assigned.Load()
	if peer == nil || peer.pin != string(domain.Digest(r.TLS.PeerCertificates[0].Raw)) {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	var current int
	if n.CheckBotPeer(r.Context(), d.gateway, []byte(peer.pin), peer.epoch, peer.revision).Scan(&current) != nil {
		http.Error(w, "stale", http.StatusConflict)
		return
	}

	if r.Header.Get("Upgrade") != syncwire.BotProtocol {
		select {
		case d.result <- nil:
		case <-d.done:
		}

		w.WriteHeader(http.StatusNoContent)

		return
	}

	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}

	if _, err = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + syncwire.BotProtocol + "\r\n\r\n"); err != nil || buf.Flush() != nil || conn.SetDeadline(time.Now().Add(syncwire.BotStreamLifetime)) != nil {
		_ = conn.Close()
		return
	}

	select {
	case d.result <- conn:
	case <-d.done:
		_ = conn.Close()
	}
}
