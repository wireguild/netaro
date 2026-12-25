package agent

import (
	"errors"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func startInspection(queue uint16, packet func([]byte, verdict), offline func()) (func(), error) {
	// Every queue can handle DNS, including the first one when the
	// web worker is borrowed. Bound both the verdict backlog and the
	// unread datagrams. Socket space is charged as packets arrive.
	const (
		parallelDNSQueue          = inspectionQueue + maxInspectionQueues/2
		depth              uint32 = 2048
		defaultBufferBytes        = 3 << 20
		dnsBufferBytes            = 5 << 20
	)

	buffer := defaultBufferBytes
	if queue >= parallelDNSQueue {
		buffer = dnsBufferBytes
	}

	q, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}

	_ = q.SetReadBuffer(buffer)

	raw, err := q.SyscallConn()
	if err != nil {
		_ = q.Close()
		return nil, err
	}

	if err = bindInspection(q, queue, depth); err != nil {
		_ = q.Close()
		return nil, err
	}

	var stopped atomic.Bool

	done := make(chan struct{})
	go func() {
		defer close(done)

		readInspection(raw, queue, packet, func(id uint32, accept bool) {
			if err := sendInspectionVerdict(q, raw, queue, id, accept); err != nil && !stopped.Load() {
				offline()
			}
		})

		if !stopped.Load() {
			offline()
		}
	}()

	return func() {
		stopped.Store(true)

		_ = q.Close()

		<-done
	}, nil
}

func sendInspectionVerdict(conn *netlink.Conn, raw syscall.RawConn, queue uint16, id uint32, accept bool) error {
	msg := inspectionVerdict(queue, id, accept)

	var sendErr error

	send := func(fd uintptr) bool {
		for {
			sendErr = unix.Sendto(int(fd), msg[:], unix.MSG_DONTWAIT, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
			if sendErr != unix.EINTR {
				return sendErr != unix.EAGAIN
			}
		}
	}
	// A nonblocking datagram normally completes immediately. Arm the
	// write timer only if the socket actually needs to wait for capacity.
	if err := raw.Control(func(fd uintptr) { send(fd) }); err != nil {
		return err
	}

	if sendErr != unix.EAGAIN {
		return sendErr
	}

	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}

	err := raw.Write(send)
	if err != nil {
		return err
	}

	return sendErr
}

// One scratch buffer per queue. The packet callback may defer its verdict,
// but must own any bytes retained beyond the call (TCP and QUIC reassembly).
func readInspection(raw syscall.RawConn, queue uint16, packet func([]byte, verdict), send func(uint32, bool)) {
	buf := make([]byte, 128<<10)

	var (
		n       int
		from    unix.Sockaddr
		readErr error
	)

	receive := func(fd uintptr) bool {
		n, from, readErr = unix.Recvfrom(int(fd), buf, unix.MSG_TRUNC|unix.MSG_DONTWAIT)
		return readErr != unix.EAGAIN
	}

	for {
		if raw.Read(receive) != nil {
			return
		}

		if readErr != nil {
			if retryInspectionReceive(readErr) {
				continue
			}

			return
		}

		src, ok := from.(*unix.SockaddrNetlink)
		if !ok || src.Pid != 0 {
			continue
		}

		if n > len(buf) || n < 0 {
			return
		}

		if !inspectDatagram(buf[:n], queue, packet, send) {
			return
		}
	}
}

// Replacing nft hooks can discard packets still awaiting a verdict. Netlink
// reports ENOENT asynchronously for those IDs. Keep reading the bound queue.
// This applies only to receive errors, never to binding or sending verdicts.
func retryInspectionReceive(err error) bool {
	return errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENOENT)
}
