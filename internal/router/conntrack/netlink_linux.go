package conntrack

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	conntrackSubsystem = unix.NFNL_SUBSYS_CTNETLINK << 8
	conntrackNew       = conntrackSubsystem
	conntrackGet       = conntrackSubsystem | 1
	conntrackDelete    = conntrackSubsystem | 2
	nfgenHeaderSize    = 4
	attrTypeMask       = ^uint16(unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER)
	attrOriginalTuple  = 1
	attrProtoInfo      = 4
	attrTimeout        = 7
	attrMark           = 8
	attrID             = 12
	attrZone           = 18
	attrTupleIP        = 1
	attrTupleProtocol  = 2
	attrIPv4Source     = 1
	attrIPv4Dest       = 2
	attrProtocolNumber = 1
	attrDestPort       = 3
	attrTCPInfo        = 1
	attrTCPState       = 1
	tcpEstablished     = 3
	tcpFinWait         = 4
	tcpCloseWait       = 5
	tcpTimeWait        = 7
	tcpClose           = 8
)

type result struct {
	Seen     int             `json:"seen"`
	Deleted  int             `json:"deleted"`
	TCPMarks map[uint32]bool `json:"tcp_marks,omitempty"`
}

type update struct {
	kind  uint16
	attrs []byte
}

// Run reads a routing change and updates conntrack in the process's current network namespace.
func Run(input io.Reader, output io.Writer) error {
	var change Request

	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&change); err != nil {
		return fmt.Errorf("decode connection changes: %w", err)
	}

	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after connection changes")
	}

	p := compile(change)

	stats, err := apply(p, change.TCPMarks, change.KeepTCP)
	if err != nil {
		return fmt.Errorf("conntrack (seen %d, deleted %d): %w", stats.Seen, stats.Deleted, err)
	}

	return json.NewEncoder(output).Encode(stats)
}

func apply(p policy, tcpMarks, keepTCP bool) (stats result, err error) {
	if len(p.clients) == 0 && len(p.quic) == 0 && !tcpMarks && !keepTCP {
		return stats, nil
	}

	if tcpMarks {
		stats.TCPMarks = map[uint32]bool{}
	}

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return stats, err
	}

	defer func() {
		if closeErr := syscall.Close(fd); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	local := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, local); err != nil {
		return stats, err
	}

	timeout := syscall.Timeval{Sec: 5}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return stats, err
	}

	buffer := make([]byte, 1<<20)

	if err := send(fd, conntrackGet, syscall.NLM_F_DUMP, 1, nil); err != nil {
		return stats, err
	}

	var updates []update

	err = read(fd, buffer, 1, func(message syscall.NetlinkMessage) {
		if message.Header.Type != conntrackNew || len(message.Data) < nfgenHeaderSize || message.Data[0] != syscall.AF_INET {
			return
		}

		attrs := message.Data[nfgenHeaderSize:]

		f, ok := readFlow(attrs)
		if !ok {
			return
		}

		if (tcpMarks || keepTCP) && f.protocol == unix.IPPROTO_TCP && f.mark&TCPPinnedMark != 0 {
			state := tcpState(attrs)
			if tcpMarks && state != tcpTimeWait && state != tcpClose {
				stats.TCPMarks[f.mark&0xffff] = true
			}

			if keepTCP && tcpNeedsRenewal(state, attribute(attrs, attrTimeout)) {
				attrs := append(flowReference(attrs), timeoutAttribute(PinnedTCPTimeout)...)
				updates = append(updates, update{conntrackNew, attrs})
			}
		}

		if _, present := p.clients[f.source]; !present && !p.quic[f.source] {
			return
		}

		stats.Seen++

		if p.selects(f) {
			updates = append(updates, update{conntrackDelete, flowReference(attrs)})
		}
	})
	if err != nil {
		return stats, fmt.Errorf("dump: %w", err)
	}

	err = applyUpdates(fd, buffer, updates, &stats)

	return stats, err
}

func applyUpdates(fd int, buffer []byte, updates []update, stats *result) error {
	for i, change := range updates {
		seq := uint32(i + 2)
		if err := send(fd, change.kind, syscall.NLM_F_ACK, seq, change.attrs); err != nil {
			return fmt.Errorf("update: %w", err)
		}

		err := read(fd, buffer, seq, nil)
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
			continue
		}

		if err != nil {
			return fmt.Errorf("update acknowledgment: %w", err)
		}

		if change.kind == conntrackDelete {
			stats.Deleted++
		}
	}

	return nil
}

func flowReference(attrs []byte) []byte {
	return slices.Concat(rawAttribute(attrs, attrOriginalTuple), rawAttribute(attrs, attrZone), rawAttribute(attrs, attrID))
}

func tcpState(attrs []byte) byte {
	state := attribute(attribute(attribute(attrs, attrProtoInfo), attrTCPInfo), attrTCPState)
	if len(state) == 1 {
		return state[0]
	}

	return 0
}

func tcpNeedsRenewal(state byte, timeout []byte) bool {
	if len(timeout) != 4 || (state != tcpEstablished && state != tcpFinWait && state != tcpCloseWait) {
		return false
	}

	seconds := binary.BigEndian.Uint32(timeout)

	return seconds > 0 && seconds < PinnedTCPTimeout/2
}

func timeoutAttribute(seconds uint32) []byte {
	var attr [syscall.SizeofNlAttr + 4]byte
	binary.NativeEndian.PutUint16(attr[:], uint16(len(attr)))
	binary.NativeEndian.PutUint16(attr[2:], attrTimeout)
	binary.BigEndian.PutUint32(attr[syscall.SizeofNlAttr:], seconds)

	return attr[:]
}

func send(fd int, kind, flags uint16, sequence uint32, attributes []byte) error {
	header := syscall.NLMSG_HDRLEN
	message := make([]byte, header+nfgenHeaderSize+len(attributes))
	binary.NativeEndian.PutUint32(message, uint32(len(message)))
	binary.NativeEndian.PutUint16(message[4:], kind)
	binary.NativeEndian.PutUint16(message[6:], flags|syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(message[8:], sequence)
	message[header] = syscall.AF_INET
	copy(message[header+nfgenHeaderSize:], attributes)

	return syscall.Sendto(fd, message, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

func read(fd int, buffer []byte, sequence uint32, entry func(syscall.NetlinkMessage)) error {
	for {
		n, _, flags, source, err := syscall.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}

		if err != nil {
			return err
		}

		if peer, ok := source.(*syscall.SockaddrNetlink); !ok || peer.Pid != 0 {
			continue
		}

		if flags&syscall.MSG_TRUNC != 0 {
			return errors.New("truncated netlink reply")
		}

		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return err
		}

		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}

			if message.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return errors.New("netlink dump interrupted")
			}

			switch message.Header.Type {
			case syscall.NLMSG_DONE:
				if len(message.Data) == 0 {
					return nil
				}

				return netlinkStatus(message.Data)
			case syscall.NLMSG_ERROR:
				return netlinkStatus(message.Data)
			case syscall.NLMSG_OVERRUN:
				return errors.New("netlink reply overrun")
			default:
				if entry != nil {
					entry(message)
				}
			}
		}
	}
}

func netlinkStatus(data []byte) error {
	if len(data) < 4 {
		return errors.New("missing netlink status")
	}

	status := int32(binary.NativeEndian.Uint32(data))
	if status != 0 {
		return syscall.Errno(-status)
	}

	return nil
}

func readFlow(attrs []byte) (flow, bool) {
	tuple := attribute(attrs, attrOriginalTuple)
	ip := attribute(tuple, attrTupleIP)
	source := attribute(ip, attrIPv4Source)

	destination := attribute(ip, attrIPv4Dest)
	if len(source) != 4 || len(destination) != 4 {
		return flow{}, false
	}

	f := flow{source: binary.BigEndian.Uint32(source), destination: binary.BigEndian.Uint32(destination)}

	proto := attribute(tuple, attrTupleProtocol)
	if value := attribute(proto, attrProtocolNumber); len(value) == 1 {
		f.protocol = value[0]
	}

	if value := attribute(proto, attrDestPort); len(value) == 2 {
		f.port = binary.BigEndian.Uint16(value)
	}

	if value := attribute(attrs, attrMark); len(value) == 4 {
		f.mark = binary.BigEndian.Uint32(value)
	}

	return f, true
}

func rawAttribute(attrs []byte, kind uint16) []byte {
	for len(attrs) >= syscall.SizeofNlAttr {
		length := int(binary.NativeEndian.Uint16(attrs))

		aligned := (length + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1)
		if length < syscall.SizeofNlAttr || aligned > len(attrs) {
			return nil
		}

		if binary.NativeEndian.Uint16(attrs[2:])&attrTypeMask == kind {
			return attrs[:aligned]
		}

		attrs = attrs[aligned:]
	}

	return nil
}

func attribute(attrs []byte, kind uint16) []byte {
	if raw := rawAttribute(attrs, kind); raw != nil {
		return raw[syscall.SizeofNlAttr:binary.NativeEndian.Uint16(raw)]
	}

	return nil
}
