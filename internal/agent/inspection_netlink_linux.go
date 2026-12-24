package agent

import (
	"encoding/binary"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Linux nfnetlink_queue.h. Keep registration and acknowledgements on the
// netlink library. Only the reader owns the socket's receive side thereafter.
const (
	queuePacket       = unix.NFNL_SUBSYS_QUEUE << 8
	queueVerdict      = queuePacket | 1
	queueConfig       = queuePacket | 2
	copyPacket        = 2
	verdictHeaderAttr = 2
	configCommand     = 1
	configParameters  = 2
	configQueueLength = 3
	configBind        = 1
	queueHeaderAttr   = 1
	queuePayloadAttr  = 10
	queueCapLenAttr   = 13
)

func bindInspection(conn *netlink.Conn, queue uint16, depth uint32) error {
	config := func(attrs ...netlink.Attribute) error {
		body, err := netlink.MarshalAttributes(attrs)
		if err != nil {
			return err
		}

		head := binary.BigEndian.AppendUint16([]byte{unix.AF_UNSPEC, unix.NFNETLINK_V0}, queue)
		_, err = conn.Execute(netlink.Message{Header: netlink.Header{Type: queueConfig, Flags: netlink.Request | netlink.Acknowledge}, Data: append(head, body...)})

		return err
	}

	// NFQA_CFG_CMD / NFQNL_CFG_CMD_BIND, followed by COPY_PACKET and
	// QUEUE_MAXLEN. No fail-open flag, no changes to other bindings.
	if err := config(netlink.Attribute{Type: configCommand, Data: []byte{configBind, 0, 0, 0}}); err != nil {
		return err
	}

	return config(
		netlink.Attribute{Type: configParameters, Data: []byte{0, 0, 255, 255, copyPacket}},
		netlink.Attribute{Type: configQueueLength, Data: binary.BigEndian.AppendUint32(nil, depth)},
	)
}

// A single NFQNL_MSG_VERDICT with one NFQA_VERDICT_HDR. The fixed-size
// frame is local to this call because a deferred verdict may be concurrent
// with the queue reader. A zero verdict is NF_DROP.
func inspectionVerdict(queue uint16, id uint32, accept bool) [32]byte {
	var msg [32]byte

	binary.NativeEndian.PutUint32(msg[:], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], queueVerdict)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST)
	binary.BigEndian.PutUint16(msg[18:], queue)
	binary.NativeEndian.PutUint16(msg[20:], 12)
	binary.NativeEndian.PutUint16(msg[22:], verdictHeaderAttr)

	if accept {
		binary.BigEndian.PutUint32(msg[24:], 1)
	}

	binary.BigEndian.PutUint32(msg[28:], id)

	return msg
}

func inspectDatagram(datagram []byte, queue uint16, packet func([]byte, verdict), send func(uint32, bool)) bool {
	if len(datagram) == 0 {
		return false
	}

	// A final packet may end without the optional alignment padding.
	for b := datagram; len(b) > 0; {
		if len(b) < unix.NLMSG_HDRLEN {
			return false
		}

		size := int(binary.NativeEndian.Uint32(b))
		if size < unix.NLMSG_HDRLEN || size > len(b) {
			return false
		}

		kind := binary.NativeEndian.Uint16(b[4:])
		data := b[unix.NLMSG_HDRLEN:size:size]
		b = b[min((size+3)&^3, len(b)):]

		if kind == unix.NLMSG_ERROR {
			if len(data) < 4 {
				return false
			}

			errno := syscall.Errno(-binary.NativeEndian.Uint32(data))
			if errno != 0 && !retryInspectionReceive(errno) {
				return false
			}

			continue
		}

		if kind != queuePacket {
			continue
		}

		id, data, ok := inspectionPayload(data, queue)
		if !ok {
			return false
		}

		if len(data) == 0 {
			send(id, false)
			continue
		}

		packet(data, func(accept bool) { send(id, accept) })
	}

	return true
}

// Decode just the queue metadata needed for a verdict. Attribute lengths
// are native endian including the header, payload fields are network endian.
// A malformed envelope with no reliable ID requires closing the queue.
func inspectionPayload(b []byte, queue uint16) (uint32, []byte, bool) {
	if len(b) < 4 || b[1] != unix.NFNETLINK_V0 || binary.BigEndian.Uint16(b[2:]) != queue {
		return 0, nil, false
	}

	var (
		id, original      uint32
		payload           []byte
		header, hasLength bool
	)

	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return 0, nil, false
		}

		n := int(binary.NativeEndian.Uint16(b))

		aligned := (n + 3) &^ 3
		if n < 4 || n > len(b) {
			return 0, nil, false
		}

		value := b[4:n:n]
		switch binary.NativeEndian.Uint16(b[2:]) {
		case queueHeaderAttr:
			if header || len(value) < 7 {
				return 0, nil, false
			}

			id = binary.BigEndian.Uint32(value)
			header = true
		case queuePayloadAttr:
			if payload != nil {
				return 0, nil, false
			}

			payload = value
		case queueCapLenAttr:
			if hasLength || len(value) != 4 {
				return 0, nil, false
			}

			original = binary.BigEndian.Uint32(value)
			hasLength = true
		}

		b = b[min(aligned, len(b)):]
	}

	if hasLength && int64(original) != int64(len(payload)) {
		payload = nil
	}

	return id, payload, header
}
